// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/** Where the [AccessToken] goes on a request. */
public enum class TokenPlacement {
    /** `Cookie: CF_Authorization=<jwt>` (appended to any cookies already on the request). What browsers send. */
    COOKIE,

    /** `cf-access-token: <jwt>` header, as `cloudflared` sends it. Useful when cookies are stripped or managed elsewhere. */
    HEADER,
}

/**
 * Runs an interactive Cloudflare Access sign-in when a request hits a login challenge.
 *
 * Called on an OkHttp worker thread and **may block** until the sign-in finishes (it must not be called on, or wait for,
 * a thread that is itself blocked on this request). Return true once a fresh token is in the [AccessTokenStore] (or a
 * cookie jar); the request is then retried once. Return false to give up: the caller gets the
 * [AccessLoginRequiredException]. Concurrent challenges for the same host are coalesced into one call.
 */
public fun interface AccessLoginHandler {
    public fun onLoginRequired(challenge: AccessChallenge): Boolean
}

/**
 * Cloudflare Access (Zero Trust) support for an [OkHttpClient].
 *
 * ```
 * val cfAccess = CfAccess.Builder()
 *     .serviceToken("app.example.com", ServiceToken(clientId, clientSecret))
 *     .build()
 * val client = OkHttpClient.Builder().cfAccess(cfAccess).build()
 * ```
 *
 * What it does on requests to a protected host (and only those):
 * - adds `CF-Access-Client-Id` / `CF-Access-Client-Secret` when a [ServiceToken] is configured for the host;
 * - attaches the host's [AccessToken] from the [AccessTokenStore] as the `CF_Authorization` cookie or the
 *   `cf-access-token` header, dropping it first if its `exp` has passed;
 * - captures a `CF_Authorization` cookie that Access sets in a response into the store;
 * - turns an Access challenge (login redirect, or an Access 401/403) into an [AccessLoginRequiredException] or
 *   [AccessDeniedException] instead of silently following the redirect to an HTML login page;
 * - optionally runs your [AccessLoginHandler] and retries once.
 *
 * Credentials are added by a **network** interceptor, per hop: a redirect to another host never carries them, and
 * they are never added to plain `http://` requests unless [Builder.allowInsecureHttp] is set.
 * WebSocket upgrades (which OkHttp keeps away from network interceptors) are handled by the application interceptor;
 * open them with [newWebSocket] so the handshake never follows a redirect. If you call [OkHttpClient.newWebSocket]
 * directly on a client that follows redirects (OkHttp's default), OkHttp re-sends the handshake headers, credentials
 * included, to wherever a handshake redirect points.
 */
public class CfAccess private constructor(b: Builder) {
    /** Hosts that get credentials and challenge handling. */
    public val hosts: HostMatcher = HostMatcher.of(b.patterns)

    public val tokenStore: AccessTokenStore = b.tokenStore ?: InMemoryAccessTokenStore()

    public val tokenPlacement: TokenPlacement = b.tokenPlacement

    private val serviceTokens: ServiceTokenProvider? = b.provider ?: if (b.serviceTokens.isEmpty()) null else {
        val rules = b.serviceTokens.map { (p, t) -> HostMatcher.of(p) to t }
        ServiceTokenProvider { host -> rules.firstOrNull { it.first.matches(host) }?.second }
    }
    private val detector: ChallengeDetector = b.detector
    private val loginHandler: AccessLoginHandler? = b.loginHandler
    private val allowInsecureHttp: Boolean = b.allowInsecureHttp
    private val captureSetCookie: Boolean = b.captureSetCookie
    private val skewMillis: Long = b.skewMillis
    internal val clock: () -> Long = b.clock

    private val loginLocks = ConcurrentHashMap<String, Any>()

    /** Per host, the stored token Access last refused, until a different token is sent or the host is signed out. */
    private val refused = ConcurrentHashMap<String, AccessToken>()

    init {
        require(!hosts.isEmpty) { "CfAccess needs at least one protected host: call protect(...) or serviceToken(host, ...)" }
    }

    /** True if requests to [url] get Access credentials (protected host, and HTTPS unless insecure HTTP is allowed). */
    public fun appliesTo(url: HttpUrl): Boolean = hosts.matches(url.host) && (url.isHttps || allowInsecureHttp)

    /**
     * The Access headers a request to [url] would get, for HTTP stacks this library can't hook into (Android's
     * `DownloadManager`, a media player, an image loader with its own client). Empty when [url] isn't covered by
     * [appliesTo] or there is nothing to send.
     *
     * Includes the stored [AccessToken] in the configured [TokenPlacement] and, when [includeServiceToken] is true,
     * the host's [ServiceToken] headers. A token whose `exp` has passed is dropped from the [AccessTokenStore] and left
     * out, the same as on an OkHttp call. Reads the store, so it may do I/O if your store does. Nothing here detects
     * challenges or captures cookies.
     *
     * Once handed out, the headers are the other client's to protect. They are meant for [url]'s host over HTTPS; a
     * client that follows redirects and re-sends custom headers on each hop can send them to another host or over
     * plain HTTP, including to the Access login page when the token is missing or rejected.
     */
    @JvmOverloads
    public fun credentialHeaders(url: HttpUrl, includeServiceToken: Boolean = true): Headers {
        val headers = prepare(Request.Builder().url(url).build())?.request?.headers ?: return Headers.Builder().build()
        if (includeServiceToken) return headers
        return headers.newBuilder().removeAll(HEADER_CLIENT_ID).removeAll(HEADER_CLIENT_SECRET).build()
    }

    /** Forgets the stored sign-in for [host]. */
    public fun signOut(host: String) {
        val h = host.lowercase(Locale.ROOT)
        tokenStore.remove(h)
        refused.remove(h)
    }

    /**
     * The interceptor that adds credentials and detects challenges on ordinary HTTP calls, per network hop. Install it
     * with [OkHttpClient.Builder.addNetworkInterceptor] (or just use [install]). As a network interceptor it never
     * copies credentials onto a redirect to another host.
     */
    public val networkInterceptor: Interceptor = Interceptor { chain -> interceptNetwork(chain) }

    /**
     * Application interceptor that (1) handles WebSocket upgrade requests, which OkHttp does not pass through network
     * interceptors, and (2) runs the [AccessLoginHandler] and retries once. Install it with
     * [OkHttpClient.Builder.addInterceptor] (or just use [install]).
     */
    public val applicationInterceptor: Interceptor = Interceptor { chain -> interceptApplication(chain) }

    /** Adds [applicationInterceptor] and [networkInterceptor] to [builder]. */
    public fun install(builder: OkHttpClient.Builder): OkHttpClient.Builder {
        builder.addInterceptor(applicationInterceptor)
        builder.addNetworkInterceptor(networkInterceptor)
        return builder
    }

    /**
     * Opens a WebSocket with Access credentials. Same as [OkHttpClient.newWebSocket] on [client] (which must have this
     * [CfAccess] installed) but with redirects turned off for the handshake, so credentials can never follow a redirect
     * to another host and a login redirect fails fast with [AccessLoginRequiredException] in
     * [okhttp3.WebSocketListener.onFailure].
     */
    public fun newWebSocket(client: OkHttpClient, request: Request, listener: WebSocketListener): WebSocket =
        client.newBuilder().followRedirects(false).followSslRedirects(false).build().newWebSocket(request, listener)

    override fun toString(): String =
        "CfAccess(hosts=$hosts, tokenPlacement=$tokenPlacement, serviceTokens=${if (serviceTokens != null) "configured" else "none"}, " +
            "loginHandler=${loginHandler != null}, tokenStore=${tokenStore.javaClass.simpleName})"

    /** What was attached to one outgoing request. */
    private class Prepared(
        val request: Request,
        val serviceToken: ServiceToken?,
        val droppedExpired: Boolean,
        val sentToken: AccessToken?,
    )

    private fun prepare(request: Request): Prepared? {
        val url = request.url
        if (!appliesTo(url)) return null
        val host = url.host
        val builder = request.newBuilder()
        val serviceToken = serviceTokens?.serviceTokenFor(host)
        if (serviceToken != null && request.header(HEADER_CLIENT_ID) == null && request.header(HEADER_CLIENT_SECRET) == null) {
            builder.header(HEADER_CLIENT_ID, serviceToken.clientId)
            builder.header(HEADER_CLIENT_SECRET, serviceToken.clientSecret)
        }
        var droppedExpired = false
        var sentToken: AccessToken? = null
        val stored = tokenStore.get(host)
        if (stored != null) {
            if (stored.isExpired(clock(), skewMillis)) {
                removeIfSame(host, stored)
                droppedExpired = true
            } else if (attachToken(request, builder, stored)) {
                sentToken = stored
                // A different token is going out, so an earlier refusal no longer applies.
                refused[host]?.let { if (it != stored) refused.remove(host, it) }
                if (tokenPlacement == TokenPlacement.COOKIE && isWebSocketUpgrade(request) &&
                    request.header(HEADER_ACCESS_TOKEN) == null
                ) {
                    // WebSocket handshakes skip network interceptors, and OkHttp's BridgeInterceptor replaces the
                    // Cookie header when the client's CookieJar has cookies for the host. The header form survives.
                    builder.header(HEADER_ACCESS_TOKEN, stored.jwt)
                }
            }
        }
        return Prepared(builder.build(), serviceToken, droppedExpired, sentToken)
    }

    /** Captures cookies and throws if [response] (one hop on a protected host) is an Access challenge. */
    private fun examine(prepared: Prepared, response: Response) {
        val host = prepared.request.url.host
        if (captureSetCookie) captureCookie(host, response)
        val detected = detector.detect(response) ?: return
        val reason = when {
            prepared.serviceToken != null -> AccessChallengeReason.SERVICE_TOKEN_REJECTED
            detected.reason == AccessChallengeReason.ACCESS_DENIED -> AccessChallengeReason.ACCESS_DENIED
            prepared.droppedExpired -> AccessChallengeReason.TOKEN_EXPIRED
            else -> AccessChallengeReason.LOGIN_REQUIRED
        }
        val sent = prepared.sentToken
        if (sent != null && reason == AccessChallengeReason.LOGIN_REQUIRED) {
            // The edge no longer accepts this token (revoked, or expired by the server's clock): forget it, and
            // remember the refusal so later challenges on this host (sent without a token) still report it.
            // Record first, so a call that finds the store empty in between still sees the refusal. Skip it when a
            // newer token is already stored: this answer is late, and that one is fine.
            val current = tokenStore.get(host)
            if (current == null || current == sent) {
                refused[host] = sent
                // A newer token stored and sent between the read and the write would not have cleared it.
                val after = tokenStore.get(host)
                if (after != null && after != sent) refused.remove(host, sent)
            }
            removeIfSame(host, sent)
        }
        val rejected = reason == AccessChallengeReason.LOGIN_REQUIRED && refused.containsKey(host)
        val challenge = detected.withReason(reason, rejected, skewMillis)
        throw if (challenge.isLoginFixable) AccessLoginRequiredException(challenge) else AccessDeniedException(challenge)
    }

    private fun interceptNetwork(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val prepared = prepare(request) ?: return chain.proceed(request)
        val response = chain.proceed(prepared.request)
        try {
            examine(prepared, response)
        } catch (e: CfAccessException) {
            response.close()
            throw e
        }
        return response
    }

    private fun proceedOnce(chain: Interceptor.Chain, request: Request): Response {
        if (!isWebSocketUpgrade(request)) return chain.proceed(request)
        val prepared = prepare(request) ?: return chain.proceed(request)
        val response = chain.proceed(prepared.request)
        // Only the first hop is on the protected host we prepared for. If the client followed a redirect
        // (use newWebSocket() to prevent that), the first hop is the earliest priorResponse.
        var first: Response = response
        while (true) first = first.priorResponse ?: break
        try {
            examine(prepared, first)
        } catch (e: CfAccessException) {
            response.close()
            throw e
        }
        return response
    }

    private fun interceptApplication(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val handler = loginHandler ?: return proceedOnce(chain, request)
        try {
            return proceedOnce(chain, request)
        } catch (e: AccessLoginRequiredException) {
            val body = request.body
            if (body != null && body.isOneShot()) throw e
            if (!runLogin(e.challenge, handler)) throw e
        }
        // Single retry: a second challenge propagates to the caller.
        return proceedOnce(chain, request)
    }

    private fun isWebSocketUpgrade(request: Request): Boolean =
        request.header("Upgrade")?.equals("websocket", ignoreCase = true) == true

    private fun attachToken(original: Request, builder: Request.Builder, token: AccessToken): Boolean {
        when (tokenPlacement) {
            TokenPlacement.COOKIE -> {
                val existing = original.header("Cookie")
                if (existing != null && AccessToken.fromCookieHeader(existing) != null) return false
                val cookie = "${AccessToken.COOKIE_NAME}=${token.jwt}"
                builder.header("Cookie", if (existing.isNullOrBlank()) cookie else "$existing; $cookie")
            }
            TokenPlacement.HEADER -> {
                if (original.header(HEADER_ACCESS_TOKEN) != null) return false
                builder.header(HEADER_ACCESS_TOKEN, token.jwt)
            }
        }
        return true
    }

    private fun captureCookie(host: String, response: Response) {
        for (setCookie in response.headers("Set-Cookie")) {
            val first = setCookie.substringBefore(';')
            val eq = first.indexOf('=')
            if (eq <= 0 || first.substring(0, eq).trim() != AccessToken.COOKIE_NAME) continue
            val token = AccessToken.fromCookieHeader(first) ?: continue
            if (!token.isExpired(clock(), skewMillis)) tokenStore.put(host, token)
        }
    }

    private fun removeIfSame(host: String, token: AccessToken) {
        val store = tokenStore
        if (store is InMemoryAccessTokenStore) store.removeIf(host, token)
        else if (store.get(host) == token) store.remove(host)
    }

    private fun runLogin(challenge: AccessChallenge, handler: AccessLoginHandler): Boolean {
        val lock = loginLocks.getOrPut(challenge.host) { Any() }
        synchronized(lock) {
            // Another call may have finished signing in while this one waited for the lock.
            val current = tokenStore.get(challenge.host)
            if (current != null && !current.isExpired(clock(), skewMillis)) return true
            return handler.onLoginRequired(challenge)
        }
    }

    /** Builder for [CfAccess]. */
    public class Builder {
        internal val patterns = LinkedHashSet<String>()
        internal val serviceTokens = ArrayList<Pair<String, ServiceToken>>()
        internal var provider: ServiceTokenProvider? = null
        internal var tokenStore: AccessTokenStore? = null
        internal var tokenPlacement = TokenPlacement.COOKIE
        internal var detector: ChallengeDetector = DefaultChallengeDetector
        internal var loginHandler: AccessLoginHandler? = null
        internal var allowInsecureHttp = false
        internal var captureSetCookie = true
        internal var skewMillis = AccessToken.DEFAULT_SKEW_MILLIS
        internal var clock: () -> Long = { System.currentTimeMillis() }

        /** Hosts behind Cloudflare Access (`app.example.com` or `*.example.com`). See [HostMatcher]. */
        public fun protect(vararg hostPatterns: String): Builder = apply {
            hostPatterns.forEach { patterns += HostMatcher.normalize(it) }
        }

        /** Sends [token] to every protected host. */
        public fun serviceToken(token: ServiceToken): Builder = apply {
            serviceTokens += "*" to token
        }

        /** Protects [hostPattern] and sends [token] to it. The first matching pattern wins. */
        public fun serviceToken(hostPattern: String, token: ServiceToken): Builder = apply {
            val p = HostMatcher.normalize(hostPattern)
            patterns += p
            serviceTokens += p to token
        }

        /** Looks service tokens up per request (e.g. from user settings). Replaces [serviceToken] entries. */
        public fun serviceTokenProvider(provider: ServiceTokenProvider): Builder = apply {
            this.provider = provider
        }

        public fun tokenStore(store: AccessTokenStore): Builder = apply { tokenStore = store }

        public fun tokenPlacement(placement: TokenPlacement): Builder = apply { tokenPlacement = placement }

        public fun loginHandler(handler: AccessLoginHandler?): Builder = apply { loginHandler = handler }

        public fun challengeDetector(detector: ChallengeDetector): Builder = apply { this.detector = detector }

        /** Also send credentials over plain `http://`. Only for tests and trusted local networks. Default false. */
        public fun allowInsecureHttp(allow: Boolean): Builder = apply { allowInsecureHttp = allow }

        /** Store `CF_Authorization` cookies that Access sets in responses. Default true. */
        public fun captureSetCookie(capture: Boolean): Builder = apply { captureSetCookie = capture }

        /**
         * Treat tokens as expired this long before `exp`. Default [AccessToken.DEFAULT_SKEW_MILLIS]. Keep it well below
         * the Access application's session duration, or no fresh token ever has more than the skew left.
         */
        public fun expirySkewMillis(millis: Long): Builder = apply {
            require(millis >= 0) { "skew must be >= 0" }
            skewMillis = millis
        }

        internal fun clock(clock: () -> Long): Builder = apply { this.clock = clock }

        public fun build(): CfAccess {
            if (serviceTokens.any { it.first == "*" }) {
                // "*" = all protected hosts; resolve after all protect() calls.
                val all = patterns.toList()
                val expanded = serviceTokens.flatMap { (p, t) -> if (p == "*") all.map { it to t } else listOf(p to t) }
                serviceTokens.clear()
                serviceTokens += expanded
            }
            return CfAccess(this)
        }
    }

    public companion object {
        public const val HEADER_CLIENT_ID: String = "CF-Access-Client-Id"
        public const val HEADER_CLIENT_SECRET: String = "CF-Access-Client-Secret"

        /** Header form of the application token (`cloudflared` sends this). */
        public const val HEADER_ACCESS_TOKEN: String = "cf-access-token"
    }
}

/** Installs [cfAccess] on this builder. See [CfAccess.install]. */
public fun OkHttpClient.Builder.cfAccess(cfAccess: CfAccess): OkHttpClient.Builder = cfAccess.install(this)
