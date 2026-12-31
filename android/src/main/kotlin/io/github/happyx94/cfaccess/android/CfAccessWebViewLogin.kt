// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess.android

import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.net.Uri
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import io.github.happyx94.cfaccess.AccessChallenge
import io.github.happyx94.cfaccess.AccessToken
import io.github.happyx94.cfaccess.AccessTokenStore
import java.util.Locale

/**
 * Runs a Cloudflare Access sign-in inside a [WebView] you host and captures the `CF_Authorization` cookie for
 * [host] into [tokenStore].
 *
 * Why a WebView: it is the only in-app browser whose cookies an app can read (`android.webkit.CookieManager` returns
 * the HttpOnly `CF_Authorization` cookie too). Custom Tabs and the system browser keep their cookies to themselves,
 * so an app cannot capture the token from them.
 *
 * Call everything on the main thread.
 *
 * ```
 * val login = CfAccessWebViewLogin(webView, "app.example.com", tokenStore) { result -> ... }
 * login.start(challenge.url.toString())   // or "https://app.example.com/"
 * ```
 *
 * Note: some identity providers (Google in particular) refuse sign-in inside embedded WebViews. Offer a
 * service-token option for those users.
 *
 * The WebView keeps its own cookies, so after [io.github.happyx94.cfaccess.CfAccess.signOut] also call
 * [clearSession]; otherwise the next [start] picks the old cookie straight back up. Built from an [AccessChallenge]
 * whose [AccessChallenge.tokenRejected] is set, [start] drops the WebView's cookie for the host itself. If you use
 * the host constructor, call [clearSession] first in that case.
 *
 * A cookie is only accepted if it has more than [expirySkewMillis] left, the same margin the interceptor uses. Built
 * from an [AccessChallenge], that is the skew of the [io.github.happyx94.cfaccess.CfAccess] that threw it. With the
 * host constructor, set it to the value you passed to `expirySkewMillis` if you changed it, or the interceptor drops
 * each new token at once and asks again. The skew must be well below the Access application's session duration, or
 * no fresh cookie ever has more than the skew left and the sign-in never finishes.
 */
public class CfAccessWebViewLogin(
    private val webView: WebView,
    host: String,
    private val tokenStore: AccessTokenStore,
    private val nowMillis: () -> Long = { System.currentTimeMillis() },
    private val onResult: (Result) -> Unit,
) {
    /** Outcome of a sign-in attempt. */
    public sealed class Result {
        /** A valid token was stored for the host. */
        public class Success(public val token: AccessToken) : Result() {
            override fun toString(): String = "Success($token)"
        }

        /** The page failed to load. */
        public class Failed(public val description: String) : Result() {
            override fun toString(): String = "Failed($description)"
        }

        /** [cancel] was called. */
        public object Cancelled : Result() {
            override fun toString(): String = "Cancelled"
        }
    }

    private val host: String = host.lowercase(Locale.ROOT)
    private var finished = false

    /**
     * Treat cookies as expired this long before `exp`; match [io.github.happyx94.cfaccess.CfAccess.Builder.expirySkewMillis].
     * Default [AccessToken.DEFAULT_SKEW_MILLIS]. Set it before [start].
     */
    public var expirySkewMillis: Long = AccessToken.DEFAULT_SKEW_MILLIS
        set(value) {
            require(value >= 0) { "skew must be >= 0" }
            field = value
        }

    /** Set when Access refused the host's token: the next [start] drops the WebView's cookie instead of reusing it. */
    @get:JvmSynthetic @set:JvmSynthetic
    internal var dropRejectedCookie: Boolean = false

    /**
     * The cookies [start] dropped because Access refused the token. Never accepted again, even if the cookie store
     * still returns one (a copy set for a parent domain, which the delete can't reach).
     */
    private var refusedJwts: Set<String> = emptySet()

    /** Called after the WebView's back/forward history changes; [CfAccessLoginActivity] uses it for predictive back. */
    @get:JvmSynthetic @set:JvmSynthetic
    internal var onHistoryChanged: (() -> Unit)? = null

    /** Convenience constructor taking the host from an [AccessChallenge]. */
    public constructor(
        webView: WebView,
        challenge: AccessChallenge,
        tokenStore: AccessTokenStore,
        onResult: (Result) -> Unit,
    ) : this(webView, challenge.host, tokenStore, { System.currentTimeMillis() }, onResult) {
        dropRejectedCookie = challenge.tokenRejected
        expirySkewMillis = challenge.expirySkewMillis
    }

    /** Opens [startUrl] (an `https://` URL on the protected host; Access redirects to the login page and back). */
    @SuppressLint("SetJavaScriptEnabled")
    public fun start(startUrl: String = "https://$host/") {
        val uri = Uri.parse(startUrl)
        require(uri.scheme == "https") { "startUrl must be https" }
        finished = false
        val cookies = CookieManager.getInstance()
        cookies.setAcceptCookie(true)
        cookies.setAcceptThirdPartyCookies(webView, true)
        webView.settings.javaScriptEnabled = true // identity provider pages need JavaScript
        webView.settings.domStorageEnabled = true
        // A sign-in page never needs local files or content providers (both default to on before API 30).
        webView.settings.allowFileAccess = false
        webView.settings.allowContentAccess = false
        webView.webViewClient = Client()
        // A cookie Access refused, or one too close to expiry to accept, must not be sent again: the first page start
        // would hand a refused one straight back, and the edge accepts a nearly expired one without issuing a new
        // one, so the sign-in would never finish. Without it Access issues a fresh token (from its own session if
        // that is still valid, otherwise after a sign-in).
        val plan = startPlan(cookies.getCookie("https://$host/"), dropRejectedCookie, nowMillis(), expirySkewMillis)
        if (plan.refusedJwts.isNotEmpty()) refusedJwts = plan.refusedJwts
        dropRejectedCookie = false
        if (plan.drop) {
            // Load only once the delete has gone through, so the page never goes out with the old cookie.
            removeAccessCookie(host) { if (!finished) webView.loadUrl(startUrl) }
            return
        }
        if (checkCookie()) return
        webView.loadUrl(startUrl)
    }

    /** Stops callbacks without reporting a result. [CfAccessLoginActivity] calls it when it is destroyed. */
    @JvmSynthetic
    internal fun detach() {
        finished = true
        onHistoryChanged = null
    }

    /** Stops the sign-in and reports [Result.Cancelled] (once). Call it when your screen is destroyed. */
    public fun cancel() {
        webView.stopLoading()
        finish(Result.Cancelled)
    }

    /** Returns true (and finishes) when the WebView's cookie store already holds a valid token for the host. */
    private fun checkCookie(): Boolean {
        if (finished) return true
        val token = usableAccessCookie(CookieManager.getInstance().getCookie("https://$host/"), refusedJwts, nowMillis(), expirySkewMillis)
            ?: return false
        tokenStore.put(host, token)
        CookieManager.getInstance().flush()
        finish(Result.Success(token))
        return true
    }

    private fun finish(result: Result) {
        if (finished) return
        finished = true
        onResult(result)
    }

    public companion object {
        /**
         * Removes the WebView's `CF_Authorization` cookie for [host] (call on the main thread), so a later [start]
         * really signs in again. The identity provider's and the team domain's own sessions are not touched; use
         * `CookieManager.getInstance().removeAllCookies(null)` to forget those too.
         */
        @JvmStatic
        public fun clearSession(host: String) {
            val url = "https://${host.lowercase(Locale.ROOT)}/"
            val cookies = CookieManager.getInstance()
            cookies.setCookie(url, "${AccessToken.COOKIE_NAME}=; Max-Age=0; Path=/; Secure")
            cookies.flush()
        }

        /** Like [clearSession], then runs [then] on the main thread once the cookie store has applied the delete. */
        private fun removeAccessCookie(host: String, then: () -> Unit) {
            val url = "https://${host.lowercase(Locale.ROOT)}/"
            val cookies = CookieManager.getInstance()
            cookies.setCookie(url, "${AccessToken.COOKIE_NAME}=; Max-Age=0; Path=/; Secure") { _ ->
                cookies.flush()
                then()
            }
        }
    }

    private inner class Client : WebViewClient() {
        override fun onPageStarted(view: WebView, url: String?, favicon: Bitmap?) {
            checkCookie()
        }

        override fun onPageFinished(view: WebView, url: String?) {
            checkCookie()
            onHistoryChanged?.invoke()
        }

        override fun doUpdateVisitedHistory(view: WebView, url: String?, isReload: Boolean) {
            onHistoryChanged?.invoke()
        }

        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            // Only http(s) navigations stay in the WebView; refuse intent:, javascript: and other schemes.
            val scheme = request.url.scheme?.lowercase(Locale.ROOT)
            return scheme != "https" && scheme != "http"
        }

        @Deprecated("Deprecated in Java")
        override fun onReceivedError(view: WebView, errorCode: Int, description: String?, failingUrl: String?) {
            if (failingUrl != null && Uri.parse(failingUrl).host?.lowercase(Locale.ROOT) == host && !checkCookie()) {
                finish(Result.Failed(description ?: "error $errorCode"))
            }
        }
    }
}

/**
 * Whether [CfAccessWebViewLogin.start] must drop the WebView's cookie [jar] before loading: always when Access refused
 * the host's token, and when it is too close to expiry to accept (the edge would take it without issuing a new one).
 */
internal fun shouldDropJarCookie(
    jar: AccessToken?,
    refused: Boolean,
    nowMillis: Long,
    skewMillis: Long,
): Boolean = jar != null && (refused || jar.isExpired(nowMillis, skewMillis))

/** The first `CF_Authorization` value in [cookieHeader] that parses as a token, expired or not, or null. */
internal fun firstAccessCookie(cookieHeader: String?): AccessToken? = accessCookies(cookieHeader).firstOrNull()

/** Every `CF_Authorization` value in [cookieHeader] that parses as a token, expired or not, in header order. */
internal fun accessCookies(cookieHeader: String?): List<AccessToken> {
    if (cookieHeader.isNullOrBlank()) return emptyList()
    return cookieHeader.split(';').mapNotNull { AccessToken.fromCookieHeader(it) }
}

/** What [CfAccessWebViewLogin.start] does before loading: whether to drop the host's cookie, and which to refuse. */
internal class StartPlan(val drop: Boolean, val refusedJwts: Set<String>)

/**
 * The WebView can send more than one `CF_Authorization` cookie to the host (one for the host and one set for a parent
 * domain), and the challenge doesn't say which one Access refused. So when Access refused the token, every copy is
 * refused, not just the first. Without a refusal, the cookie is dropped for expiry only when no copy is usable: a stale
 * parent-domain copy the delete can't reach must not make every start delete a good host cookie and sign in again.
 *
 * Limits: the delete only reaches the host cookie. A parent-domain copy that is still valid but wasn't the refused one
 * is refused too, and if Access takes it without issuing a new cookie the sign-in waits on the page. If every copy is
 * stale, each start still drops the host cookie and loads with the parent-domain one. Both need a `CF_Authorization`
 * cookie set for a parent domain, which the delete can't reach.
 */
internal fun startPlan(cookieHeader: String?, refused: Boolean, nowMillis: Long, skewMillis: Long): StartPlan {
    val jar = accessCookies(cookieHeader)
    if (jar.isEmpty()) return StartPlan(drop = false, refusedJwts = emptySet())
    if (refused) return StartPlan(drop = true, refusedJwts = jar.mapTo(LinkedHashSet()) { it.jwt })
    return StartPlan(drop = jar.all { it.isExpired(nowMillis, skewMillis) }, refusedJwts = emptySet())
}

/**
 * The first `CF_Authorization` value in [cookieHeader] that is neither in [refusedJwts] nor expired, or null. Takes
 * the first usable one, so a leftover refused cookie (say one set for a parent domain) can't block a fresh one.
 */
internal fun usableAccessCookie(
    cookieHeader: String?,
    refusedJwts: Set<String>,
    nowMillis: Long,
    skewMillis: Long,
): AccessToken? {
    if (cookieHeader.isNullOrBlank()) return null
    for (part in cookieHeader.split(';')) {
        val token = AccessToken.fromCookieHeader(part) ?: continue
        if (token.jwt !in refusedJwts && !token.isExpired(nowMillis, skewMillis)) return token
    }
    return null
}
