// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.Response
import java.io.IOException
import java.net.ProtocolException
import java.util.Locale

/** Why Cloudflare Access stopped a request. */
public enum class AccessChallengeReason {
    /** No usable credential: Access wants an interactive sign-in. */
    LOGIN_REQUIRED,

    /** A stored [AccessToken] had expired (it was dropped); sign in again. */
    TOKEN_EXPIRED,

    /** A service token was sent and Access still refused (wrong, revoked or expired token, or not in a Service Auth policy). */
    SERVICE_TOKEN_REJECTED,

    /** Access answered 401/403: signed in (or no login offered) but not allowed by the application's policy. */
    ACCESS_DENIED,
}

/**
 * A Cloudflare Access challenge seen on a request to [host].
 *
 * @property host the protected host (lower-case).
 * @property url the request URL that was challenged; opening it in a WebView starts the sign-in and lands back on the app.
 * @property loginUrl the Access login URL from the redirect (`https://<team>.cloudflareaccess.com/cdn-cgi/access/login/...`
 *   or `https://<host>/cdn-cgi/access/login/...`), or null when Access answered 401/403 without one.
 * @property statusCode the HTTP status Access answered with.
 * @property cfRay the `CF-RAY` header, useful when asking Cloudflare support.
 * @property tokenRejected true when Access refused this host's stored [AccessToken] (the session was revoked, or
 *   the edge's clock says it expired) and no other token has been sent since, so it also stays set on later
 *   challenges that went out without a token. The refused token has already been removed from the
 *   [AccessTokenStore]. A browser or WebView that still holds the `CF_Authorization` cookie must drop it too, or the next
 *   sign-in hands the refused token straight back. The Android helpers do this when given the challenge. The mark is
 *   kept in memory only; after a restart, an app that persists tokens should call the WebView helper's
 *   `clearSession(host)` itself if it saw this flag.
 * @property expirySkewMillis how early the [CfAccess] that saw this challenge treats tokens as expired
 *   ([CfAccess.Builder.expirySkewMillis]). The Android helpers use the same margin as the interceptor, so a cookie
 *   they accept isn't one the interceptor already treats as expired.
 */
public class AccessChallenge(
    public val host: String,
    public val url: HttpUrl,
    public val loginUrl: HttpUrl?,
    public val reason: AccessChallengeReason,
    public val statusCode: Int,
    public val cfRay: String?,
    public val tokenRejected: Boolean,
    public val expirySkewMillis: Long,
) {
    public constructor(
        host: String,
        url: HttpUrl,
        loginUrl: HttpUrl?,
        reason: AccessChallengeReason,
        statusCode: Int,
        cfRay: String?,
    ) : this(host, url, loginUrl, reason, statusCode, cfRay, false, AccessToken.DEFAULT_SKEW_MILLIS)

    init {
        require(expirySkewMillis >= 0) { "skew must be >= 0" }
    }

    /** True for reasons an interactive sign-in can fix ([AccessChallengeReason.LOGIN_REQUIRED], [AccessChallengeReason.TOKEN_EXPIRED]). */
    public val isLoginFixable: Boolean
        get() = reason == AccessChallengeReason.LOGIN_REQUIRED || reason == AccessChallengeReason.TOKEN_EXPIRED

    internal fun withReason(r: AccessChallengeReason, rejected: Boolean, skewMillis: Long) =
        AccessChallenge(host, url, loginUrl, r, statusCode, cfRay, rejected, skewMillis)

    override fun toString(): String =
        "AccessChallenge(host=$host, reason=$reason, status=$statusCode, url=${Redaction.redactUrl(url)}, " +
            "loginUrl=${loginUrl?.let { Redaction.redactUrl(it) }}, cfRay=$cfRay, tokenRejected=$tokenRejected)"
}

/**
 * Base class of the errors this library throws from OkHttp calls (an [IOException], so `Callback.onFailure` and
 * `catch (e: IOException)` see it). Messages never contain credentials.
 *
 * It extends [ProtocolException] on purpose: OkHttp never retries a call on another route after a
 * `ProtocolException`, so a challenge is never re-sent behind your back.
 */
public open class CfAccessException(message: String, public val challenge: AccessChallenge) : ProtocolException(message)

/**
 * Cloudflare Access wants an interactive sign-in for [AccessChallenge.host]. Run your login (for example the
 * Android WebView helper), put the new token in the [AccessTokenStore], then retry; or install an
 * [AccessLoginHandler] to have the retry done for you.
 */
public class AccessLoginRequiredException(challenge: AccessChallenge) :
    CfAccessException("Cloudflare Access sign-in required for ${challenge.host} (${challenge.reason})", challenge)

/** Access refused the credential or the identity (service token rejected or policy denied). Signing in again will not help by itself. */
public class AccessDeniedException(challenge: AccessChallenge) :
    CfAccessException("Cloudflare Access denied the request to ${challenge.host} (${challenge.reason}, HTTP ${challenge.statusCode})", challenge)

/**
 * Decides whether a response is a Cloudflare Access challenge. The default is [DefaultChallengeDetector]; supply your
 * own through [CfAccess.Builder.challengeDetector] if your setup answers differently.
 */
public fun interface ChallengeDetector {
    /**
     * @return a challenge (its [AccessChallenge.reason] is refined by the interceptor based on what was sent), or null
     *   when [response] is a normal response. Must not consume the body; use [Response.peekBody] if needed.
     */
    public fun detect(response: Response): AccessChallenge?
}

/**
 * Default [ChallengeDetector]:
 * - **Login redirect**: a 3xx whose `Location` points at `*.cloudflareaccess.com` (or `.org`) or at a
 *   `/cdn-cgi/access/login` path (what `cloudflared` checks).
 * - **401/403 from Access** (strict service-token mode, policy denial): only when the response came from Cloudflare's
 *   edge (`CF-RAY` header or `Server: cloudflare`) and looks like an Access answer:
 *   - `WWW-Authenticate` naming `cloudflare-access` (Access's OAuth `resource_metadata` URL) or `cloudflareaccess.com`, or
 *   - an HTML body whose `<title>` (within the first 16 KB) says "Cloudflare Access", or
 *   - a JSON body with both `ray_id` and `aud` fields, or a `cloudflare-access-protected-resource` metadata URL.
 *
 *   Anything else, including your own server's 401/403 passed through Cloudflare, is left alone.
 */
public object DefaultChallengeDetector : ChallengeDetector {
    private const val PEEK_BYTES = 16L * 1024
    private val TITLE = Regex("<title[^>]*>([^<]*)</title>", RegexOption.IGNORE_CASE)
    private val JSON_RAY_ID = Regex("\"ray_id\"\\s*:")
    private val JSON_AUD = Regex("\"aud\"\\s*:")

    override fun detect(response: Response): AccessChallenge? {
        val request = response.request
        val host = request.url.host
        val code = response.code
        if (code in 300..399) {
            val location = response.header("Location") ?: return null
            val target = request.url.resolve(location) ?: location.toHttpUrlOrNull() ?: return null
            if (isAccessLoginUrl(target)) {
                return AccessChallenge(host, request.url, target, AccessChallengeReason.LOGIN_REQUIRED, code, response.header("CF-RAY"))
            }
            return null
        }
        if ((code == 401 || code == 403) && isAccessResponse(response)) {
            return AccessChallenge(host, request.url, null, AccessChallengeReason.ACCESS_DENIED, code, response.header("CF-RAY"))
        }
        return null
    }

    /** True for `https://<team>.cloudflareaccess.com/...` (and `.org`, used by FedRAMP) or any `/cdn-cgi/access/login...` path. */
    @JvmStatic
    public fun isAccessLoginUrl(url: HttpUrl): Boolean {
        val h = url.host.lowercase(Locale.ROOT)
        if (h.endsWith(".cloudflareaccess.com") || h.endsWith(".cloudflareaccess.org")) return true
        return url.encodedPath.startsWith("/cdn-cgi/access/login")
    }

    /**
     * True if a 401/403 [response] was written by Cloudflare Access rather than passed through from the origin. See the
     * class docs for the rules. Doesn't consume the body.
     */
    @JvmStatic
    public fun isAccessResponse(response: Response): Boolean {
        if (!fromCloudflareEdge(response)) return false
        for (auth in response.headers("WWW-Authenticate")) {
            val a = auth.lowercase(Locale.ROOT)
            if (a.contains("cloudflare-access") || a.contains("cloudflareaccess.com")) return true
        }
        val type = response.body?.contentType() ?: return false
        val isJson = type.subtype == "json" || type.subtype.endsWith("+json")
        val isHtml = type.subtype == "html" || type.subtype == "xhtml+xml"
        if (!isJson && !isHtml) return false
        val snippet = try {
            response.peekBody(PEEK_BYTES).string()
        } catch (_: IOException) {
            return false
        }
        if (isJson) {
            return (JSON_RAY_ID.containsMatchIn(snippet) && JSON_AUD.containsMatchIn(snippet)) ||
                snippet.contains("cloudflare-access-protected-resource")
        }
        val title = TITLE.find(snippet)?.groupValues?.get(1) ?: return false
        return title.contains("Cloudflare Access", ignoreCase = true)
    }

    private fun fromCloudflareEdge(response: Response): Boolean =
        response.header("CF-RAY") != null || response.header("Server").equals("cloudflare", ignoreCase = true)
}
