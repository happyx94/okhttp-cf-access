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
 */
public class AccessChallenge(
    public val host: String,
    public val url: HttpUrl,
    public val loginUrl: HttpUrl?,
    public val reason: AccessChallengeReason,
    public val statusCode: Int,
    public val cfRay: String?,
) {
    /** True for reasons an interactive sign-in can fix ([AccessChallengeReason.LOGIN_REQUIRED], [AccessChallengeReason.TOKEN_EXPIRED]). */
    public val isLoginFixable: Boolean
        get() = reason == AccessChallengeReason.LOGIN_REQUIRED || reason == AccessChallengeReason.TOKEN_EXPIRED

    internal fun withReason(r: AccessChallengeReason) = AccessChallenge(host, url, loginUrl, r, statusCode, cfRay)

    override fun toString(): String =
        "AccessChallenge(host=$host, reason=$reason, status=$statusCode, url=${Redaction.redactUrl(url)}, " +
            "loginUrl=${loginUrl?.let { Redaction.redactUrl(it) }}, cfRay=$cfRay)"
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
 * - **401/403 from Access** (strict service-token mode, policy denial): only when the response carries a Cloudflare
 *   Access marker: a `cf-access-*` response header, a `WWW-Authenticate` mentioning Cloudflare Access, or an
 *   HTML/text body (first 16 KB) that mentions `cloudflareaccess.com` or "Cloudflare Access". A plain 401/403 from
 *   your own server is left alone.
 */
public object DefaultChallengeDetector : ChallengeDetector {
    private const val PEEK_BYTES = 16L * 1024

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
        if (code == 401 || code == 403) {
            if (hasAccessMarker(response)) {
                return AccessChallenge(host, request.url, null, AccessChallengeReason.ACCESS_DENIED, code, response.header("CF-RAY"))
            }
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

    private fun hasAccessMarker(response: Response): Boolean {
        for (name in response.headers.names()) {
            if (name.lowercase(Locale.ROOT).startsWith("cf-access-")) return true
        }
        val auth = response.header("WWW-Authenticate")
        if (auth != null && auth.contains("cloudflare", ignoreCase = true)) return true
        val type = response.body?.contentType()
        if (type != null && type.type != "text" && type.subtype != "json") return false
        val snippet = try {
            response.peekBody(PEEK_BYTES).string()
        } catch (_: IOException) {
            return false
        }
        return snippet.contains("cloudflareaccess.com", ignoreCase = true) ||
            snippet.contains("Cloudflare Access", ignoreCase = true)
    }
}
