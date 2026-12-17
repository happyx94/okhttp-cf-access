package io.github.happyx94.cfaccess

import java.util.Base64

/**
 * A Cloudflare Access application token (the `CF_Authorization` cookie value, a JWT) for one host.
 *
 * The JWT payload is decoded **without verifying its signature**. That is deliberate: a client only needs `exp`
 * to know when to sign in again, and Cloudflare's edge verifies the token on every request. Never use these
 * claims for an authorization decision on a server; verify the signature against your team's
 * `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs` instead.
 *
 * [toString] never includes the token.
 */
public class AccessToken(public val jwt: String) {
    private val claims: AccessJwtClaims? = AccessJwt.parse(jwt)

    init {
        require(jwt.isNotBlank()) { "jwt is blank" }
        require(ServiceToken.isHeaderSafe(jwt) && ';' !in jwt && ',' !in jwt) {
            "jwt contains characters that are not allowed in a cookie value"
        }
    }

    /** `exp` claim in epoch milliseconds, or null when the token has none or is not a readable JWT. */
    public val expiresAtMillis: Long? get() = claims?.expMs

    /** `iat` claim in epoch milliseconds, or null. */
    public val issuedAtMillis: Long? get() = claims?.iatMs

    /** `email` claim (identity logins), or null (service-token logins have none). */
    public val email: String? get() = claims?.email

    /** True when the token has an `exp` that has passed, counting [skewMillis] early. Tokens without `exp` never expire here. */
    public fun isExpired(nowMillis: Long, skewMillis: Long = DEFAULT_SKEW_MILLIS): Boolean {
        val exp = expiresAtMillis ?: return false
        return nowMillis + skewMillis >= exp
    }

    override fun toString(): String = "AccessToken(jwt=${Redaction.MASK}, expiresAtMillis=$expiresAtMillis)"

    override fun equals(other: Any?): Boolean = other is AccessToken && other.jwt == jwt

    override fun hashCode(): Int = jwt.hashCode()

    public companion object {
        /** Tokens are treated as expired this long before `exp`, so a request does not race the expiry. */
        public const val DEFAULT_SKEW_MILLIS: Long = 30_000L

        /** Cookie name Cloudflare Access uses for the application token. */
        public const val COOKIE_NAME: String = "CF_Authorization"

        /**
         * Reads the `CF_Authorization` value from a `Cookie` header string (`a=b; CF_Authorization=...; c=d`),
         * e.g. what `android.webkit.CookieManager.getCookie(url)` returns. Null when absent or not a JWT.
         */
        @JvmStatic
        public fun fromCookieHeader(cookieHeader: String?): AccessToken? {
            if (cookieHeader.isNullOrBlank()) return null
            for (part in cookieHeader.split(';')) {
                val i = part.indexOf('=')
                if (i <= 0) continue
                if (part.substring(0, i).trim() == COOKIE_NAME) {
                    val v = part.substring(i + 1).trim().trim('"')
                    if (v.count { it == '.' } != 2) return null
                    return runCatching { AccessToken(v) }.getOrNull()
                }
            }
            return null
        }
    }
}

internal class AccessJwtClaims(val expMs: Long?, val iatMs: Long?, val email: String?)

/** Reads JWT payload claims without signature verification (see [AccessToken]). Adapted from Consolu (Apache-2.0). */
internal object AccessJwt {
    fun parse(jwt: String): AccessJwtClaims? {
        val parts = jwt.trim().split('.')
        if (parts.size != 3) return null
        val payload = try {
            String(Base64.getUrlDecoder().decode(parts[1].trimEnd('=')), Charsets.UTF_8)
        } catch (_: IllegalArgumentException) {
            return null
        }
        val obj = try {
            MiniJson.parse(payload) as? Map<*, *>
        } catch (_: MiniJson.JsonError) {
            null
        } ?: return null
        return AccessJwtClaims(
            expMs = (obj["exp"] as? Number)?.let { (it.toDouble() * 1000).toLong() },
            iatMs = (obj["iat"] as? Number)?.let { (it.toDouble() * 1000).toLong() },
            email = obj["email"] as? String,
        )
    }
}
