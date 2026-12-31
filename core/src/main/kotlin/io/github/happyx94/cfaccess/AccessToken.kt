// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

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
        // Saturate, so a huge skew can't wrap around and make every token look fresh.
        val sum = nowMillis + skewMillis
        val limit = if ((nowMillis xor sum) and (skewMillis xor sum) < 0) {
            if (skewMillis > 0) Long.MAX_VALUE else Long.MIN_VALUE
        } else {
            sum
        }
        return limit >= exp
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
        val bytes = base64UrlDecode(parts[1].trimEnd('=')) ?: return null
        val payload = String(bytes, Charsets.UTF_8)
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

/**
 * Base64url decoder (RFC 4648 section 5, padding already stripped). Hand-rolled because `java.util.Base64` needs
 * Android API 26 and this library supports minSdk 21. Returns null on any invalid input.
 */
internal fun base64UrlDecode(s: String): ByteArray? {
    if (s.length % 4 == 1) return null
    val out = java.io.ByteArrayOutputStream(s.length * 3 / 4)
    var buffer = 0
    var bits = 0
    for (c in s) {
        val v = when (c) {
            in 'A'..'Z' -> c - 'A'
            in 'a'..'z' -> c - 'a' + 26
            in '0'..'9' -> c - '0' + 52
            '-' -> 62
            '_' -> 63
            else -> return null
        }
        buffer = (buffer shl 6) or v
        bits += 6
        if (bits >= 8) {
            bits -= 8
            out.write((buffer shr bits) and 0xff)
        }
    }
    return out.toByteArray()
}
