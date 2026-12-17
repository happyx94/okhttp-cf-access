// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

/**
 * A Cloudflare Access service token (Client ID + Client Secret), sent as the
 * `CF-Access-Client-Id` / `CF-Access-Client-Secret` request headers.
 *
 * [toString] never includes the secret.
 */
public class ServiceToken(
    public val clientId: String,
    public val clientSecret: String,
) {
    init {
        require(clientId.isNotBlank()) { "clientId is blank" }
        require(clientSecret.isNotBlank()) { "clientSecret is blank" }
        require(isHeaderSafe(clientId)) { "clientId contains characters that are not allowed in an HTTP header" }
        require(isHeaderSafe(clientSecret)) { "clientSecret contains characters that are not allowed in an HTTP header" }
    }

    override fun toString(): String = "ServiceToken(clientId=$clientId, clientSecret=${Redaction.MASK})"

    override fun equals(other: Any?): Boolean =
        other is ServiceToken && other.clientId == clientId && other.clientSecret == clientSecret

    override fun hashCode(): Int = 31 * clientId.hashCode() + clientSecret.hashCode()

    internal companion object {
        /** Printable ASCII without leading/trailing whitespace: what OkHttp accepts and what Cloudflare issues. */
        fun isHeaderSafe(v: String): Boolean =
            v == v.trim() && v.all { it in '\u0021'..'\u007e' }
    }
}

/**
 * Supplies the service token for a host, or null when the host should not get one. Use this when tokens come
 * from user settings that can change at runtime (look them up on each call; keep the lookup cheap).
 */
public fun interface ServiceTokenProvider {
    public fun serviceTokenFor(host: String): ServiceToken?
}
