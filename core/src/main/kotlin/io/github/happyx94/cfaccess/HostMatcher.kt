// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import java.net.IDN
import java.util.Locale

/**
 * Host patterns that decide which requests get Cloudflare Access credentials.
 *
 * - `app.example.com` matches exactly that host.
 * - `*.example.com` matches any subdomain (`a.example.com`, `a.b.example.com`) but not `example.com` itself.
 *
 * Matching is case-insensitive and ignores the port. Internationalized names may be given in Unicode or punycode. Credentials are never sent to a host that no pattern matches.
 */
public class HostMatcher private constructor(private val exact: Set<String>, private val suffixes: List<String>) {

    public fun matches(host: String): Boolean {
        val h = host.lowercase(Locale.ROOT).trimEnd('.')
        if (h.isEmpty()) return false
        if (h in exact) return true
        return suffixes.any { h.endsWith(it) && h.length > it.length }
    }

    public val isEmpty: Boolean get() = exact.isEmpty() && suffixes.isEmpty()

    override fun toString(): String = "HostMatcher(${exact.sorted() + suffixes.map { "*$it" }})"

    public companion object {
        @JvmStatic
        public fun of(patterns: Collection<String>): HostMatcher {
            val exact = LinkedHashSet<String>()
            val suffixes = ArrayList<String>()
            for (raw in patterns) {
                val p = normalize(raw)
                if (p.startsWith("*.")) suffixes += p.substring(1) else exact += p
            }
            return HostMatcher(exact, suffixes)
        }

        @JvmStatic
        public fun of(vararg patterns: String): HostMatcher = of(patterns.toList())

        internal fun normalize(raw: String): String {
            val p = raw.trim().lowercase(Locale.ROOT).trimEnd('.')
            require(p.isNotEmpty()) { "empty host pattern" }
            require(!p.contains("://") && !p.contains('/') && !p.contains(':')) {
                "host pattern must be a bare host name like app.example.com or *.example.com (no scheme, path or port): $raw"
            }
            val body = if (p.startsWith("*.")) p.substring(2) else p
            require(body.isNotEmpty() && !body.contains('*')) { "only a single leading '*.' wildcard is supported: $raw" }
            require(body.contains('.') || !p.startsWith("*.")) { "wildcard needs a domain with at least one dot: $raw" }
            // OkHttp's HttpUrl.host is ASCII (punycode) for internationalized names, so compare in that form.
            val ascii = try {
                IDN.toASCII(body, IDN.ALLOW_UNASSIGNED).lowercase(Locale.ROOT)
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("invalid host name: $raw", e)
            }
            require(ascii.isNotEmpty() && ascii.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '.' || it == '_' }) {
                "invalid host name: $raw"
            }
            return if (p.startsWith("*.")) "*.$ascii" else ascii
        }
    }
}
