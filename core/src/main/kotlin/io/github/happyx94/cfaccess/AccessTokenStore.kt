// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * Holds the Cloudflare Access application token ([AccessToken], the `CF_Authorization` JWT) per host.
 *
 * Hosts are passed lower-cased (as [okhttp3.HttpUrl.host] returns them). Implementations must be thread-safe:
 * OkHttp calls them from many threads. Persist tokens in encrypted storage (e.g. Android Keystore-backed) if
 * you persist them at all; the bundled [InMemoryAccessTokenStore] keeps them only in memory.
 */
public interface AccessTokenStore {
    public fun get(host: String): AccessToken?

    public fun put(host: String, token: AccessToken)

    public fun remove(host: String)
}

/** Thread-safe in-memory [AccessTokenStore]. */
public class InMemoryAccessTokenStore : AccessTokenStore {
    private val tokens = ConcurrentHashMap<String, AccessToken>()

    override fun get(host: String): AccessToken? = tokens[norm(host)]

    override fun put(host: String, token: AccessToken) {
        tokens[norm(host)] = token
    }

    override fun remove(host: String) {
        tokens.remove(norm(host))
    }

    /** Removes [host]'s token only if it is still [expected] (so a concurrent re-login is not undone). */
    internal fun removeIf(host: String, expected: AccessToken): Boolean = tokens.remove(norm(host), expected)

    public fun clear() {
        tokens.clear()
    }

    override fun toString(): String = "InMemoryAccessTokenStore(hosts=${tokens.keys.sorted()})"

    private fun norm(host: String) = host.lowercase(Locale.ROOT)
}
