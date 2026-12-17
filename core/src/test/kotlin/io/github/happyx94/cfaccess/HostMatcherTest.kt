// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HostMatcherTest {
    @Test
    fun exactAndWildcard() {
        val m = HostMatcher.of("App.Example.com", "*.internal.example.net")
        assertTrue(m.matches("app.example.com"))
        assertTrue(m.matches("APP.EXAMPLE.COM"))
        assertTrue(m.matches("app.example.com."))
        assertFalse(m.matches("api.example.com"))
        assertFalse(m.matches("evilapp.example.com"))
        assertTrue(m.matches("a.internal.example.net"))
        assertTrue(m.matches("a.b.internal.example.net"))
        assertFalse(m.matches("internal.example.net"))
        assertFalse(m.matches("xinternal.example.net"))
        assertFalse(m.matches(""))
    }

    @Test
    fun suffixAndLookalikeTricks() {
        val m = HostMatcher.of("example.com", "*.example.com", "bücher.example.org")
        assertFalse(m.matches("evil-example.com"))
        assertFalse(m.matches("example.com.evil.net"))
        assertFalse(m.matches("notexample.com"))
        assertFalse(m.matches("example.co"))
        assertTrue(m.matches("a.example.com"))
        // HttpUrl gives punycode hosts; a Unicode pattern must still match them.
        assertTrue(m.matches("xn--bcher-kva.example.org"))
        assertEquals("xn--bcher-kva.example.org", okhttp3.HttpUrl.Builder().scheme("https").host("bücher.example.org").build().host)
        // Port is not part of the host: credentials follow the host on any port of it.
        val cf = CfAccess.Builder().protect("app.example.com").build()
        assertTrue(cf.appliesTo(okhttp3.HttpUrl.Builder().scheme("https").host("app.example.com").port(8443).build()))
        assertFalse(cf.appliesTo(okhttp3.HttpUrl.Builder().scheme("https").host("app.example.com.evil.net").build()))
    }

    @Test
    fun rejectsBadPatterns() {
        for (bad in listOf("", " ", "https://a.com", "a.com/path", "a.com:443", "*.com.*", "a.*.com", "*.", "*.localhost", "a b.com", "a@b.com", "[::1]")) {
            try {
                HostMatcher.of(bad)
                throw AssertionError("accepted $bad")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
    }

    @Test
    fun builderRequiresAHost() {
        try {
            CfAccess.Builder().build()
            throw AssertionError("built without hosts")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun appliesToRespectsScheme() {
        val cf = CfAccess.Builder().protect("app.example.com").build()
        assertTrue(cf.appliesTo(okhttp3.HttpUrl.Builder().scheme("https").host("app.example.com").build()))
        assertFalse(cf.appliesTo(okhttp3.HttpUrl.Builder().scheme("http").host("app.example.com").build()))
        val insecure = CfAccess.Builder().protect("app.example.com").allowInsecureHttp(true).build()
        assertTrue(insecure.appliesTo(okhttp3.HttpUrl.Builder().scheme("http").host("app.example.com").build()))
    }

    @Test
    fun serviceTokenValidation() {
        for ((id, secret) in listOf("" to "s", "i" to "", "i d" to "s", "i" to "s\n", "i" to " s")) {
            try {
                ServiceToken(id, secret)
                throw AssertionError("accepted '$id'")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
        assertEquals(ServiceToken("a", "b"), ServiceToken("a", "b"))
    }
}
