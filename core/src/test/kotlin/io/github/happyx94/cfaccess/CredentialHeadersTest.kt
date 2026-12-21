// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class CredentialHeadersTest {
    private val url = "https://app.example.com/files/report.pdf".toHttpUrl()

    @Test
    fun serviceTokenAndCookie() {
        val store = InMemoryAccessTokenStore()
        val jwt = TestJwt.make(NOW_S + 3600)
        store.put("app.example.com", AccessToken(jwt))
        val cf = CfAccess.Builder()
            .serviceToken("app.example.com", ServiceToken(CLIENT_ID, SECRET))
            .tokenStore(store)
            .clock { NOW_MS }
            .build()

        val h = cf.credentialHeaders(url)
        assertEquals(CLIENT_ID, h["CF-Access-Client-Id"])
        assertEquals(SECRET, h["CF-Access-Client-Secret"])
        assertEquals("CF_Authorization=$jwt", h["Cookie"])
        assertNull(h["cf-access-token"])
        assertEquals(3, h.size)
    }

    @Test
    fun headerPlacement() {
        val store = InMemoryAccessTokenStore()
        val jwt = TestJwt.make(NOW_S + 3600)
        store.put("app.example.com", AccessToken(jwt))
        val cf = CfAccess.Builder()
            .protect("app.example.com")
            .tokenStore(store)
            .tokenPlacement(TokenPlacement.HEADER)
            .clock { NOW_MS }
            .build()

        val h = cf.credentialHeaders(url)
        assertEquals(jwt, h["cf-access-token"])
        assertNull(h["Cookie"])
        assertEquals(1, h.size)
    }

    @Test
    fun expiredTokenIsDroppedAndLeftOut() {
        val store = InMemoryAccessTokenStore()
        store.put("app.example.com", AccessToken(TestJwt.make(NOW_S - 60)))
        val cf = CfAccess.Builder().protect("app.example.com").tokenStore(store).clock { NOW_MS }.build()

        assertEquals(0, cf.credentialHeaders(url).size)
        assertNull(store.get("app.example.com"))
    }

    @Test
    fun emptyForOtherHostsAndPlainHttp() {
        val cf = CfAccess.Builder()
            .serviceToken("app.example.com", ServiceToken(CLIENT_ID, SECRET))
            .clock { NOW_MS }
            .build()

        assertEquals(0, cf.credentialHeaders("https://other.example.com/".toHttpUrl()).size)
        assertEquals(0, cf.credentialHeaders("http://app.example.com/".toHttpUrl()).size)
    }

    @Test
    fun withoutServiceToken() {
        val store = InMemoryAccessTokenStore()
        val jwt = TestJwt.make(NOW_S + 3600)
        store.put("app.example.com", AccessToken(jwt))
        val cf = CfAccess.Builder()
            .serviceToken("app.example.com", ServiceToken(CLIENT_ID, SECRET))
            .tokenStore(store)
            .clock { NOW_MS }
            .build()

        val h = cf.credentialHeaders(url, includeServiceToken = false)
        assertNull(h["CF-Access-Client-Id"])
        assertNull(h["CF-Access-Client-Secret"])
        assertEquals("CF_Authorization=$jwt", h["Cookie"])
        assertEquals(1, h.size)
    }

    @Test
    fun wildcardPatternAndInsecureOptIn() {
        val cf = CfAccess.Builder()
            .serviceToken("*.example.com", ServiceToken(CLIENT_ID, SECRET))
            .allowInsecureHttp(true)
            .clock { NOW_MS }
            .build()

        assertEquals(CLIENT_ID, cf.credentialHeaders("http://files.example.com/".toHttpUrl())["CF-Access-Client-Id"])
    }

    @Test
    fun uncoveredUrlLeavesStoreAlone() {
        val store = InMemoryAccessTokenStore()
        store.put("other.example.com", AccessToken(TestJwt.make(NOW_S - 60)))
        val cf = CfAccess.Builder().protect("app.example.com").tokenStore(store).clock { NOW_MS }.build()

        assertEquals(0, cf.credentialHeaders("https://other.example.com/".toHttpUrl()).size)
        assertNotNull(store.get("other.example.com"))
    }
}
