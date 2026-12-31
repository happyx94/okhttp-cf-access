// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.Request
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

class AccessTokenTest {
    private val server = MockWebServer()
    private val store = InMemoryAccessTokenStore()

    @Before
    fun setUp() = server.startLoopback()

    @After
    fun tearDown() = server.shutdown()

    private fun cf(placement: TokenPlacement = TokenPlacement.COOKIE) =
        CfAccess.Builder().protect("localhost").tokenStore(store).tokenPlacement(placement).testDefaults().build()

    private val valid = AccessToken(TestJwt.make(NOW_S + 3600))
    private val expired = AccessToken(TestJwt.make(NOW_S - 10))

    @Test
    fun attachesCookie() {
        store.put("localhost", valid)
        server.enqueue(MockResponse().setBody("ok"))
        client(cf()).newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        assertEquals("CF_Authorization=${valid.jwt}", server.takeRequest().getHeader("Cookie"))
    }

    @Test
    fun appendsToExistingCookies() {
        store.put("localhost", valid)
        server.enqueue(MockResponse().setBody("ok"))
        val req = Request.Builder().url(server.localhostUrl()).header("Cookie", "session=abc").build()
        client(cf()).newCall(req).execute().close()
        assertEquals("session=abc; CF_Authorization=${valid.jwt}", server.takeRequest().getHeader("Cookie"))
    }

    @Test
    fun doesNotDuplicateCookieFromJar() {
        store.put("localhost", valid)
        val jarToken = TestJwt.make(NOW_S + 7200, "jar@example.com")
        val jar = object : CookieJar {
            val saved = ArrayList<Cookie>()
            override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
                saved += cookies
            }

            override fun loadForRequest(url: HttpUrl): List<Cookie> = saved.toList()
        }
        val c = client(cf()) { it.cookieJar(jar) }
        server.enqueue(MockResponse().addHeader("Set-Cookie", "CF_Authorization=$jarToken; Path=/").setBody("1"))
        server.enqueue(MockResponse().setBody("2"))
        c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        server.takeRequest()
        val cookie = server.takeRequest().getHeader("Cookie")!!
        assertEquals(1, Regex("CF_Authorization=").findAll(cookie).count())
    }

    @Test
    fun headerPlacement() {
        store.put("localhost", valid)
        server.enqueue(MockResponse().setBody("ok"))
        client(cf(TokenPlacement.HEADER)).newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        val r = server.takeRequest()
        assertEquals(valid.jwt, r.getHeader("cf-access-token"))
        assertNull(r.getHeader("Cookie"))
    }

    @Test
    fun tokenNotSentToOtherHosts() {
        store.put("localhost", valid)
        store.put("127.0.0.1", valid) // not protected: must still not be sent
        server.enqueue(MockResponse().setBody("ok"))
        client(cf()).newCall(Request.Builder().url(server.ipUrl()).build()).execute().close()
        assertNull(server.takeRequest().getHeader("Cookie"))
    }

    @Test
    fun expiredTokenIsDroppedAndReportedAsExpired() {
        store.put("localhost", expired)
        server.enqueue(MockResponse().setResponseCode(302).addHeader("Location", "https://team.cloudflareaccess.com/cdn-cgi/access/login/localhost"))
        try {
            client(cf()).newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertEquals(AccessChallengeReason.TOKEN_EXPIRED, e.challenge.reason)
        }
        assertNull("expired token must not be sent", server.takeRequest().getHeader("Cookie"))
        assertNull(store.get("localhost"))
    }

    @Test
    fun tokenRejectedByEdgeIsForgotten() {
        store.put("localhost", valid)
        server.enqueue(MockResponse().setResponseCode(302).addHeader("Location", "/cdn-cgi/access/login/localhost"))
        try {
            client(cf()).newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertEquals(AccessChallengeReason.LOGIN_REQUIRED, e.challenge.reason)
        }
        assertNull(store.get("localhost"))
    }

    @Test
    fun capturesSetCookieIntoStore() {
        val fresh = TestJwt.make(NOW_S + 600)
        server.enqueue(MockResponse().addHeader("Set-Cookie", "CF_Authorization=$fresh; Path=/; Secure; HttpOnly").setBody("ok"))
        client(cf()).newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        assertEquals(fresh, store.get("localhost")!!.jwt)
    }

    @Test
    fun ignoresClearedOrExpiredSetCookie() {
        server.enqueue(MockResponse().addHeader("Set-Cookie", "CF_Authorization=; Max-Age=0").setBody("ok"))
        server.enqueue(MockResponse().addHeader("Set-Cookie", "CF_Authorization=${expired.jwt}").setBody("ok"))
        val c = client(cf())
        c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        assertNull(store.get("localhost"))
    }

    @Test
    fun jwtClaims() {
        val t = AccessToken(TestJwt.make(NOW_S + 100, "a@b.c"))
        assertEquals((NOW_S + 100) * 1000, t.expiresAtMillis)
        assertEquals(1_700_000_000_000L, t.issuedAtMillis)
        assertEquals("a@b.c", t.email)
        assertFalse(t.isExpired(NOW_MS, 0))
        assertTrue(t.isExpired(NOW_MS, 100_000))
        assertTrue(t.isExpired(NOW_MS + 100_000, 0))
    }

    @Test
    fun aHugeSkewSaturatesInsteadOfWrapping() {
        val t = AccessToken(TestJwt.make(NOW_S + 3600))
        assertTrue(t.isExpired(NOW_MS, Long.MAX_VALUE))
        assertTrue(t.isExpired(NOW_MS, Long.MAX_VALUE - NOW_MS + 1))
        assertFalse(t.isExpired(NOW_MS, 0))
    }

    @Test
    fun tokenWithoutExpNeverExpiresLocally() {
        val t = AccessToken(TestJwt.make(null))
        assertNull(t.expiresAtMillis)
        assertFalse(t.isExpired(Long.MAX_VALUE / 2))
    }

    @Test
    fun opaqueTokenIsAccepted() {
        val t = AccessToken("not-a-jwt")
        assertNull(t.expiresAtMillis)
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsCookieInjection() {
        AccessToken("a.b.c; Domain=evil")
    }

    @Test
    fun fromCookieHeader() {
        val jwt = TestJwt.make(NOW_S + 5)
        assertEquals(jwt, AccessToken.fromCookieHeader("a=1; CF_Authorization=$jwt; b=2")!!.jwt)
        assertEquals(jwt, AccessToken.fromCookieHeader("CF_Authorization=\"$jwt\"")!!.jwt)
        assertNull(AccessToken.fromCookieHeader("CF_AppSession=x; other=y"))
        assertNull(AccessToken.fromCookieHeader("CF_Authorization=notajwt"))
        assertNull(AccessToken.fromCookieHeader(null))
        assertNull(AccessToken.fromCookieHeader(""))
    }

    @Test
    fun storeIsCaseInsensitive() {
        store.put("App.Example.COM", valid)
        assertEquals(valid, store.get("app.example.com"))
        store.remove("APP.example.com")
        assertNull(store.get("app.example.com"))
    }

    @Test
    fun signOutRemovesToken() {
        val c = cf()
        store.put("localhost", valid)
        c.signOut("LOCALHOST")
        assertNull(store.get("localhost"))
    }

    @Test
    fun base64UrlDecoderMatchesJdk() {
        val rnd = java.util.Random(42)
        for (len in 0..64) {
            val bytes = ByteArray(len).also { rnd.nextBytes(it) }
            val enc = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
            assertTrue(bytes.contentEquals(base64UrlDecode(enc)))
        }
        assertNull(base64UrlDecode("a"))
        assertNull(base64UrlDecode("ab+/"))
        assertNull(base64UrlDecode("ab c"))
    }
}
