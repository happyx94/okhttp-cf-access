// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import okhttp3.Headers.Companion.headersOf
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Request
import okhttp3.logging.HttpLoggingInterceptor
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.util.Collections

class RedactionTest {
    private val server = MockWebServer()
    private val jwt = TestJwt.make(NOW_S + 3600)

    @Before
    fun setUp() = server.startLoopback()

    @After
    fun tearDown() = server.shutdown()

    private fun assertClean(text: String) {
        assertFalse("secret leaked: $text", text.contains(SECRET))
        assertFalse("token leaked: $text", text.contains(jwt))
        assertFalse("token signature leaked: $text", text.contains(jwt.substringAfterLast('.')))
    }

    @Test
    fun toStringsNeverContainSecrets() {
        val st = ServiceToken(CLIENT_ID, SECRET)
        val at = AccessToken(jwt)
        val store = InMemoryAccessTokenStore().apply { put("app.example.com", at) }
        val cf = CfAccess.Builder().serviceToken("app.example.com", st).tokenStore(store).build()
        assertClean(st.toString())
        assertTrue(st.toString().contains(CLIENT_ID))
        assertClean(at.toString())
        assertClean(store.toString())
        assertClean(cf.toString())
    }

    @Test
    fun loggingInterceptorRedactsEverything() {
        val lines = Collections.synchronizedList(ArrayList<String>())
        val logging = HttpLoggingInterceptor { lines += it }.redactCfAccessHeaders().apply { level = HttpLoggingInterceptor.Level.HEADERS }
        val store = InMemoryAccessTokenStore().apply { put("localhost", AccessToken(jwt)) }
        val cf = CfAccess.Builder().serviceToken("localhost", ServiceToken(CLIENT_ID, SECRET)).tokenStore(store).testDefaults().build()
        val c = client(cf) { it.addNetworkInterceptor(logging) }
        server.enqueue(MockResponse().addHeader("Set-Cookie", "CF_Authorization=$jwt; Path=/").setBody("ok"))
        c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        val all = lines.joinToString("\n")
        assertTrue("logging interceptor saw the request headers", all.contains("CF-Access-Client-Secret"))
        assertTrue(all.contains("Cookie"))
        assertClean(all)
        // The real request still carried the values.
        val r = server.takeRequest()
        assertEquals(SECRET, r.getHeader("CF-Access-Client-Secret"))
    }

    @Test
    fun exceptionsAndChallengesAreClean() {
        val store = InMemoryAccessTokenStore().apply { put("localhost", AccessToken(jwt)) }
        val cf = CfAccess.Builder().protect("localhost").tokenStore(store).testDefaults().build()
        server.enqueue(
            MockResponse().setResponseCode(302)
                .addHeader("Location", "https://team.cloudflareaccess.com/cdn-cgi/access/login/localhost?meta=$jwt&redirect_url=%2F"),
        )
        try {
            client(cf).newCall(Request.Builder().url(server.localhostUrl("/x?token=$SECRET")).build()).execute()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertClean(e.toString())
            assertClean(e.message!!)
            assertClean(e.challenge.toString())
            assertTrue(e.challenge.toString().contains("team.cloudflareaccess.com"))
        }
    }

    @Test
    fun headersToStringMasksSensitive() {
        val h = headersOf(
            "CF-Access-Client-Id", CLIENT_ID,
            "cf-access-client-secret", SECRET,
            "Cookie", "CF_Authorization=$jwt",
            "cf-access-token", jwt,
            "Accept", "application/json",
        )
        val s = Redaction.headersToString(h)
        assertClean(s)
        assertTrue(s.contains(CLIENT_ID))
        assertTrue(s.contains("Accept: application/json"))
        assertTrue(Redaction.isSensitiveHeader("SET-COOKIE"))
        assertFalse(Redaction.isSensitiveHeader("Accept"))
    }

    @Test
    fun redactUrlMasksQueryValues() {
        val u = "https://app.example.com/a/b?token=$SECRET&flag&x=1#frag".toHttpUrl()
        val s = Redaction.redactUrl(u)
        assertClean(s)
        assertEquals("https://app.example.com/a/b?token=${Redaction.MASK}&flag&x=${Redaction.MASK}", s)
        assertEquals("https://app.example.com/", Redaction.redactUrl("https://app.example.com/".toHttpUrl()))
    }
}
