// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import okhttp3.Request
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

class ServiceTokenInjectionTest {
    private val server = MockWebServer()
    private val other = MockWebServer()

    @Before
    fun setUp() {
        server.startLoopback()
        other.startLoopback()
    }

    @After
    fun tearDown() {
        server.shutdown()
        other.shutdown()
    }

    private fun cf(vararg extra: String) = CfAccess.Builder()
        .serviceToken("localhost", ServiceToken(CLIENT_ID, SECRET))
        .protect(*extra.ifEmpty { arrayOf("localhost") })
        .testDefaults()
        .build()

    @Test
    fun addsHeadersForConfiguredHost() {
        server.enqueue(MockResponse().setBody("ok"))
        client(cf()).newCall(Request.Builder().url(server.localhostUrl("/api")).build()).execute().use {
            assertEquals(200, it.code)
            assertEquals("ok", it.body!!.string())
        }
        val r = server.takeRequest()
        assertEquals(CLIENT_ID, r.getHeader("CF-Access-Client-Id"))
        assertEquals(SECRET, r.getHeader("CF-Access-Client-Secret"))
    }

    @Test
    fun noHeadersForOtherHost() {
        server.enqueue(MockResponse().setBody("ok"))
        client(cf()).newCall(Request.Builder().url(server.ipUrl()).build()).execute().close()
        val r = server.takeRequest()
        assertNull(r.getHeader("CF-Access-Client-Id"))
        assertNull(r.getHeader("CF-Access-Client-Secret"))
    }

    @Test
    fun noHeadersOnCrossHostRedirect() {
        server.enqueue(MockResponse().setResponseCode(302).addHeader("Location", other.ipUrl("/elsewhere").toString()))
        other.enqueue(MockResponse().setBody("landed"))
        client(cf()).newCall(Request.Builder().url(server.localhostUrl("/start")).build()).execute().use {
            assertEquals("landed", it.body!!.string())
        }
        val first = server.takeRequest()
        assertEquals(SECRET, first.getHeader("CF-Access-Client-Secret"))
        val second = other.takeRequest()
        assertEquals("/elsewhere", second.path)
        assertNull(second.getHeader("CF-Access-Client-Id"))
        assertNull(second.getHeader("CF-Access-Client-Secret"))
    }

    @Test
    fun headersOnSameHostRedirectHop() {
        server.enqueue(MockResponse().setResponseCode(301).addHeader("Location", "/next"))
        server.enqueue(MockResponse().setBody("done"))
        client(cf()).newCall(Request.Builder().url(server.localhostUrl("/a")).build()).execute().close()
        server.takeRequest()
        val hop2 = server.takeRequest()
        assertEquals("/next", hop2.path)
        assertEquals(SECRET, hop2.getHeader("CF-Access-Client-Secret"))
    }

    @Test
    fun noHeadersOverPlainHttpByDefault() {
        val strict = CfAccess.Builder().serviceToken("localhost", ServiceToken(CLIENT_ID, SECRET)).build()
        server.enqueue(MockResponse().setBody("ok"))
        client(strict).newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        assertNull(server.takeRequest().getHeader("CF-Access-Client-Secret"))
    }

    @Test
    fun callerSuppliedHeadersWin() {
        server.enqueue(MockResponse().setBody("ok"))
        val req = Request.Builder().url(server.localhostUrl())
            .header("CF-Access-Client-Id", "caller-id").header("CF-Access-Client-Secret", "caller-secret").build()
        client(cf()).newCall(req).execute().close()
        val r = server.takeRequest()
        assertEquals("caller-id", r.getHeader("CF-Access-Client-Id"))
        assertEquals("caller-secret", r.getHeader("CF-Access-Client-Secret"))
        assertEquals(1, r.headers.values("CF-Access-Client-Secret").size)
    }

    @Test
    fun globalTokenAppliesToAllProtectedHosts() {
        val cf = CfAccess.Builder().serviceToken(ServiceToken(CLIENT_ID, SECRET)).protect("localhost").testDefaults().build()
        server.enqueue(MockResponse().setBody("ok"))
        server.enqueue(MockResponse().setBody("ok"))
        val c = client(cf)
        c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        c.newCall(Request.Builder().url(server.ipUrl()).build()).execute().close()
        assertEquals(SECRET, server.takeRequest().getHeader("CF-Access-Client-Secret"))
        assertNull(server.takeRequest().getHeader("CF-Access-Client-Secret"))
    }

    @Test
    fun providerIsConsultedPerRequest() {
        var current: ServiceToken? = null
        val cf = CfAccess.Builder().protect("localhost").serviceTokenProvider { current }.testDefaults().build()
        val c = client(cf)
        repeat(2) { server.enqueue(MockResponse().setBody("ok")) }
        c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        current = ServiceToken("id2", "secret2")
        c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        assertNull(server.takeRequest().getHeader("CF-Access-Client-Id"))
        assertEquals("secret2", server.takeRequest().getHeader("CF-Access-Client-Secret"))
    }

    @Test
    fun perHostTokensFirstMatchWins() {
        val cf = CfAccess.Builder()
            .serviceToken("localhost", ServiceToken("id-local", "secret-local"))
            .serviceToken("127.0.0.1", ServiceToken("id-ip", "secret-ip"))
            .testDefaults().build()
        repeat(2) { server.enqueue(MockResponse().setBody("ok")) }
        val c = client(cf)
        c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        c.newCall(Request.Builder().url(server.ipUrl()).build()).execute().close()
        assertEquals("id-local", server.takeRequest().getHeader("CF-Access-Client-Id"))
        assertEquals("id-ip", server.takeRequest().getHeader("CF-Access-Client-Id"))
    }
}
