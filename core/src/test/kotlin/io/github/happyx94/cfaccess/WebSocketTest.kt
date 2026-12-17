// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class WebSocketTest {
    private val server = MockWebServer()
    private val store = InMemoryAccessTokenStore()
    private val jwt = TestJwt.make(NOW_S + 3600)

    @Before
    fun setUp() = server.startLoopback()

    @After
    fun tearDown() = server.shutdown()

    private fun cf() = CfAccess.Builder()
        .serviceToken("localhost", ServiceToken(CLIENT_ID, SECRET))
        .tokenStore(store)
        .testDefaults()
        .build()

    @Test
    fun upgradeRequestCarriesServiceTokenAndCookie() {
        store.put("localhost", AccessToken(jwt))
        val serverOpen = CountDownLatch(1)
        server.enqueue(MockResponse().withWebSocketUpgrade(object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                serverOpen.countDown()
            }
        }))
        val opened = CountDownLatch(1)
        val ws = client(cf()).newWebSocket(
            Request.Builder().url(server.localhostUrl("/ws")).build(),
            object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    opened.countDown()
                }
            },
        )
        assertTrue(opened.await(10, TimeUnit.SECONDS))
        assertTrue(serverOpen.await(10, TimeUnit.SECONDS))
        val r = server.takeRequest()
        assertEquals("websocket", r.getHeader("Upgrade"))
        assertEquals(CLIENT_ID, r.getHeader("CF-Access-Client-Id"))
        assertEquals(SECRET, r.getHeader("CF-Access-Client-Secret"))
        assertEquals("CF_Authorization=$jwt", r.getHeader("Cookie"))
        assertEquals(jwt, r.getHeader("cf-access-token"))
        ws.cancel()
    }

    @Test
    fun tokenSurvivesCookieJarOnUpgrade() {
        store.put("localhost", AccessToken(jwt))
        server.enqueue(MockResponse().withWebSocketUpgrade(object : WebSocketListener() {}))
        val jar = object : okhttp3.CookieJar {
            override fun saveFromResponse(url: okhttp3.HttpUrl, cookies: List<okhttp3.Cookie>) {}
            override fun loadForRequest(url: okhttp3.HttpUrl) =
                listOf(okhttp3.Cookie.Builder().domain("localhost").name("app").value("1").build())
        }
        val opened = CountDownLatch(1)
        val ws = client(cf()) { it.cookieJar(jar) }.newWebSocket(
            Request.Builder().url(server.localhostUrl("/ws")).build(),
            object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    opened.countDown()
                }
            },
        )
        assertTrue(opened.await(10, TimeUnit.SECONDS))
        val r = server.takeRequest()
        assertEquals("app=1", r.getHeader("Cookie")) // the jar won the Cookie header...
        assertEquals(jwt, r.getHeader("cf-access-token")) // ...but the token still went out
        ws.cancel()
    }

    @Test
    fun upgradeToUnprotectedHostGetsNothing() {
        server.enqueue(MockResponse().withWebSocketUpgrade(object : WebSocketListener() {}))
        val opened = CountDownLatch(1)
        val ws = client(cf()).newWebSocket(
            Request.Builder().url(server.ipUrl("/ws")).build(),
            object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    opened.countDown()
                }
            },
        )
        assertTrue(opened.await(10, TimeUnit.SECONDS))
        val r = server.takeRequest()
        assertNull(r.getHeader("CF-Access-Client-Secret"))
        ws.cancel()
    }

    private fun awaitFailure(open: (WebSocketListener) -> Unit): Throwable? {
        val failure = AtomicReference<Throwable>()
        val done = CountDownLatch(1)
        open(object : WebSocketListener() {
            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                failure.set(t); done.countDown()
            }
        })
        assertTrue(done.await(10, TimeUnit.SECONDS))
        return failure.get()
    }

    @Test
    fun challengedUpgradeFailsFastWithNewWebSocketHelper() {
        val loginOnly = CfAccess.Builder().protect("localhost").testDefaults().build()
        server.enqueue(MockResponse().setResponseCode(302).addHeader("Location", "https://team.cloudflareaccess.com/cdn-cgi/access/login/localhost"))
        val t = awaitFailure { l -> loginOnly.newWebSocket(client(loginOnly), Request.Builder().url(server.localhostUrl("/ws")).build(), l) }
        assertTrue("got $t", t is AccessLoginRequiredException)
        assertEquals(1, server.requestCount)
    }

    @Test
    fun challengeIsDetectedEvenIfClientFollowedRedirect() {
        val loginOnly = CfAccess.Builder().protect("localhost").testDefaults().build()
        server.enqueue(MockResponse().setResponseCode(302).addHeader("Location", "/cdn-cgi/access/login/localhost"))
        server.enqueue(MockResponse().setResponseCode(200).setBody("login page"))
        val t = awaitFailure { l -> client(loginOnly).newWebSocket(Request.Builder().url(server.localhostUrl("/ws")).build(), l) }
        assertTrue("got $t", t is AccessLoginRequiredException)
    }

    @Test
    fun serviceTokenNotSentOnWebSocketRedirectWithHelper() {
        server.enqueue(MockResponse().setResponseCode(302).addHeader("Location", server.ipUrl("/other").toString()))
        val cf = cf()
        val t = awaitFailure { l -> cf.newWebSocket(client(cf), Request.Builder().url(server.localhostUrl("/ws")).build(), l) }
        assertTrue("got $t", t is java.net.ProtocolException) // 302 instead of 101, not followed
        assertEquals(1, server.requestCount)
    }

    @Test
    fun webSocketLoginRetry() {
        val loginCalls = java.util.concurrent.atomic.AtomicInteger()
        val cf = CfAccess.Builder().protect("localhost").tokenStore(store).testDefaults()
            .loginHandler { ch -> loginCalls.incrementAndGet(); store.put(ch.host, AccessToken(jwt)); true }.build()
        server.enqueue(MockResponse().setResponseCode(302).addHeader("Location", "https://team.cloudflareaccess.com/cdn-cgi/access/login/localhost"))
        server.enqueue(MockResponse().withWebSocketUpgrade(object : WebSocketListener() {}))
        val opened = CountDownLatch(1)
        val ws = cf.newWebSocket(client(cf), Request.Builder().url(server.localhostUrl("/ws")).build(), object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                opened.countDown()
            }
        })
        assertTrue(opened.await(10, TimeUnit.SECONDS))
        assertEquals(1, loginCalls.get())
        server.takeRequest()
        assertEquals("CF_Authorization=$jwt", server.takeRequest().getHeader("Cookie"))
        ws.cancel()
    }
}
