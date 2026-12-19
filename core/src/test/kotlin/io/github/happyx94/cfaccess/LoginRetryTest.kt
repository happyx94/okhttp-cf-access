// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okio.BufferedSink
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class LoginRetryTest {
    private val server = MockWebServer()
    private val store = InMemoryAccessTokenStore()
    private val fresh = AccessToken(TestJwt.make(NOW_S + 3600))

    @Before
    fun setUp() = server.startLoopback()

    @After
    fun tearDown() = server.shutdown()

    private fun redirect() = MockResponse().setResponseCode(302)
        .addHeader("Location", "https://team.cloudflareaccess.com/cdn-cgi/access/login/localhost")

    private fun cf(handler: AccessLoginHandler) =
        CfAccess.Builder().protect("localhost").tokenStore(store).loginHandler(handler).testDefaults().build()

    @Test
    fun retriesOnceAfterSuccessfulLogin() {
        val calls = AtomicInteger()
        val c = client(cf { ch ->
            calls.incrementAndGet()
            assertEquals("localhost", ch.host)
            store.put(ch.host, fresh)
            true
        })
        server.enqueue(redirect())
        server.enqueue(MockResponse().setBody("secret data"))
        c.newCall(Request.Builder().url(server.localhostUrl("/data")).build()).execute().use {
            assertEquals("secret data", it.body!!.string())
        }
        assertEquals(1, calls.get())
        assertNull(server.takeRequest().getHeader("Cookie"))
        assertEquals("CF_Authorization=${fresh.jwt}", server.takeRequest().getHeader("Cookie"))
    }

    @Test
    fun handlerDeclinesPropagatesException() {
        val c = client(cf { false })
        server.enqueue(redirect())
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertEquals(1, server.requestCount)
        }
    }

    @Test
    fun secondChallengePropagatesWithoutLoop() {
        val calls = AtomicInteger()
        val c = client(cf { calls.incrementAndGet(); true }) // claims success but stores nothing
        server.enqueue(redirect())
        server.enqueue(redirect())
        server.enqueue(MockResponse().setBody("never"))
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessLoginRequiredException) {
            // expected
        }
        assertEquals(1, calls.get())
        assertEquals(2, server.requestCount)
    }

    @Test
    fun deniedIsNotRetried() {
        val calls = AtomicInteger()
        val c = client(cf { calls.incrementAndGet(); true })
        server.enqueue(
            MockResponse().setResponseCode(403).addHeader("CF-RAY", "8f00000000000000-SEA")
                .addHeader("Content-Type", "text/html").setBody("<html><title>Error | Cloudflare Access</title></html>"),
        )
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessDeniedException) {
            // expected
        }
        assertEquals(0, calls.get())
    }

    @Test
    fun oneShotBodyIsNotRetried() {
        val calls = AtomicInteger()
        val c = client(cf { calls.incrementAndGet(); store.put("localhost", fresh); true })
        server.enqueue(redirect())
        val body = object : RequestBody() {
            override fun contentType() = "text/plain".toMediaType()
            override fun isOneShot() = true
            override fun writeTo(sink: BufferedSink) {
                sink.writeUtf8("payload")
            }
        }
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).post(body).build()).execute()
            fail()
        } catch (e: AccessLoginRequiredException) {
            // expected
        }
        assertEquals(0, calls.get())
    }

    @Test
    fun concurrentChallengesShareOneLogin() {
        val calls = AtomicInteger()
        val inLogin = CountDownLatch(1)
        val c = client(cf { ch ->
            calls.incrementAndGet()
            inLogin.countDown()
            Thread.sleep(300)
            store.put(ch.host, fresh)
            true
        }) { it.dispatcher(okhttp3.Dispatcher().apply { maxRequestsPerHost = 10 }) }
        server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
            override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse =
                if (request.getHeader("Cookie")?.contains("CF_Authorization=") == true) MockResponse().setBody("ok") else redirect()
        }
        val pool = Executors.newFixedThreadPool(4)
        val results = (1..4).map {
            pool.submit<String> {
                c.newCall(Request.Builder().url(server.localhostUrl("/p$it")).build()).execute().use { r -> r.body!!.string() }
            }
        }
        assertTrue(inLogin.await(10, TimeUnit.SECONDS))
        results.forEach { assertEquals("ok", it.get(10, TimeUnit.SECONDS)) }
        pool.shutdown()
        assertEquals(1, calls.get())
    }
}
