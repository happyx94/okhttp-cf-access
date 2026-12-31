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
import org.junit.Assert.assertFalse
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

    @Test
    fun refusedStoredTokenIsFlaggedAndForgotten() {
        store.put("localhost", fresh)
        var seen: AccessChallenge? = null
        var storedDuringLogin: AccessToken? = fresh
        val newer = AccessToken(TestJwt.make(NOW_S + 7200, email = "newer@example.com"))
        val c = client(cf { ch ->
            seen = ch
            storedDuringLogin = store.get(ch.host)
            store.put(ch.host, newer)
            true
        })
        server.enqueue(redirect())
        server.enqueue(MockResponse().setBody("ok"))
        c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().use { assertEquals("ok", it.body!!.string()) }
        val ch = seen!!
        assertEquals(AccessChallengeReason.LOGIN_REQUIRED, ch.reason)
        assertTrue(ch.tokenRejected)
        assertTrue(ch.toString().contains("tokenRejected=true"))
        assertNull(storedDuringLogin)
        assertEquals("CF_Authorization=${fresh.jwt}", server.takeRequest().getHeader("Cookie"))
        assertEquals("CF_Authorization=${newer.jwt}", server.takeRequest().getHeader("Cookie"))
    }

    @Test
    fun challengeWithoutStoredTokenIsNotFlagged() {
        var seen: AccessChallenge? = null
        val c = client(cf { ch -> seen = ch; false })
        server.enqueue(redirect())
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertFalse(e.challenge.tokenRejected)
        }
        assertFalse(seen!!.tokenRejected)
    }

    @Test
    fun droppedExpiredTokenIsNotFlagged() {
        store.put("localhost", AccessToken(TestJwt.make(NOW_S + 10)))
        val c = client(cf { false })
        server.enqueue(redirect())
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertEquals(AccessChallengeReason.TOKEN_EXPIRED, e.challenge.reason)
            assertFalse(e.challenge.tokenRejected)
        }
        assertNull(server.takeRequest().getHeader("Cookie"))
    }

    @Test
    fun sixArgumentConstructorIsNotFlagged() {
        val url = server.localhostUrl()
        val ch = AccessChallenge("localhost", url, null, AccessChallengeReason.LOGIN_REQUIRED, 302, null)
        assertFalse(ch.tokenRejected)
    }

    @Test
    fun refusalStaysFlaggedOnLaterChallengesUntilAnotherTokenIsSent() {
        store.put("localhost", fresh)
        val c = client(CfAccess.Builder().protect("localhost").tokenStore(store).testDefaults().build())
        server.enqueue(redirect()) // refuses the stored token
        server.enqueue(redirect()) // a later call, sent without a token
        server.enqueue(redirect()) // a new token, refused as well
        fun challenge(): AccessChallenge = try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            throw AssertionError("expected a challenge")
        } catch (e: AccessLoginRequiredException) {
            e.challenge
        }
        assertTrue(challenge().tokenRejected)
        assertNull(store.get("localhost"))
        assertTrue(challenge().tokenRejected) // e.g. pull to refresh before signing in
        store.put("localhost", AccessToken(TestJwt.make(NOW_S + 7200, email = "newer@example.com")))
        assertTrue(challenge().tokenRejected)
    }

    @Test
    fun sendingADifferentTokenClearsTheRefusal() {
        store.put("localhost", fresh)
        val cf = CfAccess.Builder().protect("localhost").tokenStore(store).testDefaults().build()
        val c = client(cf)
        server.enqueue(redirect())
        server.enqueue(MockResponse().setBody("ok"))
        server.enqueue(redirect())
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertTrue(e.challenge.tokenRejected)
        }
        val newer = AccessToken(TestJwt.make(NOW_S + 7200, email = "newer@example.com"))
        store.put("localhost", newer)
        c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().use { assertEquals("ok", it.body!!.string()) }
        store.remove("localhost") // e.g. the app cleared it; the next challenge has no token and no refusal
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertFalse(e.challenge.tokenRejected)
        }
    }

    @Test
    fun signOutClearsTheRefusal() {
        store.put("localhost", fresh)
        val cf = CfAccess.Builder().protect("localhost").tokenStore(store).testDefaults().build()
        val c = client(cf)
        server.enqueue(redirect())
        server.enqueue(redirect())
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertTrue(e.challenge.tokenRejected)
        }
        cf.signOut("LOCALHOST")
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertFalse(e.challenge.tokenRejected)
        }
    }

    @Test
    fun handlerDecliningKeepsTheRefusalForTheNextCall() {
        store.put("localhost", fresh)
        val seen = mutableListOf<Boolean>()
        val c = client(cf { ch -> seen += ch.tokenRejected; false })
        server.enqueue(redirect())
        server.enqueue(redirect())
        repeat(2) {
            try {
                c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
                fail()
            } catch (e: AccessLoginRequiredException) {
                assertTrue(e.challenge.tokenRejected)
            }
        }
        assertEquals(listOf(true, true), seen)
    }

    @Test
    fun deniedWithStoredTokenIsNotFlagged() {
        store.put("localhost", fresh)
        val c = client(CfAccess.Builder().protect("localhost").tokenStore(store).testDefaults().build())
        server.enqueue(
            MockResponse().setResponseCode(403).addHeader("CF-RAY", "8f00000000000000-SEA")
                .addHeader("Content-Type", "text/html").setBody("<html><title>Error | Cloudflare Access</title></html>"),
        )
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessDeniedException) {
            assertEquals(AccessChallengeReason.ACCESS_DENIED, e.challenge.reason)
            assertFalse(e.challenge.tokenRejected)
        }
        assertEquals(fresh, store.get("localhost"))
    }

    @Test
    fun serviceTokenRejectionIsNotFlagged() {
        store.put("localhost", fresh)
        val c = client(
            CfAccess.Builder().serviceToken("localhost", ServiceToken(CLIENT_ID, SECRET)).tokenStore(store).testDefaults().build(),
        )
        server.enqueue(redirect())
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessDeniedException) {
            assertEquals(AccessChallengeReason.SERVICE_TOKEN_REJECTED, e.challenge.reason)
            assertFalse(e.challenge.tokenRejected)
        }
    }

    @Test
    fun refusedHeaderTokenIsFlagged() {
        store.put("localhost", fresh)
        val c = client(
            CfAccess.Builder().protect("localhost").tokenStore(store).tokenPlacement(TokenPlacement.HEADER).testDefaults().build(),
        )
        server.enqueue(redirect())
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertTrue(e.challenge.tokenRejected)
        }
        assertEquals(fresh.jwt, server.takeRequest().getHeader(CfAccess.HEADER_ACCESS_TOKEN))
        assertNull(store.get("localhost"))
    }

    @Test
    fun sameTokenSentAgainStaysFlagged() {
        val c = client(CfAccess.Builder().protect("localhost").tokenStore(store).testDefaults().build())
        server.enqueue(redirect())
        server.enqueue(redirect())
        repeat(2) {
            store.put("localhost", fresh)
            try {
                c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
                fail()
            } catch (e: AccessLoginRequiredException) {
                assertTrue(e.challenge.tokenRejected)
            }
            assertNull(store.get("localhost"))
        }
    }

    @Test
    fun lateRefusalAfterANewerTokenIsStoredIsNotRecorded() {
        store.put("localhost", fresh)
        val newer = AccessToken(TestJwt.make(NOW_S + 7200, email = "newer@example.com"))
        val c = client(CfAccess.Builder().protect("localhost").tokenStore(store).testDefaults().build())
        server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
            override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): MockResponse =
                if (request.getHeader("Cookie") == "CF_Authorization=${fresh.jwt}") {
                    store.put("localhost", newer) // a sign-in finished while this answer was on its way
                    redirect()
                } else {
                    MockResponse().setBody("ok")
                }
        }
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertFalse(e.challenge.tokenRejected)
        }
        assertEquals(newer, store.get("localhost"))
        // The refusal was never recorded: a later call with no token is not flagged either.
        store.remove("localhost")
        server.dispatcher = okhttp3.mockwebserver.QueueDispatcher()
        server.enqueue(redirect())
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertFalse(e.challenge.tokenRejected)
        }
    }

    @Test
    fun newerTokenStoredDuringTheRecordUndoesIt() {
        val newer = AccessToken(TestJwt.make(NOW_S + 7200, email = "newer@example.com"))
        store.put("localhost", fresh)
        var gets = 0
        val racy = object : AccessTokenStore by store {
            override fun get(host: String): AccessToken? {
                gets++
                // 1 = prepare(), 2 = examine() "current", 3 = examine() "after", 4 = removeIfSame()
                if (gets == 3) store.put(host, newer)
                return store.get(host)
            }
        }
        val c = client(CfAccess.Builder().protect("localhost").tokenStore(racy).testDefaults().build())
        server.enqueue(redirect())
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertFalse(e.challenge.tokenRejected)
        }
        val getsInFirstCall = gets
        assertEquals(newer, store.get("localhost"))
        // The refusal recorded in between was taken back: a later call with no token is not flagged.
        store.remove("localhost")
        server.enqueue(redirect())
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertFalse(e.challenge.tokenRejected)
        }
        assertEquals("store reads in the first call", 4, getsInFirstCall)
    }

    @Test
    fun sameTokenSentAgainKeepsTheRefusal() {
        val c = client(CfAccess.Builder().protect("localhost").tokenStore(store).testDefaults().build())
        server.enqueue(redirect()) // A refused
        server.enqueue(MockResponse().setBody("ok")) // A sent again from a persisted store
        server.enqueue(redirect()) // a later call with no token
        store.put("localhost", fresh)
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertTrue(e.challenge.tokenRejected)
        }
        store.put("localhost", fresh)
        c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
        store.remove("localhost")
        try {
            c.newCall(Request.Builder().url(server.localhostUrl()).build()).execute().close()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertTrue(e.challenge.tokenRejected)
        }
    }

    @Test
    fun challengeCarriesTheInterceptorsExpirySkew() {
        val seen = mutableListOf<Long>()
        val wide = CfAccess.Builder().protect("localhost").tokenStore(store).expirySkewMillis(300_000)
            .loginHandler { ch -> seen += ch.expirySkewMillis; false }.testDefaults().build()
        server.enqueue(redirect())
        try {
            client(wide).newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertEquals(300_000L, e.challenge.expirySkewMillis)
        }
        assertEquals(listOf(300_000L), seen)

        server.enqueue(redirect())
        try {
            client(cf { false }).newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertEquals(AccessToken.DEFAULT_SKEW_MILLIS, e.challenge.expirySkewMillis)
        }
    }
}
