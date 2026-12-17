// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import okhttp3.Call
import okhttp3.Callback
import okhttp3.Request
import okhttp3.Response
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class ChallengeDetectionTest {
    private val server = MockWebServer()

    @Before
    fun setUp() = server.startLoopback()

    @After
    fun tearDown() = server.shutdown()

    private fun loginOnly() = CfAccess.Builder().protect("localhost").testDefaults().build()

    private fun teamRedirect() = MockResponse().setResponseCode(302)
        .addHeader("Location", "https://team.cloudflareaccess.com/cdn-cgi/access/login/app.example.com?kid=abc&redirect_url=%2F&meta=xyz")
        .addHeader("CF-RAY", "8f00000000000000-SEA")

    @Test
    fun redirectToTeamDomainIsLoginRequired() {
        server.enqueue(teamRedirect())
        try {
            client(loginOnly()).newCall(Request.Builder().url(server.localhostUrl("/api/x")).build()).execute()
            fail("expected AccessLoginRequiredException")
        } catch (e: AccessLoginRequiredException) {
            val ch = e.challenge
            assertEquals("localhost", ch.host)
            assertEquals(AccessChallengeReason.LOGIN_REQUIRED, ch.reason)
            assertEquals(302, ch.statusCode)
            assertEquals("team.cloudflareaccess.com", ch.loginUrl!!.host)
            assertEquals("/api/x", ch.url.encodedPath)
            assertEquals("8f00000000000000-SEA", ch.cfRay)
            assertTrue(ch.isLoginFixable)
        }
        assertEquals("the redirect must not be followed or retried", 1, server.requestCount)
    }

    @Test
    fun redirectToCdnCgiLoginPathIsLoginRequired() {
        server.enqueue(MockResponse().setResponseCode(303).addHeader("Location", "/cdn-cgi/access/login/localhost?kid=1"))
        try {
            client(loginOnly()).newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertEquals("/cdn-cgi/access/login/localhost", e.challenge.loginUrl!!.encodedPath)
        }
        assertEquals(1, server.requestCount)
    }

    @Test
    fun ordinaryRedirectIsFollowed() {
        server.enqueue(MockResponse().setResponseCode(302).addHeader("Location", "/login"))
        server.enqueue(MockResponse().setBody("app login page"))
        client(loginOnly()).newCall(Request.Builder().url(server.localhostUrl()).build()).execute().use {
            assertEquals("app login page", it.body!!.string())
        }
    }

    @Test
    fun challengeOnUnprotectedHostIsNotIntercepted() {
        server.enqueue(MockResponse().setResponseCode(302).addHeader("Location", "https://team.cloudflareaccess.com/cdn-cgi/access/login/x"))
        val c = client(loginOnly()) { it.followRedirects(false) }
        c.newCall(Request.Builder().url(server.ipUrl()).build()).execute().use { assertEquals(302, it.code) }
    }

    @Test
    fun accessForbiddenWithMarkerHeaderIsDenied() {
        server.enqueue(MockResponse().setResponseCode(403).addHeader("cf-access-domain", "localhost").setBody("Forbidden"))
        try {
            client(loginOnly()).newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessDeniedException) {
            assertEquals(AccessChallengeReason.ACCESS_DENIED, e.challenge.reason)
            assertNull(e.challenge.loginUrl)
            assertFalse(e.challenge.isLoginFixable)
        }
    }

    @Test
    fun accessUnauthorizedWithHtmlBodyIsDenied() {
        server.enqueue(
            MockResponse().setResponseCode(401).addHeader("Content-Type", "text/html")
                .setBody("<html><title>Unauthorized | Cloudflare Access</title></html>"),
        )
        try {
            client(loginOnly()).newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessDeniedException) {
            assertEquals(401, e.challenge.statusCode)
        }
    }

    @Test
    fun plainOriginForbiddenPassesThrough() {
        server.enqueue(MockResponse().setResponseCode(403).addHeader("Content-Type", "application/json").setBody("""{"error":"no"}"""))
        client(loginOnly()).newCall(Request.Builder().url(server.localhostUrl()).build()).execute().use {
            assertEquals(403, it.code)
            assertEquals("""{"error":"no"}""", it.body!!.string())
        }
    }

    @Test
    fun binaryForbiddenIsNotPeeked() {
        server.enqueue(MockResponse().setResponseCode(403).addHeader("Content-Type", "image/png").setBody("Cloudflare Access"))
        client(loginOnly()).newCall(Request.Builder().url(server.localhostUrl()).build()).execute().use {
            assertEquals(403, it.code)
        }
    }

    @Test
    fun serviceTokenRedirectedMeansRejected() {
        val cf = CfAccess.Builder().serviceToken("localhost", ServiceToken(CLIENT_ID, SECRET)).testDefaults().build()
        server.enqueue(teamRedirect())
        try {
            client(cf).newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessDeniedException) {
            assertEquals(AccessChallengeReason.SERVICE_TOKEN_REJECTED, e.challenge.reason)
        }
    }

    @Test
    fun strictModeServiceToken401IsRejected() {
        val cf = CfAccess.Builder().serviceToken("localhost", ServiceToken(CLIENT_ID, SECRET)).testDefaults().build()
        server.enqueue(MockResponse().setResponseCode(401).addHeader("cf-access-error", "invalid_token"))
        try {
            client(cf).newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessDeniedException) {
            assertEquals(AccessChallengeReason.SERVICE_TOKEN_REJECTED, e.challenge.reason)
        }
    }

    @Test
    fun asyncCallReportsChallengeToOnFailure() {
        server.enqueue(teamRedirect())
        val error = AtomicReference<IOException>()
        val latch = CountDownLatch(1)
        client(loginOnly()).newCall(Request.Builder().url(server.localhostUrl()).build()).enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                error.set(e); latch.countDown()
            }

            override fun onResponse(call: Call, response: Response) {
                response.close(); latch.countDown()
            }
        })
        assertTrue(latch.await(10, TimeUnit.SECONDS))
        assertTrue(error.get() is AccessLoginRequiredException)
    }

    @Test
    fun customDetectorIsUsed() {
        val cf = CfAccess.Builder().protect("localhost").testDefaults()
            .challengeDetector { r ->
                if (r.code == 418) AccessChallenge(r.request.url.host, r.request.url, null, AccessChallengeReason.LOGIN_REQUIRED, 418, null) else null
            }.build()
        server.enqueue(MockResponse().setResponseCode(418))
        try {
            client(cf).newCall(Request.Builder().url(server.localhostUrl()).build()).execute()
            fail()
        } catch (e: AccessLoginRequiredException) {
            assertNotNull(e.challenge)
        }
    }

    @Test
    fun isAccessLoginUrl() {
        fun u(s: String) = okhttp3.HttpUrl.Builder().scheme("https").host(s.substringBefore('/')).encodedPath("/" + s.substringAfter('/', "")).build()
        assertTrue(DefaultChallengeDetector.isAccessLoginUrl(u("team.cloudflareaccess.com/cdn-cgi/access/login/x")))
        assertTrue(DefaultChallengeDetector.isAccessLoginUrl(u("TEAM.CloudflareAccess.com/")))
        assertTrue(DefaultChallengeDetector.isAccessLoginUrl(u("fed.cloudflareaccess.org/")))
        assertTrue(DefaultChallengeDetector.isAccessLoginUrl(u("app.example.com/cdn-cgi/access/login/app.example.com")))
        assertFalse(DefaultChallengeDetector.isAccessLoginUrl(u("cloudflareaccess.com.evil.example/")))
        assertFalse(DefaultChallengeDetector.isAccessLoginUrl(u("app.example.com/login")))
    }
}
