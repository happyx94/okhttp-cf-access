// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockWebServer
import java.util.Base64
import java.util.concurrent.TimeUnit

internal object TestJwt {
    private fun b64(s: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray())

    /** Unsigned-looking JWT with the given exp (epoch seconds) and a fake signature. */
    fun make(expSeconds: Long?, email: String = "user@example.com"): String {
        val header = b64("""{"alg":"RS256","kid":"k1","typ":"JWT"}""")
        val expPart = if (expSeconds != null) ""","exp":$expSeconds""" else ""
        val payload = b64("""{"aud":["abc"],"email":"$email","iat":1700000000$expPart,"iss":"https://team.cloudflareaccess.com"}""")
        return "$header.$payload.c2lnbmF0dXJlLXNlY3JldC1wYXJ0"
    }
}

internal const val NOW_MS = 1_800_000_000_000L
internal val NOW_S = NOW_MS / 1000

internal const val SECRET = "s3cr3t-NOT-A-REAL-SECRET-value"
internal const val CLIENT_ID = "test-client-id.access"

internal fun MockWebServer.localhostUrl(path: String = "/") = url(path).newBuilder().host("localhost").build()
internal fun MockWebServer.ipUrl(path: String = "/") = url(path).newBuilder().host("127.0.0.1").build()

internal fun CfAccess.Builder.testDefaults(): CfAccess.Builder = allowInsecureHttp(true).clock { NOW_MS }

internal fun client(cf: CfAccess, extra: (OkHttpClient.Builder) -> Unit = {}): OkHttpClient =
    OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .cfAccess(cf)
        .also(extra)
        .build()

/** Binds to 127.0.0.1 so both "localhost" and "127.0.0.1" URLs reach it (two distinct host names for redirect tests). */
internal fun MockWebServer.startLoopback() = start(java.net.InetAddress.getByName("127.0.0.1"), 0)
