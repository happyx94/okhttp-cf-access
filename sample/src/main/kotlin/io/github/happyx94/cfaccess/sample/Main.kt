// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess.sample

import io.github.happyx94.cfaccess.AccessLoginHandler
import io.github.happyx94.cfaccess.AccessToken
import io.github.happyx94.cfaccess.CfAccess
import io.github.happyx94.cfaccess.CfAccessException
import io.github.happyx94.cfaccess.InMemoryAccessTokenStore
import io.github.happyx94.cfaccess.ServiceToken
import io.github.happyx94.cfaccess.cfAccess
import io.github.happyx94.cfaccess.redactCfAccessHeaders
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.logging.HttpLoggingInterceptor
import kotlin.system.exitProcess

/**
 * Fetches a URL behind Cloudflare Access.
 *
 *   Service token:  CF_ACCESS_CLIENT_ID=... CF_ACCESS_CLIENT_SECRET=... gradle :sample:run --args="https://app.example.com/"
 *   Browser login:  gradle :sample:run --args="https://app.example.com/"
 *                   (prints the login URL; sign in, copy the CF_Authorization cookie from the browser's dev tools,
 *                    paste it when asked)
 *   Add --verbose to log headers (secrets are masked).
 */
fun main(args: Array<String>) {
    val target = args.firstOrNull { !it.startsWith("--") }?.toHttpUrl() ?: run {
        System.err.println("usage: sample <https-url> [--verbose]")
        exitProcess(2)
    }
    val verbose = "--verbose" in args
    val id = System.getenv("CF_ACCESS_CLIENT_ID")
    val secret = System.getenv("CF_ACCESS_CLIENT_SECRET")

    val store = InMemoryAccessTokenStore()
    val builder = CfAccess.Builder().protect(target.host).tokenStore(store)
    if (!id.isNullOrBlank() && !secret.isNullOrBlank()) {
        builder.serviceToken(ServiceToken(id, secret))
    } else {
        builder.loginHandler(AccessLoginHandler { challenge ->
            println("Sign in at: ${challenge.loginUrl ?: challenge.url}")
            print("Paste the CF_Authorization cookie value (empty to give up): ")
            val pasted = readLine()?.trim().orEmpty()
            if (pasted.isEmpty()) return@AccessLoginHandler false
            store.put(challenge.host, AccessToken(pasted))
            true
        })
    }
    val cfAccess = builder.build()

    val client = OkHttpClient.Builder()
        .cfAccess(cfAccess)
        .apply {
            if (verbose) {
                addNetworkInterceptor(
                    HttpLoggingInterceptor().redactCfAccessHeaders().apply { level = HttpLoggingInterceptor.Level.HEADERS },
                )
            }
        }
        .build()

    try {
        client.newCall(Request.Builder().url(target).build()).execute().use { response ->
            println("HTTP ${response.code}")
            println(response.body?.string()?.take(2000))
        }
    } catch (e: CfAccessException) {
        System.err.println("Cloudflare Access: ${e.message}")
        System.err.println(e.challenge)
        exitProcess(1)
    } finally {
        client.dispatcher.executorService.shutdown()
        client.connectionPool.evictAll()
    }
}
