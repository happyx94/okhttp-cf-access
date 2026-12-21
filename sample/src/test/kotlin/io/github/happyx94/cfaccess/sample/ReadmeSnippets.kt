// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

// README.md snippets, kept here so CI proves they compile against the real API. Keep both in sync.
@file:Suppress("unused", "UNUSED_VARIABLE")

package io.github.happyx94.cfaccess.sample

import io.github.happyx94.cfaccess.AccessChallenge
import io.github.happyx94.cfaccess.AccessDeniedException
import io.github.happyx94.cfaccess.AccessLoginRequiredException
import io.github.happyx94.cfaccess.CfAccess
import io.github.happyx94.cfaccess.InMemoryAccessTokenStore
import io.github.happyx94.cfaccess.Redaction
import io.github.happyx94.cfaccess.ServiceToken
import io.github.happyx94.cfaccess.cfAccess
import io.github.happyx94.cfaccess.redactCfAccessHeaders
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.WebSocketListener
import okhttp3.logging.HttpLoggingInterceptor
import okhttp3.logging.HttpLoggingInterceptor.Level

private interface Settings {
    fun serviceTokenFor(host: String): ServiceToken?
}

private fun showSignIn(challenge: AccessChallenge) {}

private fun signInAndWait(challenge: AccessChallenge): Boolean = false

private fun serviceToken(clientId: String, clientSecret: String) {
    val cfAccess = CfAccess.Builder()
        .serviceToken("notes.example.com", ServiceToken(clientId, clientSecret))
        .build()

    val client = OkHttpClient.Builder()
        .cfAccess(cfAccess)
        .build()
}

private fun provider(settings: Settings) {
    val cfAccess = CfAccess.Builder()
        .protect("*.example.com", "media.example.org")
        .serviceTokenProvider { host -> settings.serviceTokenFor(host) } // null = none for this host
        .build()
}

private fun userSignIn(client: OkHttpClient, request: Request) {
    val tokens = InMemoryAccessTokenStore() // or your own encrypted AccessTokenStore
    val cfAccess = CfAccess.Builder()
        .protect("notes.example.com")
        .tokenStore(tokens)
        .build()

    try {
        client.newCall(request).execute()
    } catch (e: AccessLoginRequiredException) {
        // e.challenge.host, e.challenge.url (open this to sign in), e.challenge.loginUrl, e.challenge.reason
        showSignIn(e.challenge)
    } catch (e: AccessDeniedException) {
        // service token rejected, or this identity isn't allowed by the Access policy
    }

    CfAccess.Builder()
        .protect("notes.example.com")
        .tokenStore(tokens)
        .loginHandler { challenge -> signInAndWait(challenge) } // never call from, or wait on, a blocked thread
        .build()
}

private fun webSockets(cfAccess: CfAccess, client: OkHttpClient, listener: WebSocketListener) {
    val ws = cfAccess.newWebSocket(client, Request.Builder().url("wss://notes.example.com/ws").build(), listener)
}

private fun otherClients(cfAccess: CfAccess) {
    val headers = cfAccess.credentialHeaders("https://files.example.com/report.pdf".toHttpUrl())
    headers.names()
}

private fun logging(cfAccess: CfAccess) {
    val logging = HttpLoggingInterceptor().redactCfAccessHeaders().apply { level = Level.HEADERS }
    OkHttpClient.Builder()
        .cfAccess(cfAccess)
        .addNetworkInterceptor(logging) // after cfAccess: sees the added headers, values masked
        .build()
    val names: Set<String> = Redaction.SENSITIVE_HEADERS
}
