// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

// README.md Android snippets, kept here so CI proves they compile against the real API. Keep both in sync.
@file:Suppress("unused", "DEPRECATION")

package io.github.happyx94.cfaccess.android

import android.app.Activity
import android.app.DownloadManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.webkit.WebView
import io.github.happyx94.cfaccess.AccessLoginRequiredException
import io.github.happyx94.cfaccess.AccessToken
import io.github.happyx94.cfaccess.AccessTokenStore
import io.github.happyx94.cfaccess.CfAccess
import io.github.happyx94.cfaccess.InMemoryAccessTokenStore

private const val REQ_CF_LOGIN = 42

private class ReadmeActivity : Activity() {
    private val tokens = InMemoryAccessTokenStore()

    fun onChallenge(context: Context, e: AccessLoginRequiredException) {
        // Ready-made screen:
        startActivityForResult(CfAccessLoginActivity.intent(context, e.challenge), REQ_CF_LOGIN)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        val result = CfAccessLoginActivity.resultFrom(resultCode, data) ?: return
        tokens.put(result.host, result.token)
    }

    fun ownScreen(webView: WebView, e: AccessLoginRequiredException, retry: () -> Unit) {
        // Or inside your own screen / Compose AndroidView:
        CfAccessWebViewLogin(webView, e.challenge, tokens) { result ->
            if (result is CfAccessWebViewLogin.Result.Success) retry()
        }.start(e.challenge.url.toString())
    }

    // "If you changed expirySkewMillis": the host forms take the skew too.
    fun customSkew(context: Context, webView: WebView, host: String, startUrl: String, skew: Long) {
        startActivityForResult(CfAccessLoginActivity.intent(context, host, startUrl, skew), REQ_CF_LOGIN)
        val login = CfAccessWebViewLogin(webView, host, tokens) { }
        login.expirySkewMillis = skew
        login.start(startUrl)
    }

    fun signOut(cfAccess: CfAccess, host: String) {
        cfAccess.signOut(host)
        CfAccessWebViewLogin.clearSession(host)
    }
}

private fun download(cfAccess: CfAccess, downloadManager: DownloadManager) {
    val request = cfAccess.downloadRequest(Uri.parse("https://files.example.com/report.pdf"))
    downloadManager.enqueue(request)
}

// "Storing tokens"
private class PrefsTokenStore(private val prefs: SharedPreferences) : AccessTokenStore {
    private val cache = InMemoryAccessTokenStore()

    override fun get(host: String): AccessToken? =
        cache.get(host) ?: prefs.getString(host, null)?.let(::AccessToken)?.also { cache.put(host, it) }

    override fun put(host: String, token: AccessToken) {
        cache.put(host, token)
        prefs.edit().putString(host, token.jwt).apply() // encrypt the value in a real app
    }

    override fun remove(host: String) {
        cache.remove(host)
        prefs.edit().remove(host).apply()
    }
}
