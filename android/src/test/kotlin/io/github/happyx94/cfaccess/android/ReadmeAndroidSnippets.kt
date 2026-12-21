// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

// README.md Android snippets, kept here so CI proves they compile against the real API. Keep both in sync.
@file:Suppress("unused", "DEPRECATION")

package io.github.happyx94.cfaccess.android

import android.app.Activity
import android.app.DownloadManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.webkit.WebView
import io.github.happyx94.cfaccess.AccessChallenge
import io.github.happyx94.cfaccess.AccessLoginRequiredException
import io.github.happyx94.cfaccess.CfAccess
import io.github.happyx94.cfaccess.InMemoryAccessTokenStore

private const val REQ_CF_LOGIN = 42

private class ReadmeActivity : Activity() {
    private val tokens = InMemoryAccessTokenStore()
    private lateinit var pendingChallenge: AccessChallenge

    fun onChallenge(context: Context, e: AccessLoginRequiredException) {
        // Ready-made screen:
        pendingChallenge = e.challenge
        startActivityForResult(CfAccessLoginActivity.intent(context, e.challenge), REQ_CF_LOGIN)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        val token = CfAccessLoginActivity.tokenFrom(resultCode, data) ?: return
        tokens.put(pendingChallenge.host, token)
    }

    fun ownScreen(webView: WebView, e: AccessLoginRequiredException, retry: () -> Unit) {
        // Or inside your own screen / Compose AndroidView:
        CfAccessWebViewLogin(webView, e.challenge, tokens) { result ->
            if (result is CfAccessWebViewLogin.Result.Success) retry()
        }.start(e.challenge.url.toString())
    }

    fun signOut(cfAccess: CfAccess, host: String) {
        cfAccess.signOut(host)
        CfAccessWebViewLogin.clearSession(host)
    }
}

private fun download(cfAccess: CfAccess, downloadManager: DownloadManager) {
    val uri = Uri.parse("https://files.example.com/report.pdf")
    val request = DownloadManager.Request(uri)
    request.addCfAccessHeaders(cfAccess, uri)
    downloadManager.enqueue(request)
}
