// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess.android

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.webkit.WebView
import io.github.happyx94.cfaccess.AccessChallenge
import io.github.happyx94.cfaccess.AccessToken
import io.github.happyx94.cfaccess.AccessTokenStore
import io.github.happyx94.cfaccess.InMemoryAccessTokenStore

/**
 * A ready-made full-screen sign-in screen built on [CfAccessWebViewLogin]. Not exported; only your app can start it.
 *
 * ```
 * startActivityForResult(CfAccessLoginActivity.intent(context, challenge), REQ_LOGIN)
 * // onActivityResult:
 * CfAccessLoginActivity.tokenFrom(resultCode, data)?.let { tokenStore.put(challenge.host, it) }
 * ```
 *
 * The token travels back in the result `Intent` (an explicit, in-app intent). If you would rather keep it out of
 * intents, host [CfAccessWebViewLogin] in your own screen and pass it your [AccessTokenStore] directly.
 */
public class CfAccessLoginActivity : Activity() {
    private var login: CfAccessWebViewLogin? = null
    private var webView: WebView? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val host = intent.getStringExtra(EXTRA_HOST)
        val startUrl = intent.getStringExtra(EXTRA_START_URL)
        if (host.isNullOrBlank() || startUrl.isNullOrBlank() || !startUrl.startsWith("https://")) {
            setResult(RESULT_CANCELED)
            finish()
            return
        }
        title = host
        val wv = WebView(this)
        webView = wv
        setContentView(wv)
        val scratch = InMemoryAccessTokenStore()
        login = CfAccessWebViewLogin(wv, host, scratch) { result ->
            when (result) {
                is CfAccessWebViewLogin.Result.Success ->
                    setResult(RESULT_OK, Intent().putExtra(EXTRA_TOKEN, result.token.jwt).putExtra(EXTRA_HOST, host))
                else -> setResult(RESULT_CANCELED)
            }
            finish()
        }.also { it.start(startUrl) }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        val wv = webView
        if (wv != null && wv.canGoBack()) wv.goBack() else {
            login?.cancel()
            @Suppress("DEPRECATION")
            super.onBackPressed()
        }
    }

    override fun onDestroy() {
        webView?.destroy()
        webView = null
        super.onDestroy()
    }

    public companion object {
        public const val EXTRA_HOST: String = "io.github.happyx94.cfaccess.HOST"
        public const val EXTRA_START_URL: String = "io.github.happyx94.cfaccess.START_URL"
        private const val EXTRA_TOKEN = "io.github.happyx94.cfaccess.TOKEN"

        /** Intent that signs in to [host], starting at [startUrl] (default: the host's root). */
        @JvmStatic
        @JvmOverloads
        public fun intent(context: Context, host: String, startUrl: String = "https://$host/"): Intent =
            Intent(context, CfAccessLoginActivity::class.java).putExtra(EXTRA_HOST, host).putExtra(EXTRA_START_URL, startUrl)

        /** Intent for a challenge thrown by the OkHttp interceptor; starts at the challenged URL. */
        @JvmStatic
        public fun intent(context: Context, challenge: AccessChallenge): Intent {
            val start = if (challenge.url.isHttps) challenge.url.toString() else "https://${challenge.host}/"
            return intent(context, challenge.host, start)
        }

        /** The token from a successful result, or null. */
        @JvmStatic
        public fun tokenFrom(resultCode: Int, data: Intent?): AccessToken? {
            if (resultCode != RESULT_OK || data == null) return null
            val jwt = data.getStringExtra(EXTRA_TOKEN) ?: return null
            return runCatching { AccessToken(jwt) }.getOrNull()
        }
    }
}
