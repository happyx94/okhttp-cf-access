// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess.android

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.WindowInsets
import android.webkit.WebView
import android.widget.FrameLayout
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import io.github.happyx94.cfaccess.AccessChallenge
import io.github.happyx94.cfaccess.AccessToken
import io.github.happyx94.cfaccess.AccessTokenStore
import io.github.happyx94.cfaccess.InMemoryAccessTokenStore
import java.util.Locale

/**
 * A ready-made full-screen sign-in screen built on [CfAccessWebViewLogin]. Not exported; only your app can start it.
 *
 * ```
 * startActivityForResult(CfAccessLoginActivity.intent(context, challenge), REQ_LOGIN)
 * // onActivityResult:
 * CfAccessLoginActivity.resultFrom(resultCode, data)?.let { tokenStore.put(it.host, it.token) }
 * ```
 *
 * Back goes back in the sign-in page's history first and cancels on the first page, with or without predictive back.
 * The page is padded for the system bars and the keyboard, so it stays usable in apps that draw edge to edge.
 *
 * The token travels back in the result `Intent` (an explicit, in-app intent). If you would rather keep it out of
 * intents, host [CfAccessWebViewLogin] in your own screen and pass it your [AccessTokenStore] directly.
 */
public class CfAccessLoginActivity : Activity() {
    private var login: CfAccessWebViewLogin? = null
    private var webView: WebView? = null
    private var backCallback: Any? = null // OnBackInvokedCallback on API 33+, registered while the page can go back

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
        // WebView doesn't honor its own padding, so the insets go on a plain container around it.
        val container = FrameLayout(this)
        container.addView(wv, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        padForSystemBars(container)
        setContentView(container)
        val scratch = InMemoryAccessTokenStore()
        login = CfAccessWebViewLogin(wv, host, scratch) { result ->
            when (result) {
                is CfAccessWebViewLogin.Result.Success ->
                    setResult(RESULT_OK, Intent().putExtra(EXTRA_TOKEN, result.token.jwt).putExtra(EXTRA_HOST, host))
                else -> setResult(RESULT_CANCELED)
            }
            finish()
        }.also {
            it.onHistoryChanged = ::syncBackCallback
            it.expirySkewMillis = intent.getLongExtra(EXTRA_SKEW, AccessToken.DEFAULT_SKEW_MILLIS).coerceAtLeast(0)
            // Only on first creation: after a recreate the cookie may already be the fresh one.
            it.dropRejectedCookie = savedInstanceState == null && intent.getBooleanExtra(EXTRA_TOKEN_REJECTED, false)
            it.start(startUrl)
        }
    }

    // Apps that use predictive back (the default when targeting API 36) never get onBackPressed on API 33+; they get
    // OnBackInvokedCallback instead. The callback is only registered while the page has history, so on the first page
    // the system can show its back preview and simply close the screen (RESULT_CANCELED, the default result).
    // Apps without predictive back keep getting onBackPressed and ignore the callback, so a press is handled once.
    private fun syncBackCallback() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val wantIt = webView?.canGoBack() == true && !isFinishing
        val current = backCallback as? OnBackInvokedCallback
        if (wantIt && current == null) {
            val callback = OnBackInvokedCallback { handleBack() }
            onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback)
            backCallback = callback
        } else if (!wantIt && current != null) {
            onBackInvokedDispatcher.unregisterOnBackInvokedCallback(current)
            backCallback = null
        }
    }

    private fun handleBack() {
        val wv = webView
        if (wv != null && wv.canGoBack()) {
            wv.goBack() // history changes, so syncBackCallback runs again
        } else {
            login?.cancel() // sets RESULT_CANCELED and finishes
            if (!isFinishing) finish()
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        handleBack()
    }

    // Targeting API 35+ makes the window edge to edge on Android 15+, which would put the page under the status bar,
    // the navigation bar and the keyboard. Without edge to edge the decor view uses up these insets and this is a no-op.
    private fun padForSystemBars(view: View) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        view.setOnApplyWindowInsetsListener { v, insets ->
            val bars = insets.getInsets(
                WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime(),
            )
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsets.CONSUMED
        }
    }

    override fun onDestroy() {
        login?.detach()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            (backCallback as? OnBackInvokedCallback)?.let { onBackInvokedDispatcher.unregisterOnBackInvokedCallback(it) }
        }
        backCallback = null
        webView?.let { (it.parent as? ViewGroup)?.removeView(it) }
        webView?.destroy()
        webView = null
        super.onDestroy()
    }

    public companion object {
        public const val EXTRA_HOST: String = "io.github.happyx94.cfaccess.HOST"
        public const val EXTRA_START_URL: String = "io.github.happyx94.cfaccess.START_URL"
        private const val EXTRA_TOKEN = "io.github.happyx94.cfaccess.TOKEN"
        private const val EXTRA_TOKEN_REJECTED: String = "io.github.happyx94.cfaccess.TOKEN_REJECTED"
        private const val EXTRA_SKEW: String = "io.github.happyx94.cfaccess.EXPIRY_SKEW"

        /** Intent that signs in to [host], starting at [startUrl] (default: the host's root). */
        @JvmStatic
        @JvmOverloads
        public fun intent(context: Context, host: String, startUrl: String = "https://$host/"): Intent =
            intent(context, host, startUrl, AccessToken.DEFAULT_SKEW_MILLIS)

        /**
         * Like [intent], with the skew you gave `CfAccess.Builder.expirySkewMillis`. Pass it if you changed it, so the
         * screen doesn't accept a cookie the interceptor already treats as expired.
         */
        @JvmStatic
        public fun intent(context: Context, host: String, startUrl: String, expirySkewMillis: Long): Intent {
            require(expirySkewMillis >= 0) { "skew must be >= 0" }
            return Intent(context, CfAccessLoginActivity::class.java)
                .putExtra(EXTRA_HOST, host)
                .putExtra(EXTRA_START_URL, startUrl)
                .putExtra(EXTRA_SKEW, expirySkewMillis)
        }

        /**
         * Intent for a challenge thrown by the OkHttp interceptor; starts at the challenged URL. When Access refused
         * the stored token ([AccessChallenge.tokenRejected]), the screen drops the WebView's copy of it first.
         */
        @JvmStatic
        public fun intent(context: Context, challenge: AccessChallenge): Intent {
            val start = if (challenge.url.isHttps) challenge.url.toString() else "https://${challenge.host}/"
            return intent(context, challenge.host, start, challenge.expirySkewMillis)
                .putExtra(EXTRA_TOKEN_REJECTED, challenge.tokenRejected)
        }

        /** The token from a successful result, or null. */
        @JvmStatic
        public fun tokenFrom(resultCode: Int, data: Intent?): AccessToken? {
            if (resultCode != RESULT_OK || data == null) return null
            val jwt = data.getStringExtra(EXTRA_TOKEN) ?: return null
            return runCatching { AccessToken(jwt) }.getOrNull()
        }

        /**
         * The host and token from a successful result, or null. The host comes back in the result, so you don't
         * have to keep the challenge around while the sign-in screen is open (your activity may be recreated).
         */
        @JvmStatic
        public fun resultFrom(resultCode: Int, data: Intent?): SignInResult? {
            val token = tokenFrom(resultCode, data) ?: return null
            val host = data?.getStringExtra(EXTRA_HOST)?.lowercase(Locale.ROOT)?.takeIf { it.isNotBlank() } ?: return null
            return SignInResult(host, token)
        }
    }

    /** A successful sign-in: store [token] for [host]. */
    public class SignInResult(public val host: String, public val token: AccessToken) {
        override fun toString(): String = "SignInResult(host=$host, token=$token)"
    }
}
