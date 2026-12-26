// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess.android

import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.net.Uri
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import io.github.happyx94.cfaccess.AccessChallenge
import io.github.happyx94.cfaccess.AccessToken
import io.github.happyx94.cfaccess.AccessTokenStore
import java.util.Locale

/**
 * Runs a Cloudflare Access sign-in inside a [WebView] you host and captures the `CF_Authorization` cookie for
 * [host] into [tokenStore].
 *
 * Why a WebView: it is the only in-app browser whose cookies an app can read (`android.webkit.CookieManager` returns
 * the HttpOnly `CF_Authorization` cookie too). Custom Tabs and the system browser keep their cookies to themselves,
 * so an app cannot capture the token from them.
 *
 * Call everything on the main thread.
 *
 * ```
 * val login = CfAccessWebViewLogin(webView, "app.example.com", tokenStore) { result -> ... }
 * login.start(challenge.url.toString())   // or "https://app.example.com/"
 * ```
 *
 * Note: some identity providers (Google in particular) refuse sign-in inside embedded WebViews. Offer a
 * service-token option for those users.
 *
 * The WebView keeps its own cookies, so after [io.github.happyx94.cfaccess.CfAccess.signOut] also call
 * [clearSession]; otherwise the next [start] picks the old cookie straight back up.
 */
public class CfAccessWebViewLogin(
    private val webView: WebView,
    host: String,
    private val tokenStore: AccessTokenStore,
    private val nowMillis: () -> Long = { System.currentTimeMillis() },
    private val onResult: (Result) -> Unit,
) {
    /** Outcome of a sign-in attempt. */
    public sealed class Result {
        /** A valid token was stored for the host. */
        public class Success(public val token: AccessToken) : Result() {
            override fun toString(): String = "Success($token)"
        }

        /** The page failed to load. */
        public class Failed(public val description: String) : Result() {
            override fun toString(): String = "Failed($description)"
        }

        /** [cancel] was called. */
        public object Cancelled : Result() {
            override fun toString(): String = "Cancelled"
        }
    }

    private val host: String = host.lowercase(Locale.ROOT)
    private var finished = false

    /** Called after the WebView's back/forward history changes; [CfAccessLoginActivity] uses it for predictive back. */
    @get:JvmSynthetic @set:JvmSynthetic
    internal var onHistoryChanged: (() -> Unit)? = null

    /** Convenience constructor taking the host from an [AccessChallenge]. */
    public constructor(
        webView: WebView,
        challenge: AccessChallenge,
        tokenStore: AccessTokenStore,
        onResult: (Result) -> Unit,
    ) : this(webView, challenge.host, tokenStore, { System.currentTimeMillis() }, onResult)

    /** Opens [startUrl] (an `https://` URL on the protected host; Access redirects to the login page and back). */
    @SuppressLint("SetJavaScriptEnabled")
    public fun start(startUrl: String = "https://$host/") {
        val uri = Uri.parse(startUrl)
        require(uri.scheme == "https") { "startUrl must be https" }
        finished = false
        val cookies = CookieManager.getInstance()
        cookies.setAcceptCookie(true)
        cookies.setAcceptThirdPartyCookies(webView, true)
        webView.settings.javaScriptEnabled = true // identity provider pages need JavaScript
        webView.settings.domStorageEnabled = true
        // A sign-in page never needs local files or content providers (both default to on before API 30).
        webView.settings.allowFileAccess = false
        webView.settings.allowContentAccess = false
        webView.webViewClient = Client()
        if (checkCookie()) return
        webView.loadUrl(startUrl)
    }

    /** Stops the sign-in and reports [Result.Cancelled] (once). */
    public fun cancel() {
        webView.stopLoading()
        finish(Result.Cancelled)
    }

    /** Returns true (and finishes) when the WebView's cookie store already holds a valid token for the host. */
    private fun checkCookie(): Boolean {
        if (finished) return true
        val token = AccessToken.fromCookieHeader(CookieManager.getInstance().getCookie("https://$host/")) ?: return false
        if (token.isExpired(nowMillis())) return false
        tokenStore.put(host, token)
        CookieManager.getInstance().flush()
        finish(Result.Success(token))
        return true
    }

    private fun finish(result: Result) {
        if (finished) return
        finished = true
        onResult(result)
    }

    public companion object {
        /**
         * Removes the WebView's `CF_Authorization` cookie for [host] (call on the main thread), so a later [start]
         * really signs in again. The identity provider's and the team domain's own sessions are not touched; use
         * `CookieManager.getInstance().removeAllCookies(null)` to forget those too.
         */
        @JvmStatic
        public fun clearSession(host: String) {
            val url = "https://${host.lowercase(Locale.ROOT)}/"
            val cookies = CookieManager.getInstance()
            cookies.setCookie(url, "${AccessToken.COOKIE_NAME}=; Max-Age=0; Path=/; Secure")
            cookies.flush()
        }
    }

    private inner class Client : WebViewClient() {
        override fun onPageStarted(view: WebView, url: String?, favicon: Bitmap?) {
            checkCookie()
        }

        override fun onPageFinished(view: WebView, url: String?) {
            checkCookie()
            onHistoryChanged?.invoke()
        }

        override fun doUpdateVisitedHistory(view: WebView, url: String?, isReload: Boolean) {
            onHistoryChanged?.invoke()
        }

        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            // Only http(s) navigations stay in the WebView; refuse intent:, javascript: and other schemes.
            val scheme = request.url.scheme?.lowercase(Locale.ROOT)
            return scheme != "https" && scheme != "http"
        }

        @Deprecated("Deprecated in Java")
        override fun onReceivedError(view: WebView, errorCode: Int, description: String?, failingUrl: String?) {
            if (failingUrl != null && Uri.parse(failingUrl).host?.lowercase(Locale.ROOT) == host && !checkCookie()) {
                finish(Result.Failed(description ?: "error $errorCode"))
            }
        }
    }
}
