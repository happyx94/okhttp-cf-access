# okhttp-cf-access

**okhttp-cf-access by Lu Labs, maintained by [@happyx94](https://github.com/happyx94).**

Cloudflare Access (Zero Trust) support for [OkHttp](https://square.github.io/okhttp/) and Android apps:
service tokens, browser sign-in, token expiry and re-login, WebSockets, and logs that never show a secret.

Self-hosters put apps behind Cloudflare Access; the apps' mobile and desktop clients then hit a login page they
can't handle. This library is the small, reusable piece those clients need:

- **Service tokens**: adds `CF-Access-Client-Id` / `CF-Access-Client-Secret` to requests for the hosts you list, and only those.
- **User sign-in**: spots the Access login challenge (a redirect to `<team>.cloudflareaccess.com` or `/cdn-cgi/access/login`,
  or an Access 401/403) and throws `AccessLoginRequiredException` with the login URL, instead of handing your JSON
  parser an HTML login page.
- **Token store**: keeps each host's `CF_Authorization` token (a JWT) and sends it as a cookie or `cf-access-token` header.
- **Expiry**: reads `exp` from the token, drops expired tokens and asks for a new sign-in; optional automatic retry after login.
- **WebSockets**: the same credentials on WebSocket handshakes.
- **No secrets in logs**: redacted `toString()`s and a one-liner for `HttpLoggingInterceptor`.
- **Android helper**: a WebView sign-in that captures the `CF_Authorization` cookie for you.

Works with OkHttp 4.12+ and 5.x, and everything built on OkHttp (Retrofit, Coil, Glide's OkHttp integration, ...).

## Install

> Coming soon: not on Maven Central yet.

```kotlin
dependencies {
    implementation("io.github.happyx94:okhttp-cf-access-core:0.1.0")      // JVM / Android
    implementation("io.github.happyx94:okhttp-cf-access-android:0.1.0")   // optional WebView sign-in helper
}
```

## Usage

### Service token

Create a token under **Zero Trust → Access controls → Service credentials → Service Tokens** and add a
**Service Auth** policy for it on your application.

```kotlin
val cfAccess = CfAccess.Builder()
    .serviceToken("notes.example.com", ServiceToken(clientId, clientSecret))
    .build()

val client = OkHttpClient.Builder()
    .cfAccess(cfAccess)
    .build()
```

Several servers, or tokens from user settings that can change at runtime:

```kotlin
val cfAccess = CfAccess.Builder()
    .protect("*.example.com", "media.example.org")
    .serviceTokenProvider { host -> settings.serviceTokenFor(host) }   // null = none for this host
    .build()
```

### User sign-in

```kotlin
val tokens = InMemoryAccessTokenStore()            // or your own encrypted AccessTokenStore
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
```

On Android, with the `-android` module:

```kotlin
// Ready-made screen:
pendingChallenge = e.challenge
startActivityForResult(CfAccessLoginActivity.intent(context, e.challenge), REQ_CF_LOGIN)

override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
    val token = CfAccessLoginActivity.tokenFrom(resultCode, data) ?: return
    tokens.put(pendingChallenge.host, token)
}

// Or inside your own screen / Compose AndroidView:
CfAccessWebViewLogin(webView, e.challenge, tokens) { result ->
    if (result is CfAccessWebViewLogin.Result.Success) retry()
}.start(e.challenge.url.toString())
```

Signing out: call `cfAccess.signOut(host)` and `CfAccessWebViewLogin.clearSession(host)` (the WebView keeps its own
copy of the cookie).

Why a WebView: it is the only in-app browser whose cookies an app can read (`android.webkit.CookieManager`).
**Custom Tabs and the system browser don't share their cookies with your app**, so the token can't be captured
from them. Some identity providers (notably Google) block sign-in inside embedded WebViews; give those users the
service-token option.

Automatic retry: give the builder a blocking `AccessLoginHandler`. It runs on an OkHttp thread when a challenge can
be fixed by signing in; return `true` once a new token is in the store and the request is retried once.
Concurrent challenges for one host share a single sign-in.

```kotlin
CfAccess.Builder()
    .protect("notes.example.com")
    .tokenStore(tokens)
    .loginHandler { challenge -> signInAndWait(challenge) }   // never call from, or wait on, a blocked thread
    .build()
```

### WebSockets

OkHttp keeps WebSocket handshakes away from network interceptors, so the library handles them in its application
interceptor. Open them through `CfAccess` so the handshake never follows a redirect:

```kotlin
val ws = cfAccess.newWebSocket(client, Request.Builder().url("wss://notes.example.com/ws").build(), listener)
// A login challenge arrives as AccessLoginRequiredException in listener.onFailure.
```

Calling `client.newWebSocket(...)` directly also gets the credentials, but on a client that follows redirects
(OkHttp's default) a redirected handshake is re-sent, credentials included, to the redirect target. Use
`cfAccess.newWebSocket` or a client built with `followRedirects(false)`. On handshakes the token is also sent as
`cf-access-token`, because OkHttp replaces the `Cookie` header when your `CookieJar` has cookies for the host.

### Logging without leaking secrets

```kotlin
val logging = HttpLoggingInterceptor().redactCfAccessHeaders().apply { level = Level.HEADERS }
OkHttpClient.Builder()
    .cfAccess(cfAccess)
    .addNetworkInterceptor(logging)   // after cfAccess: sees the added headers, values masked
    .build()
```

`Redaction.SENSITIVE_HEADERS`, `Redaction.headersToString(headers)` and `Redaction.redactUrl(url)` cover your own logs.
`ServiceToken`, `AccessToken`, `AccessChallenge`, `CfAccess` and the exceptions never print secret values.

The snippets above are compiled in CI (`sample/src/test/.../ReadmeSnippets.kt`,
`android/src/test/.../ReadmeAndroidSnippets.kt`).

## How it works

| What | How |
| --- | --- |
| Service-token headers, token cookie | Added by a **network** interceptor, per hop, only for hosts you listed. A redirect to another host never carries them. WebSocket handshakes: see [WebSockets](#websockets). |
| Plain `http://` | Nothing is added unless you set `allowInsecureHttp(true)` (tests, trusted LANs). |
| Login challenge | 3xx to `*.cloudflareaccess.com` / `*.cloudflareaccess.org` or a `/cdn-cgi/access/login` path. Not followed. |
| Access 401/403 | Only with an Access marker (a `cf-access-*` header, `WWW-Authenticate` naming Cloudflare, or "Cloudflare Access" in a text body). Your server's own 401/403 passes through. Replace with `challengeDetector(...)` if needed. |
| Strict service-token mode | Access answers 401/403 instead of redirecting; reported as `SERVICE_TOKEN_REJECTED` when the response carries an Access marker (otherwise you get the plain 401/403). Access then ignores `CF_Authorization` and sets none, so the service token goes on every request. |
| Single-header service tokens | Not used: the library sends the two-header form, so it never touches your app's own `Authorization` header. |
| `CF_Authorization` set by Access | Captured into the token store (turn off with `captureSetCookie(false)`). |
| Token expiry | `exp` read from the JWT payload, 30 s early by default (`expirySkewMillis`). |
| Retries | The exceptions extend `ProtocolException`, so OkHttp never silently re-sends a challenged request. |

## Security notes

- **No client-side signature check.** The library decodes the JWT payload only to read `exp`. Cloudflare's edge
  verifies every token. Never use these claims for authorization on a server; validate `Cf-Access-Jwt-Assertion`
  against `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs` there.
- Store service-token secrets and tokens in encrypted storage (Android Keystore-backed). `InMemoryAccessTokenStore`
  keeps them only in memory.
- Credentials go only to the hosts you list, only over HTTPS by default, never across redirects to other hosts
  (for WebSockets, when opened with `cfAccess.newWebSocket` or on a client with redirects off).
- The Android helper keeps navigation to `http(s)`, refuses other URL schemes, turns off file and content access in
  the WebView, adds no JavaScript bridge, and only reads the cookie of the host you pass it.
- Found a vulnerability? See [SECURITY.md](SECURITY.md).

## Modules

- `:core`: pure JVM (Java 11 bytecode), depends only on OkHttp.
- `:android`: Android library (minSdk 21; the core runs on API 21+ too), `CfAccessWebViewLogin` and `CfAccessLoginActivity`.
- `:sample`: a small CLI (`gradle :sample:run --args="https://app.example.com/"`).

## Building

JDK 17 and Gradle 9.6.1: `gradle build` (the Android SDK is needed for `:android`). CI installs Gradle with
`gradle/actions/setup-gradle` and tests the core against OkHttp 4.12 and 5.x.

The library targets Java 11 bytecode and Kotlin 2.1 metadata, so apps on Kotlin 2.0+ can use it.

## License

Apache License 2.0. See [LICENSE](LICENSE).

Not affiliated with Cloudflare. "Cloudflare" and "Cloudflare Access" are trademarks of Cloudflare, Inc.

Built with AI assistance under the maintainer's review.
