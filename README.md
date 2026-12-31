# okhttp-cf-access

okhttp-cf-access by Lu Labs, maintained by [@happyx94](https://github.com/happyx94).

If you put a self-hosted app behind Cloudflare Access, its mobile client usually breaks. The first request gets
redirected to a Cloudflare login page and the app tries to parse that HTML as JSON. This library fixes that for
anything built on [OkHttp](https://square.github.io/okhttp/), including Retrofit, Coil and Glide's OkHttp
integration.

It handles service tokens and normal user sign-in. Service-token headers only go to hosts you list. When Access
wants a login you get an `AccessLoginRequiredException` with the login URL instead of a confusing parse error. The
`CF_Authorization` token is kept per host and dropped when it expires, and WebSocket handshakes get the same
credentials. There's an optional Android module with a WebView sign-in screen that grabs the cookie for you.
Secrets are masked in `toString()` and logs.

Works with OkHttp 4.12+ and 5.x.

## Install

Available on Maven Central:

```kotlin
dependencies {
    implementation("io.github.happyx94:okhttp-cf-access-core:0.1.2")      // JVM / Android
    implementation("io.github.happyx94:okhttp-cf-access-android:0.1.2")   // optional WebView sign-in helper
}
```

## Usage

### Service token

Create one in the Zero Trust dashboard (Access controls → Service credentials → Service Tokens), then add a
Service Auth policy for it on your application.

```kotlin
val cfAccess = CfAccess.Builder()
    .serviceToken("notes.example.com", ServiceToken(clientId, clientSecret))
    .build()

val client = OkHttpClient.Builder()
    .cfAccess(cfAccess)
    .build()
```

For several servers, or tokens that come from user settings and can change at runtime:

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
startActivityForResult(CfAccessLoginActivity.intent(context, e.challenge), REQ_CF_LOGIN)

override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
    val result = CfAccessLoginActivity.resultFrom(resultCode, data) ?: return
    tokens.put(result.host, result.token)
}

// Or inside your own screen / Compose AndroidView:
CfAccessWebViewLogin(webView, e.challenge, tokens) { result ->
    if (result is CfAccessWebViewLogin.Result.Success) retry()
}.start(e.challenge.url.toString())
```

With the Activity Result API it works the same way: launch the intent with
`ActivityResultContracts.StartActivityForResult()` and pass `result.resultCode` and `result.data` to `resultFrom`.
The result carries the host, so nothing needs to survive your activity being recreated while the user signs in.

To sign out, call `cfAccess.signOut(host)` and also `CfAccessWebViewLogin.clearSession(host)`, since the WebView
keeps its own copy of the cookie.

If Access refuses a stored token (a revoked session, say), the challenge has `tokenRejected` set. Both helpers above
then drop the WebView's copy before signing in, so the refused token isn't handed straight back. If you build
`CfAccessWebViewLogin` from a host instead of the challenge, call `clearSession(host)` first in that case.
`tokenRejected` only tracks tokens from the `AccessTokenStore`; a login kept in an OkHttp `CookieJar` never sets it.

If you changed `expirySkewMillis`, the helpers built from a challenge use the same value. With the host forms, pass it
too (`CfAccessLoginActivity.intent(context, host, startUrl, skew)` or `login.expirySkewMillis = skew`), or the
interceptor drops each new cookie at once and asks you to sign in again. Keep the skew well below the Access
application's session duration, or no fresh cookie ever has more than the skew left and the sign-in never finishes.

Why a WebView and not Custom Tabs? A WebView is the only in-app browser whose cookies your app can read (through
`android.webkit.CookieManager`). Custom Tabs and the system browser keep their cookies to themselves, so there's no
way to get the token out. Some identity providers, Google in particular, block sign-in inside a WebView. Offer
those users the service-token option.

If you'd rather retry automatically, pass a blocking `AccessLoginHandler`. It runs on an OkHttp thread when signing
in would fix the challenge. Return `true` once the new token is in the store and the request gets retried once. If
several requests to the same host hit a challenge at the same time, they share one sign-in.

```kotlin
CfAccess.Builder()
    .protect("notes.example.com")
    .tokenStore(tokens)
    .loginHandler { challenge -> signInAndWait(challenge) }   // never call from, or wait on, a blocked thread
    .build()
```

### WebSockets

OkHttp doesn't run network interceptors on WebSocket handshakes, so this part lives in the application
interceptor. Open sockets through `CfAccess` so the handshake never follows a redirect:

```kotlin
val ws = cfAccess.newWebSocket(client, Request.Builder().url("wss://notes.example.com/ws").build(), listener)
// A login challenge arrives as AccessLoginRequiredException in listener.onFailure.
```

`client.newWebSocket(...)` also picks up the credentials. The catch is that with redirects on (OkHttp's default), a
redirected handshake gets re-sent to the new host with the credentials attached. Use `cfAccess.newWebSocket`, or a
client built with `followRedirects(false)`. The token is also sent as a `cf-access-token` header on handshakes,
because OkHttp replaces the `Cookie` header whenever your `CookieJar` has cookies for that host.

### Other HTTP clients and DownloadManager

For a client this library can't hook into (Android's `DownloadManager`, a media player, an image loader with its own
stack), ask for the headers a request would get and add them yourself:

```kotlin
val headers = cfAccess.credentialHeaders("https://files.example.com/report.pdf".toHttpUrl())
```

Pass `includeServiceToken = false` to leave the service-token headers out.

On Android there's a shortcut for `DownloadManager`:

```kotlin
val request = cfAccess.downloadRequest(Uri.parse("https://files.example.com/report.pdf"))
downloadManager.enqueue(request)
```

It sends only the sign-in token unless you pass `includeServiceToken = true`, because `DownloadManager` keeps request
headers unencrypted in the system download database. Neither call can sign anyone in, and a queued download may start
after the token expires; in both cases you get the Access login page instead of the file. `DownloadManager` also
follows redirects on its own and re-sends the headers to whatever host it lands on, over HTTP too, so use it for URLs
that stay on the protected host.

### Storing tokens

`InMemoryAccessTokenStore`, the default, forgets every sign-in when the process exits. To keep them, pass
`tokenStore(...)` your own `AccessTokenStore` (`get`, `put` and `remove` for a host). OkHttp calls it from many threads
on every request to a protected host, so it must be thread-safe and fast; keep a copy in memory and write through to
disk. Hosts arrive in lower case. Save `token.jwt` and rebuild it with `AccessToken(jwt)`. A stored token works like a
sign-in until it expires, so keep it in encrypted storage (Android Keystore-backed), not plain `SharedPreferences` as
in this sketch:

```kotlin
class PrefsTokenStore(private val prefs: SharedPreferences) : AccessTokenStore {
    private val cache = InMemoryAccessTokenStore()

    override fun get(host: String): AccessToken? =
        cache.get(host) ?: prefs.getString(host, null)?.let(::AccessToken)?.also { cache.put(host, it) }

    override fun put(host: String, token: AccessToken) {
        cache.put(host, token)
        prefs.edit().putString(host, token.jwt).apply()   // encrypt the value in a real app
    }

    override fun remove(host: String) {
        cache.remove(host)
        prefs.edit().remove(host).apply()
    }
}
```

A stored token whose `exp` has passed is removed from the store and left off the request.

A `CF_Authorization` cookie that Access sets in a response is saved to the store too, unless you call
`captureSetCookie(false)`. Expired ones are ignored. The default `TokenPlacement.COOKIE` sends the stored token as that
cookie. If the request already carries a `CF_Authorization` cookie, for example from the client's `CookieJar`, that one
is sent instead. `TokenPlacement.HEADER` uses the `cf-access-token` header.

`cfAccess.signOut(host)` only removes the host's token from the store. It doesn't touch a `CookieJar`, and the
WebView keeps its own cookie until `CfAccessWebViewLogin.clearSession(host)`.

### Logging

```kotlin
val logging = HttpLoggingInterceptor().redactCfAccessHeaders().apply { level = Level.HEADERS }
OkHttpClient.Builder()
    .cfAccess(cfAccess)
    .addNetworkInterceptor(logging)   // after cfAccess: sees the added headers, values masked
    .build()
```

For your own logs there's `Redaction.SENSITIVE_HEADERS`, `Redaction.headersToString(headers)` and
`Redaction.redactUrl(url)`. `ServiceToken`, `AccessToken`, `AccessChallenge`, `CfAccess` and the exceptions never
print secret values.

The snippets in this README are compiled in CI (`sample/src/test/.../ReadmeSnippets.kt` and
`android/src/test/.../ReadmeAndroidSnippets.kt`).

## How it works

| What | How |
| --- | --- |
| Service-token headers, token cookie | Added by a network interceptor on each hop, only for hosts you listed. A redirect to another host never carries them. For WebSockets see [WebSockets](#websockets). |
| Plain `http://` | Nothing is added unless you set `allowInsecureHttp(true)`, e.g. for tests or a trusted LAN. |
| Login challenge | A 3xx to `*.cloudflareaccess.com` / `*.cloudflareaccess.org` or a `/cdn-cgi/access/login` path. Not followed. |
| Access 401/403 | Only treated as Access when it comes from Cloudflare's edge (`CF-RAY` or `Server: cloudflare`) and looks like Access wrote it: the "Cloudflare Access" error page, Access's JSON error, or a `WWW-Authenticate` pointing at Access. Your server's own 401/403 passes through, even behind Cloudflare. Swap in your own logic with `challengeDetector(...)`. |
| Strict service-token mode | Access answers 401/403 instead of redirecting. That shows up as `SERVICE_TOKEN_REJECTED` when Access wrote the response (see above), otherwise as the plain 401/403. In this mode Access ignores `CF_Authorization` and doesn't set one, so the service token goes on every request. |
| Single-header service tokens | Not used. The library sends the two-header form so it never touches your own `Authorization` header. |
| `CF_Authorization` set by Access | Saved to the token store. Turn off with `captureSetCookie(false)`. |
| Token expiry | Read from `exp` in the JWT payload, 30 s early by default (`expirySkewMillis`). |
| Retries | The exceptions extend `ProtocolException`, so OkHttp won't quietly re-send a challenged request. |

## Security notes

The library doesn't check JWT signatures. It only decodes the payload to read `exp`, and Cloudflare's edge verifies
every token anyway. Don't use these claims for authorization on a server. There, validate `Cf-Access-Jwt-Assertion`
against `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`.

Keep service-token secrets and tokens in encrypted storage (Android Keystore-backed). `InMemoryAccessTokenStore`
only holds them in memory.

Credentials only go to hosts you list, only over HTTPS unless you opt out, and never across a redirect to another
host. For WebSockets that holds when you use `cfAccess.newWebSocket` or a client with redirects off. It doesn't hold
for headers you hand to another client with `credentialHeaders` or `downloadRequest`: that client decides what
happens on a redirect, and `DownloadManager` also stores them on disk.

The Android helper only navigates `http(s)` URLs, turns off file and content access, adds no JavaScript bridge, and
only reads the cookie for the host you give it.

Found a vulnerability? See [SECURITY.md](SECURITY.md).

## Modules

- `:core`: plain JVM (Java 11 bytecode), depends only on OkHttp.
- `:android`: Android library, minSdk 21 (core also runs on API 21+). Has `CfAccessWebViewLogin`, `CfAccessLoginActivity` and `downloadRequest` for `DownloadManager`.
- `:sample`: a small CLI, `gradle :sample:run --args="https://app.example.com/"`.

## Building

JDK 17, then `./gradlew build`. The wrapper pins Gradle 9.6.1 and checks the download's SHA-256. You need the
Android SDK for `:android`. CI runs the core tests against OkHttp 4.12 and 5.x.

Output is Java 11 bytecode with Kotlin 2.1 metadata, so apps on Kotlin 2.0 or newer can use it.

## Other languages

- Go (`net/http`): [go-cf-access](https://github.com/happyx94/go-cf-access)
- TypeScript and JavaScript (`fetch` on Node, Bun, Deno and Workers): [cf-access-fetch](https://www.npmjs.com/package/cf-access-fetch)

## License

Apache License 2.0, see [LICENSE](LICENSE).

Not affiliated with Cloudflare. "Cloudflare" and "Cloudflare Access" are trademarks of Cloudflare, Inc.
