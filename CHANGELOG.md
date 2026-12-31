# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

The next release will be 0.2.0 rather than 0.1.3, since it adds public API. Code built against 0.1.2 keeps
working without a recompile.

### Added
- `AccessChallenge.tokenRejected`: true when Access refused the host's stored token and no other token has been sent
  since.
- Android: `CfAccessLoginActivity.resultFrom(resultCode, data)` returns the host along with the token, so callers don't
  have to keep the challenge while the sign-in screen is open.
- `AccessChallenge.expirySkewMillis`, the skew of the `CfAccess` that threw it. Android: `CfAccessWebViewLogin` has an
  `expirySkewMillis` property, and a new `CfAccessLoginActivity.intent(context, host, startUrl, expirySkewMillis)`
  overload takes one. The existing `intent(context, host[, startUrl])` is unchanged.

### Fixed
- A sign-in after Access refused the stored token (a revoked session, say) no longer hands the same token back.
  The WebView still had the cookie, so the sign-in helpers reported success at once with it and requests kept failing
  until it expired. Started from the challenge, they now drop that cookie first. With the host constructor, call
  `clearSession(host)` when `challenge.tokenRejected` is true.
- Android: a sign-in no longer stalls when the WebView's cookie is within the expiry skew. The page loaded with the
  old cookie, Access accepted it without issuing a new one, and the screen sat on your app's page. Such a cookie is
  now dropped before the page loads.
- Android: with more than one `CF_Authorization` cookie for the host (its own and one set for a parent domain), a
  refused token could still come back. Only the first cookie was marked refused, and the delete only reaches the
  host's own, so the other could be reported as a successful sign-in. Every copy is now refused.
- Android: a nearly expired parent-domain cookie no longer makes each sign-in delete the good host cookie and start
  over. The cookie is dropped for expiry only when no copy is still usable.
- Android: the sign-in helpers now use the interceptor's `expirySkewMillis` instead of a fixed 30 s. With a larger skew
  they could accept a cookie the interceptor dropped at once, so the app kept asking to sign in.
- Android: back on the sign-in screen now goes back in the page history in apps that use predictive back (Android 13+
  with `android:enableOnBackInvokedCallback="true"`, and the default for apps targeting API 36 on Android 16). Before,
  `onBackPressed` never ran there and back closed the screen at once.
- Android: the sign-in screen is padded for the system bars, display cutout and keyboard, so it no longer draws under
  them in apps targeting API 35+ on Android 15+. The screen now asks for `adjustResize` so the keyboard isn't handled
  twice.
- A very large `expirySkewMillis` (say `Long.MAX_VALUE`) made every token look fresh, because `now + skew` wrapped
  around. It now saturates, so such a skew treats every token with an `exp` as expired.
- README: the install section still said the artifacts weren't on Maven Central.

## [0.1.2] - 2026-12-21

### Added
- `CfAccess.credentialHeaders(url)`: the Access headers a request to `url` would get, for HTTP clients the interceptors
  can't reach. Redirect safety is then up to that client.
- Android: `CfAccess.downloadRequest(uri)`, a `DownloadManager` request with the sign-in token attached (service token
  only on request).

## [0.1.1] - 2026-12-19

### Changed
- Stricter 401/403 detection. A 401/403 now counts as Access only if it came from Cloudflare's edge (`CF-RAY` or
  `Server: cloudflare`) and is Access's own answer: the "Cloudflare Access" error page, Access's JSON error
  (`ray_id` + `aud`), or a `WWW-Authenticate` / `resource_metadata` pointing at Access. A bare `cf-access-*` response
  header or a page that just mentions "Cloudflare Access" no longer counts, so an app's own 401/403 isn't mistaken
  for Access.

### Added
- Gradle wrapper (9.6.1, checksum pinned).
- `DefaultChallengeDetector.isAccessResponse(response)`, handy when writing your own `ChallengeDetector`.

## [0.1.0] - 2026-12-16

### Added
- `CfAccess` for OkHttp: service-token headers (`CF-Access-Client-Id` / `CF-Access-Client-Secret`) for listed hosts only,
  added per network hop so cross-host redirects never carry them; HTTPS-only by default.
- Login challenge detection (redirect to `*.cloudflareaccess.com` or `/cdn-cgi/access/login`, Access 401/403) with
  `AccessLoginRequiredException` / `AccessDeniedException` and a pluggable `ChallengeDetector`.
- `AccessTokenStore` + `InMemoryAccessTokenStore`; `CF_Authorization` sent as a cookie or `cf-access-token` header;
  `Set-Cookie` capture.
- JWT `exp` handling (no signature verification, by design): expired tokens are dropped and reported as `TOKEN_EXPIRED`.
- Optional `AccessLoginHandler` with a single retry and per-host coalescing of concurrent sign-ins.
- WebSocket handshake support and `CfAccess.newWebSocket` (no redirects on the handshake).
- Redaction: safe `toString()`s, `Redaction` helpers, `HttpLoggingInterceptor.redactCfAccessHeaders()`.
- Android module: `CfAccessWebViewLogin` and `CfAccessLoginActivity`.
- Sample CLI.
- `CfAccessWebViewLogin.clearSession(host)` to drop the WebView's copy of the cookie on sign-out.

### Security
- Core no longer uses `java.util.Base64` (API 26+), so it runs on the advertised Android minSdk 21.
- WebView helper turns off file and content access.
- WebSocket handshakes also carry the token as `cf-access-token`, since OkHttp's `CookieJar` handling can replace the
  `Cookie` header there.
- Host patterns are normalized to ASCII (punycode) and rejected if they contain characters a host name can't have.
