# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - unreleased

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
