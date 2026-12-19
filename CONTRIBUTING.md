# Contributing

Thanks for helping. Keep changes small and focused.

- **Bugs and ideas**: open an issue with what you expected, what happened, and your OkHttp / Android versions.
  Never paste real service-token secrets, `CF_Authorization` values or cookies; redact them.
- **Pull requests**: one topic per PR, with tests (`core` tests use OkHttp's MockWebServer). Run `./gradlew build` before
  pushing; CI runs the core tests against OkHttp 4.12 and 5.x.
- **Style**: Kotlin official code style, explicit API mode. Public API changes need KDoc and a CHANGELOG entry.
- **Security issues**: don't open a public issue; see [SECURITY.md](SECURITY.md).

By contributing you agree that your contribution is licensed under the Apache License 2.0.
