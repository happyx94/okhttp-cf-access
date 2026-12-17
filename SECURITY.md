# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's
[private vulnerability reporting](https://github.com/happyx94/okhttp-cf-access/security/advisories/new)
(Security tab → "Report a vulnerability"). Don't open a public issue or pull request.

Include what an attacker can do, the affected versions, and steps or a test that shows it. Never include real
service-token secrets or `CF_Authorization` tokens; use fake values.

You'll get an acknowledgement within 7 days. Fixes are released as soon as practical and credited in the advisory
unless you prefer otherwise.

## Supported versions

Only the latest release gets security fixes.

## Scope

In scope: credentials sent to the wrong host or over cleartext, secrets showing up in logs or `toString()`,
challenge detection that can be abused to leak tokens, issues in the Android WebView helper.

Out of scope: Cloudflare Access itself (report those to [Cloudflare](https://www.cloudflare.com/disclosure/)).
