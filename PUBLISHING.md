# Publishing to Maven Central

Everything is wired up (`com.vanniktech.maven.publish` 0.37.0, Central Portal, signing from an in-memory key,
`.github/workflows/release.yml` on `v*` tags). Nothing has been published. These steps are for the maintainer
(happyx94) and need his accounts.

Coordinates: `io.github.happyx94:okhttp-cf-access-core` and `io.github.happyx94:okhttp-cf-access-android`.

## 1. Central Portal account and namespace

1. Go to <https://central.sonatype.com> and **sign in with GitHub** as `happyx94`.
2. The namespace `io.github.happyx94` is created and verified automatically for GitHub sign-ins.
   Check it under **Publishing → Namespaces**.

## 2. User token

1. In the Central Portal: **Account → Generate User Token**.
2. Copy the token's **username** and **password** (shown once). These are not your login.

## 3. GPG signing key

```bash
gpg --full-generate-key                      # RSA 4096 (or ed25519), name "Lu Labs (happyx94)", your noreply email
gpg --list-secret-keys --keyid-format=long   # note the key id after "sec   rsa4096/"
gpg --keyserver keyserver.ubuntu.com --send-keys <KEY_ID>
gpg --keyserver keys.openpgp.org --send-keys <KEY_ID>   # optional second keyserver
gpg --armor --export-secret-keys <KEY_ID> > signing-key.asc   # for the secret below; delete the file afterwards
```

## 4. Repository secrets

GitHub → `happyx94/okhttp-cf-access` → **Settings → Secrets and variables → Actions → New repository secret**:

| Secret | Value |
| --- | --- |
| `MAVEN_CENTRAL_USERNAME` | user-token username from step 2 |
| `MAVEN_CENTRAL_PASSWORD` | user-token password from step 2 |
| `SIGNING_KEY` | full contents of `signing-key.asc` (ASCII-armored private key) |
| `SIGNING_KEY_PASSWORD` | the key's passphrase |

Then delete `signing-key.asc`.

## 5. Release

1. Set the version in `CHANGELOG.md` (the release workflow takes the version from the tag).
2. Tag and push:

   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```

3. The **Release** workflow builds, tests, signs and runs `publishAndReleaseToMavenCentral`. Without the secrets it
   skips with a notice instead of failing.
4. Check the deployment at <https://central.sonatype.com/publishing/deployments>. Artifacts show up on Maven Central
   (search and `repo1.maven.org`) after Central's processing.
5. Remove "coming soon" from the README's Install section.

## Before going public

- Make the repository public (Settings → General → Danger Zone).
- Turn on **private vulnerability reporting** (Settings → Code security), which SECURITY.md points to.
- Optional: add the Gradle wrapper (`gradle wrapper --gradle-version 9.6.1 --gradle-distribution-sha256-sum
  9c0f7faeeb306cb14e4279a3e084ca6b596894089a0638e68a07c945a32c9e14`) and commit `gradlew`, `gradlew.bat` and
  `gradle/wrapper/`; CI currently uses `gradle/actions/setup-gradle` with Gradle 9.6.1 instead.

## Local dry run

```bash
gradle publishToMavenLocal          # unsigned unless signingInMemoryKey is set
ls ~/.m2/repository/io/github/happyx94/
```
