# Maven Central publishing

MicroProxy publishes under the verified `io.github.mahmoudimus` namespace. The
parent POM and the modules are published together at the release version:
`microproxy-parent`, `zstd-decoder`, `zstd-encoder`, `http2-codec`, `http3-codec`, `quic`,
`microproxy`, `microproxy-otel` and `microproxy-starlark`. Sources and Javadoc accompany each module. The core test
JAR and the executable Starlark `all` JAR are attached artifacts.

The first release configured for Central is 0.1.1. The existing GitHub-only
v0.1.0 tag does not contain the publishing profile.

## One-time credentials

Generate a [Central Portal user token](https://central.sonatype.org/publish/generate-portal-token/)
for the account that owns the namespace. Its generated username and password
are different from the account's login credentials.

Create a dedicated, passphrase-protected OpenPGP signing key, or use an existing
release signing key. Keep a secure backup of the private key and passphrase.
Follow Sonatype's [GPG instructions](https://central.sonatype.org/publish/requirements/gpg/)
and publish the **public** key to a supported keyserver so Central can verify
signatures. For example, after generating a key with `gpg --full-generate-key`:

```bash
gpg --list-secret-keys --keyid-format LONG
KEY_ID=YOUR_SIGNING_KEY_FINGERPRINT
gpg --keyserver hkps://keyserver.ubuntu.com --send-keys "$KEY_ID"
```

Add these repository Actions secrets in
[GitHub settings](https://github.com/mahmoudimus/MicroProxy/settings/secrets/actions):

| Secret | Value |
| --- | --- |
| `MAVEN_CENTRAL_USERNAME` | Central user token username |
| `MAVEN_CENTRAL_PASSWORD` | Central user token password |
| `MAVEN_GPG_PRIVATE_KEY` | ASCII-armored exported private signing key |
| `MAVEN_GPG_PASSPHRASE` | Signing key passphrase |

The CLI can set them without putting values in shell history. The first three
commands prompt for values; the last streams the exported key directly into
GitHub's encrypted secret storage:

```bash
gh secret set MAVEN_CENTRAL_USERNAME --repo mahmoudimus/MicroProxy
gh secret set MAVEN_CENTRAL_PASSWORD --repo mahmoudimus/MicroProxy
gh secret set MAVEN_GPG_PASSPHRASE --repo mahmoudimus/MicroProxy
gpg --armor --export-secret-keys "$KEY_ID" |
  gh secret set MAVEN_GPG_PRIVATE_KEY --repo mahmoudimus/MicroProxy
```

Do not commit credentials or paste them into issues, pull requests, or chat.
The Maven GPG plugin's Java signer reads the key and passphrase from environment
variables; no import into a persistent GPG keyring is required on the runner.

## Release and retry

Release Please prepares version changes. After its release PR is merged, the
Release workflow builds the GitHub assets in a job that can only read, then
signs their provenance and uploads them in another that runs nothing from the
build. Then it calls the Maven Central workflow with the same tag. Central
publication rebuilds and tests the tagged source on JDK 21, attaches sources
and Javadoc, signs all artifacts, uploads the reactor bundle, and waits for
Sonatype to report `PUBLISHED`.

The publishing workflow installs Maven 3.9.16 and verifies its SHA-512 checksum.
Maven 3.10.0 leaves `maven-metadata-local.xml` in the Central plugin's staging
tree, which makes Sonatype reject the bundle. Keep the publishing runtime
pinned until the plugin supports that metadata change. Local signing and
deployment checks should use Maven 3.9.16 too.

Missing secrets fail before building. Tags must be stable `vX.Y.Z` versions and
match the root POM; snapshots are rejected by the workflow. Central releases
are immutable: do not move tags or attempt to replace published artifacts.

To retry a failed publication after correcting credentials or a transient
service failure, dispatch the workflow against the existing release tag:

```bash
gh workflow run central.yml --repo mahmoudimus/MicroProxy -f tag=v0.1.1
```

If the GitHub assets are missing, run the failed job again within 30 days. After that, or if the build has to be done again,
run the workflow that makes them on the tag itself. Its signature names the commit it ran on, so it refuses a branch:

```bash
gh workflow run release-jars.yml --repo mahmoudimus/MicroProxy --ref v0.13.0
```

Check the workflow logs and the
[Central deployment page](https://central.sonatype.com/publishing/deployments)
before retrying if the first run timed out: publication may have finished after
the runner stopped. A green job means Sonatype confirmed publication; mirrors
and search indexing may take additional time.

## Container image

`image-publish.yml` publishes the [container image](getting-started/docker.md) to `ghcr.io/mahmoudimus/microproxy`. It is
**off** until the repository variable `PUBLISH_IMAGE` is `true`:

```bash
gh variable set PUBLISH_IMAGE --body true --repo mahmoudimus/MicroProxy
```

**Before that, protect what it can do.** Anybody who can push to the repository could otherwise publish and sign:

1. Make an [environment](https://docs.github.com/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)
   named `publish` with yourself as required reviewer, for the branch `main` and tags `v*` only. Every job that pushes an image,
   signs, or attaches jars to a release waits there for your approval. Without the environment's rules they run at once.
2. Add a [ruleset](https://docs.github.com/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets)
   for tags `v*` that forbids updating and deleting them.

From then on the Release workflow calls it for each release. The first push makes the package private: open it on GitHub under
*Packages*, connect it to the repository, and make it public. Then remove the **Status** line from the image's page.

| What it does | Why |
|---|---|
| takes the `-all` jar from the GitHub release and checks that `release-jars.yml` signed it for that tag's commit | the image has the released bytes. `SHA256SUMS` alone lies next to the jar, and whoever can replace one can replace both |
| builds `linux/amd64` and `linux/arm64`, each on such a machine, and runs `scripts/ci/docker_smoke.py` | nothing is pushed that has not run |
| pushes both by digest, with an SBOM, compares their layers with those it tried, and joins them under the tag `candidate` | nothing else is pushed |
| signs the provenance and checks the signature, then sets the version's tag, the minor version's and `latest` | none of them ever names an image without a signature |
| sets the last two only if no release and no image with a higher version has them | an old release can be built again, and deleting a tag does not turn `latest` back |

Pull requests cannot publish. They run `image.yml`, whose token can only read. The publishing workflow starts from `main`
only, uses GitHub's own actions only, and reads no cache, as other workflows can write to those. Only its last steps, after the
image has run, have the token to push.

### Keep the base images current

The two base images in `docker/Dockerfile`, Java and the distroless system with its C library, are pinned by digest. Nothing
in this repository updates pins by itself, neither these nor the workflows' actions. So look every week, and after news of a
hole in glibc or Java:

```bash
python3 scripts/ci/docker_image.py bases           # exit code 1 when a newer base is there
python3 scripts/ci/docker_image.py bases --write   # takes it
```

**A fixed base needs a new image, although no release of the proxy is due.** Merge the new digests, then build the latest
release's image again. It gets the same tags and a new digest:

```bash
gh workflow run image-publish.yml --repo mahmoudimus/MicroProxy -f tag=v0.13.0
```

The builder and the SBOM scanner are pinned in `scripts/ci/docker_image.py`, and the publishing workflow's actions by commit in
the workflow. Jars of releases before 0.13.0 have no signature, so the workflow refuses them.

## Local validation

Ordinary builds do not load the publishing plugins. CI checks the Central
profile's sources and Javadoc without signing or uploading:

```bash
mvn --batch-mode -Pcentral -Dgpg.skip=true -DskipTests verify
```

To check signing without uploading, use a checkout with
`MAVEN_GPG_KEY` and `MAVEN_GPG_PASSPHRASE` supplied securely in the environment:

```bash
mvn --batch-mode -Pcentral -DskipTests verify
```

Signatures are attached under each module's `target` directory. Only `deploy`
uploads artifacts; `verify` does not need a Central token or server entry.
