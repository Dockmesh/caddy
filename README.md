# Dockmesh Caddy

The Caddy image Dockmesh runs as its reverse proxy when DNS-01 is used:
upstream Caddy plus the DNS provider modules for

- Cloudflare (`dns cloudflare`)
- Google Cloud DNS (`dns googleclouddns`)
- Amazon Route53 (`dns route53`)
- Hetzner (`dns hetzner`)
- OVHcloud (`dns ovh`), with an OAuth2 service account or an application key
- DuckDNS (`dns duckdns`)

Image: `ghcr.io/dockmesh/caddy`, for `linux/amd64` and `linux/arm64`. The
file layout, environment and entrypoint are those of the official `caddy`
Alpine image, so it is a drop-in replacement.

## OVHcloud

`dns ovh` is Dockmesh's own module (`build/ovh`). It takes the settings of
the community module and adds sign-in with an OAuth2 service account, which
OVHcloud IAM can limit to one DNS zone:

```caddyfile
dns ovh {
	endpoint ovh-eu
	client_id {env.OVH_CLIENT_ID}
	client_secret {file./run/secrets/ovh_client_secret}
}
```

`application_key`, `application_secret` and `consumer_key` still work in
place of `client_id` and `client_secret`.

## How it is built

- Caddy and every module are pinned in [`build/go.mod`](build/go.mod) and
  `build/go.sum`; base images are pinned by digest.
- The build is reproducible: building the same commit again gives the same
  platform image digests, and CI checks that on every build.
- Each image carries an SBOM and a SLSA provenance attestation.
- Before anything is published, the image must pass the pipeline tests on
  both architectures: every DNS module is present, a config using all of
  them loads, and real certificate issuance works against a test ACME CA
  over HTTP-01, TLS-ALPN-01 and DNS-01. A failed test publishes nothing.
- New Caddy and Go patch releases are picked up daily and built, tested,
  signed and published automatically. A known vulnerability that has a
  fixed module release but no new Caddy or Go patch fails the daily run
  until the module is updated (see [Module updates](#module-updates)); one
  without any fixed release is listed as a warning in the run.

## Updates

Dockmesh servers don't follow tags. They follow a signed
[channel manifest](docs/channel-manifest.md) that lists, per Caddy minor
version, the digest to run. New images go to a `canary` channel first and
reach `stable` once tested there, then roll out to servers in stages. The
manifest also covers the official `caddy` image for installs that don't use
DNS-01.

The tags `:2.11.9` and `:2.11` point at the newest build of that version as
soon as it passed the pipeline tests, before it went through canary. Pin a
digest from the `stable` channel if you run the image yourself.

Each run of the release workflow checks Caddy's releases. A new patch in
the track is built and published by itself; a new minor (2.12 while the
track is 2.11.x) is only reported in `status.json`, because Dockmesh pins
the track and moving to it needs a Dockmesh release. Dependabot doesn't
propose Caddy minor updates for the same reason.

### Module updates

- **Direct modules** (the first `require` block of `build/go.mod`: Caddy,
  the DNS providers and what our own modules import) are updated by
  Dependabot in one pull request.
- **Indirect modules** are not updated on their own, because Caddy often
  doesn't compile with newer ones. Go uses the highest version that Caddy or
  a direct module requires, so a direct update can still raise one. A module
  raised for a vulnerability stays raised until Caddy catches up.
- **Vulnerabilities** are the exception. The daily run scans the published
  canary. When vulnerable code in it has a fixed release and no new Caddy or
  Go patch exists, the run fails and prints the command that raises the
  affected modules to the lowest version that fixes them all, for example:

  ```sh
  cd build
  go mod edit -require=golang.org/x/net@v0.64.0 && go mod tidy
  ```

  The update goes in as a pull request, and CI shows whether Caddy still
  builds and passes the pipeline tests with it. Dependabot security updates
  are a repository setting; once enabled, Dependabot opens pull requests for
  the vulnerabilities GitHub's advisory database lists.

Dependabot's patch and minor updates of the Go modules in `build/` merge by
themselves once every pipeline test passed on the PR's head commit
(`dependabot-merge.yml`), and the merge starts a canary build. Dependabot
proposes a release only after it is 3 (patch) or 7 (minor) days old;
security updates don't wait. Major updates, updates that add a module or
change the `go`, `toolchain` or `replace` lines, and updates of the
Dockerfile, the Actions and the test setup stay manual merges.

## Pipeline status

The release workflow publishes `status.json` next to the manifest after
every run that did something:

```sh
curl -fsSL https://github.com/Dockmesh/caddy/releases/download/channel/status.json
```

```json
{
  "schema_version": 1,
  "updated_at": "2026-12-20T04:44:10Z",
  "last_run": { "id": 50519063378, "url": "https://github.com/…/runs/50519063378",
                "trigger": "daily", "result": "success", "at": "2026-12-20T04:44:10Z" },
  "last_failure": null,
  "manifest": { "serial": 1797746650, "issued_at": "…", "expires_at": "2026-12-27T04:44:10Z" },
  "channels": { "dockmesh": { "2.11.x": { "canary": { "version": "2.11.9", "digest": "sha256:…" },
                                          "stable": null } } },
  "upstream": { "track": "2.11.x", "newest_patch": "2.11.9", "newest": "2.11.9",
                "new_minor": "", "checked_at": "…" }
}
```

| Field | Meaning |
|---|---|
| `last_run` | This run: `trigger` is `hourly`, `daily`, `push` or `dispatch:<action>`; `result` is `success` or `failure`. |
| `last_failure` | The newest failed run among the last 50 (this one included), or `null`. |
| `manifest` | Serial and expiry of the published manifest; `null` before the first one. |
| `channels` | Version and digest on `canary` and `stable` per image and track. |
| `upstream` | Newest Caddy patch in the track, newest Caddy release, and `new_minor` (`2.12`) when a release past the track exists, else `""`. |

The file is not signed and servers never read it. Monitoring should warn
when `manifest.expires_at` is less than 3 days away, when `last_run.result`
is `failure` or `last_failure` is recent, when `updated_at` is older than a
day (the scheduled runs stopped), and when `new_minor` is set.

GitHub disables scheduled workflows of a public repository after 60 days
without repository activity. The daily run calls the API that enables
`release.yml` again; whether that call also counts as activity is not
documented by GitHub, so an old `updated_at` is the signal to check the
workflow's state under Actions.

## Test channel

`release.yml` can run the whole pipeline from a branch other than `main`
with `channel=test`: images go to `ghcr.io/dockmesh/caddy-test`, the
manifest and status to the `channel-test` release. Its signatures carry the
branch's identity, which servers refuse, and the live channel only runs
from `main`. `caddy_version` builds an older patch to start from. The test
manifest only verifies for the branch that created it; a test from another
branch needs the `channel-test` release deleted first.

```sh
gh workflow run release.yml -R Dockmesh/caddy --ref <branch> -f channel=test -f action=build -f caddy_version=2.11.8
gh workflow run release.yml -R Dockmesh/caddy --ref <branch> -f channel=test -f action=daily
```

## Verifying an image

Images are signed keyless with Sigstore by the release workflow of this
repository. No long-lived signing key exists. Check the signature and the
exact signing identity:

```sh
cosign verify ghcr.io/dockmesh/caddy@sha256:<digest> \
  --certificate-identity https://github.com/Dockmesh/caddy/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The current digests are in the manifest:

```sh
curl -fsSLO https://github.com/Dockmesh/caddy/releases/download/channel/channel.json
curl -fsSLO https://github.com/Dockmesh/caddy/releases/download/channel/channel.json.sigstore.json
cosign verify-blob channel.json --bundle channel.json.sigstore.json \
  --certificate-identity https://github.com/Dockmesh/caddy/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

SBOM and provenance:

```sh
docker buildx imagetools inspect ghcr.io/dockmesh/caddy@sha256:<digest> --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/dockmesh/caddy@sha256:<digest> --format '{{ json .Provenance }}'
```

## Running the tests locally

```sh
docker buildx build --platform linux/amd64 --load -t dockmesh-caddy:dev .
test/run.sh --image dockmesh-caddy:dev
```

The tests need Docker with Compose and `openssl`. Everything runs on an
isolated network; nothing reaches a real CA or DNS provider.

## License

Apache-2.0, like Caddy and the DNS modules.
