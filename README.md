# Dockmesh Caddy

The Caddy image Dockmesh runs as its reverse proxy when DNS-01 is used:
upstream Caddy plus the DNS provider modules for

- Cloudflare (`dns cloudflare`)
- Google Cloud DNS (`dns googleclouddns`)
- Amazon Route53 (`dns route53`)
- Hetzner (`dns hetzner`)
- OVH (`dns ovh`)
- DuckDNS (`dns duckdns`)

Image: `ghcr.io/dockmesh/caddy`, for `linux/amd64` and `linux/arm64`. The
file layout, environment and entrypoint are those of the official `caddy`
Alpine image, so it is a drop-in replacement.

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
  signed and published automatically. A known vulnerability without such a
  patch release fails the daily run until the modules are updated.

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
