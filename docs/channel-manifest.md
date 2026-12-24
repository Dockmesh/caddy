# Channel manifest

Dockmesh servers never follow registry tags. They follow a small JSON file,
the channel manifest, that names the image digest each track should run.
The manifest is signed by the release workflow of this repository and only
trusted after that signature is checked.

- Manifest: `https://github.com/Dockmesh/caddy/releases/download/channel/channel.json`
- Signature bundle: `https://github.com/Dockmesh/caddy/releases/download/channel/channel.json.sigstore.json`

## Example

```json
{
  "schema_version": 1,
  "serial": 1797649200,
  "issued_at": "2026-12-19T03:00:00Z",
  "expires_at": "2026-12-26T03:00:00Z",
  "images": {
    "dockmesh": {
      "repository": "ghcr.io/dockmesh/caddy",
      "tracks": {
        "2.11.x": {
          "canary": {
            "version": "2.11.9",
            "digest": "sha256:39f5…",
            "previous": { "version": "2.11.8", "digest": "sha256:a1b2…" },
            "security": false,
            "since": "2026-12-19T03:00:00Z",
            "rollout": { "percent": 100, "started": "2026-12-19T03:00:00Z" },
            "checks": { "lab": "pass" },
            "inputs": { "caddy": "2.11.9", "go": "go1.27.5", "commit": "f04a2be…" }
          },
          "stable": {
            "version": "2.11.8",
            "digest": "sha256:a1b2…",
            "security": false,
            "since": "2026-12-12T09:00:00Z",
            "rollout": { "percent": 100, "started": "2026-12-12T09:00:00Z" },
            "inputs": { "caddy": "2.11.8", "go": "go1.27.4", "commit": "9c8d…" }
          }
        }
      }
    },
    "official": {
      "repository": "docker.io/library/caddy",
      "tracks": { "2.11.x": { "stable": { "…": "…" } } }
    }
  }
}
```

## Fields

| Field | Meaning |
|---|---|
| `schema_version` | `1`. A server refuses any other value. |
| `serial` | Rises with every published manifest (the UNIX time of issue, never lower than the previous serial + 1). A server never accepts a serial below the highest it has seen. |
| `issued_at`, `expires_at` | The manifest is valid for 7 days and signed again at least once a day. A server does not act on an expired manifest. |
| `images` | `dockmesh` is this repository's image (Caddy with DNS modules); `official` is the upstream `caddy` image. `repository` is where the digests are pulled from. |
| `tracks` | One entry per Caddy minor version (`2.11.x`). A Dockmesh release pins a track; patch releases in the track arrive through the manifest. |
| `canary`, `stable` | The two channels. New images enter `canary`; they move to `stable` once every canary check passed. |
| `version`, `digest` | Caddy version and the image index digest (multi-arch). Servers pull by digest. |
| `previous` | The digest this one replaced; the target of a rollback. |
| `security` | The image fixes a known vulnerability; its rollout is faster. |
| `since` | When this digest entered the channel. |
| `rollout.percent` | Share of servers that should run this digest now. Each server derives a fixed number 0–99 from its install ID and the digest and updates once the number is below `percent`. |
| `rollout.started`, `rollout.halted` | When the rollout began; `halted` is set by the kill switch and stops the percentage from rising. |
| `checks` | Canary results by check name (`pass`). |
| `inputs` | What the image was built from: Caddy version, Go toolchain, source commit. Not present for the official image except `caddy`. |
| `withdrawn` | Digests that must not run, with time and reason (the last 100 per track). A server on a withdrawn digest moves to the `stable` digest at once, whatever its rollout number. |

## Rollout

On promotion, `stable` starts at 10 % and rises linearly to 100 % over 24
hours; a security fix starts at 25 % and reaches 100 % after 2 hours. The
first image of a track starts at 100 %, since no server runs an older one.
The percentage is raised every hour by the release workflow; it never goes
down except through the kill switch.

## Kill switch and failed canaries

- Kill switch: `stable` goes back to its `previous` digest, the bad digest
  is listed under `withdrawn`, and the rollout is halted at 0 %.
- A canary check that fails withdraws the canary digest. Once that digest is
  stable, a failed check changes nothing and the report run ends red: only
  the kill switch withdraws a stable image.
- A withdrawn digest never enters a channel again, and the daily build
  doesn't rebuild the same Caddy and Go versions.
- An image older than the current canary or stable of its track (lower
  Caddy patch, or the same patch built with an older Go) is refused, so a
  repeated old release run can't roll servers back.

## Canary checks

Every canary needs a `pass` from the checks `lab` and `gate` before it is
promoted. Checks report by starting the release workflow:

```sh
gh workflow run release.yml -R Dockmesh/caddy \
  -f action=report -f image=dockmesh -f track=2.11.x \
  -f digest=sha256:… -f check=gate -f result=pass
```

A report for a digest that is no longer the canary changes nothing. The
reporter reads the manifest afterwards to confirm its result was recorded,
and reports again if its run ended cancelled or failed (another run may
have changed the manifest at the same time). A `fail` for the stable digest
is always refused, so it isn't repeated.

Other actions of the same workflow: `promote` (move the canary to stable
without waiting for the checks; `digest` must be the canary), `kill` (the
kill switch; `digest` must be the stable one, plus a `reason`), `build`,
`daily` (what the daily schedule runs: build only when a newer Caddy or Go
patch exists) and `tick`. Naming the digest makes a repeated request
harmless once the channel has moved on.

## Verifying

The signature is a Sigstore bundle (certificate and transparency log proof)
made with the GitHub OIDC identity of `release.yml` on `main`. Accept
nothing signed by another workflow, ref or repository:

```sh
cosign verify-blob channel.json \
  --bundle channel.json.sigstore.json \
  --certificate-identity https://github.com/Dockmesh/caddy/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Then check `schema_version`, that `expires_at` is in the future and that
`serial` is not lower than the last one you accepted.

The manifest and its bundle are replaced one after the other, so a fetch
in that moment can get a 404 or a pair that doesn't verify. Treat both as
"try again later", keep the last verified manifest and never act on an
unverified one.
