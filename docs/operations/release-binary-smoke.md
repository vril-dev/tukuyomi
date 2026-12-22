# tukuyomi Release-Binary Smoke

This document defines the top-level smoke for public release tarballs.

## Command

```bash
make release-binary-smoke
```

Optional variables:

- `VERSION=vX.Y.Z` to override the Git-derived release version
- `RELEASE_BINARY_SMOKE_ARCH=amd64|arm64`
- `RELEASE_BINARY_SMOKE_SKIP_BUILD=1`
- `RELEASE_BINARY_SMOKE_KEEP_EXTRACTED=1`
- `RELEASE_BINARY_SMOKE_ALLOW_CROSS_ARCH=1`

## What it does

`make release-binary-smoke` is distinct from `make deployment-smoke`.

- `deployment-smoke`
  - validates the operator guides under `docs/build/`
  - uses repo-local staged runtime and sample container paths
- `release-binary-smoke`
  - builds the public tarball
  - extracts that tarball
  - runs the bundle's own `testenv/release-binary/setup.sh`
  - starts the bundle-local Docker smoke environment
  - runs the bundle-local `./smoke.sh`

That makes it the correct top-level command for "would the public release artifact itself work if someone downloaded it?"

## What it validates

The extracted public bundle proves:

- the release tarball contains the expected runtime files
- the bundle-local setup script can stage writable runtime directories
- the bundle-local Docker smoke environment builds and boots
- admin login, session status, and logout invalidation work from the extracted artifact
- routed protected-host traffic works
- client-facing gzip works from the public artifact once response compression is turned on
- the deterministic WAF block still triggers from the public artifact

## Recommended use

For release readiness, run:

```bash
make ci-local-extended
make gotestwaf
make release-binary-smoke
```

To prepare the files commonly attached to a GitHub Release tag, run:

```bash
make release-assets
```

This builds the Linux release tarballs and the English and Japanese operator
guide PDFs and EPUBs under `docs/dist/`. The release directory contains
versioned tarballs for traceability and stable per-tag aliases such as
`tukuyomi-linux-amd64.tar.gz`.

To check those files before you attach them, run:

```bash
make release-assets-check
```

It fails when one of the 7 assets is missing or empty, when a checksum does
not match, when a tarball has entries outside its bundle directory or packs a
secret-looking file such as `.env` or `*.key`, when a binary is not built with
the Go version of `server/go.mod` and `CGO_ENABLED=0` for its architecture,
when the binary of the host architecture does not report `VERSION` in
`release-metadata`, when a guide PDF has fewer than 100 pages or lacks the
embedded Noto Sans CJK JP and IPAexGothic fonts, or when an EPUB is not a valid
EPUB container. Set `RELEASE_ASSETS_PREVIOUS_TAG=vX.Y.Z` to also print the
packed files and Go module dependencies that changed since that release; the
differences are for the release notes and never fail the check.

## Release workflow

`.github/workflows/release.yml` runs the same steps on GitHub Actions.

- Pushing an annotated `vX.Y.Z` tag starts it. The tagged commit must be on
  `main`, and main CI must have passed for it.
- It builds the assets with `make release-assets`, checks them with
  `make release-assets-check` and EPUBCheck, runs `release-binary-smoke` on
  the amd64 tarball and, on an arm64 runner, on the arm64 tarball, and runs
  `http3-public-entry-smoke` and `deployment-smoke`.
- When every step passes, it creates a draft GitHub Release with the 7 assets.
  It never publishes the release, never marks it as latest, and does not write
  the release notes; review the draft, write the notes, and publish it
  yourself.
- Pull requests that change the workflow or `scripts/check_release_assets.sh`,
  and manual runs from the Actions page, run the same steps but do not create
  a draft.
- If a release or draft for the tag already exists, the workflow stops. Delete
  a leftover draft before you re-run it.

## Multi-arch policy

Local release-binary smoke targets the `amd64` artifact by default. It does not
choose by the host CPU, and stops before it starts when the artifact does not
match the host.

- on `amd64` hosts, run it as it is
- on `arm64` hosts, set `RELEASE_BINARY_SMOKE_ARCH=arm64`
- non-native artifact validation should happen on matching hardware, a release host, or dedicated CI that is explicitly responsible for that architecture; the release workflow runs the arm64 smoke on an arm64 runner

If you intentionally want to try a cross-arch local run, set:

```bash
RELEASE_BINARY_SMOKE_ALLOW_CROSS_ARCH=1
```

That override is best-effort only. It does not promise that Docker, the extracted binary, or the local host will support the non-native artifact without additional emulation setup.

## Related docs

- regression matrix: [regression-matrix.md](regression-matrix.md)
- binary/systemd deployment: [binary-deployment.md](../build/binary-deployment.md)
