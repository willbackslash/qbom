# GitHub Actions

The qbom repository is a reusable GitHub Action ([`action.yml`](../../action.yml)). It installs
qbom, scans a target, writes the CBOM and adds the readiness verdict to the job summary.

How the action installs qbom depends on how you reference it:

- **Pinned to a release tag** (`willbackslash/qbom@v0.1.0`), or with the `version` input set: it
  downloads the verified prebuilt binary, which takes a few seconds.
- **Pinned to a branch or commit**: it builds qbom from source with the runner's Rust toolchain
  (about a minute) and caches the result.

## Quick start

```yaml
- uses: actions/checkout@v4
- uses: willbackslash/qbom@v0.1.0
  with:
    target: .
    fail-on: vulnerable
```

For a complete workflow that scans both the repository and the built container image and uploads
the CBOMs as artifacts, copy
[`templates/ci/github-actions/qbom.yml`](../../templates/ci/github-actions/qbom.yml) to
`.github/workflows/qbom.yml`.

## Inputs

| Input | Default | Description |
|---|---|---|
| `target` | *(required)* | File, directory, tar archive or image archive to scan. |
| `output` | `cbom.cdx.json` | Where to write the CycloneDX CBOM. |
| `fail-on` | `""` | `vulnerable`, `weakened`, or empty for report-only. |
| `max-file-size` | `512` | Skip files larger than this many MiB. |
| `version` | *(the action's tag)* | qbom release to download, e.g. `v0.1.0`. |
| `args` | `""` | Extra arguments for `qbom scan`. |

## Outputs

| Output | Description |
|---|---|
| `cbom` | Path of the generated CBOM. |
| `readiness` | `PQC_READY`, `IN_TRANSITION`, `NOT_READY` or `NO_CRYPTO_FOUND`. |

Use the outputs in later steps:

```yaml
- uses: willbackslash/qbom@v0.1.0
  id: qbom
  with:
    target: image.tar
- if: steps.qbom.outputs.readiness == 'NOT_READY'
  run: echo "::warning::No post-quantum key exchange found in the image"
```

## Scanning images

```yaml
- run: docker build -t app:${{ github.sha }} .
- run: docker save app:${{ github.sha }} -o image.tar
- uses: willbackslash/qbom@v0.1.0
  with:
    target: image.tar
```

## Notes

- The action needs `jq`, and `curl` for downloads. Both ship on GitHub-hosted runners. On Windows runners it always builds from source.
- `fail-on` makes the step exit with code `2`. To report without blocking, add
  `continue-on-error: true` to the step.
