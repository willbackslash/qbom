# GitHub Actions

The qbom repository is a reusable GitHub Action ([`action.yml`](../../action.yml)). It builds
qbom on the runner (cached between runs), scans a target, writes the CBOM and adds the readiness
verdict to the job summary.

## Quick start

```yaml
- uses: actions/checkout@v4
- uses: willbackslash/qbom@main   # pin a tag or commit SHA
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
| `args` | `""` | Extra arguments for `qbom scan`. |

## Outputs

| Output | Description |
|---|---|
| `cbom` | Path of the generated CBOM. |
| `readiness` | `PQC_READY`, `IN_TRANSITION`, `NOT_READY` or `NO_CRYPTO_FOUND`. |

Use the outputs in later steps:

```yaml
- uses: willbackslash/qbom@main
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
- uses: willbackslash/qbom@main
  with:
    target: image.tar
```

## Notes

- The action uses the runner's preinstalled Rust toolchain and needs `jq`. Both ship on
  GitHub-hosted Ubuntu and macOS runners.
- `fail-on` makes the step exit with code `2`. To report without blocking, add
  `continue-on-error: true` to the step.
