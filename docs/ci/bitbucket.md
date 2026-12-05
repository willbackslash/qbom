# Bitbucket Pipelines

[`templates/ci/bitbucket/bitbucket-pipelines.yml`](../../templates/ci/bitbucket/bitbucket-pipelines.yml)
defines a reusable step anchor, `&qbom`, with a custom cache for the qbom build. It runs on
default-branch pushes and on pull requests.

## Quick start

Merge the `definitions` block into your `bitbucket-pipelines.yml`, then reference the step
wherever you need it:

```yaml
pipelines:
  default:
    - step: *build
    - step: *qbom
```

## Variables

Set these as repository or deployment variables, or inline with `export` in a custom step:

| Variable | Default | Description |
|---|---|---|
| `QBOM_REF` | `main` | qbom branch to install. |
| `QBOM_TARGET` | `.` | Path to scan. |
| `QBOM_FAIL_ON` | *(unset)* | `vulnerable`, `weakened`, or unset for report-only. |

`cbom.cdx.json` is kept as a step artifact, so later steps (for example an upload to
Dependency-Track) can read it.

## Notes

- The `qbom` custom cache keeps the build in `.qbom/`. Bitbucket expires caches weekly, so the
  first run after expiry rebuilds qbom.
- To scan images, add `services: [docker]` to the step and run `docker save` before the scan.
