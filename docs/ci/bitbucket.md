# Bitbucket Pipelines

[`templates/ci/bitbucket/bitbucket-pipelines.yml`](../../templates/ci/bitbucket/bitbucket-pipelines.yml)
defines a reusable step anchor, `&qbom`, on the `alpine:3` image. It runs on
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
| `QBOM_VERSION` | `latest` | qbom release tag to install. Pin one, e.g. `v0.1.0`. |
| `QBOM_TARGET` | `.` | Path to scan. |
| `QBOM_FAIL_ON` | *(unset)* | `vulnerable`, `weakened`, or unset for report-only. |

`cbom.cdx.json` is kept as a step artifact, so later steps (for example an upload to
Dependency-Track) can read it.

## Notes

- Installing the prebuilt binary takes a few seconds, so no cache is needed.
- To scan images, add `services: [docker]` to the step and run `docker save` before the scan.
