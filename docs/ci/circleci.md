# CircleCI

[`templates/ci/circleci/config.yml`](../../templates/ci/circleci/config.yml) defines a
parameterized `qbom` job on the `cimg/rust` image. It caches the qbom build and stores the CBOM
as a build artifact.

## Quick start

Merge the `parameters`, `jobs.qbom` and `workflows` sections into `.circleci/config.yml`. Then
add the job to any workflow:

```yaml
workflows:
  build:
    jobs:
      - build
      - qbom:
          requires: [build]
          target: "."
          fail-on: vulnerable
```

## Parameters

| Parameter | Level | Default | Description |
|---|---|---|---|
| `qbom-ref` | pipeline | `main` | qbom branch to install. It is also the cache key. |
| `target` | job | `.` | Path to scan. |
| `fail-on` | job | `""` | `vulnerable`, `weakened`, or empty. |

## Notes

- The cache is keyed on `qbom-ref`. Bump or pin it to pick up new qbom versions.
- To pass build output from an earlier job, use `persist_to_workspace` in that job and
  `attach_workspace` before the scan step.
- For images, use a `machine` executor or `setup_remote_docker`, run `docker save` to create
  `image.tar`, and set `target: image.tar`.
