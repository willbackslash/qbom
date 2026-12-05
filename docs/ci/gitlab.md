# GitLab CI/CD

[`templates/ci/gitlab/qbom.gitlab-ci.yml`](../../templates/ci/gitlab/qbom.gitlab-ci.yml) defines, on the `alpine:3` image:

- a hidden `.qbom` job that you can extend;
- a ready-to-run `qbom` job in the `test` stage.

## Quick start

Add this to your `.gitlab-ci.yml`:

```yaml
include:
  - remote: https://raw.githubusercontent.com/willbackslash/qbom/main/templates/ci/gitlab/qbom.gitlab-ci.yml

qbom:
  variables:
    QBOM_TARGET: dist/
    QBOM_FAIL_ON: vulnerable
```

For pipelines that must not depend on an external URL, copy the file into your repository and
use `include: local`.

## Variables

| Variable | Default | Description |
|---|---|---|
| `QBOM_VERSION` | `latest` | qbom release tag to install. Pin one, e.g. `v0.1.0`. |
| `QBOM_TARGET` | `.` | Path to scan. |
| `QBOM_OUTPUT` | `cbom.cdx.json` | CBOM file name. |
| `QBOM_FAIL_ON` | `""` | `vulnerable`, `weakened`, or empty. |
| `QBOM_ARGS` | `""` | Extra `qbom scan` arguments. |

The CBOM is kept as a job artifact and is also declared as an
[`artifacts:reports:cyclonedx`](https://docs.gitlab.com/ee/ci/yaml/artifacts_reports.html#artifactsreportscyclonedx)
report.

## Warn instead of fail

To make a policy violation (exit code `2`) show as a warning while still failing on errors:

```yaml
qbom:
  variables:
    QBOM_FAIL_ON: weakened
  allow_failure:
    exit_codes: [2]
```

## Scanning registry images without Docker

The template includes a commented `qbom-image` job. It uses `skopeo` to export
`$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA` to an OCI archive, without Docker-in-Docker, and then scans it:

```yaml
qbom-image:
  extends: .qbom
  variables:
    QBOM_TARGET: image.tar
    QBOM_OUTPUT: cbom-image.cdx.json
  script:
    - apk add --no-cache skopeo
    - skopeo copy --src-creds "$CI_REGISTRY_USER:$CI_REGISTRY_PASSWORD"
        "docker://$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA" "oci-archive:image.tar"
    - !reference [.qbom, script]
```
