# Jenkins

[`templates/ci/jenkins/Jenkinsfile`](../../templates/ci/jenkins/Jenkinsfile) is a declarative
pipeline that runs inside the `rust:1` container. It requires the
[Docker Pipeline](https://plugins.jenkins.io/docker-workflow/) plugin.

## Quick start

Copy the `Install qbom` and `CBOM scan` stages and the `post` block into your `Jenkinsfile`, or
use the whole file as a separate job.

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `QBOM_REF` | `main` | qbom branch or tag to install. |
| `QBOM_TARGET` | `.` | Path to scan. |
| `QBOM_FAIL_ON` | *(empty)* | `vulnerable` or `weakened` marks the build **UNSTABLE** when matched. |

## Behavior

- The qbom build is kept in the workspace (`.qbom/`, with `CARGO_HOME` in `.cargo/`) and reused
  by later builds on the same agent. It is rebuilt if the workspace is wiped.
- Exit code `2` (policy violation) calls `unstable(...)`. Any other non-zero code fails the
  build.
- `cbom.cdx.json` is archived with `archiveArtifacts`, even when the build fails.

## Scanning images

On agents with Docker:

```groovy
stage('Image CBOM') {
    steps {
        sh 'docker save my-app:${GIT_COMMIT} -o image.tar'
        sh '"$CARGO_INSTALL_ROOT/bin/qbom" scan image.tar --output cbom-image.cdx.json --no-color'
    }
}
```

`docker save` needs a Docker daemon. If the scan stage runs inside the `rust:1` container, export
the image in an earlier stage that runs on the host agent, or use `skopeo`/`crane` (see the
[overview](README.md#what-to-scan)).
