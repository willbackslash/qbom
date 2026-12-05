# Jenkins

[`templates/ci/jenkins/Jenkinsfile`](../../templates/ci/jenkins/Jenkinsfile) is a declarative
pipeline. It runs on any Linux or macOS agent that has `curl` (or `wget`) and `tar`. No plugins or
containers are required.

## Quick start

Copy the `Install qbom` and `CBOM scan` stages and the `post` block into your `Jenkinsfile`, or
use the whole file as a separate job.

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `QBOM_VERSION` | `latest` | qbom release tag to install. Pin one, e.g. `v0.1.0`. |
| `QBOM_TARGET` | `.` | Path to scan. |
| `QBOM_FAIL_ON` | *(empty)* | `vulnerable` or `weakened` marks the build **UNSTABLE** when matched. |

## Behavior

- qbom is installed into the workspace (`.qbom/bin`), so it needs no root access.
- Exit code `2` (policy violation) calls `unstable(...)`. Any other non-zero code fails the
  build.
- `cbom.cdx.json` is archived with `archiveArtifacts`, even when the build fails.

## Scanning images

On agents with Docker:

```groovy
stage('Image CBOM') {
    steps {
        sh 'docker save my-app:${GIT_COMMIT} -o image.tar'
        sh '"$QBOM_BIN/qbom" scan image.tar --output cbom-image.cdx.json'
    }
}
```

`docker save` needs a Docker daemon on the agent. Without one, export the image with
`skopeo` or `crane` (see the [overview](README.md#what-to-scan)).
