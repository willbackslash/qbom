# Azure Pipelines

[`templates/ci/azure-pipelines/qbom-steps.yml`](../../templates/ci/azure-pipelines/qbom-steps.yml)
is a reusable **steps template**. It does four things:

1. Caches the qbom build with `Cache@2`.
2. Installs qbom.
3. Runs the scan.
4. Publishes the CBOM as a pipeline artifact.

## Quick start

Reference the qbom repository as a resource and include the template, as in
[`templates/ci/azure-pipelines/azure-pipelines.yml`](../../templates/ci/azure-pipelines/azure-pipelines.yml):

```yaml
resources:
  repositories:
    - repository: qbom
      type: github
      name: willbackslash/qbom
      ref: refs/heads/main      # pin a tag, e.g. refs/tags/v0.1.0
      endpoint: github          # your GitHub service connection

steps:
  - checkout: self
  - template: templates/ci/azure-pipelines/qbom-steps.yml@qbom
    parameters:
      target: $(Build.SourcesDirectory)
      failOn: vulnerable
```

Alternatively, copy `qbom-steps.yml` into your repository and reference it by local path.

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `target` | `$(Build.SourcesDirectory)` | Path to scan. |
| `output` | `$(Build.ArtifactStagingDirectory)/cbom.cdx.json` | CBOM path. |
| `failOn` | `''` | `vulnerable`, `weakened`, or empty. |
| `qbomRef` | `main` | qbom branch to install. |
| `artifactName` | `cbom` | Name of the published pipeline artifact. |

To scan more than one target (for example the source tree and an image), include the template
once per target. Give each include a different `artifactName` and `output`.

## Notes

- Microsoft-hosted `ubuntu-latest` agents include the Rust toolchain. On self-hosted agents,
  install Rust first (for example with `rustup`).
- To report without blocking, set `continueOnError: true` on the template's scan step: copy the
  template locally and edit it.
