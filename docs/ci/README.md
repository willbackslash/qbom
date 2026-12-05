# Running qbom in CI/CD

`qbom` is a single static binary with no runtime dependencies, so it fits into any CI system.
This folder has one guide per provider. Each guide comes with a ready-to-use template in
[`templates/ci/`](../../templates/ci).

| Provider | Guide | Template |
|---|---|---|
| GitHub Actions | [github-actions.md](github-actions.md) | [`action.yml`](../../action.yml) (reusable action), [`templates/ci/github-actions/qbom.yml`](../../templates/ci/github-actions/qbom.yml) |
| GitLab CI/CD | [gitlab.md](gitlab.md) | [`templates/ci/gitlab/qbom.gitlab-ci.yml`](../../templates/ci/gitlab/qbom.gitlab-ci.yml) |
| Jenkins | [jenkins.md](jenkins.md) | [`templates/ci/jenkins/Jenkinsfile`](../../templates/ci/jenkins/Jenkinsfile) |
| Azure Pipelines | [azure-pipelines.md](azure-pipelines.md) | [`templates/ci/azure-pipelines/`](../../templates/ci/azure-pipelines) |
| CircleCI | [circleci.md](circleci.md) | [`templates/ci/circleci/config.yml`](../../templates/ci/circleci/config.yml) |
| Bitbucket Pipelines | [bitbucket.md](bitbucket.md) | [`templates/ci/bitbucket/bitbucket-pipelines.yml`](../../templates/ci/bitbucket/bitbucket-pipelines.yml) |

Each template follows the same four steps:

1. Install `qbom` (a prebuilt static binary, a few seconds).
2. Scan a path or a container image archive.
3. Store the CBOM as a build artifact.
4. Optionally fail the build based on quantum risk.

## Installing qbom

Each [GitHub Release](https://github.com/willbackslash/qbom/releases) publishes prebuilt
binaries:

| Platform | Asset |
|---|---|
| Linux x86_64 / arm64 (static, works on any distro including Alpine) | `qbom-x86_64-unknown-linux-musl.tar.gz`, `qbom-aarch64-unknown-linux-musl.tar.gz` |
| macOS Intel / Apple Silicon | `qbom-x86_64-apple-darwin.tar.gz`, `qbom-aarch64-apple-darwin.tar.gz` |
| Windows x86_64 | `qbom-x86_64-pc-windows-msvc.zip` |

Each asset has a `.sha256` file, and every release has a combined `SHA256SUMS`. The templates
use the install script, which detects the platform, downloads the matching asset and verifies its
checksum before installing:

```bash
curl -sSfL https://raw.githubusercontent.com/willbackslash/qbom/main/install.sh | sh -s -- -v v0.1.0 -b /usr/local/bin
```

- `-v` selects the release (default `latest`), and `-b` the install directory (default
  `~/.local/bin`). The environment variables `QBOM_VERSION` and `QBOM_BINDIR` do the same.
- The script needs `curl` or `wget`, plus `tar` and `sha256sum` or `shasum`. It runs under any
  POSIX `sh`.
- **Pin a version** (`-v v0.1.0`) for reproducible pipelines. Each template exposes it as a
  `QBOM_VERSION`-style variable that defaults to `latest`.
- On Windows, or to build from source, use Cargo instead (about a minute):

  ```bash
  cargo install --locked --git https://github.com/willbackslash/qbom --tag v0.1.0 qbom
  ```

## Exit codes and gating

| Exit code | Meaning |
|---|---|
| `0` | Scan completed. With `--fail-on`, nothing at or above the threshold was found. |
| `1` | Error: unreadable target, invalid archive, I/O failure. |
| `2` | Policy violation: `--fail-on` found algorithms at or above the threshold. |

`--fail-on` takes one of two values:

- `vulnerable`: fail on anything broken by Shor's algorithm (RSA, ECDSA, ECDH, Ed25519, DH, …).
- `weakened`: also fail on Grover-weakened or classically broken primitives (SHA-1, MD5,
  AES-128, 3DES, …).

Because exit code `2` is distinct from errors, you can treat a policy violation as a warning
(an "unstable" or "allowed to fail" build) and still fail hard on real errors. The Jenkins and
GitLab guides show how.

Recommended rollout:

1. **Report only:** run without `--fail-on` and keep the CBOM as an artifact. Use it to build
   your inventory.
2. **Gate new legacy crypto:** use `--fail-on weakened` on services that should already be clean.
3. **Gate on quantum vulnerability:** use `--fail-on vulnerable` once hybrid or PQC key exchange
   (for example `X25519MLKEM768`) and PQC signatures are available in your stack.

## What to scan

- **Source tree / build output:** `qbom scan .` or `qbom scan ./dist`. This covers compiled
  binaries, vendored certificates and keys, and `sshd_config`, `nginx.conf`, `openssl.cnf` and
  Envoy configs.
- **Container images:** qbom reads image archives directly. It walks the layers and ignores files
  deleted in later layers. Choose an export method:

  ```bash
  # With a Docker daemon
  docker save my-app:latest -o image.tar

  # Without a daemon (works in unprivileged CI containers)
  skopeo copy docker://registry.example.com/my-app:latest oci-archive:image.tar
  crane pull registry.example.com/my-app:latest image.tar

  qbom scan image.tar --output cbom-image.cdx.json
  ```

  Scan the image you actually ship. It contains the system crypto libraries (OpenSSL, libssl,
  …) and certificates that never appear in your source tree.

## Output in CI

- `--output <file>` writes the CycloneDX 1.6 JSON CBOM. The terminal summary still goes to the
  log.
- `--format json` prints the CBOM to stdout instead of the summary.
- ANSI colors are disabled automatically when stdout is not a terminal. `--no-color` forces them
  off; `CLICOLOR_FORCE=1` forces them on.
- The verdict is stored in the CBOM as the `qbom:pqc-readiness` metadata property
  (`PQC_READY`, `IN_TRANSITION`, `NOT_READY`, `NO_CRYPTO_FOUND`):

  ```bash
  jq -r '.metadata.properties[] | select(.name=="qbom:pqc-readiness") | .value' cbom.cdx.json
  ```

## Publishing CBOMs to Dependency-Track

[OWASP Dependency-Track](https://dependencytrack.org/) ingests CycloneDX documents. Add this step
after the scan in any provider:

```bash
curl -fsS -X POST "$DT_URL/api/v1/bom" \
  -H "X-Api-Key: $DT_API_KEY" \
  -F "autoCreate=true" \
  -F "projectName=my-app" \
  -F "projectVersion=$GIT_COMMIT" \
  -F "bom=@cbom.cdx.json"
```

Store `DT_API_KEY` in your CI provider's secret store, never in the pipeline file.
