# Releasing qbom

Releases are built and published by [`.github/workflows/release.yml`](.github/workflows/release.yml)
when a `v*` tag is pushed.

1. Update `version` in `Cargo.toml` (for example to `0.2.0`), then run `cargo build` to refresh
   `Cargo.lock`. Merge that change to `main`.
2. Tag the merge commit and push the tag:

   ```bash
   git checkout main && git pull
   git tag -a v0.2.0 -m "qbom v0.2.0"
   git push origin v0.2.0
   ```

3. The workflow then:
   - checks that the tag matches the `Cargo.toml` version;
   - builds static binaries for Linux x86_64/arm64 (musl), macOS Intel/Apple Silicon and Windows
     x86_64, and smoke-tests each one natively;
   - tests `install.sh` against the built artifacts on Linux x86_64, Linux arm64 and macOS;
   - publishes a GitHub Release with the archives, a `.sha256` file per archive, a combined
     `SHA256SUMS`, and auto-generated release notes.

After a release:

- `install.sh` with no `-v` (`latest`) picks up the new version automatically.
- The GitHub Action downloads the prebuilt binary for anyone who pins `willbackslash/qbom@v0.2.0`.
- Templates and docs that pin a version (`v0.1.0` in examples) can be bumped in a follow-up PR.
