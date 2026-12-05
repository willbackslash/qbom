# qbom: Quantum Bill of Materials scanner

`qbom` is a Rust CLI that statically analyzes compiled binaries, container images and
filesystems. It produces a **Cryptography Bill of Materials (CBOM)** in
**CycloneDX 1.6** format and rates how ready the target is for post-quantum cryptography (PQC).

It never executes the target. Every check reads static bytes only.

## Install

Prebuilt static binaries for Linux (x86_64, arm64), macOS (Intel, Apple Silicon) and Windows are
published on [GitHub Releases](https://github.com/willbackslash/qbom/releases). On Linux and
macOS, the install script downloads the right binary and verifies its checksum:

```bash
curl -sSfL https://raw.githubusercontent.com/willbackslash/qbom/main/install.sh | sh
```

To pin a version, use `sh -s -- -v v0.1.0`; to choose the install directory, add `-b /usr/local/bin`.
To build from source instead, with Rust 1.89 or later:

```bash
cargo install --locked --git https://github.com/willbackslash/qbom qbom
```

## Usage

```bash
qbom scan /usr/bin/myservice
qbom scan image.tar -o cbom.json          # docker save / OCI layout
qbom scan ./rootfs --format json > cbom.json
qbom scan image.tar --fail-on vulnerable  # CI gate, exits 2
qbom algorithms                           # classification table
```

## CI/CD integration

There are guides and copy-paste templates for GitHub Actions (a reusable action), GitLab, Jenkins,
Azure Pipelines, CircleCI and Bitbucket. See [docs/ci](docs/ci/README.md).

```yaml
- uses: willbackslash/qbom@v0.1.0
  with:
    target: image.tar      # or a directory / binary
    fail-on: vulnerable    # exit code 2 on quantum-vulnerable crypto
```

## What it detects

| Input | Technique |
|---|---|
| ELF / Mach-O / PE | Linked crypto libraries (`DT_NEEDED`, dylibs, DLL imports); crypto API symbols (OpenSSL, BoringSSL/AWS-LC, libsodium, liboqs, Mbed TLS, wolfSSL, Nettle) |
| | Aho-Corasick scan of non-executable sections: DER-encoded OIDs, AES S-boxes, SHA/MD5 constants, NIST and secp256k1 curve constants, Kyber/Dilithium NTT tables, PQC/hybrid names (`X25519MLKEM768`, `ML-DSA-65`, …) |
| Go binaries | `.go.buildinfo` modules (`golang.org/x/crypto`, CIRCL, …) and crypto package names in `pclntab` (`crypto/rsa`, `crypto/mlkem`, …) |
| Rust binaries | Crate names and versions from embedded cargo registry paths (`rsa`, `p256`, `ml-kem`, `rustls`, `aws-lc-rs`, …) |
| X.509 (PEM/DER) | Subject, issuer, validity, public-key algorithm and size, named curve, signature algorithm |
| Keys | PKCS#1, PKCS#8, SEC1, SPKI, encrypted PKCS#8, OpenSSH private keys, OpenSSH public keys / `authorized_keys` |
| Config | `sshd_config` / `ssh_config`, `nginx.conf`, `openssl.cnf`, Envoy YAML/JSON (cipher suites, groups/KEX, TLS versions) |

Files are classified by **magic bytes**, not by extension. The only exception is the
config files above, which are matched by name.

### Container images

Supported formats:

- `docker save` archives, using `manifest.json` (both the legacy and the OCI-blob layer paths)
- OCI image-layout archives, using `index.json`, then the image manifest, then the layers

Layers may be uncompressed, gzip or zstd. The whole archive may also be gzip/zstd
compressed (`docker save | gzip`).

Layers are streamed twice:

1. The first pass builds the merged filesystem view and applies OCI whiteouts
   (`.wh.<name>` and opaque `.wh..wh..opq`).
2. The second pass inspects only the files that survive in the final image.

Deleted files are never reported, and nothing is extracted to disk.

## PQC classification

| Class | Meaning | Examples |
|---|---|---|
| `QUANTUM_VULNERABLE` | Broken by Shor's algorithm | RSA, DSA, DH, ECDSA, ECDH, Ed25519, X25519 |
| `QUANTUM_WEAKENED` | Weakened by Grover, or already broken classically | SHA-1, MD5, AES-128, 3DES, DES, RC4, SHA-224 |
| `QUANTUM_SAFE` | NIST PQC or symmetric with enough margin | ML-KEM, ML-DSA, SLH-DSA, AES-256, SHA-256/384/512, ChaCha20-Poly1305, hybrids (`X25519MLKEM768`, `sntrup761x25519`) |

Run `qbom algorithms` to print the full table. It includes the NIST quantum security categories.

The overall verdict is one of:

- `PQC_READY`: no vulnerable algorithms
- `IN_TRANSITION`: vulnerable algorithms, but PQC or hybrid algorithms are also present
- `NOT_READY`: vulnerable algorithms and no PQC or hybrid algorithms
- `NO_CRYPTO_FOUND`

## CBOM output

The output is CycloneDX 1.6 JSON and validates against the official schema. It contains:

- `cryptographic-asset` components:
  - `algorithm`: primitive, parameter set, curve, mode, classical and NIST quantum security levels, OID
  - `certificate`: subject/issuer, validity, `signatureAlgorithmRef`, `subjectPublicKeyRef`
  - `related-crypto-material`: public and private keys
  - `protocol`: TLS/SSH versions, cipher suites with algorithm refs, groups
- `library` components for crypto libraries, Go modules (`pkg:golang`) and Rust crates (`pkg:cargo`)
- `file` components for each artifact that has findings. `dependencies` entries link each file to
  the libraries it uses (`dependsOn`) and the crypto assets it contains (`provides`).
- `evidence.occurrences` on every asset: location, line/offset, OCI layer and detection method.
- `qbom:*` properties: `quantum-risk`, `detection-methods`, `confidence`, `pqc-readiness`, and others.

## Architecture

```
src/
  main.rs         CLI (clap)
  scanner.rs      pipeline: producer thread → bounded channel → rayon par_bridge
  ingest.rs       Stage 1: dirs, files, tar, docker/OCI images, whiteouts, streaming decompression
  classify.rs     Stage 2: magic-byte routing
  detect/
    binary.rs     Stage 3: goblin + aho-corasick, Go buildinfo, Rust crates
    cert.rs       Stage 3: x509-parser + minimal DER/OpenSSH readers
    config.rs     Stage 3: sshd / nginx / openssl / envoy
  algorithms.rs   Stage 4: algorithm registry, OIDs and PQC classification
  inventory.rs    deduplication / aggregation
  cyclonedx.rs    CycloneDX 1.6 writer
  report.rs       terminal tables (comfy-table + colored)
```

The ingestion thread reads files one after another. Inspection runs in parallel on all
cores. Memory stays bounded by `threads × 4` in-flight files. Files larger than
`--max-file-size` (default 512 MiB) are skipped.

## Limitations

These are known gaps in the initial version:

- Only Go buildinfo from Go 1.18 and later (the inline format) is parsed.
- Fat Mach-O files: only the first architecture slice is inspected.
- Java (`.jar` / `.class`), Python and other interpreted ecosystems are not inspected yet.
- A symbol or constant only shows that a binary *can* use an algorithm, not that it does
  at runtime. Each method carries a `qbom:confidence` property.
- Hard links and symlinks inside image layers are not followed.
- Any binary that contains algorithm names as text reports them as string-literal findings. qbom's own binary therefore reports the PQC names it prints, all `QUANTUM_SAFE`. Its constant tables are stored as text, so qbom does not detect its own hash or NTT constants. CI scans qbom with `--fail-on weakened` as a dogfooding check.
- An outer archive that is compressed as a whole is decompressed to a temporary file so it can be seeked.
  Layer tarballs are always streamed.

## Development

```bash
cargo test     # unit tests + end-to-end tests (synthetic docker/OCI images)
```

The test certificates and keys in `tests/fixtures` were generated for testing only.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
