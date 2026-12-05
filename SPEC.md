# Technical Specification: `qbom` (Quantum Bill of Materials Scanner)

## 1. Executive Summary

`qbom` is a high-performance, developer-first CLI tool written in Rust that statically analyzes compiled binaries, container images (OCI/Docker), and filesystems to generate a Cryptography Bill of Materials (CBOM) compliant with the CycloneDX v1.6+ specification.

Unlike traditional SBOM tools that only track package managers, `qbom` inspects compiled artifacts (ELF, Mach-O, PE), statically linked binaries (Go, Rust, C++), X.509 certificates, and cryptographic keys to inventory cryptographic primitives and assess Post-Quantum Cryptography (PQC) readiness.

## 2. Core Design Principles

- **Zero-Execution Static Analysis:** Never execute target binaries or spin up containers; perform deep inspection strictly on static bytes.
- **Streaming & Memory Efficiency:** Process multi-gigabyte container tarballs via streaming decompression without extracting full filesystems to disk.
- **Embarrassingly Parallel:** Utilize all available CPU cores via `rayon` to scan layers, files, and binary sections concurrently.
- **Standardized Output:** Emit strict CycloneDX 1.6 JSON (`crypto-asset` components) alongside human-readable terminal summaries for rapid developer feedback.

## 3. System Architecture & Pipeline

### Stage 1: Ingestion & Layer Resolution

- **Inputs Supported:**
  - Local file path (single binary, certificate, or `.tar` archive).
  - Local directory path (recursive traversal).
  - OCI/Docker `.tar` image archive (`docker save` / `oci-layout`).
- **Layer Merging (OCI):** Read `manifest.json` to determine layer ordering. Process layers sequentially or maintain a virtual file tree that respects OCI whiteout files (`.wh.<filename>` and `.wh..wh..opq`) so deleted files in lower layers are not reported as active attack surfaces.

### Stage 2: Magic-Byte Classification & Routing

Classify files using header magic bytes rather than file extensions:

- **Executables:** ELF (`\x7fELF`), Mach-O (`\xfe\xed\xfa\xce`, etc.), PE (`MZ`).
- **Cryptographic Material:** PEM headers (`-----BEGIN CERTIFICATE-----`, `-----BEGIN PRIVATE KEY-----`, etc.) and binary DER/ASN.1 structures.
- **Config Files:** Targeted matching for `sshd_config`, `nginx.conf`, `openssl.cnf`, and Envoy configs.

### Stage 3: Deep Inspection Engines

1. **Binary Inspector (`goblin` + `aho-corasick`):**
   - **Dynamic Symbols:** Parse `DT_NEEDED` and `.dynsym` tables to identify linked cryptographic libraries (`libcrypto.so`, `libssl.so`, `libsodium`, `wolfssl`, `BoringSSL`) and specific symbol calls (e.g., `RSA_generate_key_ex`, `EC_KEY_new_by_curve_name`).
   - **Static & Embedded Constants (`.rodata`):** Scan read-only data sections using an Aho-Corasick automaton for:
     - Raw ASN.1 DER Object Identifiers (OIDs) for RSA, ECDSA (P-256, P-384, secp256k1), Ed25519, SHA-1, SHA-256, ML-KEM, and ML-DSA.
     - Well-known cryptographic S-boxes and elliptic curve prime constants (targeting statically compiled Go and Rust binaries).
   - **Go BuildInfo:** Extract `.go.buildinfo` sections to detect imported crypto packages (e.g., `crypto/rsa`, `golang.org/x/crypto/nacl`).
2. **Certificate & Key Inspector (`x509-parser`):**
   - Extract Subject, Issuer, Validity period, Public Key Algorithm, Key Size (e.g., RSA-2048 vs RSA-4096), Named Curve (e.g., `secp256r1`), and Signature Algorithm.

### Stage 4: PQC Classification & Risk Engine

Map every discovered primitive to a Quantum Vulnerability Classification:

- `QUANTUM_VULNERABLE` (Broken by Shor's Algorithm): RSA, DSA, ECDSA, ECDH, Ed25519, DH.
- `QUANTUM_WEAKENED` (Weakened by Grover's Algorithm / Classical Collision): SHA-1, MD5, AES-128, 3DES.
- `QUANTUM_SAFE` (NIST Standardized / Resistant): ML-KEM (Kyber), ML-DSA (Dilithium), SLH-DSA (SPHINCS+), AES-256, SHA-384, SHA-512, Hybrid schemes (`X25519MLKEM768`).

## 4. Recommended Rust Crate Stack

```toml
[dependencies]
clap = { version = "4.5", features = ["derive"] }
anyhow = "1.0"
thiserror = "1.0"
rayon = "1.10"
walkdir = "2.5"

# Binary & Format Parsing
goblin = "0.9"
x509-parser = "0.16"
oid-registry = "0.7"
aho-corasick = "1.1"

# Container / Archive Handling
tar = "0.4"
flate2 = "1.0"
zstd = "0.13"
oci-spec = "0.6"

# Serialization & CLI Output
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
uuid = { version = "1.8", features = ["v4"] }
chrono = { version = "0.4", features = ["serde"] }
comfy-table = "7.1"
colored = "2.1"
```
