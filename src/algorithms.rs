//! Cryptographic algorithm registry and PQC risk classification.
//!
//! Every primitive `qbom` can detect is described once here. Detection engines
//! refer to algorithms by their canonical `id`; the CycloneDX writer and the
//! terminal report pull classification and metadata from this table.

use serde::Serialize;
use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;

/// Quantum vulnerability classification (spec §Stage 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[allow(clippy::enum_variant_names)] // names mirror the spec
pub enum QuantumRisk {
    /// Broken by Shor's algorithm (RSA, ECC, DH, ...).
    QuantumVulnerable,
    /// Security margin reduced by Grover's algorithm or already classically weak.
    QuantumWeakened,
    /// NIST PQC standards or symmetric primitives with sufficient margin.
    QuantumSafe,
}

impl QuantumRisk {
    pub fn as_str(self) -> &'static str {
        match self {
            QuantumRisk::QuantumVulnerable => "QUANTUM_VULNERABLE",
            QuantumRisk::QuantumWeakened => "QUANTUM_WEAKENED",
            QuantumRisk::QuantumSafe => "QUANTUM_SAFE",
        }
    }
}

impl fmt::Display for QuantumRisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// CycloneDX 1.6 `cryptoProperties.algorithmProperties.primitive` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(dead_code)] // full CycloneDX vocabulary
pub enum Primitive {
    Signature,
    Pke,
    KeyAgree,
    Kem,
    BlockCipher,
    StreamCipher,
    Ae,
    Hash,
    Mac,
    Kdf,
    Combiner,
    Other,
}

impl Primitive {
    pub fn as_str(self) -> &'static str {
        match self {
            Primitive::Signature => "signature",
            Primitive::Pke => "pke",
            Primitive::KeyAgree => "key-agree",
            Primitive::Kem => "kem",
            Primitive::BlockCipher => "block-cipher",
            Primitive::StreamCipher => "stream-cipher",
            Primitive::Ae => "ae",
            Primitive::Hash => "hash",
            Primitive::Mac => "mac",
            Primitive::Kdf => "kdf",
            Primitive::Combiner => "combiner",
            Primitive::Other => "other",
        }
    }
}

/// Static description of an algorithm.
#[derive(Debug)]
pub struct AlgorithmDef {
    /// Canonical identifier, also used as the component name (e.g. `ECDSA-P256`).
    pub id: &'static str,
    /// Algorithm family (e.g. `ECDSA`, `AES`, `ML-KEM`).
    pub family: &'static str,
    pub primitive: Primitive,
    pub risk: QuantumRisk,
    /// NIST post-quantum security category (0 = broken by a CRQC).
    pub nist_quantum_level: u8,
    /// Classical security strength in bits, if fixed.
    pub classical_bits: Option<u16>,
    /// Parameter-set identifier (key size, digest size, ...).
    pub parameter_set: Option<&'static str>,
    /// Named curve, if any.
    pub curve: Option<&'static str>,
    /// Block-cipher / AE mode, if any.
    pub mode: Option<&'static str>,
    /// Dotted-decimal OIDs identifying this algorithm.
    pub oids: &'static [&'static str],
    /// Human readable rationale shown in reports.
    pub note: &'static str,
}

macro_rules! alg {
    ($id:expr, $fam:expr, $prim:ident, $risk:ident, $lvl:expr, $bits:expr, $ps:expr, $curve:expr, $mode:expr, [$($oid:expr),*], $note:expr) => {
        AlgorithmDef {
            id: $id,
            family: $fam,
            primitive: Primitive::$prim,
            risk: QuantumRisk::$risk,
            nist_quantum_level: $lvl,
            classical_bits: $bits,
            parameter_set: $ps,
            curve: $curve,
            mode: $mode,
            oids: &[$($oid),*],
            note: $note,
        }
    };
}

const SHOR: &str = "Broken by Shor's algorithm on a cryptographically relevant quantum computer";
const GROVER: &str = "Security margin halved by Grover's algorithm";

/// The full algorithm catalog.
pub static ALGORITHMS: &[AlgorithmDef] = &[
    // ---------------- Quantum vulnerable: public-key ----------------
    alg!(
        "RSA",
        "RSA",
        Pke,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.113549.1.1.1"],
        SHOR
    ),
    alg!(
        "RSA-PSS",
        "RSA",
        Signature,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.113549.1.1.10"],
        SHOR
    ),
    alg!(
        "RSA-OAEP",
        "RSA",
        Pke,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.113549.1.1.7"],
        SHOR
    ),
    alg!(
        "SHA1withRSA",
        "RSA",
        Signature,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.113549.1.1.5"],
        "RSA is broken by Shor; SHA-1 is collision-broken"
    ),
    alg!(
        "MD5withRSA",
        "RSA",
        Signature,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.113549.1.1.4"],
        "RSA is broken by Shor; MD5 is collision-broken"
    ),
    alg!(
        "SHA256withRSA",
        "RSA",
        Signature,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.113549.1.1.11"],
        SHOR
    ),
    alg!(
        "SHA384withRSA",
        "RSA",
        Signature,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.113549.1.1.12"],
        SHOR
    ),
    alg!(
        "SHA512withRSA",
        "RSA",
        Signature,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.113549.1.1.13"],
        SHOR
    ),
    alg!(
        "DSA",
        "DSA",
        Signature,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.10040.4.1", "1.2.840.10040.4.3"],
        SHOR
    ),
    alg!(
        "DH",
        "DH",
        KeyAgree,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.113549.1.3.1", "1.2.840.10046.2.1"],
        SHOR
    ),
    alg!(
        "EC",
        "EC",
        Other,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.10045.2.1"],
        SHOR
    ),
    alg!(
        "ECDSA",
        "ECDSA",
        Signature,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        [],
        SHOR
    ),
    alg!(
        "ECDSA-P256",
        "ECDSA",
        Signature,
        QuantumVulnerable,
        0,
        Some(128),
        Some("256"),
        Some("secp256r1"),
        None,
        ["1.2.840.10045.3.1.7"],
        SHOR
    ),
    alg!(
        "ECDSA-P384",
        "ECDSA",
        Signature,
        QuantumVulnerable,
        0,
        Some(192),
        Some("384"),
        Some("secp384r1"),
        None,
        ["1.3.132.0.34"],
        SHOR
    ),
    alg!(
        "ECDSA-P521",
        "ECDSA",
        Signature,
        QuantumVulnerable,
        0,
        Some(256),
        Some("521"),
        Some("secp521r1"),
        None,
        ["1.3.132.0.35"],
        SHOR
    ),
    alg!(
        "ECDSA-secp256k1",
        "ECDSA",
        Signature,
        QuantumVulnerable,
        0,
        Some(128),
        Some("256"),
        Some("secp256k1"),
        None,
        ["1.3.132.0.10"],
        SHOR
    ),
    alg!(
        "SHA1withECDSA",
        "ECDSA",
        Signature,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.10045.4.1"],
        "ECDSA is broken by Shor; SHA-1 is collision-broken"
    ),
    alg!(
        "SHA256withECDSA",
        "ECDSA",
        Signature,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.10045.4.3.2"],
        SHOR
    ),
    alg!(
        "SHA384withECDSA",
        "ECDSA",
        Signature,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.10045.4.3.3"],
        SHOR
    ),
    alg!(
        "SHA512withECDSA",
        "ECDSA",
        Signature,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.10045.4.3.4"],
        SHOR
    ),
    alg!(
        "ECDH",
        "ECDH",
        KeyAgree,
        QuantumVulnerable,
        0,
        None,
        None,
        None,
        None,
        [],
        SHOR
    ),
    alg!(
        "ECDH-P256",
        "ECDH",
        KeyAgree,
        QuantumVulnerable,
        0,
        Some(128),
        Some("256"),
        Some("secp256r1"),
        None,
        [],
        SHOR
    ),
    alg!(
        "ECDH-P384",
        "ECDH",
        KeyAgree,
        QuantumVulnerable,
        0,
        Some(192),
        Some("384"),
        Some("secp384r1"),
        None,
        [],
        SHOR
    ),
    alg!(
        "ECDH-P521",
        "ECDH",
        KeyAgree,
        QuantumVulnerable,
        0,
        Some(256),
        Some("521"),
        Some("secp521r1"),
        None,
        [],
        SHOR
    ),
    alg!(
        "Ed25519",
        "EdDSA",
        Signature,
        QuantumVulnerable,
        0,
        Some(128),
        Some("255"),
        Some("Edwards25519"),
        None,
        ["1.3.101.112"],
        SHOR
    ),
    alg!(
        "Ed448",
        "EdDSA",
        Signature,
        QuantumVulnerable,
        0,
        Some(224),
        Some("448"),
        Some("Edwards448"),
        None,
        ["1.3.101.113"],
        SHOR
    ),
    alg!(
        "X25519",
        "ECDH",
        KeyAgree,
        QuantumVulnerable,
        0,
        Some(128),
        Some("255"),
        Some("Curve25519"),
        None,
        ["1.3.101.110"],
        SHOR
    ),
    alg!(
        "X448",
        "ECDH",
        KeyAgree,
        QuantumVulnerable,
        0,
        Some(224),
        Some("448"),
        Some("Curve448"),
        None,
        ["1.3.101.111"],
        SHOR
    ),
    // ---------------- Quantum weakened / classically weak ----------------
    alg!(
        "MD5",
        "MD5",
        Hash,
        QuantumWeakened,
        0,
        Some(0),
        Some("128"),
        None,
        None,
        ["1.2.840.113549.2.5"],
        "Collision-broken classically; do not use"
    ),
    alg!(
        "SHA-1",
        "SHA-1",
        Hash,
        QuantumWeakened,
        0,
        Some(63),
        Some("160"),
        None,
        None,
        ["1.3.14.3.2.26"],
        "Collision-broken classically (SHAttered); do not use"
    ),
    alg!(
        "HMAC-MD5",
        "HMAC",
        Mac,
        QuantumWeakened,
        0,
        None,
        None,
        None,
        None,
        ["1.3.6.1.5.5.8.1.1"],
        "Legacy MAC built on MD5"
    ),
    alg!(
        "HMAC-SHA1",
        "HMAC",
        Mac,
        QuantumWeakened,
        0,
        None,
        None,
        None,
        None,
        ["1.2.840.113549.2.7"],
        "Legacy MAC built on SHA-1"
    ),
    alg!(
        "AES",
        "AES",
        BlockCipher,
        QuantumWeakened,
        1,
        None,
        None,
        None,
        None,
        [],
        "AES with unknown key size; assume AES-128 (Grover halves to 64-bit)"
    ),
    alg!(
        "AES-128",
        "AES",
        BlockCipher,
        QuantumWeakened,
        1,
        Some(128),
        Some("128"),
        None,
        None,
        ["2.16.840.1.101.3.4.1.1", "2.16.840.1.101.3.4.1.2"],
        GROVER
    ),
    alg!(
        "AES-128-GCM",
        "AES",
        Ae,
        QuantumWeakened,
        1,
        Some(128),
        Some("128"),
        None,
        Some("gcm"),
        ["2.16.840.1.101.3.4.1.6"],
        GROVER
    ),
    alg!(
        "3DES",
        "3DES",
        BlockCipher,
        QuantumWeakened,
        0,
        Some(112),
        Some("168"),
        None,
        None,
        ["1.2.840.113549.3.7"],
        "64-bit block (Sweet32) and Grover; deprecated"
    ),
    alg!(
        "DES",
        "DES",
        BlockCipher,
        QuantumWeakened,
        0,
        Some(56),
        Some("56"),
        None,
        None,
        ["1.3.14.3.2.7"],
        "Classically broken (56-bit key)"
    ),
    alg!(
        "RC4",
        "RC4",
        StreamCipher,
        QuantumWeakened,
        0,
        None,
        None,
        None,
        None,
        [],
        "Classically broken stream cipher"
    ),
    // ---------------- Quantum safe ----------------
    alg!(
        "AES-192",
        "AES",
        BlockCipher,
        QuantumSafe,
        3,
        Some(192),
        Some("192"),
        None,
        None,
        ["2.16.840.1.101.3.4.1.22"],
        GROVER
    ),
    alg!(
        "AES-256",
        "AES",
        BlockCipher,
        QuantumSafe,
        5,
        Some(256),
        Some("256"),
        None,
        None,
        ["2.16.840.1.101.3.4.1.41", "2.16.840.1.101.3.4.1.42"],
        "256-bit key keeps 128-bit security against Grover"
    ),
    alg!(
        "AES-256-GCM",
        "AES",
        Ae,
        QuantumSafe,
        5,
        Some(256),
        Some("256"),
        None,
        Some("gcm"),
        ["2.16.840.1.101.3.4.1.46"],
        "256-bit key keeps 128-bit security against Grover"
    ),
    alg!(
        "ChaCha20-Poly1305",
        "ChaCha20",
        Ae,
        QuantumSafe,
        5,
        Some(256),
        Some("256"),
        None,
        None,
        ["1.2.840.113549.1.9.16.3.18"],
        "256-bit key keeps 128-bit security against Grover"
    ),
    alg!(
        "SHA-224",
        "SHA-2",
        Hash,
        QuantumWeakened,
        1,
        Some(112),
        Some("224"),
        None,
        None,
        ["2.16.840.1.101.3.4.2.4"],
        GROVER
    ),
    alg!(
        "SHA-256",
        "SHA-2",
        Hash,
        QuantumSafe,
        2,
        Some(128),
        Some("256"),
        None,
        None,
        ["2.16.840.1.101.3.4.2.1"],
        "NIST category 2; CNSA 2.0 prefers SHA-384+"
    ),
    alg!(
        "SHA-384",
        "SHA-2",
        Hash,
        QuantumSafe,
        4,
        Some(192),
        Some("384"),
        None,
        None,
        ["2.16.840.1.101.3.4.2.2"],
        "Adequate post-quantum margin"
    ),
    alg!(
        "SHA-512",
        "SHA-2",
        Hash,
        QuantumSafe,
        5,
        Some(256),
        Some("512"),
        None,
        None,
        ["2.16.840.1.101.3.4.2.3"],
        "Adequate post-quantum margin"
    ),
    alg!(
        "SHA3-256",
        "SHA-3",
        Hash,
        QuantumSafe,
        2,
        Some(128),
        Some("256"),
        None,
        None,
        ["2.16.840.1.101.3.4.2.8"],
        "NIST category 2"
    ),
    alg!(
        "SHA3-512",
        "SHA-3",
        Hash,
        QuantumSafe,
        5,
        Some(256),
        Some("512"),
        None,
        None,
        ["2.16.840.1.101.3.4.2.10"],
        "Adequate post-quantum margin"
    ),
    alg!(
        "HMAC-SHA256",
        "HMAC",
        Mac,
        QuantumSafe,
        2,
        Some(256),
        Some("256"),
        None,
        None,
        ["1.2.840.113549.2.9"],
        "HMAC keeps security against Grover with 256-bit keys"
    ),
    alg!(
        "HMAC-SHA384",
        "HMAC",
        Mac,
        QuantumSafe,
        4,
        Some(384),
        Some("384"),
        None,
        None,
        ["1.2.840.113549.2.10"],
        "Adequate post-quantum margin"
    ),
    alg!(
        "HMAC-SHA512",
        "HMAC",
        Mac,
        QuantumSafe,
        5,
        Some(512),
        Some("512"),
        None,
        None,
        ["1.2.840.113549.2.11"],
        "Adequate post-quantum margin"
    ),
    alg!(
        "BLAKE2b",
        "BLAKE2",
        Hash,
        QuantumSafe,
        5,
        Some(256),
        Some("512"),
        None,
        None,
        [],
        "Adequate post-quantum margin"
    ),
    alg!(
        "ML-KEM-512",
        "ML-KEM",
        Kem,
        QuantumSafe,
        1,
        Some(128),
        Some("512"),
        None,
        None,
        ["2.16.840.1.101.3.4.4.1"],
        "FIPS 203"
    ),
    alg!(
        "ML-KEM-768",
        "ML-KEM",
        Kem,
        QuantumSafe,
        3,
        Some(192),
        Some("768"),
        None,
        None,
        ["2.16.840.1.101.3.4.4.2"],
        "FIPS 203"
    ),
    alg!(
        "ML-KEM-1024",
        "ML-KEM",
        Kem,
        QuantumSafe,
        5,
        Some(256),
        Some("1024"),
        None,
        None,
        ["2.16.840.1.101.3.4.4.3"],
        "FIPS 203"
    ),
    alg!(
        "ML-KEM",
        "ML-KEM",
        Kem,
        QuantumSafe,
        1,
        None,
        None,
        None,
        None,
        [],
        "FIPS 203 (parameter set unknown)"
    ),
    alg!(
        "ML-DSA-44",
        "ML-DSA",
        Signature,
        QuantumSafe,
        2,
        Some(128),
        Some("44"),
        None,
        None,
        ["2.16.840.1.101.3.4.3.17"],
        "FIPS 204"
    ),
    alg!(
        "ML-DSA-65",
        "ML-DSA",
        Signature,
        QuantumSafe,
        3,
        Some(192),
        Some("65"),
        None,
        None,
        ["2.16.840.1.101.3.4.3.18"],
        "FIPS 204"
    ),
    alg!(
        "ML-DSA-87",
        "ML-DSA",
        Signature,
        QuantumSafe,
        5,
        Some(256),
        Some("87"),
        None,
        None,
        ["2.16.840.1.101.3.4.3.19"],
        "FIPS 204"
    ),
    alg!(
        "ML-DSA",
        "ML-DSA",
        Signature,
        QuantumSafe,
        2,
        None,
        None,
        None,
        None,
        [],
        "FIPS 204 (parameter set unknown)"
    ),
    alg!(
        "SLH-DSA",
        "SLH-DSA",
        Signature,
        QuantumSafe,
        1,
        None,
        None,
        None,
        None,
        [
            "2.16.840.1.101.3.4.3.20",
            "2.16.840.1.101.3.4.3.21",
            "2.16.840.1.101.3.4.3.22",
            "2.16.840.1.101.3.4.3.23",
            "2.16.840.1.101.3.4.3.24",
            "2.16.840.1.101.3.4.3.25",
            "2.16.840.1.101.3.4.3.26",
            "2.16.840.1.101.3.4.3.27",
            "2.16.840.1.101.3.4.3.28",
            "2.16.840.1.101.3.4.3.29",
            "2.16.840.1.101.3.4.3.30",
            "2.16.840.1.101.3.4.3.31"
        ],
        "FIPS 205 (stateless hash-based)"
    ),
    alg!(
        "X25519MLKEM768",
        "Hybrid",
        Kem,
        QuantumSafe,
        3,
        Some(192),
        Some("768"),
        None,
        None,
        [],
        "Hybrid X25519 + ML-KEM-768 key exchange"
    ),
    alg!(
        "SecP256r1MLKEM768",
        "Hybrid",
        Kem,
        QuantumSafe,
        3,
        Some(192),
        Some("768"),
        None,
        None,
        [],
        "Hybrid P-256 + ML-KEM-768 key exchange"
    ),
    alg!(
        "SecP384r1MLKEM1024",
        "Hybrid",
        Kem,
        QuantumSafe,
        5,
        Some(256),
        Some("1024"),
        None,
        None,
        [],
        "Hybrid P-384 + ML-KEM-1024 key exchange"
    ),
    alg!(
        "sntrup761x25519",
        "Hybrid",
        Kem,
        QuantumSafe,
        1,
        Some(128),
        Some("761"),
        None,
        None,
        [],
        "Hybrid Streamlined NTRU Prime + X25519 (OpenSSH)"
    ),
];

fn by_id() -> &'static HashMap<&'static str, &'static AlgorithmDef> {
    static MAP: OnceLock<HashMap<&'static str, &'static AlgorithmDef>> = OnceLock::new();
    MAP.get_or_init(|| ALGORITHMS.iter().map(|a| (a.id, a)).collect())
}

fn by_oid() -> &'static HashMap<&'static str, &'static AlgorithmDef> {
    static MAP: OnceLock<HashMap<&'static str, &'static AlgorithmDef>> = OnceLock::new();
    MAP.get_or_init(|| {
        ALGORITHMS
            .iter()
            .flat_map(|a| a.oids.iter().map(move |o| (*o, a)))
            .collect()
    })
}

/// Look up an algorithm by canonical id. Panics in debug builds on unknown ids,
/// since ids are compile-time constants used by the detectors.
pub fn get(id: &str) -> Option<&'static AlgorithmDef> {
    let r = by_id().get(id).copied();
    debug_assert!(r.is_some(), "unknown algorithm id {id}");
    r
}

/// Look up an algorithm by dotted-decimal OID.
pub fn by_oid_str(oid: &str) -> Option<&'static AlgorithmDef> {
    by_oid().get(oid).copied()
}

/// Encode a dotted-decimal OID as a complete DER TLV (`06 len value...`).
pub fn encode_oid_der(oid: &str) -> Option<Vec<u8>> {
    let arcs: Vec<u64> = oid
        .split('.')
        .map(|s| s.parse().ok())
        .collect::<Option<_>>()?;
    if arcs.len() < 2 || arcs[0] > 2 {
        return None;
    }
    let mut body = Vec::new();
    let push_arc = |mut v: u64, body: &mut Vec<u8>| {
        let mut tmp = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        tmp.reverse();
        body.extend(tmp);
    };
    push_arc(arcs[0] * 40 + arcs[1], &mut body);
    for &a in &arcs[2..] {
        push_arc(a, &mut body);
    }
    if body.len() > 127 {
        return None;
    }
    let mut out = vec![0x06, body.len() as u8];
    out.extend(body);
    Some(out)
}

/// Decode DER OID content bytes (without tag/length) into dotted-decimal form.
pub fn decode_oid(content: &[u8]) -> Option<String> {
    if content.is_empty() {
        return None;
    }
    let mut arcs: Vec<u64> = Vec::new();
    let mut v: u64 = 0;
    for &b in content {
        v = v.checked_shl(7)? | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let (a, b) = if v < 40 {
                    (0, v)
                } else if v < 80 {
                    (1, v - 40)
                } else {
                    (2, v - 80)
                };
                arcs.push(a);
                arcs.push(b);
            } else {
                arcs.push(v);
            }
            v = 0;
        }
    }
    Some(
        arcs.iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// Map a named-curve OID to the ECDSA algorithm id for that curve.
pub fn ecdsa_for_curve_oid(oid: &str) -> Option<&'static str> {
    match oid {
        "1.2.840.10045.3.1.7" => Some("ECDSA-P256"),
        "1.3.132.0.34" => Some("ECDSA-P384"),
        "1.3.132.0.35" => Some("ECDSA-P521"),
        "1.3.132.0.10" => Some("ECDSA-secp256k1"),
        _ => None,
    }
}

/// Map common curve / group names (TLS groups, OpenSSL names, SSH names) to ids.
pub fn group_name_to_id(name: &str) -> Option<&'static str> {
    let n = name.trim().to_ascii_lowercase();
    Some(match n.as_str() {
        "x25519" | "curve25519" => "X25519",
        "x448" | "curve448" => "X448",
        "p-256" | "prime256v1" | "secp256r1" | "p256" => "ECDH-P256",
        "p-384" | "secp384r1" | "p384" => "ECDH-P384",
        "p-521" | "secp521r1" | "p521" => "ECDH-P521",
        "x25519mlkem768" | "x25519_mlkem768" => "X25519MLKEM768",
        "secp256r1mlkem768" | "p256_mlkem768" => "SecP256r1MLKEM768",
        "secp384r1mlkem1024" | "p384_mlkem1024" => "SecP384r1MLKEM1024",
        "mlkem512" | "ml-kem-512" => "ML-KEM-512",
        "mlkem768" | "ml-kem-768" => "ML-KEM-768",
        "mlkem1024" | "ml-kem-1024" => "ML-KEM-1024",
        "ffdhe2048" | "ffdhe3072" | "ffdhe4096" | "ffdhe6144" | "ffdhe8192" => "DH",
        _ => return None,
    })
}

/// Decompose an OpenSSL / IANA TLS cipher-suite name into algorithm ids.
///
/// Handles `ECDHE-RSA-AES128-GCM-SHA256`, `TLS_AES_256_GCM_SHA384`,
/// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `DES-CBC3-SHA`, etc.
pub fn decompose_cipher_suite(suite: &str) -> Vec<&'static str> {
    let s = suite
        .trim()
        .trim_start_matches(['!', '+', '-'])
        .to_ascii_uppercase();
    let tokens: Vec<&str> = s.split(['-', '_']).filter(|t| !t.is_empty()).collect();
    let mut out: Vec<&'static str> = Vec::new();
    let push = |id: &'static str, out: &mut Vec<&'static str>| {
        if !out.contains(&id) {
            out.push(id);
        }
    };
    let has = |t: &str| tokens.contains(&t);
    let mut i = 0;
    while i < tokens.len() {
        let t = tokens[i];
        let next = tokens.get(i + 1).copied();
        match t {
            "ECDHE" | "ECDH" | "EECDH" => push("ECDH", &mut out),
            "DHE" | "EDH" | "DH" => push("DH", &mut out),
            "RSA" => push("RSA", &mut out),
            "ECDSA" => push("ECDSA", &mut out),
            "DSS" => push("DSA", &mut out),
            "AES128" => push(if has("GCM") { "AES-128-GCM" } else { "AES-128" }, &mut out),
            "AES256" => push(if has("GCM") { "AES-256-GCM" } else { "AES-256" }, &mut out),
            "AES" => match next {
                Some("128") => push(if has("GCM") { "AES-128-GCM" } else { "AES-128" }, &mut out),
                Some("256") => push(if has("GCM") { "AES-256-GCM" } else { "AES-256" }, &mut out),
                _ => push("AES", &mut out),
            },
            "CHACHA20" => push("ChaCha20-Poly1305", &mut out),
            "3DES" | "CBC3" | "DES3" => push("3DES", &mut out),
            "DES" if next != Some("CBC3") && next != Some("EDE3") => push("DES", &mut out),
            "EDE3" => push("3DES", &mut out),
            "RC4" => push("RC4", &mut out),
            "MD5" => push("MD5", &mut out),
            "SHA" | "SHA1" => push("SHA-1", &mut out),
            "SHA256" => push("SHA-256", &mut out),
            "SHA384" => push("SHA-384", &mut out),
            "SHA512" => push("SHA-512", &mut out),
            _ => {}
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_ids_unique_and_oids_encode() {
        let mut seen = std::collections::HashSet::new();
        for a in ALGORITHMS {
            assert!(seen.insert(a.id), "duplicate id {}", a.id);
            for oid in a.oids {
                let der = encode_oid_der(oid).expect("encodable");
                assert_eq!(decode_oid(&der[2..]).as_deref(), Some(*oid));
            }
        }
    }

    #[test]
    fn known_oid_encodings() {
        assert_eq!(
            encode_oid_der("1.2.840.113549.1.1.1").unwrap(),
            vec![
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01
            ]
        );
        assert_eq!(
            encode_oid_der("1.3.101.112").unwrap(),
            vec![0x06, 0x03, 0x2b, 0x65, 0x70]
        );
        assert_eq!(
            by_oid_str("2.16.840.1.101.3.4.4.2").unwrap().id,
            "ML-KEM-768"
        );
    }

    #[test]
    fn cipher_suites() {
        assert_eq!(
            decompose_cipher_suite("ECDHE-RSA-AES128-GCM-SHA256"),
            vec!["ECDH", "RSA", "AES-128-GCM", "SHA-256"]
        );
        assert_eq!(
            decompose_cipher_suite("TLS_AES_256_GCM_SHA384"),
            vec!["AES-256-GCM", "SHA-384"]
        );
        assert_eq!(
            decompose_cipher_suite("DES-CBC3-SHA"),
            vec!["3DES", "SHA-1"]
        );
        assert_eq!(
            decompose_cipher_suite("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
            vec!["ECDH", "ECDSA", "ChaCha20-Poly1305", "SHA-256"]
        );
    }
}
