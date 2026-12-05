//! Data model shared by the detection engines, the report and the CycloneDX writer.

use crate::algorithms::{self, AlgorithmDef};
use chrono::{DateTime, Utc};

/// Where a finding was observed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Location {
    /// Path of the file inside the scanned target.
    pub path: String,
    /// OCI layer digest / tar member the file came from, if any.
    pub layer: Option<String>,
}

impl Location {
    pub fn display(&self) -> String {
        match &self.layer {
            Some(l) => format!("{} [{}]", self.path, short_layer(l)),
            None => self.path.clone(),
        }
    }
}

fn short_layer(l: &str) -> String {
    let base = l.rsplit('/').next().unwrap_or(l);
    let base = base.strip_prefix("sha256:").unwrap_or(base);
    if base.len() > 12 {
        base[..12].to_string()
    } else {
        base.to_string()
    }
}

/// How a finding was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Method {
    LinkedLibrary,
    Symbol,
    OidConstant,
    CryptoConstant,
    StringLiteral,
    GoPackage,
    GoModule,
    RustCrate,
    Certificate,
    KeyMaterial,
    Config,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::LinkedLibrary => "linked-library",
            Method::Symbol => "symbol",
            Method::OidConstant => "der-oid-constant",
            Method::CryptoConstant => "crypto-constant",
            Method::StringLiteral => "string-literal",
            Method::GoPackage => "go-package",
            Method::GoModule => "go-buildinfo-module",
            Method::RustCrate => "rust-crate",
            Method::Certificate => "x509-certificate",
            Method::KeyMaterial => "key-material",
            Method::Config => "configuration",
        }
    }

    /// Rough confidence of the detection method, from 0.0 to 1.0.
    pub fn confidence(self) -> f32 {
        match self {
            Method::Certificate | Method::KeyMaterial | Method::Config => 1.0,
            Method::Symbol | Method::GoPackage => 0.9,
            Method::OidConstant | Method::GoModule | Method::RustCrate => 0.8,
            Method::CryptoConstant => 0.7,
            Method::LinkedLibrary | Method::StringLiteral => 0.6,
        }
    }
}

/// A concrete use of an algorithm, optionally with a key size.
#[derive(Debug, Clone, Copy)]
pub struct AlgorithmUse {
    pub def: &'static AlgorithmDef,
    /// Key size in bits for algorithms with variable key size (RSA, DSA, DH).
    pub key_bits: Option<u32>,
}

impl PartialEq for AlgorithmUse {
    fn eq(&self, other: &Self) -> bool {
        self.def.id == other.def.id && self.key_bits == other.key_bits
    }
}

impl Eq for AlgorithmUse {}

impl AlgorithmUse {
    pub fn new(id: &str) -> Option<Self> {
        algorithms::get(id).map(|def| AlgorithmUse {
            def,
            key_bits: None,
        })
    }

    pub fn with_bits(id: &str, bits: Option<u32>) -> Option<Self> {
        algorithms::get(id).map(|def| AlgorithmUse {
            def,
            key_bits: bits.filter(|b| *b > 0),
        })
    }

    /// Display name, e.g. `RSA-2048` or `ECDSA-P256`.
    pub fn name(&self) -> String {
        match self.key_bits {
            Some(b) => format!("{}-{}", self.def.id, b),
            None => self.def.id.to_string(),
        }
    }
}

/// X.509 certificate details.
#[derive(Debug, Clone)]
pub struct CertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: Option<DateTime<Utc>>,
    pub not_after: Option<DateTime<Utc>>,
    pub public_key: Option<AlgorithmUse>,
    pub public_key_oid: String,
    pub signature: Option<AlgorithmUse>,
    pub signature_oid: String,
    pub format: &'static str,
}

/// Standalone key material (private keys, public keys).
#[derive(Debug, Clone)]
pub struct KeyInfo {
    /// `private-key` or `public-key` (CycloneDX relatedCryptoMaterial type).
    pub kind: &'static str,
    pub algorithm: Option<AlgorithmUse>,
    /// Container format: `PKCS#1`, `PKCS#8`, `SEC1`, `OpenSSH`, `SPKI`, ...
    pub format: &'static str,
    pub encrypted: bool,
}

/// A crypto library / module / crate a binary depends on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LibraryInfo {
    pub name: String,
    pub version: Option<String>,
    /// Package URL, when one can be derived.
    pub purl: Option<String>,
    /// Human name of the crypto provider (OpenSSL, libsodium, ...).
    pub provider: &'static str,
}

/// A protocol configuration (TLS / SSH) found in a config file.
#[derive(Debug, Clone)]
pub struct ProtocolInfo {
    /// `tls` or `ssh`.
    pub kind: &'static str,
    pub versions: Vec<String>,
    pub cipher_suites: Vec<String>,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum Asset {
    Algorithm(AlgorithmUse),
    Certificate(Box<CertificateInfo>),
    Key(KeyInfo),
    Library(LibraryInfo),
    Protocol(ProtocolInfo),
}

/// One observation produced by a detection engine.
#[derive(Debug, Clone)]
pub struct Finding {
    pub asset: Asset,
    pub location: Location,
    pub method: Method,
    /// Evidence: symbol name, OID, config line, etc.
    pub evidence: String,
    pub line: Option<usize>,
    pub offset: Option<u64>,
}

impl Finding {
    pub fn new(
        asset: Asset,
        location: &Location,
        method: Method,
        evidence: impl Into<String>,
    ) -> Self {
        Finding {
            asset,
            location: location.clone(),
            method,
            evidence: evidence.into(),
            line: None,
            offset: None,
        }
    }

    pub fn algorithm(
        id: &str,
        location: &Location,
        method: Method,
        evidence: impl Into<String>,
    ) -> Option<Self> {
        AlgorithmUse::new(id).map(|a| Finding::new(Asset::Algorithm(a), location, method, evidence))
    }

    pub fn at_line(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }

    pub fn at_offset(mut self, offset: u64) -> Self {
        self.offset = Some(offset);
        self
    }
}

/// Summary of what was ingested.
#[derive(Debug, Default, Clone)]
pub struct ScanStats {
    pub files_seen: u64,
    pub files_analyzed: u64,
    pub files_skipped_too_large: u64,
    pub layers: u64,
    pub whiteouts_applied: u64,
    pub errors: u64,
}

/// Complete scan result.
#[derive(Debug)]
pub struct ScanResult {
    pub target: String,
    pub target_kind: &'static str,
    pub findings: Vec<Finding>,
    pub stats: ScanStats,
}
