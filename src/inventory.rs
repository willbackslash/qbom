//! Aggregates raw findings into a deduplicated inventory used by both the
//! CycloneDX writer and the terminal report.

use crate::algorithms::QuantumRisk;
use crate::model::*;
use std::collections::{BTreeMap, BTreeSet};

/// A single (deduplicated) occurrence of an asset.
#[derive(Debug, Clone)]
pub struct Occurrence {
    pub location: Location,
    pub methods: BTreeSet<Method>,
    pub evidence: Vec<String>,
    pub line: Option<usize>,
    pub offset: Option<u64>,
}

#[derive(Debug, Default, Clone)]
pub struct Occurrences(pub BTreeMap<Location, Occurrence>);

impl Occurrences {
    fn add(&mut self, f: &Finding) {
        let o = self
            .0
            .entry(f.location.clone())
            .or_insert_with(|| Occurrence {
                location: f.location.clone(),
                methods: BTreeSet::new(),
                evidence: Vec::new(),
                line: f.line,
                offset: f.offset,
            });
        o.methods.insert(f.method);
        if !f.evidence.is_empty() && !o.evidence.contains(&f.evidence) {
            o.evidence.push(f.evidence.clone());
        }
        o.line = o.line.or(f.line);
        o.offset = o.offset.or(f.offset);
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Occurrence> {
        self.0.values()
    }

    pub fn methods(&self) -> BTreeSet<Method> {
        self.0
            .values()
            .flat_map(|o| o.methods.iter().copied())
            .collect()
    }
}

pub struct AlgorithmEntry {
    pub algo: AlgorithmUse,
    pub occurrences: Occurrences,
}

pub struct CertificateEntry {
    pub info: CertificateInfo,
    pub occurrences: Occurrences,
}

impl CertificateEntry {
    /// Worst risk among the certificate's public key and signature algorithms.
    pub fn risk(&self) -> Option<QuantumRisk> {
        [self.info.public_key, self.info.signature]
            .iter()
            .flatten()
            .map(|a| a.def.risk)
            .min()
    }
}

pub struct KeyEntry {
    pub info: KeyInfo,
    pub occurrences: Occurrences,
}

pub struct LibraryEntry {
    pub info: LibraryInfo,
    pub occurrences: Occurrences,
}

pub struct ProtocolEntry {
    pub info: ProtocolInfo,
    pub location: Location,
}

#[derive(Default)]
pub struct FileEntry {
    pub algorithms: BTreeSet<String>,
    pub certificates: BTreeSet<String>,
    pub keys: BTreeSet<String>,
    pub libraries: BTreeSet<String>,
    pub protocols: BTreeSet<String>,
}

#[derive(Default)]
pub struct Inventory {
    pub algorithms: BTreeMap<String, AlgorithmEntry>,
    pub certificates: BTreeMap<String, CertificateEntry>,
    pub keys: BTreeMap<String, KeyEntry>,
    pub libraries: BTreeMap<String, LibraryEntry>,
    pub protocols: BTreeMap<String, ProtocolEntry>,
    pub files: BTreeMap<Location, FileEntry>,
}

pub fn slug(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '@' {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

pub fn algorithm_ref(a: &AlgorithmUse) -> String {
    format!("crypto/algorithm/{}", slug(&a.name()))
}

pub fn certificate_ref(c: &CertificateInfo) -> String {
    format!(
        "crypto/certificate/{}",
        slug(&format!("{}-{}", c.serial, c.subject))
    )
}

pub fn key_ref(k: &KeyInfo) -> String {
    let algo = k
        .algorithm
        .map(|a| a.name())
        .unwrap_or_else(|| "unknown".into());
    format!(
        "crypto/{}/{}",
        k.kind,
        slug(&format!("{algo}-{}", k.format))
    )
}

pub fn library_ref(l: &LibraryInfo) -> String {
    match &l.version {
        Some(v) => format!("library/{}@{}", slug(&l.name), slug(v)),
        None => format!("library/{}", slug(&l.name)),
    }
}

pub fn protocol_ref(p: &ProtocolInfo, loc: &Location) -> String {
    format!("crypto/protocol/{}/{}", p.kind, slug(&loc.display()))
}

impl Inventory {
    pub fn build(findings: &[Finding]) -> Self {
        let mut inv = Inventory::default();
        for f in findings {
            let file = inv.files.entry(f.location.clone()).or_default();
            match &f.asset {
                Asset::Algorithm(a) => {
                    let r = algorithm_ref(a);
                    file.algorithms.insert(r.clone());
                    inv.algorithms
                        .entry(r)
                        .or_insert_with(|| AlgorithmEntry {
                            algo: *a,
                            occurrences: Occurrences::default(),
                        })
                        .occurrences
                        .add(f);
                }
                Asset::Certificate(c) => {
                    let r = certificate_ref(c);
                    file.certificates.insert(r.clone());
                    inv.certificates
                        .entry(r)
                        .or_insert_with(|| CertificateEntry {
                            info: (**c).clone(),
                            occurrences: Occurrences::default(),
                        })
                        .occurrences
                        .add(f);
                }
                Asset::Key(k) => {
                    let r = key_ref(k);
                    file.keys.insert(r.clone());
                    inv.keys
                        .entry(r)
                        .or_insert_with(|| KeyEntry {
                            info: k.clone(),
                            occurrences: Occurrences::default(),
                        })
                        .occurrences
                        .add(f);
                }
                Asset::Library(l) => {
                    let r = library_ref(l);
                    file.libraries.insert(r.clone());
                    inv.libraries
                        .entry(r)
                        .or_insert_with(|| LibraryEntry {
                            info: l.clone(),
                            occurrences: Occurrences::default(),
                        })
                        .occurrences
                        .add(f);
                }
                Asset::Protocol(p) => {
                    let r = protocol_ref(p, &f.location);
                    file.protocols.insert(r.clone());
                    inv.protocols.insert(
                        r,
                        ProtocolEntry {
                            info: p.clone(),
                            location: f.location.clone(),
                        },
                    );
                }
            }
        }
        inv
    }

    pub fn count_by_risk(&self, risk: QuantumRisk) -> usize {
        self.algorithms
            .values()
            .filter(|a| a.algo.def.risk == risk)
            .count()
    }

    /// True if any post-quantum or hybrid key establishment was found.
    pub fn has_pqc_kem(&self) -> bool {
        self.algorithms
            .values()
            .any(|a| a.algo.def.primitive == crate::algorithms::Primitive::Kem)
    }

    pub fn has_pqc_signature(&self) -> bool {
        self.algorithms
            .values()
            .any(|a| matches!(a.algo.def.family, "ML-DSA" | "SLH-DSA"))
    }

    /// Overall readiness verdict.
    pub fn readiness(&self) -> Readiness {
        let vulnerable = self.count_by_risk(QuantumRisk::QuantumVulnerable);
        if self.algorithms.is_empty() {
            Readiness::NoCrypto
        } else if vulnerable == 0 {
            Readiness::Ready
        } else if self.has_pqc_kem() || self.has_pqc_signature() {
            Readiness::InTransition
        } else {
            Readiness::NotReady
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    NoCrypto,
    Ready,
    InTransition,
    NotReady,
}

impl Readiness {
    pub fn as_str(self) -> &'static str {
        match self {
            Readiness::NoCrypto => "NO_CRYPTO_FOUND",
            Readiness::Ready => "PQC_READY",
            Readiness::InTransition => "IN_TRANSITION",
            Readiness::NotReady => "NOT_READY",
        }
    }
}
