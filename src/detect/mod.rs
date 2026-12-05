//! Stage 3: deep inspection engines.

pub mod binary;
pub mod cert;
pub mod config;

use crate::classify::FileKind;
use crate::ingest::VirtualFile;
use crate::model::{Asset, Finding, Method};

thread_local! {
    static IN_ANALYSIS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Install a panic hook that stays silent for parser panics caught inside
/// [`analyze`] (malformed input), but reports any other panic normally so real
/// bugs are never hidden.
pub fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !IN_ANALYSIS.with(|f| f.get()) {
            default(info);
        }
    }));
}

/// Run the engine matching the file kind. Never panics: a malformed file that
/// trips a parser bug yields no findings instead of aborting the scan.
pub fn analyze(file: &VirtualFile) -> Vec<Finding> {
    let run = || match file.kind {
        FileKind::Elf | FileKind::MachO | FileKind::Pe => {
            binary::inspect(&file.data, file.kind, &file.location)
        }
        FileKind::Pem | FileKind::Der | FileKind::SshPublicKey => {
            cert::inspect(&file.data, file.kind, &file.location)
        }
        FileKind::Config(c) => config::inspect(&file.data, c, &file.location),
    };
    IN_ANALYSIS.with(|f| f.set(true));
    let findings = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).unwrap_or_default();
    IN_ANALYSIS.with(|f| f.set(false));
    with_derived(findings)
}

/// Certificates and keys imply the use of their algorithms: emit those as
/// algorithm findings too, so every primitive appears in the inventory.
fn with_derived(mut findings: Vec<Finding>) -> Vec<Finding> {
    let mut extra = Vec::new();
    for f in &findings {
        let (algos, method) = match &f.asset {
            Asset::Certificate(c) => (vec![c.public_key, c.signature], Method::Certificate),
            Asset::Key(k) => (vec![k.algorithm], Method::KeyMaterial),
            _ => continue,
        };
        for a in algos.into_iter().flatten() {
            let mut d = Finding::new(Asset::Algorithm(a), &f.location, method, f.evidence.clone());
            d.line = f.line;
            extra.push(d);
        }
    }
    findings.extend(extra);
    findings
}
