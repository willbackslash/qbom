//! Human-readable terminal summary.

use crate::algorithms::QuantumRisk;
use crate::inventory::{Inventory, Readiness};
use crate::model::ScanResult;
use colored::{ColoredString, Colorize};
use comfy_table::{Cell, ContentArrangement, Table, presets::UTF8_FULL_CONDENSED};
use std::fmt::Write;

fn risk_label(r: QuantumRisk) -> ColoredString {
    match r {
        QuantumRisk::QuantumVulnerable => "VULNERABLE".red().bold(),
        QuantumRisk::QuantumWeakened => "WEAKENED".yellow().bold(),
        QuantumRisk::QuantumSafe => "SAFE".green().bold(),
    }
}

fn table(headers: &[&str]) -> Table {
    let mut t = Table::new();
    t.load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(headers.iter().map(|h| Cell::new(h.bold().to_string())));
    t
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

pub fn render(result: &ScanResult, inv: &Inventory, verbose: bool) -> String {
    let mut out = String::new();
    let s = &result.stats;
    let _ = writeln!(
        out,
        "{} {}",
        "qbom".bold().cyan(),
        "— Cryptography Bill of Materials".bold()
    );
    let _ = writeln!(out, "Target: {} ({})", result.target, result.target_kind);
    let mut meta = format!(
        "Files seen: {}, analyzed: {}",
        s.files_seen, s.files_analyzed
    );
    if s.layers > 0 {
        let _ = write!(
            meta,
            ", layers: {}, whiteouts applied: {}",
            s.layers, s.whiteouts_applied
        );
    }
    if s.files_skipped_too_large > 0 {
        let _ = write!(meta, ", skipped (too large): {}", s.files_skipped_too_large);
    }
    if s.errors > 0 {
        let _ = write!(meta, ", read errors: {}", s.errors);
    }
    let _ = writeln!(out, "{}\n", meta.dimmed());

    // Algorithms, most at-risk first.
    if !inv.algorithms.is_empty() {
        let mut algos: Vec<_> = inv.algorithms.values().collect();
        algos.sort_by(|a, b| {
            a.algo
                .def
                .risk
                .cmp(&b.algo.def.risk)
                .then_with(|| a.algo.name().cmp(&b.algo.name()))
        });
        let mut t = table(&[
            "Algorithm",
            "Primitive",
            "Quantum risk",
            "NIST lvl",
            "Files",
            "Detected via",
            "Example location",
        ]);
        for a in algos {
            let example = a
                .occurrences
                .iter()
                .next()
                .map(|o| o.location.display())
                .unwrap_or_default();
            let methods: Vec<&str> = a.occurrences.methods().iter().map(|m| m.as_str()).collect();
            t.add_row(vec![
                Cell::new(a.algo.name()),
                Cell::new(a.algo.def.primitive.as_str()),
                Cell::new(risk_label(a.algo.def.risk).to_string()),
                Cell::new(a.algo.def.nist_quantum_level),
                Cell::new(a.occurrences.len()),
                Cell::new(methods.join(", ")),
                Cell::new(truncate(&example, 60)),
            ]);
        }
        let _ = writeln!(out, "{}\n{t}\n", "Algorithms".bold().underline());
    }

    if !inv.certificates.is_empty() {
        let mut t = table(&[
            "Subject",
            "Public key",
            "Signature",
            "Expires",
            "Risk",
            "Location",
        ]);
        let now = chrono::Utc::now();
        for c in inv.certificates.values() {
            let i = &c.info;
            let expires = match i.not_after {
                Some(t) if t < now => format!("{} (expired)", t.format("%Y-%m-%d"))
                    .red()
                    .to_string(),
                Some(t) => t.format("%Y-%m-%d").to_string(),
                None => "?".into(),
            };
            t.add_row(vec![
                Cell::new(truncate(&i.subject, 50)),
                Cell::new(
                    i.public_key
                        .map(|a| a.name())
                        .unwrap_or_else(|| i.public_key_oid.clone()),
                ),
                Cell::new(
                    i.signature
                        .map(|a| a.name())
                        .unwrap_or_else(|| i.signature_oid.clone()),
                ),
                Cell::new(expires),
                Cell::new(
                    c.risk()
                        .map(|r| risk_label(r).to_string())
                        .unwrap_or_default(),
                ),
                Cell::new(truncate(
                    &c.occurrences
                        .iter()
                        .next()
                        .map(|o| o.location.display())
                        .unwrap_or_default(),
                    50,
                )),
            ]);
        }
        let _ = writeln!(
            out,
            "{} ({})\n{t}\n",
            "Certificates".bold().underline(),
            inv.certificates.len()
        );
    }

    if !inv.keys.is_empty() {
        let mut t = table(&["Type", "Algorithm", "Format", "Encrypted", "Locations"]);
        for k in inv.keys.values() {
            let i = &k.info;
            let kind = if i.kind == "private-key" {
                i.kind.red().bold().to_string()
            } else {
                i.kind.to_string()
            };
            let locs: Vec<String> = k
                .occurrences
                .iter()
                .take(3)
                .map(|o| o.location.display())
                .collect();
            let more = k.occurrences.len().saturating_sub(3);
            let mut l = locs.join("\n");
            if more > 0 {
                let _ = write!(l, "\n(+{more} more)");
            }
            t.add_row(vec![
                Cell::new(kind),
                Cell::new(
                    i.algorithm
                        .map(|a| a.name())
                        .unwrap_or_else(|| "unknown".into()),
                ),
                Cell::new(i.format),
                Cell::new(if i.encrypted { "yes" } else { "no" }),
                Cell::new(l),
            ]);
        }
        let _ = writeln!(out, "{}\n{t}\n", "Key material".bold().underline());
    }

    if !inv.protocols.is_empty() {
        let mut t = table(&[
            "Protocol",
            "Versions",
            "Groups / KEX",
            "Cipher suites",
            "Location",
        ]);
        for p in inv.protocols.values() {
            let i = &p.info;
            let mut versions = i.versions.join(", ");
            if i.versions
                .iter()
                .any(|v| matches!(v.as_str(), "1.0" | "1.1" | "ssl3" | "ssl2"))
            {
                versions = versions.red().to_string();
            }
            t.add_row(vec![
                Cell::new(i.kind.to_uppercase()),
                Cell::new(versions),
                Cell::new(truncate(&i.groups.join(", "), 50)),
                Cell::new(format!("{}", i.cipher_suites.len())),
                Cell::new(p.location.display()),
            ]);
        }
        let _ = writeln!(
            out,
            "{}\n{t}\n",
            "Protocol configuration".bold().underline()
        );
    }

    if !inv.libraries.is_empty() {
        let mut t = table(&["Library", "Version", "Provider", "Used by"]);
        for l in inv.libraries.values() {
            t.add_row(vec![
                Cell::new(&l.info.name),
                Cell::new(l.info.version.clone().unwrap_or_default()),
                Cell::new(l.info.provider),
                Cell::new(format!("{} file(s)", l.occurrences.len())),
            ]);
        }
        let _ = writeln!(
            out,
            "{}\n{t}\n",
            "Crypto libraries & modules".bold().underline()
        );
    }

    if verbose {
        let _ = writeln!(out, "{}", "Findings".bold().underline());
        for f in &result.findings {
            let _ = writeln!(
                out,
                "  {} [{}] {}",
                f.location.display(),
                f.method.as_str(),
                f.evidence
            );
        }
        let _ = writeln!(out);
    }

    // Summary.
    let v = inv.count_by_risk(QuantumRisk::QuantumVulnerable);
    let w = inv.count_by_risk(QuantumRisk::QuantumWeakened);
    let sf = inv.count_by_risk(QuantumRisk::QuantumSafe);
    let _ = writeln!(out, "{}", "Summary".bold().underline());
    let _ = writeln!(
        out,
        "  Algorithms: {} vulnerable, {} weakened, {} safe | certificates: {} | keys: {} | libraries: {}",
        v.to_string().red().bold(),
        w.to_string().yellow().bold(),
        sf.to_string().green().bold(),
        inv.certificates.len(),
        inv.keys.len(),
        inv.libraries.len()
    );
    let pq_kem = if inv.has_pqc_kem() {
        "yes".green()
    } else {
        "no".red()
    };
    let pq_sig = if inv.has_pqc_signature() {
        "yes".green()
    } else {
        "no".red()
    };
    let _ = writeln!(
        out,
        "  PQC / hybrid key exchange: {pq_kem}   PQC signatures: {pq_sig}"
    );
    let verdict = match inv.readiness() {
        Readiness::NoCrypto => "NO CRYPTOGRAPHY FOUND".dimmed(),
        Readiness::Ready => "PQC READY".green().bold(),
        Readiness::InTransition => {
            "IN TRANSITION (hybrid / PQC present alongside vulnerable crypto)"
                .yellow()
                .bold()
        }
        Readiness::NotReady => "NOT READY (quantum-vulnerable crypto, no PQC detected)"
            .red()
            .bold(),
    };
    let _ = writeln!(out, "  PQC readiness: {verdict}");
    out
}
