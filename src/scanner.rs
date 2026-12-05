//! Pipeline orchestration: a producer thread streams candidate files out of the
//! target while a rayon pool inspects them concurrently.

use crate::detect;
use crate::ingest::{self, IngestOptions, VirtualFile};
use crate::model::{ScanResult, ScanStats};
use anyhow::Result;
use rayon::prelude::*;
use std::path::Path;
use std::sync::mpsc::sync_channel;

/// Bound on in-flight files, keeping memory use proportional to core count.
fn channel_capacity() -> usize {
    rayon::current_num_threads() * 4
}

pub fn scan(target: &Path, opts: &IngestOptions) -> Result<ScanResult> {
    let (tx, rx) = sync_channel::<VirtualFile>(channel_capacity());

    let (kind, stats, mut findings) = std::thread::scope(|s| {
        let producer = s.spawn(move || {
            let mut stats = ScanStats::default();
            let r = ingest::ingest(target, opts, &mut stats, &mut |vf| {
                let _ = tx.send(vf);
            });
            (r, stats)
        });
        let findings: Vec<_> = rx
            .into_iter()
            .par_bridge()
            .flat_map_iter(|vf| detect::analyze(&vf))
            .collect();
        let (r, stats) = producer.join().expect("ingestion thread panicked");
        r.map(|k| (k, stats, findings))
    })?;

    // Deterministic output regardless of scheduling.
    findings.sort_by(|a, b| {
        (&a.location, a.line, a.offset, &a.evidence).cmp(&(
            &b.location,
            b.line,
            b.offset,
            &b.evidence,
        ))
    });

    Ok(ScanResult {
        target: target.display().to_string(),
        target_kind: kind.as_str(),
        findings,
        stats,
    })
}
