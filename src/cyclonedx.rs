//! CycloneDX 1.6 CBOM writer.

use crate::algorithms::QuantumRisk;
use crate::inventory::*;
use crate::model::{AlgorithmUse, ScanResult};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

pub const SPEC_VERSION: &str = "1.6";

fn prop(name: &str, value: impl Into<String>) -> Value {
    json!({ "name": name, "value": value.into() })
}

fn occurrences(o: &Occurrences) -> Value {
    let list: Vec<Value> = o
        .iter()
        .map(|occ| {
            let mut m = Map::new();
            m.insert("location".into(), json!(occ.location.path));
            if let Some(l) = occ.line {
                m.insert("line".into(), json!(l));
            }
            if let Some(off) = occ.offset {
                m.insert("offset".into(), json!(off));
            }
            let methods: Vec<&str> = occ.methods.iter().map(|m| m.as_str()).collect();
            let mut ctx = format!("[{}] {}", methods.join(","), occ.evidence.join("; "));
            if let Some(layer) = &occ.location.layer {
                ctx = format!("layer {layer}: {ctx}");
            }
            m.insert("additionalContext".into(), json!(ctx));
            Value::Object(m)
        })
        .collect();
    json!({ "occurrences": list })
}

fn algorithm_component(e: &AlgorithmEntry) -> Value {
    let d = e.algo.def;
    let mut ap = Map::new();
    ap.insert("primitive".into(), json!(d.primitive.as_str()));
    let ps = e
        .algo
        .key_bits
        .map(|b| b.to_string())
        .or(d.parameter_set.map(str::to_string));
    if let Some(ps) = ps {
        ap.insert("parameterSetIdentifier".into(), json!(ps));
    }
    if let Some(c) = d.curve {
        ap.insert("curve".into(), json!(c));
    }
    if let Some(m) = d.mode {
        ap.insert("mode".into(), json!(m));
    }
    ap.insert("executionEnvironment".into(), json!("software-plain-ram"));
    ap.insert("implementationPlatform".into(), json!("unknown"));
    ap.insert("certificationLevel".into(), json!(["none"]));
    if let Some(bits) = classical_bits(&e.algo) {
        ap.insert("classicalSecurityLevel".into(), json!(bits));
    }
    ap.insert(
        "nistQuantumSecurityLevel".into(),
        json!(d.nist_quantum_level),
    );

    let mut cp = json!({ "assetType": "algorithm", "algorithmProperties": ap });
    if let Some(oid) = d.oids.first() {
        cp["oid"] = json!(oid);
    }
    let methods: Vec<&str> = e.occurrences.methods().iter().map(|m| m.as_str()).collect();
    let confidence = e
        .occurrences
        .methods()
        .iter()
        .map(|m| m.confidence())
        .fold(0.0f32, f32::max);
    json!({
        "type": "cryptographic-asset",
        "bom-ref": algorithm_ref(&e.algo),
        "name": e.algo.name(),
        "cryptoProperties": cp,
        "evidence": occurrences(&e.occurrences),
        "properties": [
            prop("qbom:quantum-risk", d.risk.as_str()),
            prop("qbom:family", d.family),
            prop("qbom:detection-methods", methods.join(",")),
            prop("qbom:confidence", format!("{confidence:.1}")),
            prop("qbom:note", d.note),
        ],
    })
}

/// Classical security in bits; derived from key size for RSA/DSA/DH.
fn classical_bits(a: &AlgorithmUse) -> Option<u32> {
    if let Some(b) = a.def.classical_bits {
        return Some(u32::from(b));
    }
    let bits = a.key_bits?;
    if !matches!(a.def.family, "RSA" | "DSA" | "DH") {
        return None;
    }
    // NIST SP 800-57 equivalences.
    Some(match bits {
        0..=1023 => 0,
        1024..=2047 => 80,
        2048..=3071 => 112,
        3072..=7679 => 128,
        7680..=15359 => 192,
        _ => 256,
    })
}

fn certificate_component(
    e: &CertificateEntry,
    inv: &Inventory,
    out: &mut Vec<Value>,
    keys_done: &mut BTreeSet<String>,
) -> Value {
    let c = &e.info;
    let mut props = Map::new();
    props.insert("subjectName".into(), json!(c.subject));
    props.insert("issuerName".into(), json!(c.issuer));
    if let Some(t) = c.not_before {
        props.insert("notValidBefore".into(), json!(t.to_rfc3339()));
    }
    if let Some(t) = c.not_after {
        props.insert("notValidAfter".into(), json!(t.to_rfc3339()));
    }
    if let Some(sig) = &c.signature {
        let r = algorithm_ref(sig);
        if inv.algorithms.contains_key(&r) {
            props.insert("signatureAlgorithmRef".into(), json!(r));
        }
    }
    if let Some(pk) = &c.public_key {
        // Public keys inside certificates are modelled as related crypto material.
        let key_ref = format!("crypto/public-key/{}", slug(&pk.name()));
        if keys_done.insert(key_ref.clone()) {
            let mut rp = json!({ "type": "public-key", "format": "X.509 SubjectPublicKeyInfo" });
            let ar = algorithm_ref(pk);
            if inv.algorithms.contains_key(&ar) {
                rp["algorithmRef"] = json!(ar);
            }
            if let Some(b) = pk.key_bits {
                rp["size"] = json!(b);
            }
            out.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": key_ref,
                "name": format!("{} public key", pk.name()),
                "cryptoProperties": { "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rp },
                "properties": [prop("qbom:quantum-risk", pk.def.risk.as_str())],
            }));
        }
        props.insert("subjectPublicKeyRef".into(), json!(key_ref));
    }
    props.insert("certificateFormat".into(), json!("X.509"));
    props.insert("certificateExtension".into(), json!(c.format));

    let name = c
        .subject
        .split(", ")
        .find_map(|p| p.strip_prefix("CN="))
        .map(str::to_string)
        .unwrap_or_else(|| c.subject.clone());
    let expired = c.not_after.is_some_and(|t| t < chrono::Utc::now());
    let mut properties = vec![
        prop("qbom:serial", c.serial.clone()),
        prop("qbom:public-key-oid", c.public_key_oid.clone()),
        prop("qbom:signature-oid", c.signature_oid.clone()),
        prop("qbom:expired", expired.to_string()),
    ];
    if let Some(r) = e.risk() {
        properties.push(prop("qbom:quantum-risk", r.as_str()));
    }
    json!({
        "type": "cryptographic-asset",
        "bom-ref": certificate_ref(c),
        "name": name,
        "cryptoProperties": { "assetType": "certificate", "certificateProperties": props },
        "evidence": occurrences(&e.occurrences),
        "properties": properties,
    })
}

fn key_component(r: &str, e: &KeyEntry, inv: &Inventory) -> Value {
    let k = &e.info;
    let mut rp = json!({ "type": k.kind, "format": k.format });
    if let Some(a) = &k.algorithm {
        let ar = algorithm_ref(a);
        if inv.algorithms.contains_key(&ar) {
            rp["algorithmRef"] = json!(ar);
        }
        if let Some(b) = a.key_bits {
            rp["size"] = json!(b);
        }
    }
    let algo = k
        .algorithm
        .map(|a| a.name())
        .unwrap_or_else(|| "unknown".into());
    let mut properties = vec![prop("qbom:encrypted", k.encrypted.to_string())];
    if let Some(a) = &k.algorithm {
        properties.push(prop("qbom:quantum-risk", a.def.risk.as_str()));
    }
    json!({
        "type": "cryptographic-asset",
        "bom-ref": r,
        "name": format!("{algo} {}", k.kind),
        "cryptoProperties": { "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rp },
        "evidence": occurrences(&e.occurrences),
        "properties": properties,
    })
}

fn library_component(r: &str, e: &LibraryEntry) -> Value {
    let l = &e.info;
    let mut c = json!({
        "type": "library",
        "bom-ref": r,
        "name": l.name,
        "evidence": occurrences(&e.occurrences),
        "properties": [prop("qbom:crypto-provider", l.provider)],
    });
    if let Some(v) = &l.version {
        c["version"] = json!(v);
    }
    if let Some(p) = &l.purl {
        c["purl"] = json!(p);
    }
    c
}

fn protocol_component(r: &str, e: &ProtocolEntry, inv: &Inventory) -> Value {
    let p = &e.info;
    let to_refs = |ids: Vec<&'static str>| -> Vec<String> {
        ids.into_iter()
            .filter_map(|id| AlgorithmUse::new(id).map(|a| algorithm_ref(&a)))
            .filter(|r| inv.algorithms.contains_key(r))
            .collect()
    };
    let suites: Vec<Value> = p
        .cipher_suites
        .iter()
        .map(|s| {
            let ids = if p.kind == "ssh" {
                crate::detect::config::ssh_name_to_ids(s)
            } else {
                crate::algorithms::decompose_cipher_suite(s)
            };
            json!({ "name": s, "algorithms": to_refs(ids) })
        })
        .collect();
    let group_refs: Vec<String> = p
        .groups
        .iter()
        .flat_map(|g| {
            if p.kind == "ssh" {
                to_refs(crate::detect::config::ssh_name_to_ids(g))
            } else {
                to_refs(crate::algorithms::group_name_to_id(g).into_iter().collect())
            }
        })
        .collect();
    let mut pp = json!({ "type": p.kind, "cipherSuites": suites, "cryptoRefArray": group_refs });
    if !p.versions.is_empty() {
        pp["version"] = json!(p.versions.join(","));
    }
    let legacy = p
        .versions
        .iter()
        .any(|v| matches!(v.as_str(), "1.0" | "1.1" | "ssl3" | "ssl2"));
    json!({
        "type": "cryptographic-asset",
        "bom-ref": r,
        "name": format!("{} ({})", p.kind.to_uppercase(), e.location.path),
        "cryptoProperties": { "assetType": "protocol", "protocolProperties": pp },
        "evidence": { "occurrences": [{ "location": e.location.path }] },
        "properties": [
            prop("qbom:legacy-protocol-versions", legacy.to_string()),
            prop("qbom:groups", p.groups.join(",")),
        ],
    })
}

/// Build the complete CycloneDX document.
pub fn build(result: &ScanResult, inv: &Inventory) -> Value {
    let mut components: Vec<Value> = Vec::new();
    let mut keys_done = BTreeSet::new();

    for e in inv.algorithms.values() {
        components.push(algorithm_component(e));
    }
    let mut extra = Vec::new();
    for e in inv.certificates.values() {
        components.push(certificate_component(e, inv, &mut extra, &mut keys_done));
    }
    components.extend(extra);
    for (r, e) in &inv.keys {
        components.push(key_component(r, e, inv));
    }
    for (r, e) in &inv.protocols {
        components.push(protocol_component(r, e, inv));
    }
    for (r, e) in &inv.libraries {
        components.push(library_component(r, e));
    }

    // One `file` component per artifact with findings; dependencies record
    // which libraries it links and which crypto assets it provides.
    let mut dependencies = Vec::new();
    let mut file_refs = Vec::new();
    for (loc, f) in &inv.files {
        let r = format!("file/{}", slug(&loc.display()));
        let mut c = json!({ "type": "file", "bom-ref": r, "name": loc.path });
        if let Some(layer) = &loc.layer {
            c["properties"] = json!([prop("qbom:oci-layer", layer.clone())]);
        }
        components.push(c);
        let provides: Vec<&String> = f
            .algorithms
            .iter()
            .chain(&f.certificates)
            .chain(&f.keys)
            .chain(&f.protocols)
            .collect();
        dependencies.push(json!({ "ref": r, "dependsOn": f.libraries, "provides": provides }));
        file_refs.push(r);
    }
    dependencies.insert(0, json!({ "ref": "target", "dependsOn": file_refs }));

    let s = &result.stats;
    let target_type = match result.target_kind {
        "container-image" => "container",
        "file" => "file",
        _ => "application",
    };
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "version": 1,
        "metadata": {
            "timestamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "lifecycles": [{ "phase": "post-build" }],
            "tools": { "components": [{
                "type": "application",
                "name": env!("CARGO_PKG_NAME"),
                "version": env!("CARGO_PKG_VERSION"),
                "description": "Quantum Bill of Materials scanner",
            }]},
            "component": { "type": target_type, "bom-ref": "target", "name": result.target },
            "properties": [
                prop("qbom:target-kind", result.target_kind),
                prop("qbom:pqc-readiness", inv.readiness().as_str()),
                prop("qbom:quantum-vulnerable-count", inv.count_by_risk(QuantumRisk::QuantumVulnerable).to_string()),
                prop("qbom:quantum-weakened-count", inv.count_by_risk(QuantumRisk::QuantumWeakened).to_string()),
                prop("qbom:quantum-safe-count", inv.count_by_risk(QuantumRisk::QuantumSafe).to_string()),
                prop("qbom:files-seen", s.files_seen.to_string()),
                prop("qbom:files-analyzed", s.files_analyzed.to_string()),
                prop("qbom:layers", s.layers.to_string()),
            ],
        },
        "components": components,
        "dependencies": dependencies,
    })
}
