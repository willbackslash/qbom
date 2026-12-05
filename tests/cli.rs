//! End-to-end tests driving the `qbom` binary against synthetic inputs.

use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn qbom(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_qbom"))
        .args(args)
        .output()
        .expect("run qbom");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).unwrap(),
    )
}

fn scan_json(target: &Path) -> Value {
    let (code, stdout) = qbom(&["scan", target.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code, 0, "{stdout}");
    serde_json::from_str(&stdout).expect("valid JSON")
}

fn components<'a>(bom: &'a Value, asset_type: &str) -> Vec<&'a Value> {
    bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["cryptoProperties"]["assetType"] == asset_type)
        .collect()
}

fn algorithm_names(bom: &Value) -> Vec<String> {
    components(bom, "algorithm")
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_string())
        .collect()
}

fn tar_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (path, data) in files {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, path, *data).unwrap();
    }
    b.into_inner().unwrap()
}

/// Layer tar where `link` is a hard link to `target` (as Docker exports a
/// `cp` + `ln` done in the same RUN).
fn tar_with_hardlink(target: &str, data: &[u8], link: &str) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(data.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    b.append_data(&mut h, target, data).unwrap();
    let mut l = tar::Header::new_gnu();
    l.set_entry_type(tar::EntryType::Link);
    l.set_size(0);
    l.set_mode(0o644);
    b.append_link(&mut l, link, target).unwrap();
    b.into_inner().unwrap()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

const SSHD: &[u8] = b"KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\nCiphers aes256-gcm@openssh.com\n";
const NGINX: &[u8] = b"ssl_protocols TLSv1 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n";

fn image_layers() -> (Vec<u8>, Vec<u8>) {
    let cert = std::fs::read(fixture("rsa2048.pem")).unwrap();
    let key = std::fs::read(fixture("ed25519.key")).unwrap();
    let layer0 = tar_bytes(&[
        ("etc/ssl/certs/rsa.pem", &cert),
        ("etc/ssh/sshd_config", SSHD),
        ("root/.ssh/ed25519.key", &key),
    ]);
    // Layer 1 deletes the certificate and adds an nginx config.
    let layer1 = gzip(&tar_bytes(&[
        ("etc/ssl/certs/.wh.rsa.pem", b""),
        ("etc/nginx/nginx.conf", NGINX),
    ]));
    (layer0, layer1)
}

fn assert_image_bom(bom: &Value) {
    assert_eq!(bom["specVersion"], "1.6");
    assert_eq!(bom["metadata"]["component"]["type"], "container");
    // Whiteout removed the certificate.
    assert!(
        components(bom, "certificate").is_empty(),
        "deleted cert must not be reported"
    );
    let names = algorithm_names(bom);
    for expected in [
        "Ed25519",
        "sntrup761x25519",
        "X25519",
        "AES-256-GCM",
        "X25519MLKEM768",
    ] {
        assert!(
            names.contains(&expected.to_string()),
            "missing {expected} in {names:?}"
        );
    }
    assert!(
        !names.iter().any(|n| n.starts_with("RSA")),
        "RSA came only from the deleted cert: {names:?}"
    );
    // Private key reported as related crypto material.
    let keys = components(bom, "related-crypto-material");
    assert!(keys.iter().any(
        |k| k["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"] == "private-key"
    ));
    // TLS protocol with legacy version flagged.
    let protos = components(bom, "protocol");
    assert!(
        protos
            .iter()
            .any(|p| p["cryptoProperties"]["protocolProperties"]["type"] == "tls")
    );
    assert_eq!(
        bom["metadata"]["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == "qbom:pqc-readiness")
            .unwrap()["value"],
        "IN_TRANSITION"
    );
}

#[test]
fn docker_save_archive_with_whiteouts() {
    let dir = tempfile::tempdir().unwrap();
    let (layer0, layer1) = image_layers();
    let manifest = br#"[{"Config":"config.json","RepoTags":["test:latest"],"Layers":["aaa/layer.tar","bbb/layer.tar"]}]"#;
    let outer = tar_bytes(&[
        ("manifest.json", manifest),
        ("config.json", b"{}"),
        ("aaa/layer.tar", &layer0),
        ("bbb/layer.tar", &layer1),
    ]);
    let path = dir.path().join("image.tar");
    std::fs::write(&path, outer).unwrap();
    assert_image_bom(&scan_json(&path));

    // Same image, gzip-compressed as a whole (`docker save | gzip`).
    let gz = dir.path().join("image.tar.gz");
    std::fs::write(&gz, gzip(&std::fs::read(&path).unwrap())).unwrap();
    assert_image_bom(&scan_json(&gz));
}

#[test]
fn oci_layout_archive() {
    let dir = tempfile::tempdir().unwrap();
    let (layer0, layer1) = image_layers();
    let layer1_zstd = zstd::encode_all(&*flate2_decode(&layer1), 3).unwrap();
    let manifest =
        br#"{"schemaVersion":2,"layers":[{"digest":"sha256:l0"},{"digest":"sha256:l1"}]}"#;
    let index = br#"{"schemaVersion":2,"manifests":[{"digest":"sha256:m1"}]}"#;
    let outer = tar_bytes(&[
        ("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#),
        ("index.json", index),
        ("blobs/sha256/m1", manifest),
        ("blobs/sha256/l0", &layer0),
        ("blobs/sha256/l1", &layer1_zstd),
    ]);
    let path = dir.path().join("oci.tar");
    std::fs::write(&path, outer).unwrap();
    let bom = scan_json(&path);
    assert_image_bom(&bom);
    // Files carry their layer digest.
    let files: Vec<_> = bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["type"] == "file")
        .collect();
    assert!(
        files
            .iter()
            .any(|f| f["properties"][0]["value"] == "sha256:l1")
    );
}

fn flate2_decode(gz: &[u8]) -> Vec<u8> {
    use std::io::Read;
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(gz)
        .read_to_end(&mut out)
        .unwrap();
    out
}

#[test]
fn certificates_in_directory() {
    let bom = scan_json(&fixture(""));
    let certs = components(&bom, "certificate");
    assert_eq!(
        certs.len(),
        2,
        "rsa2048.pem and rsa2048.der dedupe, plus ecp384.pem"
    );
    let rsa = certs
        .iter()
        .find(|c| c["name"] == "rsa.example.com")
        .unwrap();
    let props = &rsa["cryptoProperties"]["certificateProperties"];
    assert_eq!(props["certificateFormat"], "X.509");
    assert!(
        props["signatureAlgorithmRef"]
            .as_str()
            .unwrap()
            .contains("sha256withrsa")
    );
    // Referenced public key component exists.
    let pk_ref = props["subjectPublicKeyRef"].as_str().unwrap();
    assert!(
        bom["components"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["bom-ref"] == pk_ref)
    );
    let names = algorithm_names(&bom);
    assert!(names.contains(&"RSA-2048".to_string()));
    assert!(names.contains(&"ECDSA-P384".to_string()));
    // Every bom-ref is unique.
    let mut refs: Vec<&str> = bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["bom-ref"].as_str().unwrap())
        .collect();
    let n = refs.len();
    refs.sort();
    refs.dedup();
    assert_eq!(n, refs.len(), "duplicate bom-refs");
}

#[test]
fn fail_on_gate_and_output_file() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("cbom.json");
    let (code, _) = qbom(&[
        "scan",
        fixture("rsa2048.pem").to_str().unwrap(),
        "--fail-on",
        "vulnerable",
        "-o",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 2);
    let bom: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");

    let cfg = dir.path().join("sshd_config");
    std::fs::write(&cfg, b"Ciphers aes256-gcm@openssh.com\n").unwrap();
    let (code, _) = qbom(&["scan", cfg.to_str().unwrap(), "--fail-on", "weakened"]);
    assert_eq!(code, 0);
}

#[test]
fn hard_link_survives_deleted_target() {
    let dir = tempfile::tempdir().unwrap();
    let cert = std::fs::read(fixture("ecp384.pem")).unwrap();
    let layer0 = tar_with_hardlink("opt/certs/ec.pem", &cert, "opt/linked-ec.pem");
    let layer1 = tar_bytes(&[("opt/certs/.wh.ec.pem", b"")]);
    let manifest = br#"[{"Layers":["l0/layer.tar","l1/layer.tar"]}]"#;
    let outer = tar_bytes(&[
        ("manifest.json", manifest),
        ("l0/layer.tar", &layer0),
        ("l1/layer.tar", &layer1),
    ]);
    let path = dir.path().join("image.tar");
    std::fs::write(&path, outer).unwrap();
    let bom = scan_json(&path);
    let certs = components(&bom, "certificate");
    assert_eq!(
        certs.len(),
        1,
        "the certificate is still reachable through the hard link"
    );
    let locations: Vec<&str> = certs[0]["evidence"]["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["location"].as_str().unwrap())
        .collect();
    assert_eq!(
        locations,
        vec!["/opt/linked-ec.pem"],
        "deleted name must not be reported"
    );
}
