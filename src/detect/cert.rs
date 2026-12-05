//! Certificate & key inspector: X.509 certificates, PKCS#1/PKCS#8/SEC1/SPKI keys,
//! OpenSSH private keys and OpenSSH public keys.

use crate::algorithms::{self, decode_oid};
use crate::classify::FileKind;
use crate::model::{AlgorithmUse, Asset, CertificateInfo, Finding, KeyInfo, Location, Method};
use base64::Engine;
use chrono::{DateTime, Utc};
use x509_parser::prelude::*;

pub fn inspect(data: &[u8], kind: FileKind, loc: &Location) -> Vec<Finding> {
    match kind {
        FileKind::Pem => inspect_pem(data, loc),
        FileKind::Der => inspect_der(data, loc, "der"),
        FileKind::SshPublicKey => inspect_ssh_pubkeys(data, loc),
        _ => Vec::new(),
    }
}

fn inspect_pem(data: &[u8], loc: &Location) -> Vec<Finding> {
    let mut out = Vec::new();
    // PEM files may contain arbitrary text before / between blocks; feed the
    // iterator one block at a time starting at each BEGIN marker.
    let mut rest = data;
    while let Some(start) = find(rest, b"-----BEGIN ") {
        let block = &rest[start..];
        let end_rel = find(block, b"-----END ")
            .and_then(|e| find(&block[e + 9..], b"-----").map(|x| e + 9 + x + 5));
        let Some(end) = end_rel else { break };
        let line = 1 + data[..data.len() - rest.len() + start]
            .iter()
            .filter(|b| **b == b'\n')
            .count();
        if let Some(Ok(pem)) = Pem::iter_from_buffer(&block[..end]).next() {
            let mut fs = inspect_pem_block(&pem.label, &pem.contents, loc);
            for f in &mut fs {
                f.line = Some(line);
            }
            out.extend(fs);
        }
        rest = &block[end..];
    }
    out
}

fn inspect_pem_block(label: &str, der: &[u8], loc: &Location) -> Vec<Finding> {
    match label {
        "CERTIFICATE" | "TRUSTED CERTIFICATE" | "X509 CERTIFICATE" => {
            certificate(der, loc, "pem").into_iter().collect()
        }
        "RSA PRIVATE KEY" => vec![key(
            loc,
            "private-key",
            rsa_pkcs1_bits(der).map(|b| ("RSA", Some(b))),
            "PKCS#1",
            false,
        )],
        "RSA PUBLIC KEY" => vec![key(
            loc,
            "public-key",
            rsa_pkcs1_pub_bits(der).map(|b| ("RSA", Some(b))),
            "PKCS#1",
            false,
        )],
        "DSA PRIVATE KEY" => vec![key(
            loc,
            "private-key",
            Some(("DSA", None)),
            "OpenSSL",
            false,
        )],
        "EC PRIVATE KEY" => vec![key(
            loc,
            "private-key",
            Some((sec1_curve(der).unwrap_or("ECDSA"), None)),
            "SEC1",
            false,
        )],
        "PRIVATE KEY" => vec![pkcs8(der, loc)],
        "ENCRYPTED PRIVATE KEY" => vec![key(loc, "private-key", None, "PKCS#8", true)],
        "PUBLIC KEY" => spki(der, loc).into_iter().collect(),
        "OPENSSH PRIVATE KEY" => vec![openssh_private(der, loc)],
        "DH PARAMETERS" => Finding::algorithm("DH", loc, Method::KeyMaterial, "DH PARAMETERS")
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

fn inspect_der(data: &[u8], loc: &Location, format: &'static str) -> Vec<Finding> {
    if let Some(f) = certificate(data, loc, format) {
        return vec![f];
    }
    if let Some(f) = spki(data, loc) {
        return vec![f];
    }
    if let Some((oid, _, _)) = pkcs8_parts(data)
        && algorithms::by_oid_str(&oid).is_some()
    {
        return vec![pkcs8(data, loc)];
    }
    Vec::new()
}

fn key(
    loc: &Location,
    kind: &'static str,
    algo: Option<(&str, Option<u32>)>,
    format: &'static str,
    encrypted: bool,
) -> Finding {
    let algorithm = algo.and_then(|(id, bits)| AlgorithmUse::with_bits(id, bits));
    let ev = format!(
        "{} {}{}",
        format,
        kind,
        algorithm
            .map(|a| format!(" ({})", a.name()))
            .unwrap_or_default()
    );
    Finding::new(
        Asset::Key(KeyInfo {
            kind,
            algorithm,
            format,
            encrypted,
        }),
        loc,
        Method::KeyMaterial,
        ev,
    )
}

// --------------------------------------------------------------------------
// X.509
// --------------------------------------------------------------------------

/// Resolve a SubjectPublicKeyInfo to an algorithm use (with key size / curve).
fn spki_algorithm(spki: &SubjectPublicKeyInfo) -> (Option<AlgorithmUse>, String) {
    let oid = spki.algorithm.algorithm.to_id_string();
    let param_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .filter(|p| p.tag() == x509_parser::der_parser::asn1_rs::Tag::Oid)
        .and_then(|p| decode_oid(p.data));
    let bits = spki
        .parsed()
        .map(|k| k.key_size() as u32)
        .ok()
        .filter(|b| *b > 0);
    let algo = match oid.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => AlgorithmUse::with_bits("RSA", bits),
        "1.2.840.10040.4.1" => AlgorithmUse::with_bits("DSA", bits),
        "1.2.840.10045.2.1" => match param_oid
            .as_deref()
            .and_then(algorithms::ecdsa_for_curve_oid)
        {
            Some(id) => AlgorithmUse::new(id),
            None => AlgorithmUse::new("ECDSA"),
        },
        other => algorithms::by_oid_str(other).map(|def| AlgorithmUse {
            def,
            key_bits: None,
        }),
    };
    (algo, oid)
}

fn asn1_time(t: &ASN1Time) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(t.timestamp(), 0)
}

fn certificate(der: &[u8], loc: &Location, format: &'static str) -> Option<Finding> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    let (public_key, public_key_oid) = spki_algorithm(cert.public_key());
    let signature_oid = cert.signature_algorithm.algorithm.to_id_string();
    let signature = algorithms::by_oid_str(&signature_oid).map(|def| AlgorithmUse {
        def,
        key_bits: None,
    });
    let info = CertificateInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial: cert.raw_serial_as_string(),
        not_before: asn1_time(&cert.validity().not_before),
        not_after: asn1_time(&cert.validity().not_after),
        public_key,
        public_key_oid,
        signature,
        signature_oid,
        format,
    };
    let ev = format!("X.509 subject=\"{}\"", info.subject);
    Some(Finding::new(
        Asset::Certificate(Box::new(info)),
        loc,
        Method::Certificate,
        ev,
    ))
}

fn spki(der: &[u8], loc: &Location) -> Option<Finding> {
    let (rest, spki) = SubjectPublicKeyInfo::from_der(der).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let (algorithm, _) = spki_algorithm(&spki);
    let ev = format!(
        "SPKI public-key{}",
        algorithm
            .map(|a| format!(" ({})", a.name()))
            .unwrap_or_default()
    );
    Some(Finding::new(
        Asset::Key(KeyInfo {
            kind: "public-key",
            algorithm,
            format: "SPKI",
            encrypted: false,
        }),
        loc,
        Method::KeyMaterial,
        ev,
    ))
}

// --------------------------------------------------------------------------
// Minimal DER reader for key structures
// --------------------------------------------------------------------------

/// Read one TLV, returning (tag, content, remaining).
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l0 = *b.get(1)?;
    let (len, hdr) = if l0 & 0x80 == 0 {
        (l0 as usize, 2)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let content = b.get(hdr..hdr + len)?;
    Some((tag, content, &b[hdr + len..]))
}

fn integer_bits(content: &[u8]) -> u32 {
    let trimmed: &[u8] = {
        let i = content
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(content.len());
        &content[i..]
    };
    match trimmed.first() {
        Some(first) => (trimmed.len() as u32 - 1) * 8 + (8 - first.leading_zeros()),
        None => 0,
    }
}

/// RSAPrivateKey ::= SEQUENCE { version, modulus, ... }
fn rsa_pkcs1_bits(der: &[u8]) -> Option<u32> {
    let (0x30, seq, _) = tlv(der)? else {
        return None;
    };
    let (0x02, _, rest) = tlv(seq)? else {
        return None;
    };
    let (0x02, n, _) = tlv(rest)? else {
        return None;
    };
    Some(integer_bits(n))
}

/// RSAPublicKey ::= SEQUENCE { modulus, publicExponent }
fn rsa_pkcs1_pub_bits(der: &[u8]) -> Option<u32> {
    let (0x30, seq, _) = tlv(der)? else {
        return None;
    };
    let (0x02, n, _) = tlv(seq)? else { return None };
    Some(integer_bits(n))
}

/// ECPrivateKey ::= SEQUENCE { version, privateKey OCTET STRING, [0] parameters, ... }
fn sec1_curve(der: &[u8]) -> Option<&'static str> {
    let (0x30, seq, _) = tlv(der)? else {
        return None;
    };
    let (_, _, rest) = tlv(seq)?; // version
    let (_, _, mut rest) = tlv(rest)?; // private key
    while !rest.is_empty() {
        let (tag, content, r) = tlv(rest)?;
        if tag == 0xa0 {
            let (0x06, oid, _) = tlv(content)? else {
                return None;
            };
            return algorithms::ecdsa_for_curve_oid(&decode_oid(oid)?);
        }
        rest = r;
    }
    None
}

/// PrivateKeyInfo ::= SEQUENCE { version, AlgorithmIdentifier, OCTET STRING key }
/// Returns (algorithm OID, parameter OID, inner key bytes).
fn pkcs8_parts(der: &[u8]) -> Option<(String, Option<String>, &[u8])> {
    let (0x30, seq, _) = tlv(der)? else {
        return None;
    };
    let (0x02, _, rest) = tlv(seq)? else {
        return None;
    };
    let (0x30, alg, rest) = tlv(rest)? else {
        return None;
    };
    let (0x04, key, _) = tlv(rest)? else {
        return None;
    };
    let (0x06, oid, params) = tlv(alg)? else {
        return None;
    };
    let param_oid = match tlv(params) {
        Some((0x06, p, _)) => decode_oid(p),
        _ => None,
    };
    Some((decode_oid(oid)?, param_oid, key))
}

fn pkcs8(der: &[u8], loc: &Location) -> Finding {
    let algo = pkcs8_parts(der).and_then(|(oid, param, inner)| -> Option<(&str, Option<u32>)> {
        match oid.as_str() {
            "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
                Some(("RSA", rsa_pkcs1_bits(inner)))
            }
            "1.2.840.10045.2.1" => Some((
                param
                    .as_deref()
                    .and_then(algorithms::ecdsa_for_curve_oid)
                    .unwrap_or("ECDSA"),
                None,
            )),
            "1.2.840.10040.4.1" => Some(("DSA", None)),
            other => algorithms::by_oid_str(other).map(|d| (d.id, None)),
        }
    });
    key(loc, "private-key", algo, "PKCS#8", false)
}

// --------------------------------------------------------------------------
// OpenSSH
// --------------------------------------------------------------------------

struct SshReader<'a>(&'a [u8]);

impl<'a> SshReader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let v = u32::from_be_bytes(self.0.get(..4)?.try_into().ok()?);
        self.0 = &self.0[4..];
        Some(v)
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        let s = self.0.get(..n)?;
        self.0 = &self.0[n..];
        Some(s)
    }
}

/// Map an SSH public key blob to (algorithm id, key bits).
fn ssh_key_blob(blob: &[u8]) -> Option<(&'static str, Option<u32>)> {
    let mut r = SshReader(blob);
    let t = std::str::from_utf8(r.string()?).ok()?;
    Some(match t {
        "ssh-rsa" => {
            let _e = r.string()?;
            let n = r.string()?;
            ("RSA", Some(integer_bits(n)))
        }
        "ssh-dss" => ("DSA", None),
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => ("Ed25519", None),
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => ("ECDSA-P256", None),
        "ecdsa-sha2-nistp384" => ("ECDSA-P384", None),
        "ecdsa-sha2-nistp521" => ("ECDSA-P521", None),
        "ssh-mldsa65" | "ssh-mldsa-65" => ("ML-DSA-65", None),
        _ => return None,
    })
}

fn openssh_private(der: &[u8], loc: &Location) -> Finding {
    let parsed = (|| {
        let body = der.strip_prefix(b"openssh-key-v1\0")?;
        let mut r = SshReader(body);
        let cipher = r.string()?;
        let _kdf = r.string()?;
        let _kdfopts = r.string()?;
        let _n = r.u32()?;
        let pubkey = r.string()?;
        Some((ssh_key_blob(pubkey), cipher != b"none"))
    })();
    let (algo, encrypted) = match parsed {
        Some((a, e)) => (a, e),
        None => (None, false),
    };
    key(loc, "private-key", algo, "OpenSSH", encrypted)
}

fn inspect_ssh_pubkeys(data: &[u8], loc: &Location) -> Vec<Finding> {
    let text = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Find the base64 blob: the token after a known key type.
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(pos) = tokens.iter().position(|t| {
            t.starts_with("ssh-") || t.starts_with("ecdsa-sha2-") || t.starts_with("sk-")
        }) else {
            continue;
        };
        let Some(b64) = tokens.get(pos + 1) else {
            continue;
        };
        let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(b64) else {
            continue;
        };
        let algo = ssh_key_blob(&blob);
        out.push(key(loc, "public-key", algo, "OpenSSH", false).at_line(i + 1));
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_integer_bits() {
        assert_eq!(integer_bits(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(integer_bits(&[0x01]), 1);
        assert_eq!(integer_bits(&[0x7f, 0xff]), 15);
    }
}
