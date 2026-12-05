//! Configuration inspector: sshd/ssh, nginx, OpenSSL and Envoy TLS settings.

use crate::algorithms::{decompose_cipher_suite, group_name_to_id};
use crate::classify::ConfigKind;
use crate::model::{Asset, Finding, Location, Method, ProtocolInfo};

pub fn inspect(data: &[u8], kind: ConfigKind, loc: &Location) -> Vec<Finding> {
    let text = String::from_utf8_lossy(data);
    match kind {
        ConfigKind::Sshd => sshd(&text, loc),
        ConfigKind::Nginx => key_value(&text, loc, NGINX_KEYS, |l| {
            let l = l.trim_end_matches(';');
            l.split_once(char::is_whitespace)
        }),
        ConfigKind::OpenSsl => key_value(&text, loc, OPENSSL_KEYS, |l| l.split_once('=')),
        ConfigKind::Envoy => envoy(&text, loc),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Ciphers,
    Groups,
    Protocols,
    MinProtocol,
}

const NGINX_KEYS: &[(&str, Field)] = &[
    ("ssl_ciphers", Field::Ciphers),
    ("ssl_ecdh_curve", Field::Groups),
    ("ssl_protocols", Field::Protocols),
    ("proxy_ssl_ciphers", Field::Ciphers),
    ("proxy_ssl_protocols", Field::Protocols),
];

const OPENSSL_KEYS: &[(&str, Field)] = &[
    ("cipherstring", Field::Ciphers),
    ("ciphersuites", Field::Ciphers),
    ("groups", Field::Groups),
    ("curves", Field::Groups),
    ("minprotocol", Field::MinProtocol),
];

const ENVOY_KEYS: &[(&str, Field)] = &[
    ("cipher_suites", Field::Ciphers),
    ("ecdh_curves", Field::Groups),
    ("tls_minimum_protocol_version", Field::MinProtocol),
];

#[derive(Default)]
struct Collector {
    findings: Vec<Finding>,
    proto: Option<ProtocolInfo>,
}

impl Collector {
    fn proto(&mut self, kind: &'static str) -> &mut ProtocolInfo {
        self.proto.get_or_insert_with(|| ProtocolInfo {
            kind,
            versions: vec![],
            cipher_suites: vec![],
            groups: vec![],
        })
    }

    fn algo(&mut self, id: &str, loc: &Location, line: usize, ev: &str) {
        if let Some(f) = Finding::algorithm(id, loc, Method::Config, ev) {
            self.findings.push(f.at_line(line));
        }
    }

    fn handle_tls(&mut self, field: Field, key: &str, value: &str, loc: &Location, line: usize) {
        for item in split_list(value) {
            // Exclusions (`!MD5`, `-RSA`) disable algorithms: skip them.
            if item.starts_with('!') || item.starts_with('-') {
                continue;
            }
            let item = item.trim_start_matches('+');
            let ev = format!("{key} {item}");
            match field {
                Field::Ciphers => {
                    let ids = decompose_cipher_suite(item);
                    if !ids.is_empty() {
                        push_unique(&mut self.proto("tls").cipher_suites, item);
                    }
                    for id in ids {
                        self.algo(id, loc, line, &ev);
                    }
                }
                Field::Groups => {
                    if let Some(id) = group_name_to_id(item) {
                        push_unique(&mut self.proto("tls").groups, item);
                        self.algo(id, loc, line, &ev);
                    }
                }
                Field::Protocols | Field::MinProtocol => {
                    if let Some(v) = tls_version(item) {
                        let label = if field == Field::MinProtocol {
                            format!(">={v}")
                        } else {
                            v
                        };
                        push_unique(&mut self.proto("tls").versions, &label);
                    }
                }
            }
        }
    }

    fn finish(mut self, loc: &Location) -> Vec<Finding> {
        if let Some(p) = self.proto.take() {
            let ev = format!("{} configuration", p.kind);
            self.findings
                .push(Finding::new(Asset::Protocol(p), loc, Method::Config, ev));
        }
        self.findings
    }
}

fn push_unique(v: &mut Vec<String>, s: &str) {
    if !v.iter().any(|x| x == s) {
        v.push(s.to_string());
    }
}

fn split_list(value: &str) -> impl Iterator<Item = &str> {
    value
        .split([':', ',', ' ', '\t', '|', '[', ']', '"', '\''])
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn tls_version(s: &str) -> Option<String> {
    let l = s.to_ascii_uppercase().replace('_', ".");
    Some(
        match l.as_str() {
            "TLSV1" | "TLSV1.0" => "1.0",
            "TLSV1.1" => "1.1",
            "TLSV1.2" => "1.2",
            "TLSV1.3" => "1.3",
            "SSLV3" => "ssl3",
            "SSLV2" => "ssl2",
            _ => return None,
        }
        .to_string(),
    )
}

fn strip_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or("").trim()
}

fn key_value(
    text: &str,
    loc: &Location,
    keys: &[(&str, Field)],
    split: impl Fn(&str) -> Option<(&str, &str)>,
) -> Vec<Finding> {
    let mut c = Collector::default();
    for (i, raw) in text.lines().enumerate() {
        let line = strip_comment(raw);
        let Some((k, v)) = split(line) else { continue };
        let k = k.trim();
        let Some((_, field)) = keys.iter().find(|(name, _)| name.eq_ignore_ascii_case(k)) else {
            continue;
        };
        c.handle_tls(*field, k, v.trim().trim_end_matches(';'), loc, i + 1);
    }
    c.finish(loc)
}

fn envoy(text: &str, loc: &Location) -> Vec<Finding> {
    let mut c = Collector::default();
    let mut current: Option<(&str, Field)> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = strip_comment(raw);
        if line.is_empty() {
            continue;
        }
        // YAML list items (`- foo`) or multi-line JSON array items (`"foo",`).
        let json_item = line.starts_with('"') && !line.contains("\":");
        if line.starts_with('-') || json_item || (current.is_some() && line.starts_with(']')) {
            if let Some((k, f)) = current {
                c.handle_tls(
                    f,
                    k,
                    line.trim_start_matches('-').trim().trim_end_matches(','),
                    loc,
                    i + 1,
                );
            }
            continue;
        }
        current = None;
        // `key: value`, `"key": [..]`
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let k = k.trim().trim_matches('"');
        let Some(&(name, field)) = ENVOY_KEYS.iter().find(|(n, _)| *n == k) else {
            continue;
        };
        let v = v.trim().trim_end_matches(',');
        if v.is_empty() || v == "[" {
            current = Some((name, field));
        } else {
            c.handle_tls(field, name, v, loc, i + 1);
        }
    }
    c.finish(loc)
}

fn sshd(text: &str, loc: &Location) -> Vec<Finding> {
    const KEYS: &[&str] = &[
        "kexalgorithms",
        "ciphers",
        "macs",
        "hostkeyalgorithms",
        "pubkeyacceptedalgorithms",
        "pubkeyacceptedkeytypes",
        "casignaturealgorithms",
        "hostbasedacceptedalgorithms",
    ];
    let mut c = Collector::default();
    for (i, raw) in text.lines().enumerate() {
        let line = strip_comment(raw);
        let Some((k, v)) = line.split_once(|ch: char| ch.is_whitespace() || ch == '=') else {
            continue;
        };
        let key = k.to_ascii_lowercase();
        if !KEYS.contains(&key.as_str()) {
            continue;
        }
        for item in v
            .split(',')
            .map(|s| s.trim().trim_matches('=').trim())
            .filter(|s| !s.is_empty())
        {
            if item.starts_with('-') {
                continue;
            }
            let item = item.trim_start_matches(['+', '^']);
            let ids = ssh_name_to_ids(item);
            if !ids.is_empty() {
                let p = c.proto("ssh");
                match key.as_str() {
                    "kexalgorithms" => push_unique(&mut p.groups, item),
                    "ciphers" | "macs" => push_unique(&mut p.cipher_suites, item),
                    _ => {}
                }
            }
            for id in ids {
                c.algo(id, loc, i + 1, &format!("{k} {item}"));
            }
        }
    }
    if let Some(p) = c.proto.as_mut() {
        p.versions = vec!["2".to_string()];
    }
    c.finish(loc)
}

/// Map an OpenSSH algorithm name to algorithm ids.
pub fn ssh_name_to_ids(name: &str) -> Vec<&'static str> {
    let n = name.trim().to_ascii_lowercase();
    let n = n.replace("-cert-v01@openssh.com", "");
    let n = n.as_str();
    let v: &[&'static str] = match n {
        _ if n.starts_with("mlkem768x25519") => &["X25519MLKEM768"],
        _ if n.starts_with("sntrup761x25519") => &["sntrup761x25519"],
        _ if n.starts_with("curve25519-sha256") => &["X25519", "SHA-256"],
        "ecdh-sha2-nistp256" => &["ECDH-P256", "SHA-256"],
        "ecdh-sha2-nistp384" => &["ECDH-P384", "SHA-384"],
        "ecdh-sha2-nistp521" => &["ECDH-P521", "SHA-512"],
        _ if n.starts_with("diffie-hellman-") && n.ends_with("sha1") => &["DH", "SHA-1"],
        _ if n.starts_with("diffie-hellman-") && n.ends_with("sha256") => &["DH", "SHA-256"],
        _ if n.starts_with("diffie-hellman-") && n.ends_with("sha512") => &["DH", "SHA-512"],
        _ if n.starts_with("diffie-hellman-") => &["DH"],
        "aes128-ctr" | "aes128-cbc" => &["AES-128"],
        "aes192-ctr" | "aes192-cbc" => &["AES-192"],
        "aes256-ctr" | "aes256-cbc" => &["AES-256"],
        "aes128-gcm@openssh.com" => &["AES-128-GCM"],
        "aes256-gcm@openssh.com" => &["AES-256-GCM"],
        "chacha20-poly1305@openssh.com" => &["ChaCha20-Poly1305"],
        "3des-cbc" => &["3DES"],
        _ if n.starts_with("arcfour") => &["RC4"],
        _ if n.starts_with("hmac-sha1") => &["HMAC-SHA1"],
        _ if n.starts_with("hmac-md5") => &["HMAC-MD5"],
        _ if n.starts_with("hmac-sha2-256") => &["HMAC-SHA256"],
        _ if n.starts_with("hmac-sha2-512") => &["HMAC-SHA512"],
        "ssh-rsa" => &["RSA", "SHA-1"],
        "rsa-sha2-256" => &["RSA", "SHA-256"],
        "rsa-sha2-512" => &["RSA", "SHA-512"],
        "ssh-dss" => &["DSA"],
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => &["Ed25519"],
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => &["ECDSA-P256"],
        "ecdsa-sha2-nistp384" => &["ECDSA-P384"],
        "ecdsa-sha2-nistp521" => &["ECDSA-P521"],
        _ => &[],
    };
    v.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(f: &[Finding]) -> Vec<String> {
        f.iter()
            .filter_map(|f| match &f.asset {
                Asset::Algorithm(a) => Some(a.name()),
                _ => None,
            })
            .collect()
    }

    fn loc() -> Location {
        Location {
            path: "cfg".into(),
            layer: None,
        }
    }

    #[test]
    fn sshd_config() {
        let cfg = "# comment\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256,-diffie-hellman-group1-sha1\nCiphers aes256-gcm@openssh.com,3des-cbc\nMACs hmac-sha1\n";
        let f = inspect(cfg.as_bytes(), ConfigKind::Sshd, &loc());
        let n = names(&f);
        assert!(n.contains(&"X25519MLKEM768".into()));
        assert!(n.contains(&"X25519".into()));
        assert!(n.contains(&"3DES".into()));
        assert!(n.contains(&"HMAC-SHA1".into()));
        assert!(
            !n.contains(&"DH".into()),
            "excluded algorithms must not be reported"
        );
        assert!(f.iter().any(|f| matches!(f.asset, Asset::Protocol(_))));
    }

    #[test]
    fn nginx_conf() {
        let cfg = "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:!MD5:DES-CBC3-SHA';\n  ssl_ecdh_curve X25519MLKEM768:prime256v1;\n}\n";
        let f = inspect(cfg.as_bytes(), ConfigKind::Nginx, &loc());
        let n = names(&f);
        assert!(n.contains(&"AES-128-GCM".into()));
        assert!(n.contains(&"3DES".into()));
        assert!(n.contains(&"X25519MLKEM768".into()));
        assert!(n.contains(&"ECDH-P256".into()));
        assert!(!n.contains(&"MD5".into()));
        let p = f.iter().find_map(|f| match &f.asset {
            Asset::Protocol(p) => Some(p.clone()),
            _ => None,
        });
        assert_eq!(p.unwrap().versions, vec!["1.2", "1.3"]);
    }

    #[test]
    fn envoy_yaml() {
        let cfg = "tls_params:\n  tls_minimum_protocol_version: TLSv1_2\n  cipher_suites:\n  - \"[ECDHE-ECDSA-AES128-GCM-SHA256|ECDHE-ECDSA-CHACHA20-POLY1305]\"\n  - ECDHE-RSA-AES256-GCM-SHA384\n  ecdh_curves: [X25519, P-256]\n";
        let n = names(&inspect(cfg.as_bytes(), ConfigKind::Envoy, &loc()));
        assert!(n.contains(&"ChaCha20-Poly1305".into()));
        assert!(n.contains(&"AES-256-GCM".into()));
        assert!(n.contains(&"X25519".into()));
        assert!(n.contains(&"ECDH-P256".into()));
    }
}
