//! Stage 2: magic-byte classification and routing.

/// Number of leading bytes needed to classify a file.
pub const SNIFF_LEN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigKind {
    Sshd,
    Nginx,
    OpenSsl,
    Envoy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Elf,
    MachO,
    Pe,
    /// PEM armored certificates / keys.
    Pem,
    /// Binary DER blob (possible certificate or key).
    Der,
    /// OpenSSH public key / authorized_keys / known_hosts style file.
    SshPublicKey,
    Config(ConfigKind),
}

/// Classify a file from its path and leading bytes (`head`, up to [`SNIFF_LEN`]).
/// Returns `None` for files that are not interesting.
pub fn classify(path: &str, head: &[u8]) -> Option<FileKind> {
    if head.starts_with(b"\x7fELF") {
        return Some(FileKind::Elf);
    }
    if head.len() >= 4 {
        let m = [head[0], head[1], head[2], head[3]];
        match m {
            [0xfe, 0xed, 0xfa, 0xce]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xcf, 0xfa, 0xed, 0xfe] => return Some(FileKind::MachO),
            // 0xCAFEBABE is shared by fat Mach-O and Java class files; a fat header
            // has a small arch count where a class file has its version number.
            [0xca, 0xfe, 0xba, 0xbe] if head.len() >= 8 => {
                let n = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
                if n > 0 && n < 20 {
                    return Some(FileKind::MachO);
                }
            }
            _ => {}
        }
    }
    if head.starts_with(b"MZ") && head.len() >= 0x40 {
        let pe_off = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
        if pe_off + 4 <= head.len() && &head[pe_off..pe_off + 4] == b"PE\0\0" {
            return Some(FileKind::Pe);
        }
        // Header beyond sniff window: let goblin decide.
        if pe_off + 4 > head.len() && pe_off < 1 << 20 {
            return Some(FileKind::Pe);
        }
    }

    let name = path.rsplit('/').next().unwrap_or(path);
    if let Some(c) = classify_config(path, name, head) {
        return Some(FileKind::Config(c));
    }

    if contains(head, b"-----BEGIN ") {
        return Some(FileKind::Pem);
    }
    if is_ssh_pubkey(head) {
        return Some(FileKind::SshPublicKey);
    }
    // DER SEQUENCE with long-form length: typical for certificates and keys.
    if head.len() > 4 && head[0] == 0x30 && (head[1] == 0x82 || head[1] == 0x83) {
        let lower = name.to_ascii_lowercase();
        let ext_ok = [".der", ".cer", ".crt", ".key", ".pk8", ".p8", ".pub"]
            .iter()
            .any(|e| lower.ends_with(e));
        if ext_ok || head[4] == 0x30 || head[4] == 0x02 {
            return Some(FileKind::Der);
        }
    }
    None
}

fn classify_config(path: &str, name: &str, head: &[u8]) -> Option<ConfigKind> {
    let lower = name.to_ascii_lowercase();
    if lower == "sshd_config"
        || lower == "ssh_config"
        || (path.contains("sshd_config.d/") && lower.ends_with(".conf"))
    {
        return Some(ConfigKind::Sshd);
    }
    if lower == "openssl.cnf" || (lower.ends_with(".cnf") && path.contains("ssl")) {
        return Some(ConfigKind::OpenSsl);
    }
    if lower == "nginx.conf"
        || (path.contains("nginx/") && (lower.ends_with(".conf") || !lower.contains('.')))
    {
        return Some(ConfigKind::Nginx);
    }
    let is_cfg_ext =
        lower.ends_with(".yaml") || lower.ends_with(".yml") || lower.ends_with(".json");
    if is_cfg_ext
        && (lower.contains("envoy")
            || contains(head, b"envoy.transport_sockets.tls")
            || contains(head, b"envoy.extensions"))
    {
        return Some(ConfigKind::Envoy);
    }
    None
}

fn is_ssh_pubkey(head: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"ssh-rsa ",
        b"ssh-ed25519 ",
        b"ssh-dss ",
        b"ecdsa-sha2-nistp",
        b"sk-ssh-ed25519",
        b"sk-ecdsa-sha2",
    ];
    // Allow leading options / hostnames (authorized_keys, known_hosts) on the first line.
    let first_line = head.split(|b| *b == b'\n').next().unwrap_or(head);
    PREFIXES.iter().any(|p| contains(first_line, p))
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_bytes() {
        assert_eq!(classify("x", b"\x7fELF\x02\x01\x01"), Some(FileKind::Elf));
        assert_eq!(
            classify("x", &[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]),
            Some(FileKind::MachO)
        );
        assert_eq!(
            classify("x", &[0xca, 0xfe, 0xba, 0xbe, 0, 0x34, 0, 0]),
            None
        ); // Java class
        assert_eq!(
            classify("a.pem", b"-----BEGIN CERTIFICATE-----\n"),
            Some(FileKind::Pem)
        );
        assert_eq!(
            classify("k.pub", b"ssh-ed25519 AAAAC3Nz user@h\n"),
            Some(FileKind::SshPublicKey)
        );
        assert_eq!(
            classify("etc/ssh/sshd_config", b"Port 22"),
            Some(FileKind::Config(ConfigKind::Sshd))
        );
        assert_eq!(
            classify("etc/nginx/nginx.conf", b""),
            Some(FileKind::Config(ConfigKind::Nginx))
        );
        assert_eq!(
            classify("etc/ssl/openssl.cnf", b""),
            Some(FileKind::Config(ConfigKind::OpenSsl))
        );
        assert_eq!(classify("readme.txt", b"hello"), None);
    }
}
