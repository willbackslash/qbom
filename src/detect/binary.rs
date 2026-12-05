//! Binary inspector: ELF, Mach-O and PE.
//!
//! * linked crypto libraries (`DT_NEEDED`, Mach-O dylibs, PE imports)
//! * crypto API symbols (dynamic + static symbol tables, PE/Mach-O imports)
//! * DER-encoded OIDs, S-boxes and curve constants in read-only data
//! * Go `buildinfo` modules and Go crypto package names
//! * Rust crate names leaked through panic locations

use crate::algorithms::{self, encode_oid_der};
use crate::classify::FileKind;
use crate::model::{Asset, Finding, LibraryInfo, Location, Method};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use goblin::Object;
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::OnceLock;

/// Max evidence items listed per aggregated finding.
const MAX_EVIDENCE: usize = 5;

pub fn inspect(data: &[u8], kind: FileKind, loc: &Location) -> Vec<Finding> {
    let parsed = parse(data, kind);
    let mut out = Vec::new();

    // Linked libraries.
    let mut seen_libs = std::collections::HashSet::new();
    for lib in &parsed.libraries {
        if let Some(provider) = crypto_library_provider(lib)
            && seen_libs.insert(lib.clone())
        {
            out.push(Finding::new(
                Asset::Library(LibraryInfo {
                    name: lib.clone(),
                    version: None,
                    purl: None,
                    provider,
                }),
                loc,
                Method::LinkedLibrary,
                format!("links {lib}"),
            ));
        }
    }

    // Symbols.
    let mut by_algo: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for sym in &parsed.symbols {
        if let Some(id) = match_symbol(sym) {
            by_algo.entry(id).or_default().push(sym.clone());
        }
    }
    for (id, mut syms) in by_algo {
        syms.sort();
        syms.dedup();
        if let Some(f) = Finding::algorithm(id, loc, Method::Symbol, summarize("symbols", &syms)) {
            out.push(f);
        }
    }

    // Data region pattern scan.
    out.extend(scan_regions(data, &parsed.regions, loc));
    out
}

// --------------------------------------------------------------------------
// Object parsing
// --------------------------------------------------------------------------

#[derive(Default)]
struct Parsed {
    libraries: Vec<String>,
    symbols: Vec<String>,
    /// File byte ranges holding non-executable, file-backed data.
    regions: Vec<Range<usize>>,
}

fn parse(data: &[u8], _kind: FileKind) -> Parsed {
    let mut p = Parsed::default();
    match Object::parse(data) {
        Ok(Object::Elf(elf)) => {
            use goblin::elf::section_header::{SHF_ALLOC, SHF_EXECINSTR, SHT_NOBITS};
            p.libraries = elf.libraries.iter().map(|s| s.to_string()).collect();
            for sym in elf.dynsyms.iter() {
                if let Some(n) = elf.dynstrtab.get_at(sym.st_name) {
                    push_sym(&mut p.symbols, n);
                }
            }
            for sym in elf.syms.iter() {
                if let Some(n) = elf.strtab.get_at(sym.st_name) {
                    push_sym(&mut p.symbols, n);
                }
            }
            for sh in &elf.section_headers {
                let flags = sh.sh_flags as u32;
                if flags & SHF_ALLOC != 0 && flags & SHF_EXECINSTR == 0 && sh.sh_type != SHT_NOBITS
                {
                    push_region(
                        &mut p.regions,
                        sh.sh_offset as usize,
                        sh.sh_size as usize,
                        data.len(),
                    );
                }
            }
        }
        Ok(Object::PE(pe)) => {
            p.libraries = pe.libraries.iter().map(|s| s.to_string()).collect();
            for imp in &pe.imports {
                push_sym(&mut p.symbols, &imp.name);
            }
            for exp in &pe.exports {
                if let Some(n) = exp.name {
                    push_sym(&mut p.symbols, n);
                }
            }
            for s in &pe.sections {
                const CODE: u32 = 0x0000_0020;
                const EXEC: u32 = 0x2000_0000;
                if s.characteristics & (CODE | EXEC) == 0 {
                    push_region(
                        &mut p.regions,
                        s.pointer_to_raw_data as usize,
                        s.size_of_raw_data as usize,
                        data.len(),
                    );
                }
            }
        }
        Ok(Object::Mach(goblin::mach::Mach::Binary(m))) => parse_macho(&m, 0, data.len(), &mut p),
        Ok(Object::Mach(goblin::mach::Mach::Fat(fat))) => {
            if let (Some(Ok(arch)), Ok(goblin::mach::SingleArch::MachO(m))) =
                (fat.iter_arches().next(), fat.get(0))
            {
                parse_macho(&m, arch.offset as usize, data.len(), &mut p);
            }
        }
        _ => {}
    }
    if p.regions.is_empty() {
        // Unparseable or section-less binary: scan everything.
        p.regions.push(0..data.len());
    }
    p
}

fn parse_macho(m: &goblin::mach::MachO, base: usize, file_len: usize, p: &mut Parsed) {
    const S_ZEROFILL: u32 = 0x1;
    const INSTR: u32 = 0x8000_0000 | 0x0000_0400;
    p.libraries = m
        .libs
        .iter()
        .filter(|l| **l != "self")
        .map(|s| s.to_string())
        .collect();
    if let Ok(imports) = m.imports() {
        for imp in imports {
            push_sym(&mut p.symbols, imp.name);
        }
    }
    for (name, _) in m.symbols().flatten() {
        push_sym(&mut p.symbols, name);
    }
    for sections in m.segments.sections() {
        for (sec, _) in sections.flatten() {
            if sec.flags & INSTR == 0 && sec.flags & 0xff != S_ZEROFILL {
                push_region(
                    &mut p.regions,
                    base + sec.offset as usize,
                    sec.size as usize,
                    file_len,
                );
            }
        }
    }
}

fn push_sym(v: &mut Vec<String>, name: &str) {
    if name.is_empty() {
        return;
    }
    // Mach-O leading underscore, ELF symbol versions.
    let n = name
        .strip_prefix('_')
        .filter(|_| name.len() > 1)
        .unwrap_or(name);
    let n = n.split('@').next().unwrap_or(n);
    v.push(n.to_string());
}

fn push_region(v: &mut Vec<Range<usize>>, off: usize, size: usize, len: usize) {
    if size == 0 || off >= len {
        return;
    }
    v.push(off..(off.saturating_add(size)).min(len));
}

// --------------------------------------------------------------------------
// Libraries and symbols
// --------------------------------------------------------------------------

fn crypto_library_provider(lib: &str) -> Option<&'static str> {
    let l = lib.to_ascii_lowercase();
    let base = l.rsplit('/').next().unwrap_or(&l);
    const TABLE: &[(&str, &str)] = &[
        ("libcrypto", "OpenSSL"),
        ("libssl", "OpenSSL"),
        ("libeay32", "OpenSSL"),
        ("ssleay32", "OpenSSL"),
        ("libsodium", "libsodium"),
        ("libwolfssl", "wolfSSL"),
        ("libgnutls", "GnuTLS"),
        ("libnettle", "Nettle"),
        ("libhogweed", "Nettle"),
        ("libgcrypt", "Libgcrypt"),
        ("libmbedcrypto", "Mbed TLS"),
        ("libmbedtls", "Mbed TLS"),
        ("liboqs", "liboqs"),
        ("libboringssl", "BoringSSL"),
        ("libnss3", "NSS"),
        ("libfreebl", "NSS"),
        ("libsoftokn", "NSS"),
        ("libbotan", "Botan"),
        ("libcryptopp", "Crypto++"),
        ("libcrypto++", "Crypto++"),
        ("libtomcrypt", "LibTomCrypt"),
        ("libaws-lc", "AWS-LC"),
        ("bcrypt.dll", "Windows CNG"),
        ("ncrypt.dll", "Windows CNG"),
        ("crypt32.dll", "Windows CryptoAPI"),
        ("advapi32.dll", "Windows CryptoAPI"),
        ("libcorecrypto", "Apple corecrypto"),
        ("libcommoncrypto", "Apple CommonCrypto"),
        ("security.framework", "Apple Security"),
        ("cryptokit.framework", "Apple CryptoKit"),
    ];
    if base == "advapi32.dll" {
        return None; // too generic on its own
    }
    TABLE
        .iter()
        .find(|(needle, _)| base.starts_with(needle) || l.contains(needle))
        .map(|(_, p)| *p)
}

/// Symbol prefix → algorithm id. Order matters: first match wins.
const SYMBOL_RULES: &[(&str, &str)] = &[
    // liboqs
    ("OQS_KEM_ml_kem_512", "ML-KEM-512"),
    ("OQS_KEM_ml_kem_768", "ML-KEM-768"),
    ("OQS_KEM_ml_kem_1024", "ML-KEM-1024"),
    ("OQS_KEM_kyber", "ML-KEM"),
    ("OQS_SIG_ml_dsa_44", "ML-DSA-44"),
    ("OQS_SIG_ml_dsa_65", "ML-DSA-65"),
    ("OQS_SIG_ml_dsa_87", "ML-DSA-87"),
    ("OQS_SIG_dilithium", "ML-DSA"),
    ("OQS_SIG_sphincs", "SLH-DSA"),
    ("OQS_SIG_slh_dsa", "SLH-DSA"),
    // BoringSSL / AWS-LC PQC
    ("MLKEM768_", "ML-KEM-768"),
    ("MLKEM1024_", "ML-KEM-1024"),
    ("MLDSA65_", "ML-DSA-65"),
    ("MLDSA87_", "ML-DSA-87"),
    // OpenSSL / BoringSSL / LibreSSL
    ("EVP_PKEY_CTX_set_rsa", "RSA"),
    ("PEM_read_bio_RSA", "RSA"),
    ("RSA_", "RSA"),
    ("DSA_", "DSA"),
    ("EVP_PKEY_CTX_set_dh", "DH"),
    ("DH_", "DH"),
    ("ECDSA_", "ECDSA"),
    ("ECDH_", "ECDH"),
    ("EC_KEY_", "EC"),
    ("ED25519_", "Ed25519"),
    ("X25519", "X25519"),
    ("EVP_md5", "MD5"),
    ("MD5", "MD5"),
    ("EVP_sha1", "SHA-1"),
    ("SHA1", "SHA-1"),
    ("EVP_sha224", "SHA-224"),
    ("SHA224", "SHA-224"),
    ("EVP_sha256", "SHA-256"),
    ("SHA256", "SHA-256"),
    ("EVP_sha384", "SHA-384"),
    ("SHA384", "SHA-384"),
    ("EVP_sha512", "SHA-512"),
    ("SHA512", "SHA-512"),
    ("EVP_sha3_256", "SHA3-256"),
    ("EVP_sha3_512", "SHA3-512"),
    ("EVP_aes_128_gcm", "AES-128-GCM"),
    ("EVP_aes_128_", "AES-128"),
    ("EVP_aes_192_", "AES-192"),
    ("EVP_aes_256_gcm", "AES-256-GCM"),
    ("EVP_aes_256_", "AES-256"),
    ("AES_set_encrypt_key", "AES"),
    ("AES_set_decrypt_key", "AES"),
    ("EVP_des_ede3", "3DES"),
    ("DES_ede3", "3DES"),
    ("EVP_des_", "DES"),
    ("DES_", "DES"),
    ("EVP_rc4", "RC4"),
    ("RC4", "RC4"),
    ("EVP_chacha20_poly1305", "ChaCha20-Poly1305"),
    // libsodium
    ("crypto_sign_ed25519", "Ed25519"),
    ("crypto_sign_keypair", "Ed25519"),
    ("crypto_sign_detached", "Ed25519"),
    ("crypto_box_", "X25519"),
    ("crypto_scalarmult", "X25519"),
    ("crypto_kx_", "X25519"),
    ("crypto_generichash", "BLAKE2b"),
    ("crypto_hash_sha256", "SHA-256"),
    ("crypto_hash_sha512", "SHA-512"),
    ("crypto_auth_hmacsha256", "HMAC-SHA256"),
    ("crypto_auth_hmacsha512", "HMAC-SHA512"),
    ("crypto_aead_aes256gcm", "AES-256-GCM"),
    ("crypto_aead_chacha20poly1305", "ChaCha20-Poly1305"),
    ("crypto_aead_xchacha20poly1305", "ChaCha20-Poly1305"),
    // Mbed TLS
    ("mbedtls_rsa_", "RSA"),
    ("mbedtls_ecdsa_", "ECDSA"),
    ("mbedtls_ecdh_", "ECDH"),
    ("mbedtls_dhm_", "DH"),
    ("mbedtls_md5", "MD5"),
    ("mbedtls_sha1", "SHA-1"),
    ("mbedtls_sha256", "SHA-256"),
    ("mbedtls_sha512", "SHA-512"),
    ("mbedtls_aes_", "AES"),
    ("mbedtls_des3_", "3DES"),
    ("mbedtls_des_", "DES"),
    ("mbedtls_chachapoly_", "ChaCha20-Poly1305"),
    // wolfSSL
    ("wc_MlKem", "ML-KEM"),
    ("wc_KyberKey", "ML-KEM"),
    ("wc_MlDsa", "ML-DSA"),
    ("wc_dilithium", "ML-DSA"),
    ("wc_InitRsaKey", "RSA"),
    ("wc_MakeRsaKey", "RSA"),
    ("wc_Rsa", "RSA"),
    ("wc_ecc_", "ECDSA"),
    ("wc_ed25519", "Ed25519"),
    ("wc_curve25519", "X25519"),
    ("wc_InitMd5", "MD5"),
    ("wc_Md5", "MD5"),
    ("wc_InitSha256", "SHA-256"),
    ("wc_Sha256", "SHA-256"),
    ("wc_InitSha512", "SHA-512"),
    ("wc_Sha512", "SHA-512"),
    ("wc_InitSha", "SHA-1"),
    ("wc_ShaUpdate", "SHA-1"),
    ("wc_AesGcm", "AES"),
    ("wc_Des3_", "3DES"),
    // Nettle / GnuTLS
    ("nettle_rsa_", "RSA"),
    ("nettle_ecdsa_", "ECDSA"),
    ("nettle_ed25519", "Ed25519"),
    ("nettle_curve25519", "X25519"),
    ("nettle_md5", "MD5"),
    ("nettle_sha1", "SHA-1"),
    ("nettle_sha256", "SHA-256"),
    ("nettle_sha512", "SHA-512"),
    ("nettle_aes128", "AES-128"),
    ("nettle_aes256", "AES-256"),
    ("nettle_des3", "3DES"),
];

fn match_symbol(sym: &str) -> Option<&'static str> {
    SYMBOL_RULES
        .iter()
        .find(|(prefix, _)| sym.starts_with(prefix))
        .map(|(_, id)| *id)
}

// --------------------------------------------------------------------------
// Data region scanning
// --------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum PatternKind {
    Oid(&'static str),
    Constant(&'static str),
    Literal,
    GoPackage,
    GoBuildInfo,
    RustRegistry,
}

struct Pattern {
    kind: PatternKind,
    /// Algorithm id (empty for structural markers).
    algo: &'static str,
}

struct Scanner {
    ac: AhoCorasick,
    patterns: Vec<Pattern>,
}

// Constant tables are written as *text* (hex words / decimal integers) and
// converted to bytes at runtime. Written as numeric arrays, the compiler would
// store the exact byte patterns in qbom's own binary, making qbom detect
// itself (e.g. a spurious MD5 finding from the MD5 T table).

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

/// Parse whitespace-separated hex words of `width` bytes.
fn words(text: &str, width: usize, endian: Endian) -> Vec<u8> {
    text.split_whitespace()
        .flat_map(|w| {
            let v = u64::from_str_radix(w, 16).expect("valid hex word");
            let be = &v.to_be_bytes()[8 - width..];
            let mut bytes = be.to_vec();
            if let Endian::Little = endian {
                bytes.reverse();
            }
            bytes
        })
        .collect()
}

/// Parse whitespace-separated signed decimal integers as little-endian
/// two's-complement values of `width` bytes.
fn ints_le(text: &str, width: usize) -> Vec<u8> {
    text.split_whitespace()
        .flat_map(|w| {
            let v: i64 = w.parse().expect("valid integer");
            v.to_le_bytes()[..width].to_vec()
        })
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Well-known constants: (name, algorithm id, bytes).
fn constants() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    use Endian::{Big, Little};
    const SHA256_K: &str = "428a2f98 71374491 b5c0fbcf e9b5dba5";
    const SHA512_K: &str = "428a2f98d728ae22 7137449123ef65cd";
    const SHA384_IV: &str = "cbbb9d5dc1059ed8 629a292a367cd507";
    const SHA1_IV: &str = "67452301 efcdab89 98badcfe 10325476 c3d2e1f0";
    const MD5_T: &str = "d76aa478 e8c7b756 242070db c1bdceee";
    vec![
        ("AES S-box", "AES", hex("637c777bf26b6fc53001672bfed7ab76")),
        (
            "AES inverse S-box",
            "AES",
            hex("52096ad53036a538bf40a39e81f3d7fb"),
        ),
        (
            "SHA-256 K table (LE)",
            "SHA-256",
            words(SHA256_K, 4, Little),
        ),
        ("SHA-256 K table (BE)", "SHA-256", words(SHA256_K, 4, Big)),
        (
            "SHA-512 K table (LE)",
            "SHA-512",
            words(SHA512_K, 8, Little),
        ),
        ("SHA-512 K table (BE)", "SHA-512", words(SHA512_K, 8, Big)),
        ("SHA-384 IV (LE)", "SHA-384", words(SHA384_IV, 8, Little)),
        ("SHA-384 IV (BE)", "SHA-384", words(SHA384_IV, 8, Big)),
        ("SHA-1 IV (LE)", "SHA-1", words(SHA1_IV, 4, Little)),
        ("SHA-1 IV (BE)", "SHA-1", words(SHA1_IV, 4, Big)),
        ("MD5 T table (LE)", "MD5", words(MD5_T, 4, Little)),
        ("MD5 T table (BE)", "MD5", words(MD5_T, 4, Big)),
        (
            "P-256 curve b",
            "ECDSA-P256",
            hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
        ),
        (
            "P-256 field prime",
            "ECDSA-P256",
            hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
        ),
        (
            "P-384 curve b",
            "ECDSA-P384",
            hex(
                "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
            ),
        ),
        (
            "secp256k1 field prime",
            "ECDSA-secp256k1",
            hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"),
        ),
        (
            "Kyber/ML-KEM NTT zetas",
            "ML-KEM",
            ints_le("2285 2571 2970 1812 1493 1422 287 202", 2),
        ),
        (
            "Kyber/ML-KEM NTT zetas (signed)",
            "ML-KEM",
            ints_le("-1044 -758 -359 -1517 1493 1422 287 202", 2),
        ),
        (
            "Dilithium/ML-DSA NTT zetas",
            "ML-DSA",
            ints_le("0 25847 -2608894 -518909 237124 -777960 -876248 466468", 4),
        ),
    ]
}

/// Distinctive ASCII literals (PQC / hybrid names).
const LITERALS: &[(&str, &str)] = &[
    ("X25519MLKEM768", "X25519MLKEM768"),
    ("X25519Kyber768Draft00", "X25519MLKEM768"),
    ("SecP256r1MLKEM768", "SecP256r1MLKEM768"),
    ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
    ("mlkem768x25519-sha256", "X25519MLKEM768"),
    ("sntrup761x25519-sha512", "sntrup761x25519"),
    ("ML-KEM-512", "ML-KEM-512"),
    ("ML-KEM-768", "ML-KEM-768"),
    ("ML-KEM-1024", "ML-KEM-1024"),
    ("ML-DSA-44", "ML-DSA-44"),
    ("ML-DSA-65", "ML-DSA-65"),
    ("ML-DSA-87", "ML-DSA-87"),
    ("SLH-DSA-", "SLH-DSA"),
];

/// Go standard library / ecosystem crypto packages (matched as `pkg.` in pclntab).
const GO_PACKAGES: &[(&str, &str)] = &[
    ("crypto/rsa.", "RSA"),
    ("crypto/ecdsa.", "ECDSA"),
    ("crypto/ecdh.", "ECDH"),
    ("crypto/ed25519.", "Ed25519"),
    ("crypto/dsa.", "DSA"),
    ("crypto/md5.", "MD5"),
    ("crypto/sha1.", "SHA-1"),
    ("crypto/sha256.", "SHA-256"),
    ("crypto/sha512.", "SHA-512"),
    ("crypto/sha3.", "SHA3-256"),
    ("crypto/des.", "3DES"),
    ("crypto/rc4.", "RC4"),
    ("crypto/aes.", "AES"),
    ("crypto/mlkem.", "ML-KEM"),
    ("crypto/internal/fips140/mlkem.", "ML-KEM"),
    ("crypto/internal/fips140/mldsa.", "ML-DSA"),
    ("golang.org/x/crypto/chacha20poly1305.", "ChaCha20-Poly1305"),
    ("golang.org/x/crypto/curve25519.", "X25519"),
    ("golang.org/x/crypto/ed25519.", "Ed25519"),
    ("golang.org/x/crypto/blake2b.", "BLAKE2b"),
    ("golang.org/x/crypto/md4.", "MD5"),
    ("github.com/cloudflare/circl/kem/mlkem", "ML-KEM"),
    ("github.com/cloudflare/circl/kem/kyber", "ML-KEM"),
    ("github.com/cloudflare/circl/sign/mldsa", "ML-DSA"),
    ("github.com/cloudflare/circl/sign/dilithium", "ML-DSA"),
];

const GO_BUILDINFO_MAGIC: &[u8] = b"\xff Go buildinf:";

fn scanner() -> &'static Scanner {
    static S: OnceLock<Scanner> = OnceLock::new();
    S.get_or_init(|| {
        let mut bytes: Vec<Vec<u8>> = Vec::new();
        let mut patterns = Vec::new();
        for def in algorithms::ALGORITHMS {
            for oid in def.oids {
                // Very short OIDs (e.g. Ed25519, 5 bytes) are too noisy in raw binaries.
                if let Some(der) = encode_oid_der(oid).filter(|d| d.len() >= 7) {
                    bytes.push(der);
                    patterns.push(Pattern {
                        kind: PatternKind::Oid(oid),
                        algo: def.id,
                    });
                }
            }
        }
        for (name, id, b) in constants() {
            bytes.push(b);
            patterns.push(Pattern {
                kind: PatternKind::Constant(name),
                algo: id,
            });
        }
        for (lit, id) in LITERALS {
            bytes.push(lit.as_bytes().to_vec());
            patterns.push(Pattern {
                kind: PatternKind::Literal,
                algo: id,
            });
        }
        for (pkg, id) in GO_PACKAGES {
            bytes.push(pkg.as_bytes().to_vec());
            patterns.push(Pattern {
                kind: PatternKind::GoPackage,
                algo: id,
            });
        }
        bytes.push(GO_BUILDINFO_MAGIC.to_vec());
        patterns.push(Pattern {
            kind: PatternKind::GoBuildInfo,
            algo: "",
        });
        for marker in ["index.crates.io-", "github.com-1ecc6299db9ec823"] {
            bytes.push(marker.as_bytes().to_vec());
            patterns.push(Pattern {
                kind: PatternKind::RustRegistry,
                algo: "",
            });
        }
        let ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&bytes)
            .expect("valid patterns");
        Scanner { ac, patterns }
    })
}

#[derive(Default)]
struct Agg {
    first_offset: u64,
    count: usize,
    evidence: Vec<String>,
}

fn scan_regions(data: &[u8], regions: &[Range<usize>], loc: &Location) -> Vec<Finding> {
    let s = scanner();
    let mut agg: BTreeMap<(&'static str, Method), Agg> = BTreeMap::new();
    let mut go_packages: BTreeMap<(&'static str, Method), Agg> = BTreeMap::new();
    let mut buildinfo_at: Option<usize> = None;
    let mut crates: BTreeMap<String, String> = BTreeMap::new();

    for r in regions {
        let region = &data[r.clone()];
        for m in s.ac.find_iter(region) {
            let pat = &s.patterns[m.pattern().as_usize()];
            let abs = r.start + m.start();
            let (method, ev, target) = match pat.kind {
                PatternKind::Oid(oid) => (Method::OidConstant, format!("OID {oid}"), &mut agg),
                PatternKind::Constant(name) => (Method::CryptoConstant, name.to_string(), &mut agg),
                PatternKind::Literal => (
                    Method::StringLiteral,
                    String::from_utf8_lossy(&region[m.range()]).into_owned(),
                    &mut agg,
                ),
                PatternKind::GoPackage => (
                    Method::GoPackage,
                    String::from_utf8_lossy(&region[m.range()])
                        .trim_end_matches('.')
                        .to_string(),
                    &mut go_packages,
                ),
                PatternKind::GoBuildInfo => {
                    buildinfo_at.get_or_insert(abs);
                    continue;
                }
                PatternKind::RustRegistry => {
                    if let Some((name, ver)) = parse_crate_path(&region[m.end()..]) {
                        crates.entry(name).or_insert(ver);
                    }
                    continue;
                }
            };
            let e = target.entry((pat.algo, method)).or_insert_with(|| Agg {
                first_offset: abs as u64,
                ..Default::default()
            });
            e.count += 1;
            if !e.evidence.contains(&ev) {
                e.evidence.push(ev);
            }
        }
    }

    let mut out = Vec::new();
    let emit = |map: BTreeMap<(&'static str, Method), Agg>, out: &mut Vec<Finding>| {
        for ((id, method), a) in map {
            let ev = format!("{} (x{})", summarize("", &a.evidence), a.count);
            if let Some(f) = Finding::algorithm(id, loc, method, ev.trim_start()) {
                out.push(f.at_offset(a.first_offset));
            }
        }
    };
    emit(agg, &mut out);

    let mut is_go = false;
    if let Some(off) = buildinfo_at
        && let Some(info) = parse_go_buildinfo(&data[off..])
    {
        is_go = true;
        out.extend(go_module_findings(&info, loc));
    }
    // Go package names are only meaningful inside Go binaries.
    if is_go || data.windows(9).take(1 << 22).any(|w| w == b"runtime.g") {
        emit(go_packages, &mut out);
    }
    out.extend(rust_crate_findings(&crates, loc));
    out
}

fn summarize(label: &str, items: &[String]) -> String {
    let shown: Vec<&str> = items
        .iter()
        .take(MAX_EVIDENCE)
        .map(String::as_str)
        .collect();
    let more = items.len().saturating_sub(MAX_EVIDENCE);
    let mut s = if label.is_empty() {
        shown.join(", ")
    } else {
        format!("{label}: {}", shown.join(", "))
    };
    if more > 0 {
        s.push_str(&format!(" (+{more} more)"));
    }
    s
}

// --------------------------------------------------------------------------
// Go buildinfo
// --------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct GoBuildInfo {
    pub go_version: String,
    pub main_path: Option<String>,
    pub deps: Vec<(String, String)>,
}

fn read_uvarint(b: &[u8]) -> Option<(u64, usize)> {
    let mut x: u64 = 0;
    for (i, &byte) in b.iter().enumerate().take(10) {
        x |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((x, i + 1));
        }
    }
    None
}

/// Parse the inline (Go >= 1.18) buildinfo format starting at the magic.
pub fn parse_go_buildinfo(b: &[u8]) -> Option<GoBuildInfo> {
    if b.len() < 32 || !b.starts_with(GO_BUILDINFO_MAGIC) {
        return None;
    }
    let flags = b[15];
    if flags & 0x2 == 0 {
        return None; // pre-1.18 pointer format, not supported
    }
    let mut pos = 32;
    let read_str = |pos: &mut usize| -> Option<String> {
        let (len, n) = read_uvarint(b.get(*pos..)?)?;
        let start = *pos + n;
        let end = start.checked_add(len as usize)?;
        let s = String::from_utf8_lossy(b.get(start..end)?).into_owned();
        *pos = end;
        Some(s)
    };
    let go_version = read_str(&mut pos)?;
    let mut modinfo = read_str(&mut pos).unwrap_or_default();
    // Strip the 16-byte sentinels around modinfo.
    if modinfo.len() >= 33 && modinfo.as_bytes()[modinfo.len() - 17] == b'\n' {
        modinfo = String::from_utf8_lossy(&modinfo.as_bytes()[16..modinfo.len() - 16]).into_owned();
    }
    let mut info = GoBuildInfo {
        go_version,
        ..Default::default()
    };
    for line in modinfo.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.as_slice() {
            ["path", p, ..] => info.main_path = Some(p.to_string()),
            ["dep", p, v, ..] => info.deps.push((p.to_string(), v.to_string())),
            _ => {}
        }
    }
    Some(info)
}

fn go_module_findings(info: &GoBuildInfo, loc: &Location) -> Vec<Finding> {
    const MODULES: &[(&str, &str, Option<&str>)] = &[
        ("golang.org/x/crypto", "Go x/crypto", None),
        ("github.com/cloudflare/circl", "Cloudflare CIRCL", None),
        (
            "filippo.io/mlkem768",
            "filippo.io/mlkem768",
            Some("ML-KEM-768"),
        ),
        (
            "filippo.io/edwards25519",
            "filippo.io/edwards25519",
            Some("Ed25519"),
        ),
        ("github.com/open-quantum-safe/liboqs-go", "liboqs", None),
        (
            "github.com/ProtonMail/go-crypto",
            "ProtonMail go-crypto",
            None,
        ),
        ("github.com/golang-jwt/jwt", "golang-jwt", None),
        ("github.com/go-jose/go-jose", "go-jose", None),
        ("github.com/lestrrat-go/jwx", "jwx", None),
        (
            "github.com/decred/dcrd/dcrec/secp256k1",
            "dcrd secp256k1",
            Some("ECDSA-secp256k1"),
        ),
        (
            "github.com/btcsuite/btcd/btcec",
            "btcec",
            Some("ECDSA-secp256k1"),
        ),
    ];
    let mut out = Vec::new();
    for (path, ver) in &info.deps {
        let Some((_, provider, algo)) = MODULES
            .iter()
            .find(|(m, _, _)| path == m || path.starts_with(&format!("{m}/")))
        else {
            continue;
        };
        let lib = LibraryInfo {
            name: path.clone(),
            version: Some(ver.clone()),
            purl: Some(format!("pkg:golang/{path}@{ver}")),
            provider,
        };
        let ev = format!("go {} dep {path} {ver}", info.go_version);
        out.push(Finding::new(
            Asset::Library(lib),
            loc,
            Method::GoModule,
            ev.clone(),
        ));
        if let Some(id) = algo {
            out.extend(Finding::algorithm(id, loc, Method::GoModule, ev));
        }
    }
    out
}

// --------------------------------------------------------------------------
// Rust crates
// --------------------------------------------------------------------------

/// Parse `<hash>/<crate>-<version>/...` following a cargo registry marker.
fn parse_crate_path(after: &[u8]) -> Option<(String, String)> {
    let window = &after[..after.len().min(200)];
    let slash = window.iter().position(|b| *b == b'/' || *b == b'\\')?;
    let rest = &window[slash + 1..];
    let end = rest
        .iter()
        .position(|b| *b == b'/' || *b == b'\\' || !b.is_ascii_graphic())?;
    let seg = std::str::from_utf8(&rest[..end]).ok()?;
    // Version starts at the last '-' followed by a digit.
    let idx = seg
        .char_indices()
        .filter(|(i, c)| *c == '-' && seg[i + 1..].starts_with(|d: char| d.is_ascii_digit()))
        .map(|(i, _)| i)
        .next_back()?;
    Some((seg[..idx].to_string(), seg[idx + 1..].to_string()))
}

fn rust_crate_findings(crates: &BTreeMap<String, String>, loc: &Location) -> Vec<Finding> {
    const CRATES: &[(&str, &str, Option<&str>)] = &[
        ("ring", "ring", None),
        ("rustls", "rustls", None),
        ("rustls-post-quantum", "rustls", Some("X25519MLKEM768")),
        ("aws-lc-rs", "AWS-LC", None),
        ("aws-lc-sys", "AWS-LC", None),
        ("openssl", "OpenSSL", None),
        ("openssl-sys", "OpenSSL", None),
        ("boring", "BoringSSL", None),
        ("rsa", "RustCrypto", Some("RSA")),
        ("dsa", "RustCrypto", Some("DSA")),
        ("p256", "RustCrypto", Some("ECDSA-P256")),
        ("p384", "RustCrypto", Some("ECDSA-P384")),
        ("p521", "RustCrypto", Some("ECDSA-P521")),
        ("k256", "RustCrypto", Some("ECDSA-secp256k1")),
        ("secp256k1", "rust-secp256k1", Some("ECDSA-secp256k1")),
        ("ed25519-dalek", "dalek", Some("Ed25519")),
        ("x25519-dalek", "dalek", Some("X25519")),
        ("sha1", "RustCrypto", Some("SHA-1")),
        ("sha1_smol", "sha1_smol", Some("SHA-1")),
        ("md5", "md5", Some("MD5")),
        ("md-5", "RustCrypto", Some("MD5")),
        ("sha2", "RustCrypto", Some("SHA-256")),
        ("sha3", "RustCrypto", Some("SHA3-256")),
        ("blake2", "RustCrypto", Some("BLAKE2b")),
        ("aes", "RustCrypto", Some("AES")),
        ("aes-gcm", "RustCrypto", Some("AES")),
        ("chacha20poly1305", "RustCrypto", Some("ChaCha20-Poly1305")),
        ("des", "RustCrypto", Some("3DES")),
        ("ml-kem", "RustCrypto", Some("ML-KEM")),
        ("ml-dsa", "RustCrypto", Some("ML-DSA")),
        ("slh-dsa", "RustCrypto", Some("SLH-DSA")),
        ("pqcrypto-mlkem", "pqcrypto", Some("ML-KEM")),
        ("pqcrypto-kyber", "pqcrypto", Some("ML-KEM")),
        ("pqcrypto-mldsa", "pqcrypto", Some("ML-DSA")),
        ("pqcrypto-dilithium", "pqcrypto", Some("ML-DSA")),
        ("oqs", "liboqs", None),
        ("oqs-sys", "liboqs", None),
    ];
    let mut out = Vec::new();
    for (name, ver) in crates {
        let Some((_, provider, algo)) = CRATES.iter().find(|(c, _, _)| c == name) else {
            continue;
        };
        let ev = format!("crate {name} {ver}");
        let lib = LibraryInfo {
            name: name.clone(),
            version: Some(ver.clone()),
            purl: Some(format!("pkg:cargo/{name}@{ver}")),
            provider,
        };
        out.push(Finding::new(
            Asset::Library(lib),
            loc,
            Method::RustCrate,
            ev.clone(),
        ));
        if let Some(id) = algo {
            out.extend(Finding::algorithm(id, loc, Method::RustCrate, ev));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_constants_match_numeric_encoding() {
        let md5: Vec<u8> = [0xd76aa478u32, 0xe8c7b756]
            .iter()
            .flat_map(|x| x.to_le_bytes())
            .collect();
        assert_eq!(words("d76aa478 e8c7b756", 4, Endian::Little), md5);
        let k: Vec<u8> = [0x428a2f98d728ae22u64]
            .iter()
            .flat_map(|x| x.to_be_bytes())
            .collect();
        assert_eq!(words("428a2f98d728ae22", 8, Endian::Big), k);
        let z: Vec<u8> = [-1044i16, 2285]
            .iter()
            .flat_map(|x| x.to_le_bytes())
            .collect();
        assert_eq!(ints_le("-1044 2285", 2), z);
        let d: Vec<u8> = [-2608894i32].iter().flat_map(|x| x.to_le_bytes()).collect();
        assert_eq!(ints_le("-2608894", 4), d);
    }

    #[test]
    fn symbols() {
        assert_eq!(match_symbol("RSA_generate_key_ex"), Some("RSA"));
        assert_eq!(match_symbol("EC_KEY_new_by_curve_name"), Some("EC"));
        assert_eq!(match_symbol("EVP_aes_256_gcm"), Some("AES-256-GCM"));
        assert_eq!(match_symbol("DES_ede3_cbc_encrypt"), Some("3DES"));
        assert_eq!(match_symbol("OQS_KEM_ml_kem_768_new"), Some("ML-KEM-768"));
        assert_eq!(match_symbol("printf"), None);
    }

    #[test]
    fn crate_paths() {
        assert_eq!(
            parse_crate_path(b"1949cf8c6b5b557f/ed25519-dalek-2.1.1/src/lib.rs"),
            Some(("ed25519-dalek".into(), "2.1.1".into()))
        );
        assert_eq!(
            parse_crate_path(b"6f17d22bba15001f/sha2-0.10.8/src"),
            Some(("sha2".into(), "0.10.8".into()))
        );
    }

    #[test]
    fn go_buildinfo_inline() {
        let mut b = GO_BUILDINFO_MAGIC.to_vec();
        b.push(8); // ptr size
        b.push(2); // flags: inline strings
        b.resize(32, 0);
        let ver = "go1.24.0";
        b.push(ver.len() as u8);
        b.extend(ver.as_bytes());
        let mut mi = vec![b'x'; 16];
        mi.extend(b"path\texample.com/app\ndep\tgolang.org/x/crypto\tv0.31.0\th1:abc\n");
        mi.extend(vec![b'y'; 16]);
        b.push(mi.len() as u8);
        b.extend(&mi);
        let info = parse_go_buildinfo(&b).unwrap();
        assert_eq!(info.go_version, "go1.24.0");
        assert_eq!(
            info.deps,
            vec![("golang.org/x/crypto".to_string(), "v0.31.0".to_string())]
        );
    }

    #[test]
    fn scans_raw_blob() {
        let mut data = vec![0u8; 64];
        data.extend(encode_oid_der("1.2.840.10045.3.1.7").unwrap());
        data.extend(b"....X25519MLKEM768....");
        data.extend(hex("637c777bf26b6fc53001672bfed7ab76"));
        let loc = Location {
            path: "blob".into(),
            layer: None,
        };
        let f = scan_regions(&data, std::slice::from_ref(&(0..data.len())), &loc);
        let names: Vec<String> = f
            .iter()
            .filter_map(|f| match &f.asset {
                Asset::Algorithm(a) => Some(a.name()),
                _ => None,
            })
            .collect();
        assert!(names.contains(&"ECDSA-P256".to_string()));
        assert!(names.contains(&"X25519MLKEM768".to_string()));
        assert!(names.contains(&"AES".to_string()));
    }
}
