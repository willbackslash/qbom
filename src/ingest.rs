//! Stage 1: ingestion and layer resolution.
//!
//! Every input (directory, single file, plain tar, `docker save` / OCI layout
//! archive) is turned into a stream of [`VirtualFile`]s handed to a sink. Only
//! files that pass magic-byte classification are fully read into memory; layer
//! tarballs are streamed and decompressed on the fly, never extracted to disk.

use crate::classify::{self, FileKind, SNIFF_LEN};
use crate::model::{Location, ScanStats};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

/// A file selected for deep inspection.
pub struct VirtualFile {
    pub location: Location,
    pub kind: FileKind,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct IngestOptions {
    /// Files larger than this are skipped.
    pub max_file_size: u64,
}

/// What kind of target was scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Directory,
    File,
    Archive,
    Image,
}

impl TargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TargetKind::Directory => "directory",
            TargetKind::File => "file",
            TargetKind::Archive => "archive",
            TargetKind::Image => "container-image",
        }
    }
}

pub type Sink<'a> = dyn FnMut(VirtualFile) + 'a;

/// Ingest `target`, sending every interesting file to `sink`.
pub fn ingest(
    target: &Path,
    opts: &IngestOptions,
    stats: &mut ScanStats,
    sink: &mut Sink,
) -> Result<TargetKind> {
    let meta =
        std::fs::metadata(target).with_context(|| format!("cannot access {}", target.display()))?;
    if meta.is_dir() {
        ingest_dir(target, opts, stats, sink)?;
        return Ok(TargetKind::Directory);
    }

    let mut head = vec![0u8; 512];
    let n = read_full(&mut File::open(target)?, &mut head)?;
    head.truncate(n);

    match compression(&head) {
        Compression::None if is_tar(&head) => ingest_tar(target, opts, stats, sink),
        Compression::None => {
            ingest_single(target, opts, stats, sink)?;
            Ok(TargetKind::File)
        }
        c => {
            // Compressed archive (e.g. `docker save | gzip`). Decompress the outer
            // stream to a temporary tar so its members can be seeked into.
            let mut tmp = tempfile::NamedTempFile::new()?;
            let reader = decompressor(c, BufReader::new(File::open(target)?))?;
            io::copy(&mut reader.take(u64::MAX), tmp.as_file_mut())?;
            let mut h = vec![0u8; 512];
            let mut f = File::open(tmp.path())?;
            let n = read_full(&mut f, &mut h)?;
            if is_tar(&h[..n]) {
                ingest_tar(tmp.path(), opts, stats, sink)
            } else {
                ingest_single(tmp.path(), opts, stats, sink)?;
                Ok(TargetKind::File)
            }
        }
    }
}

// --------------------------------------------------------------------------
// Directories and single files
// --------------------------------------------------------------------------

fn ingest_dir(
    root: &Path,
    opts: &IngestOptions,
    stats: &mut ScanStats,
    sink: &mut Sink,
) -> Result<()> {
    for entry in walkdir::WalkDir::new(root).follow_links(false) {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                stats.errors += 1;
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry.path().strip_prefix(root).unwrap_or(entry.path());
        let rel = rel.to_string_lossy().replace('\\', "/");
        let loc = Location {
            path: rel,
            layer: None,
        };
        if let Err(_e) = ingest_fs_file(entry.path(), loc, opts, stats, sink) {
            stats.errors += 1;
        }
    }
    Ok(())
}

fn ingest_single(
    path: &Path,
    opts: &IngestOptions,
    stats: &mut ScanStats,
    sink: &mut Sink,
) -> Result<()> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    ingest_fs_file(
        path,
        Location {
            path: name,
            layer: None,
        },
        opts,
        stats,
        sink,
    )
}

fn ingest_fs_file(
    path: &Path,
    loc: Location,
    opts: &IngestOptions,
    stats: &mut ScanStats,
    sink: &mut Sink,
) -> Result<()> {
    stats.files_seen += 1;
    let size = std::fs::metadata(path)?.len();
    let mut f = File::open(path)?;
    consider(&mut f, size, loc, opts, stats, sink)
}

/// Sniff a reader positioned at the start of a file of `size` bytes and, if it
/// classifies as interesting, read it fully and hand it to the sink.
fn consider(
    r: &mut dyn Read,
    size: u64,
    loc: Location,
    opts: &IngestOptions,
    stats: &mut ScanStats,
    sink: &mut Sink,
) -> Result<()> {
    consider_many(r, size, vec![loc], opts, stats, sink)
}

/// Like [`consider`], for content that exists under several names (hard
/// links). The content is read once; each name is classified on its own,
/// since config files are recognised by name.
fn consider_many(
    r: &mut dyn Read,
    size: u64,
    locs: Vec<Location>,
    opts: &IngestOptions,
    stats: &mut ScanStats,
    sink: &mut Sink,
) -> Result<()> {
    let mut head = vec![0u8; SNIFF_LEN.min(size as usize)];
    let n = read_full(r, &mut head)?;
    head.truncate(n);
    let selected: Vec<(Location, FileKind)> = locs
        .into_iter()
        .filter_map(|loc| classify::classify(&loc.path, &head).map(|k| (loc, k)))
        .collect();
    if selected.is_empty() {
        return Ok(());
    }
    if size > opts.max_file_size {
        stats.files_skipped_too_large += selected.len() as u64;
        return Ok(());
    }
    let mut data = head;
    data.reserve(size as usize - data.len().min(size as usize));
    r.take(opts.max_file_size).read_to_end(&mut data)?;
    let last = selected.len() - 1;
    for (idx, (location, kind)) in selected.into_iter().enumerate() {
        stats.files_analyzed += 1;
        let data = if idx == last {
            std::mem::take(&mut data)
        } else {
            data.clone()
        };
        sink(VirtualFile {
            location,
            kind,
            data,
        });
    }
    Ok(())
}

// --------------------------------------------------------------------------
// Tar archives and container images
// --------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compression {
    None,
    Gzip,
    Zstd,
}

fn compression(head: &[u8]) -> Compression {
    if head.starts_with(&[0x1f, 0x8b]) {
        Compression::Gzip
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Compression::Zstd
    } else {
        Compression::None
    }
}

fn is_tar(head: &[u8]) -> bool {
    head.len() >= 262 && &head[257..262] == b"ustar"
}

fn decompressor<'a, R: BufRead + 'a>(c: Compression, r: R) -> Result<Box<dyn Read + 'a>> {
    Ok(match c {
        Compression::None => Box::new(r),
        Compression::Gzip => Box::new(flate2::bufread::MultiGzDecoder::new(r)),
        Compression::Zstd => Box::new(zstd::stream::read::Decoder::with_buffer(r)?),
    })
}

/// Member of the outer archive: byte offset of its data and its size.
#[derive(Debug, Clone, Copy)]
struct Member {
    offset: u64,
    size: u64,
}

fn index_tar(path: &Path) -> Result<HashMap<String, Member>> {
    let mut archive = tar::Archive::new(BufReader::new(File::open(path)?));
    let mut index = HashMap::new();
    for entry in archive.entries()? {
        let entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let name = normalize(&entry.path()?.to_string_lossy());
        index.insert(
            name,
            Member {
                offset: entry.raw_file_position(),
                size: entry.size(),
            },
        );
    }
    Ok(index)
}

fn read_member(path: &Path, m: Member) -> Result<Vec<u8>> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(m.offset))?;
    let mut buf = Vec::with_capacity(m.size as usize);
    f.take(m.size).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Open a (possibly compressed) layer member as a stream of tar bytes.
fn open_layer(path: &Path, m: Member) -> Result<Box<dyn Read>> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(m.offset))?;
    let mut r = BufReader::with_capacity(1 << 16, f.take(m.size));
    let c = compression(r.fill_buf()?);
    decompressor(c, r)
}

#[derive(Deserialize)]
struct DockerManifestEntry {
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

#[derive(Deserialize)]
struct OciDescriptor {
    digest: String,
}

#[derive(Deserialize)]
struct OciIndexOrManifest {
    #[serde(default)]
    manifests: Vec<OciDescriptor>,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

fn blob_path(digest: &str) -> String {
    let (alg, hex) = digest.split_once(':').unwrap_or(("sha256", digest));
    format!("blobs/{alg}/{hex}")
}

/// Resolve the ordered list of layer members (bottom first).
fn resolve_layers(path: &Path, index: &HashMap<String, Member>) -> Result<Option<Vec<String>>> {
    if let Some(m) = index.get("manifest.json") {
        let entries: Vec<DockerManifestEntry> =
            serde_json::from_slice(&read_member(path, *m)?).context("invalid manifest.json")?;
        if let Some(first) = entries.into_iter().next() {
            return Ok(Some(
                first.layers.into_iter().map(|l| normalize(&l)).collect(),
            ));
        }
    }
    if let Some(m) = index.get("index.json") {
        let mut doc: OciIndexOrManifest =
            serde_json::from_slice(&read_member(path, *m)?).context("invalid index.json")?;
        // Follow nested indexes until we reach an image manifest (bounded depth).
        for _ in 0..4 {
            if !doc.layers.is_empty() {
                return Ok(Some(
                    doc.layers.iter().map(|d| blob_path(&d.digest)).collect(),
                ));
            }
            let Some(desc) = doc.manifests.first() else {
                break;
            };
            let Some(m) = index.get(&blob_path(&desc.digest)) else {
                bail!("OCI layout references missing blob {}", desc.digest);
            };
            doc =
                serde_json::from_slice(&read_member(path, *m)?).context("invalid OCI manifest")?;
        }
    }
    Ok(None)
}

fn ingest_tar(
    path: &Path,
    opts: &IngestOptions,
    stats: &mut ScanStats,
    sink: &mut Sink,
) -> Result<TargetKind> {
    let index = index_tar(path)?;
    match resolve_layers(path, &index)? {
        Some(layers) => {
            ingest_image(path, &index, &layers, opts, stats, sink)?;
            Ok(TargetKind::Image)
        }
        None => {
            let reader: Box<dyn Read> = Box::new(BufReader::new(File::open(path)?));
            walk_tar(reader, None, opts, stats, sink, |p| vec![p.to_string()])?;
            Ok(TargetKind::Archive)
        }
    }
}

/// Final owner of a path in the merged image filesystem.
pub type LayerMap = BTreeMap<String, usize>;

/// Apply a single layer entry to the merged view (OCI whiteout semantics).
/// Returns true if the entry was a whiteout marker.
pub fn apply_layer_entry(map: &mut LayerMap, layer: usize, path: &str, is_dir: bool) -> bool {
    let (dir, base) = match path.rsplit_once('/') {
        Some((d, b)) => (d, b),
        None => ("", path),
    };
    if base == ".wh..wh..opq" {
        // Opaque directory: hide everything below `dir` from lower layers.
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        remove_lower(map, &prefix, layer, None);
        return true;
    }
    if let Some(target) = base.strip_prefix(".wh.") {
        let full = if dir.is_empty() {
            target.to_string()
        } else {
            format!("{dir}/{target}")
        };
        remove_lower(map, &format!("{full}/"), layer, Some(&full));
        return true;
    }
    if !is_dir {
        map.insert(path.to_string(), layer);
    }
    false
}

fn remove_lower(map: &mut LayerMap, prefix: &str, layer: usize, exact: Option<&str>) {
    if let Some(e) = exact
        && map.get(e).is_some_and(|l| *l < layer)
    {
        map.remove(e);
    }
    let doomed: Vec<String> = map
        .range(prefix.to_string()..)
        .take_while(|(k, _)| k.starts_with(prefix))
        .filter(|(_, l)| **l < layer)
        .map(|(k, _)| k.clone())
        .collect();
    for k in doomed {
        map.remove(&k);
    }
}

fn layer_label(member: &str) -> String {
    match member.strip_prefix("blobs/") {
        Some(rest) => rest.replacen('/', ":", 1),
        None => member.to_string(),
    }
}

fn ingest_image(
    path: &Path,
    index: &HashMap<String, Member>,
    layers: &[String],
    opts: &IngestOptions,
    stats: &mut ScanStats,
    sink: &mut Sink,
) -> Result<()> {
    let members: Vec<Member> = layers
        .iter()
        .map(|l| {
            index
                .get(l)
                .copied()
                .with_context(|| format!("layer {l} missing from archive"))
        })
        .collect::<Result<_>>()?;
    stats.layers = members.len() as u64;

    // Pass 1: build the merged view, honouring whiteouts, and record hard links.
    let mut map = LayerMap::new();
    let mut links: Vec<(usize, String, String)> = Vec::new();
    for (i, m) in members.iter().enumerate() {
        let mut archive = tar::Archive::new(open_layer(path, *m)?);
        for entry in archive.entries()? {
            let entry = entry?;
            let p = normalize(&entry.path()?.to_string_lossy());
            if p.is_empty() {
                continue;
            }
            let entry_type = entry.header().entry_type();
            if entry_type == tar::EntryType::Link
                && let Some(target) = entry.link_name()?
            {
                links.push((i, p.clone(), normalize(&target.to_string_lossy())));
            }
            if apply_layer_entry(&mut map, i, &p, entry_type.is_dir()) {
                stats.whiteouts_applied += 1;
            }
        }
    }
    let aliases = hardlink_aliases(&map, links);

    // Pass 2: stream each layer again and inspect only surviving files, plus
    // surviving hard links whose original name did not survive.
    for (i, m) in members.iter().enumerate() {
        let label = layer_label(&layers[i]);
        walk_tar(
            open_layer(path, *m)?,
            Some(&label),
            opts,
            stats,
            sink,
            |p| {
                let mut names = Vec::new();
                if map.get(p) == Some(&i) {
                    names.push(p.to_string());
                }
                if let Some(links) = aliases.get(&(i, p.to_string())) {
                    names.extend(links.iter().cloned());
                }
                names
            },
        )?;
    }
    Ok(())
}

/// Hard links that must be inspected under their own name: the link survives
/// in the final image but its target (the tar entry holding the content, in
/// the same layer) was deleted or replaced by an upper layer. Links whose
/// target survives need nothing extra: the content is inspected under the
/// target's name. Keyed by (layer, target path).
pub fn hardlink_aliases(
    map: &LayerMap,
    links: Vec<(usize, String, String)>,
) -> HashMap<(usize, String), Vec<String>> {
    let mut aliases: HashMap<(usize, String), Vec<String>> = HashMap::new();
    for (layer, link, target) in links {
        if map.get(&link) == Some(&layer) && map.get(&target) != Some(&layer) {
            aliases.entry((layer, target)).or_default().push(link);
        }
    }
    aliases
}

fn walk_tar(
    reader: Box<dyn Read>,
    layer: Option<&str>,
    opts: &IngestOptions,
    stats: &mut ScanStats,
    sink: &mut Sink,
    names_for: impl Fn(&str) -> Vec<String>,
) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    for entry in archive.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let p = normalize(&entry.path()?.to_string_lossy());
        if p.is_empty() {
            continue;
        }
        let base = p.rsplit('/').next().unwrap_or(&p);
        if base.starts_with(".wh.") {
            continue;
        }
        let locs: Vec<Location> = names_for(&p)
            .into_iter()
            .map(|name| Location {
                path: if layer.is_some() {
                    format!("/{name}")
                } else {
                    name
                },
                layer: layer.map(str::to_string),
            })
            .collect();
        if locs.is_empty() {
            continue;
        }
        stats.files_seen += locs.len() as u64;
        let size = entry.size();
        if consider_many(&mut entry, size, locs, opts, stats, sink).is_err() {
            stats.errors += 1;
        }
    }
    Ok(())
}

fn normalize(p: &str) -> String {
    let mut s = p.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s.trim_start_matches('/').trim_end_matches('/').to_string()
}

fn read_full(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whiteouts() {
        let mut m = LayerMap::new();
        apply_layer_entry(&mut m, 0, "usr/bin/a", false);
        apply_layer_entry(&mut m, 0, "usr/bin/b", false);
        apply_layer_entry(&mut m, 0, "etc/ssl/x.pem", false);
        apply_layer_entry(&mut m, 0, "etc/ssl/sub/y.pem", false);
        apply_layer_entry(&mut m, 0, "opt/keep", false);
        // Layer 1 deletes usr/bin/a, makes etc/ssl opaque but adds a new file there.
        apply_layer_entry(&mut m, 1, "etc/ssl/new.pem", false);
        assert!(apply_layer_entry(&mut m, 1, "usr/bin/.wh.a", false));
        assert!(apply_layer_entry(&mut m, 1, "etc/ssl/.wh..wh..opq", false));
        // Layer 2 overrides usr/bin/b.
        apply_layer_entry(&mut m, 2, "usr/bin/b", false);
        let keys: Vec<_> = m.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        assert_eq!(
            keys,
            vec![("etc/ssl/new.pem", 1), ("opt/keep", 0), ("usr/bin/b", 2)]
        );
    }

    #[test]
    fn whiteout_directory() {
        let mut m = LayerMap::new();
        apply_layer_entry(&mut m, 0, "opt/app/bin", false);
        apply_layer_entry(&mut m, 0, "opt/app2", false);
        apply_layer_entry(&mut m, 1, "opt/.wh.app", false);
        assert_eq!(m.keys().collect::<Vec<_>>(), vec!["opt/app2"]);
    }

    #[test]
    fn hardlink_aliases_only_when_target_is_gone() {
        let mut m = LayerMap::new();
        // Layer 0: four files, each with a hard link.
        for f in ["a", "b", "c", "d"] {
            apply_layer_entry(&mut m, 0, &format!("orig/{f}"), false);
            apply_layer_entry(&mut m, 0, &format!("link/{f}"), false);
        }
        apply_layer_entry(&mut m, 1, "orig/.wh.a", false); // target deleted
        apply_layer_entry(&mut m, 1, "orig/c", false); // target replaced
        apply_layer_entry(&mut m, 1, "link/.wh.d", false); // link deleted
        apply_layer_entry(&mut m, 1, "orig/.wh.d", false);
        let links = ["a", "b", "c", "d"]
            .iter()
            .map(|f| (0, format!("link/{f}"), format!("orig/{f}")))
            .collect();
        let aliases = hardlink_aliases(&m, links);
        let mut got: Vec<_> = aliases.into_iter().collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ((0, "orig/a".to_string()), vec!["link/a".to_string()]),
                ((0, "orig/c".to_string()), vec!["link/c".to_string()]),
            ],
            "b keeps its target; d's link is deleted"
        );
    }

    #[test]
    fn normalize_paths() {
        assert_eq!(normalize("./usr/lib/"), "usr/lib");
        assert_eq!(normalize("/etc/x"), "etc/x");
        assert_eq!(layer_label("blobs/sha256/abcd"), "sha256:abcd");
    }
}
