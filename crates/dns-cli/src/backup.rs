//! `easydns backup create | verify | restore`.
//!
//! A backup is a gzip-compressed tar archive with `MANIFEST.json` first, then
//! `config/...` (the directory of the configuration file: config, includes, TSIG keys, TLS
//! files kept there) and `data/...` (the data directory, when it is outside the config
//! directory): zone files, journals, DNSSEC keys, API overlay, downloaded block lists.
//! Left out: the cache snapshot, the local control token, temporary files and older
//! backups. Archives are written with mode 0600 - they contain private keys.
//!
//! Restore checks everything before touching the installation: only regular files and
//! directories, no absolute paths or `..`, sizes and SHA-256 sums match the manifest,
//! and the restored configuration loads. It then writes an automatic backup of the
//! current state and replaces files one by one (temporary file + rename). Files that
//! exist now but not in the backup are left in place.
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use dns_config::Config;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};

const MANIFEST: &str = "MANIFEST.json";
const FORMAT: u32 = 1;
/// Limits applied when reading an archive.
const MAX_FILES: usize = 200_000;
const MAX_TOTAL: u64 = 16 << 30;

#[derive(Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub version: String,
    pub created_unix: u64,
    /// Name of the configuration file inside `config/`.
    pub config_file: String,
    pub config_root: PathBuf,
    pub data_root: Option<PathBuf>,
    pub includes_keys: bool,
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub mode: u32,
}

/// Where the installation lives.
pub struct Roots {
    pub config_root: PathBuf,
    pub config_file: String,
    /// Data directory outside the config root (else `None`).
    pub data_root: Option<PathBuf>,
}

pub fn roots(config_path: &Path, cfg: &Config) -> Result<Roots, String> {
    let abs = std::fs::canonicalize(config_path).map_err(|e| format!("{}: {e}", config_path.display()))?;
    let config_root = abs.parent().ok_or("configuration file has no directory")?.to_path_buf();
    let config_file = abs.file_name().ok_or("bad configuration path")?.to_string_lossy().to_string();
    let data = cfg.data_dir();
    let data = std::fs::canonicalize(&data).unwrap_or(data);
    let data_root = (!data.starts_with(&config_root)).then_some(data);
    Ok(Roots { config_root, config_file, data_root })
}

fn sha256_hex(b: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(ring::digest::digest(&ring::digest::SHA256, b).as_ref())
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Whether a file (relative path inside a root) is left out of backups.
fn excluded(rel: &Path, with_keys: bool, data_dir_rel: Option<&Path>) -> bool {
    let s = rel.to_string_lossy();
    let name = rel.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let under_data = |p: &str| match data_dir_rel {
        Some(d) => rel.starts_with(d.join(p)) || rel == d.join(p),
        None => rel.starts_with(p) || s == p,
    };
    if under_data("backups") || under_data("cache.snapshot") || under_data("control.token") {
        return true;
    }
    if name.ends_with(".tmp") || name.starts_with(".restore-") || s.contains("/.restore-") {
        return true;
    }
    if !with_keys {
        // DNSSEC private keys (`<zone>.<tag>.<role>.key`, PKCS#8) and TLS private keys
        let lower = name.to_ascii_lowercase();
        if (lower.ends_with(".key") && (lower.contains(".ksk.") || lower.contains(".zsk.") || lower.contains(".csk.")))
            || lower.contains("privkey")
            || lower.ends_with("key.pem")
        {
            return true;
        }
    }
    false
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let ft = e.file_type()?;
        let p = e.path();
        if ft.is_dir() {
            walk(root, &p, out)?;
        } else if ft.is_file() {
            if let Ok(rel) = p.strip_prefix(root) {
                out.push(rel.to_path_buf());
            }
        } // symlinks, sockets, devices: not backed up
    }
    Ok(())
}

fn file_mode(p: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600)
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        0o600
    }
}

/// Create an archive at `out`; returns the manifest.
pub fn create(r: &Roots, cfg: &Config, out: &Path, with_keys: bool) -> Result<Manifest, String> {
    let data_dir = cfg.data_dir();
    let data_dir = std::fs::canonicalize(&data_dir).unwrap_or(data_dir);
    let data_in_config = data_dir.strip_prefix(&r.config_root).ok().map(Path::to_path_buf);
    let mut sources: Vec<(String, PathBuf)> = Vec::new(); // (archive path, file on disk)
    let mut files = Vec::new();
    walk(&r.config_root, &r.config_root, &mut files).map_err(|e| format!("{}: {e}", r.config_root.display()))?;
    for rel in files {
        if !excluded(&rel, with_keys, data_in_config.as_deref()) {
            sources.push((format!("config/{}", rel.to_string_lossy()), r.config_root.join(&rel)));
        }
    }
    if let Some(d) = &r.data_root {
        let mut files = Vec::new();
        walk(d, d, &mut files).map_err(|e| format!("{}: {e}", d.display()))?;
        for rel in files {
            if !excluded(&rel, with_keys, None) {
                sources.push((format!("data/{}", rel.to_string_lossy()), d.join(&rel)));
            }
        }
    }
    sources.sort();
    // never include the archive being written
    let out_abs = out.parent().and_then(|p| std::fs::canonicalize(p).ok()).map(|p| p.join(out.file_name().unwrap_or_default()));
    sources.retain(|(_, p)| Some(p) != out_abs.as_ref());

    let mut entries = Vec::with_capacity(sources.len());
    let mut contents = Vec::with_capacity(sources.len());
    for (name, p) in &sources {
        let b = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
        entries.push(FileEntry { path: name.clone(), size: b.len() as u64, sha256: sha256_hex(&b), mode: file_mode(p) });
        contents.push(b);
    }
    let m = Manifest {
        format: FORMAT,
        version: env!("CARGO_PKG_VERSION").to_string(),
        created_unix: now_unix(),
        config_file: r.config_file.clone(),
        config_root: r.config_root.clone(),
        data_root: r.data_root.clone(),
        includes_keys: with_keys,
        files: entries,
    };
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let tmp = out.with_extension("tmp");
    let f = create_private(&tmp)?;
    let mut tar = tar::Builder::new(GzEncoder::new(f, Compression::default()));
    let mj = serde_json::to_vec_pretty(&m).map_err(|e| e.to_string())?;
    append(&mut tar, MANIFEST, &mj, 0o600)?;
    for (e, b) in m.files.iter().zip(&contents) {
        append(&mut tar, &e.path, b, e.mode)?;
    }
    let gz = tar.into_inner().map_err(|e| e.to_string())?;
    let f = gz.finish().map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, out).map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(m)
}

fn create_private(p: &Path) -> Result<File, String> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn append<W: Write>(tar: &mut tar::Builder<W>, path: &str, data: &[u8], mode: u32) -> Result<(), String> {
    let mut h = tar::Header::new_gnu();
    h.set_size(data.len() as u64);
    h.set_mode(mode);
    h.set_mtime(now_unix());
    h.set_entry_type(tar::EntryType::Regular);
    tar.append_data(&mut h, path, data).map_err(|e| format!("{path}: {e}"))
}

/// A verified archive: manifest plus file contents.
#[derive(Debug)]
pub struct Verified {
    pub manifest: Manifest,
    pub files: BTreeMap<String, Vec<u8>>,
}

/// Safe relative path: only normal components, no root, no `..`.
fn safe(p: &str) -> bool {
    let path = Path::new(p);
    !p.is_empty() && !p.contains('\0') && path.components().all(|c| matches!(c, Component::Normal(_)))
}

/// Read and check an archive completely; nothing is written.
pub fn verify(archive: &Path) -> Result<Verified, String> {
    let f = File::open(archive).map_err(|e| format!("{}: {e}", archive.display()))?;
    let mut ar = tar::Archive::new(GzDecoder::new(f));
    let mut manifest: Option<Manifest> = None;
    let mut files = BTreeMap::new();
    let mut total = 0u64;
    for e in ar.entries().map_err(|e| e.to_string())? {
        let mut e = e.map_err(|e| e.to_string())?;
        let path = e.path().map_err(|e| e.to_string())?.to_string_lossy().to_string();
        match e.header().entry_type() {
            tar::EntryType::Regular => {}
            tar::EntryType::Directory => continue,
            t => return Err(format!("{path}: entry type {t:?} is not allowed")),
        }
        if !safe(&path) {
            return Err(format!("unsafe path in archive: {path}"));
        }
        let size = e.header().size().map_err(|e| e.to_string())?;
        total = total.saturating_add(size);
        if total > MAX_TOTAL || files.len() >= MAX_FILES {
            return Err("archive too large".into());
        }
        let mut b = Vec::with_capacity(size.min(1 << 24) as usize);
        e.by_ref().take(size).read_to_end(&mut b).map_err(|e| e.to_string())?;
        if path == MANIFEST {
            manifest = Some(serde_json::from_slice(&b).map_err(|e| format!("bad manifest: {e}"))?);
        } else if !(path.starts_with("config/") || path.starts_with("data/")) {
            return Err(format!("unexpected file in archive: {path}"));
        } else if files.insert(path.clone(), b).is_some() {
            return Err(format!("duplicate file in archive: {path}"));
        }
    }
    let m = manifest.ok_or("archive has no MANIFEST.json")?;
    if m.format != FORMAT {
        return Err(format!("unsupported backup format {}", m.format));
    }
    if !safe(&m.config_file) || m.config_file.contains('/') {
        return Err("bad config_file in manifest".into());
    }
    if m.files.len() != files.len() {
        return Err(format!("manifest lists {} files, archive has {}", m.files.len(), files.len()));
    }
    for fe in &m.files {
        let b = files.get(&fe.path).ok_or_else(|| format!("{}: listed in the manifest but missing", fe.path))?;
        if b.len() as u64 != fe.size || sha256_hex(b) != fe.sha256 {
            return Err(format!("{}: checksum mismatch (archive damaged or modified)", fe.path));
        }
    }
    if !files.contains_key(&format!("config/{}", m.config_file)) {
        return Err("the configuration file is missing from the archive".into());
    }
    Ok(Verified { manifest: m, files })
}

/// Map an archive path to a destination.
fn destination(path: &str, r: &Roots, to: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = to {
        return Some(dir.join(path));
    }
    if let Some(rest) = path.strip_prefix("config/") {
        return Some(r.config_root.join(rest));
    }
    let rest = path.strip_prefix("data/")?;
    r.data_root.as_ref().map(|d| d.join(rest))
}

fn write_file(dest: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let tmp = dest.with_file_name(format!(".{}.restore.tmp", dest.file_name().unwrap_or_default().to_string_lossy()));
    {
        let mut f = create_private(&tmp)?;
        f.write_all(data).map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode & 0o777))
            .map_err(|e| format!("cannot restore permissions on {}: {e}", tmp.display()))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    std::fs::rename(&tmp, dest).map_err(|e| format!("{}: {e}", dest.display()))
}

/// Check that the configuration inside the archive loads (written to a private
/// staging directory, removed afterwards).
pub fn check_config(v: &Verified, staging: &Path) -> Result<(), String> {
    for (path, b) in &v.files {
        if let Some(rest) = path.strip_prefix("config/") {
            write_file(&staging.join(rest), b, 0o600)?;
        }
    }
    let r = Config::load(&staging.join(&v.manifest.config_file)).map(|_| ()).map_err(|e| format!("restored configuration is invalid: {e}"));
    if let Err(e) = std::fs::remove_dir_all(staging) {
        if e.kind() != std::io::ErrorKind::NotFound {
            eprintln!("warning: cannot remove restore staging directory {}: {e}", staging.display());
        }
    }
    r
}

/// Write the archive's files. Returns the number of files written.
pub fn restore(v: &Verified, r: &Roots, to: Option<&Path>) -> Result<usize, String> {
    let modes: BTreeMap<&str, u32> = v.manifest.files.iter().map(|f| (f.path.as_str(), f.mode)).collect();
    let mut n = 0;
    for (path, b) in &v.files {
        match destination(path, r, to) {
            Some(dest) => {
                write_file(&dest, b, modes.get(path.as_str()).copied().unwrap_or(0o600))?;
                n += 1;
            }
            None => return Err(format!("{path}: the backup has a separate data directory, this installation does not (use --to DIR)")),
        }
    }
    Ok(n)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn path_safety() {
        assert!(safe("config/a.yaml") && safe("data/zones/primary/x.zone"));
        for p in ["/etc/passwd", "../x", "config/../../x", "", "config/a\0b"] {
            assert!(!safe(p), "{p}");
        }
    }

    #[test]
    fn exclusions() {
        let d = Some(Path::new("data"));
        assert!(excluded(Path::new("data/cache.snapshot"), true, d));
        assert!(excluded(Path::new("data/control.token"), true, d));
        assert!(excluded(Path::new("data/backups/x.tar.gz"), true, d));
        assert!(!excluded(Path::new("data/zones/primary/a.zone"), true, d));
        assert!(!excluded(Path::new("data/keys/example.com.123.csk.key"), true, d));
        assert!(excluded(Path::new("data/keys/example.com.123.csk.key"), false, d));
        assert!(excluded(Path::new("tls/privkey.pem"), false, d));
        assert!(!excluded(Path::new("keys.d/tsig.conf"), false, d));
    }

    fn install(tag: &str) -> (PathBuf, PathBuf) {
        let d = std::env::temp_dir().join(format!("edns-backup-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("data/zones/primary")).unwrap();
        std::fs::create_dir_all(d.join("data/keys")).unwrap();
        std::fs::write(d.join("config.yaml"), "server: { listen: [\"127.0.0.1:0\"], data_dir: data }\napi: { enabled: false }\n").unwrap();
        std::fs::write(d.join("data/zones/primary/a.zone"), "zone v1\n").unwrap();
        std::fs::write(d.join("data/keys/example.com.1.csk.key"), "secret").unwrap();
        std::fs::write(d.join("data/cache.snapshot"), "cache").unwrap();
        std::fs::write(d.join("data/control.token"), "token").unwrap();
        let cfgp = d.join("config.yaml");
        (d, cfgp)
    }

    #[test]
    fn create_verify_restore_roundtrip() {
        let (d, cfgp) = install("rt");
        let cfg = Config::load(&cfgp).unwrap();
        let r = roots(&cfgp, &cfg).unwrap();
        let out = d.join("data/backups/b.tar.gz");
        let m = create(&r, &cfg, &out, true).unwrap();
        let names: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
        assert!(names.contains(&"config/config.yaml") && names.contains(&"config/data/zones/primary/a.zone"));
        assert!(names.contains(&"config/data/keys/example.com.1.csk.key"));
        assert!(!names.iter().any(|n| n.contains("cache.snapshot") || n.contains("control.token") || n.contains("backups")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let v = verify(&out).unwrap();
        check_config(&v, &d.join("stage")).unwrap();

        // the zone changes, then the backup is restored
        std::fs::write(d.join("data/zones/primary/a.zone"), "zone v2\n").unwrap();
        assert_eq!(restore(&v, &r, None).unwrap(), m.files.len());
        assert_eq!(std::fs::read_to_string(d.join("data/zones/primary/a.zone")).unwrap(), "zone v1\n");

        // without keys
        let nk = create(&r, &cfg, &d.join("nk.tar.gz"), false).unwrap();
        assert!(!nk.files.iter().any(|f| f.path.ends_with(".csk.key")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tampered_or_hostile_archives_are_rejected() {
        let (d, cfgp) = install("bad");
        let cfg = Config::load(&cfgp).unwrap();
        let r = roots(&cfgp, &cfg).unwrap();
        let out = d.join("b.tar.gz");
        let m = create(&r, &cfg, &out, true).unwrap();
        let build = |files: &[(&str, &[u8], tar::EntryType)], manifest: &Manifest| {
            let p = d.join("evil.tar.gz");
            let f = File::create(&p).unwrap();
            let mut t = tar::Builder::new(GzEncoder::new(f, Compression::fast()));
            append(&mut t, MANIFEST, &serde_json::to_vec(manifest).unwrap(), 0o600).unwrap();
            for (name, data, kind) in files {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_entry_type(*kind);
                h.set_mode(0o644);
                if *kind == tar::EntryType::Symlink {
                    h.set_size(0);
                    t.append_link(&mut h, name, "/etc/passwd").unwrap();
                } else {
                    // bypass tar-rs path checks to write a raw name
                    let name_bytes = name.as_bytes();
                    h.as_old_mut().name[..name_bytes.len()].copy_from_slice(name_bytes);
                    h.set_cksum();
                    t.append(&h, *data).unwrap();
                }
            }
            t.into_inner().unwrap().finish().unwrap();
            p
        };
        let mut tampered = Manifest { files: m.files.clone(), ..serde_json::from_slice(&serde_json::to_vec(&m).unwrap()).unwrap() };
        tampered.files[0].sha256 = "00".repeat(32);
        let files: Vec<(String, Vec<u8>)> = verify(&out).unwrap().files.into_iter().collect();
        let refs: Vec<(&str, &[u8], tar::EntryType)> =
            files.iter().map(|(n, b)| (n.as_str(), b.as_slice(), tar::EntryType::Regular)).collect();
        assert!(verify(&build(&refs, &tampered)).unwrap_err().contains("checksum"));
        let mut extra = refs.clone();
        extra.push(("config/../../etc/x", b"x", tar::EntryType::Regular));
        assert!(verify(&build(&extra, &m)).is_err());
        let mut link = refs.clone();
        link.push(("config/link", b"", tar::EntryType::Symlink));
        assert!(verify(&build(&link, &m)).unwrap_err().contains("not allowed"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn timestamp_format() {
        assert_eq!(super::super::chrono_like_for_tests(0), "19700101T000000");
        assert_eq!(super::super::chrono_like_for_tests(1_795_960_000), "20261129T134640");
    }
}
