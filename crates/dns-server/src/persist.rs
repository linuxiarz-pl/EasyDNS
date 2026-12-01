//! Cache snapshot file handling (`cache.persist`).
use std::path::PathBuf;

use crate::runtime::Shared;

/// Largest snapshot read back (protects start-up from a runaway file).
const MAX_SNAPSHOT: u64 = 2 << 30;

pub fn path(shared: &Shared) -> PathBuf {
    shared.rt().cfg.data_dir().join("cache.snapshot")
}

/// Data from another version or another routing/validation configuration must not be
/// served: the snapshot carries this fingerprint and is ignored when it differs.
pub fn fingerprint(shared: &Shared) -> String {
    let rt = shared.rt();
    let c = &rt.cfg;
    let routing = serde_json::json!([c.resolution, c.forward_zones, c.upstreams, c.recursion, c.cache.min_ttl, c.cache.max_ttl]);
    let h = ring::digest::digest(&ring::digest::SHA256, routing.to_string().as_bytes());
    format!("{} {}", shared.version, data_encoding::HEXLOWER.encode(&h.as_ref()[..16]))
}

/// Write the snapshot atomically (temporary file + rename, mode 0600).
pub fn save(shared: &Shared) -> Result<usize, String> {
    let p = path(shared);
    let mut buf = Vec::new();
    let n = shared.cache.save_snapshot(&mut buf, &fingerprint(shared)).map_err(|e| e.to_string())?;
    dns_core::zonefile::atomic_write(&p, &buf).map_err(|e| format!("{}: {e}", p.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot restrict cache snapshot permissions on {}: {e}", p.display()))?;
    }
    Ok(n)
}

/// Load the snapshot if present; returns a log message.
pub fn load(shared: &Shared) -> Result<String, String> {
    let p = path(shared);
    let mut f = match std::fs::File::open(&p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok("no cache snapshot yet".into()),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    match shared.cache.load_snapshot(&mut f, &fingerprint(shared), MAX_SNAPSHOT)? {
        Some(r) => Ok(format!("cache snapshot loaded: {} entries ({} expired while stopped)", r.loaded, r.expired)),
        None => Ok("cache snapshot is from another version or configuration; not used".into()),
    }
}
