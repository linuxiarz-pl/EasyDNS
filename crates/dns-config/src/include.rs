//! `include:` support: zone definitions (and keys, ACLs, forward zones) in separate files.
//!
//! An included file is either a YAML/JSON mapping
//! ```yaml
//! keys: [...]          # optional
//! acls: {...}          # optional
//! zones: [...]
//! forward_zones: [...] # optional
//! include: [...]       # optional, relative to this file
//! ```
//! or simply a list of zone definitions (`- name: example.com ...`), a BIND-format key
//! file (`key "name" { algorithm hmac-sha512; secret "..."; };`, see `bindconf`), or a
//! BIND `named.conf` with `zone`, `acl`, `primaries` ... statements (see `bindzones`).
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::{ConfigError, ForwardZoneConfig, KeyConfig, ZoneConfig};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct IncludeFile {
    pub zones: Vec<ZoneConfig>,
    pub keys: Vec<KeyConfig>,
    pub acls: BTreeMap<String, Vec<String>>,
    pub forward_zones: Vec<ForwardZoneConfig>,
    pub include: Vec<String>,
    /// Options of a BIND file that were not translated.
    #[serde(skip)]
    pub warnings: Vec<String>,
}

fn perr(file: &str, line: Option<usize>, message: String) -> ConfigError {
    ConfigError::Parse { file: file.into(), line, message }
}

pub(crate) fn parse(text: &str, file: &str) -> Result<IncludeFile, ConfigError> {
    let t = text.trim_start();
    if t.is_empty() {
        return Ok(IncludeFile::default());
    }
    // a BIND named.conf (zones, ACLs, primaries lists, includes ...)
    if crate::bindzones::looks_like_named_conf(text) {
        let mut warnings = Vec::new();
        let mut inc = crate::bindzones::parse(text, Path::new(file), &mut warnings).map_err(|(line, m)| perr(file, Some(line), m))?;
        inc.warnings = warnings.into_iter().map(|w| format!("{file}: {w}")).collect();
        return Ok(inc);
    }
    // key files copied from BIND: `key "name" { algorithm ...; secret "..."; };`
    if crate::bindconf::looks_like_bind_keys(text) {
        let keys = crate::bindconf::parse_keys(text, file).map_err(|(line, m)| perr(file, Some(line), m))?;
        return Ok(IncludeFile { keys, ..Default::default() });
    }
    if t.starts_with('{') || t.starts_with('[') {
        if t.starts_with('[') {
            let zones: Vec<ZoneConfig> = serde_json::from_str(text).map_err(|e| perr(file, Some(e.line()), e.to_string()))?;
            return Ok(IncludeFile { zones, ..Default::default() });
        }
        return serde_json::from_str(text).map_err(|e| perr(file, Some(e.line()), e.to_string()));
    }
    let is_list = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).is_some_and(|l| l.starts_with('-'));
    if is_list {
        let zones: Vec<ZoneConfig> = serde_norway::from_str(text).map_err(|e| perr(file, e.location().map(|l| l.line()), e.to_string()))?;
        return Ok(IncludeFile { zones, ..Default::default() });
    }
    serde_norway::from_str(text).map_err(|e| perr(file, e.location().map(|l| l.line()), e.to_string()))
}

fn wildcard(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut pi, mut ni, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Expand one include pattern relative to `base`. A glob that matches nothing is not an
/// error (an empty `zones.d/` is fine); a missing literal file is. Hidden files (`.x`) and
/// editor backups (`~`) are skipped. Results are sorted.
pub(crate) fn expand(base: &Path, pattern: &str) -> Result<Vec<PathBuf>, String> {
    let p = Path::new(pattern);
    let full = if p.is_absolute() { p.to_path_buf() } else { base.join(p) };
    let name = full.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
    if !name.contains('*') && !name.contains('?') {
        if !full.is_file() {
            return Err(format!("included file not found: {}", full.display()));
        }
        return Ok(vec![full]);
    }
    let dir = full.parent().map(Path::to_path_buf).unwrap_or_default();
    if dir.to_string_lossy().contains(['*', '?']) {
        return Err(format!("wildcards are only supported in the file name: {pattern}"));
    }
    let rd = match std::fs::read_dir(&dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut out: Vec<PathBuf> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|f| f.is_file())
        .filter(|f| {
            let n = f.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
            !n.starts_with('.') && !n.ends_with('~') && wildcard(&name, &n)
        })
        .collect();
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    #[test]
    fn wildcards() {
        assert!(wildcard("*.yaml", "a.yaml"));
        assert!(wildcard("zone-?.yml", "zone-1.yml"));
        assert!(!wildcard("*.yaml", "a.yml"));
        assert!(wildcard("*", "x"));
    }

    #[test]
    fn includes_merge_and_report_sources() {
        let d = std::env::temp_dir().join(format!("edns-inc-{}", std::process::id()));
        let zd = d.join("zones.d");
        std::fs::create_dir_all(zd.join("more")).unwrap();
        std::fs::write(
            d.join("main.yaml"),
            "include: [\"zones.d/*.yaml\", keys.yaml]\nzones:\n  - { name: a.example, type: secondary, primaries: [\"192.0.2.1:53\"] }\n",
        )
        .unwrap();
        std::fs::write(
            d.join("keys.yaml"),
            "keys: [ { name: k1, secret: \"base64:c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0\" } ]\nacls: { prim: [\"192.0.2.1/32\"] }\n",
        )
        .unwrap();
        // plain list form
        std::fs::write(zd.join("10-b.yaml"), "- { name: b.example, type: secondary, primaries: [\"192.0.2.1:53\"], allow_notify: [\"acl:prim\"] }\n- { name: c.example, type: secondary, primaries: [\"192.0.2.1:53\"], transfer: { tsig_key: k1 } }\n").unwrap();
        // mapping form with nested include (relative to this file)
        std::fs::write(
            zd.join("20-d.yaml"),
            "include: [\"more/*.yaml\"]\nzones:\n  - { name: d.example, type: secondary, primaries: [\"192.0.2.1:53\"] }\n",
        )
        .unwrap();
        std::fs::write(zd.join("more").join("e.yaml"), "zones: [ { name: e.example, type: secondary, primaries: [\"192.0.2.1:53\"] } ]\n")
            .unwrap();
        std::fs::write(zd.join(".hidden.yaml"), "garbage: [").unwrap();
        std::fs::write(zd.join("x.yaml~"), "garbage: [").unwrap();
        let c = Config::load(&d.join("main.yaml")).unwrap();
        let names: Vec<_> = c.zones.iter().map(|z| z.name.as_str()).collect();
        assert_eq!(names, vec!["a.example", "b.example", "c.example", "d.example", "e.example"]);
        assert!(c.zones[1].source.as_deref().unwrap().ends_with("10-b.yaml"));
        assert_eq!(c.keys.len(), 1);
        assert!(c.validate().iter().all(|i| !i.is_error()), "{:?}", c.validate());

        // duplicate zone -> error naming the file
        std::fs::write(zd.join("30-dup.yaml"), "- { name: b.example, type: secondary, primaries: [\"192.0.2.9:53\"] }\n").unwrap();
        let c = Config::load(&d.join("main.yaml")).unwrap();
        let errs: Vec<String> = c.validate().into_iter().filter(|i| i.is_error()).map(|i| i.to_string()).collect();
        assert!(errs.iter().any(|e| e.contains("duplicate zone") && e.contains("30-dup.yaml")), "{errs:?}");
        std::fs::remove_file(zd.join("30-dup.yaml")).unwrap();

        // syntax error -> file and line of the included file
        std::fs::write(zd.join("40-bad.yaml"), "- { name: f.example, type: secondary }\n- { name: g.example, tpye: primary }\n").unwrap();
        let e = Config::load(&d.join("main.yaml")).unwrap_err().to_string();
        assert!(e.contains("40-bad.yaml"), "{e}");
        std::fs::remove_file(zd.join("40-bad.yaml")).unwrap();

        // recursion is detected; missing literal file is an error; empty glob is fine
        std::fs::write(zd.join("more").join("loop.yaml"), "include: [\"../20-d.yaml\"]\n").unwrap();
        assert!(Config::load(&d.join("main.yaml")).unwrap_err().to_string().contains("included twice"));
        std::fs::remove_file(zd.join("more").join("loop.yaml")).unwrap();
        std::fs::write(d.join("m2.yaml"), "include: [nope.yaml]\n").unwrap();
        assert!(Config::load(&d.join("m2.yaml")).unwrap_err().to_string().contains("not found"));
        std::fs::write(d.join("m3.yaml"), "include: [\"empty.d/*.yaml\"]\n").unwrap();
        assert!(Config::load(&d.join("m3.yaml")).unwrap().zones.is_empty());
        let _ = std::fs::remove_dir_all(d);
    }
}
