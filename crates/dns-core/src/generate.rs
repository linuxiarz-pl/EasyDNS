//! BIND `$GENERATE` (zone file directive), expanded before parsing.
//!
//! `$GENERATE start-stop[/step] lhs [ttl] [class] type rhs...`
//!
//! In `lhs` and `rhs`, `$` is the iterator, `${offset[,width[,base]]}` formats it
//! (`base`: `d` decimal, `o` octal, `x`/`X` hex, `n`/`N` reversed nibbles separated by
//! dots, as for `ip6.arpa`), and `\$` is a literal dollar sign. Each directive is replaced
//! in place by the generated lines, so `$ORIGIN`/`$TTL` in force at that point apply.
use std::borrow::Cow;

use crate::{CoreError, CoreResult};

/// Largest number of records one directive may create.
pub const MAX_PER_DIRECTIVE: u64 = 65_536;
/// Largest number of records all directives of a file may create.
pub const MAX_TOTAL: u64 = 1_000_000;

fn err(line: usize, m: impl std::fmt::Display) -> CoreError {
    CoreError::ZoneFile(format!("line {line}: $GENERATE: {m}"))
}

/// Expand every `$GENERATE` line; text without one is returned unchanged.
pub fn expand(text: &str) -> CoreResult<Cow<'_, str>> {
    let is_gen = |l: &str| l.len() >= 9 && l.as_bytes()[..9].eq_ignore_ascii_case(b"$GENERATE");
    if !text.lines().any(is_gen) {
        return Ok(Cow::Borrowed(text));
    }
    let mut out = String::with_capacity(text.len() * 2);
    let mut total = 0u64;
    for (i, line) in text.lines().enumerate() {
        if !is_gen(line) {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let ln = i + 1;
        let body = line[9..].split(';').next().unwrap_or("");
        let toks: Vec<&str> = body.split_whitespace().collect();
        if toks.len() < 4 {
            return Err(err(ln, "expected: range lhs [ttl] [class] type rhs"));
        }
        let (start, stop, step) = range(toks[0]).ok_or_else(|| err(ln, format!("bad range '{}'", toks[0])))?;
        let count = (stop - start) / step + 1;
        if count > MAX_PER_DIRECTIVE {
            return Err(err(ln, format!("{count} records exceed the limit of {MAX_PER_DIRECTIVE}")));
        }
        total += count;
        if total > MAX_TOTAL {
            return Err(err(ln, format!("more than {MAX_TOTAL} generated records in this file")));
        }
        let lhs = toks[1];
        let rest = &toks[2..];
        // [ttl] [class] type rhs...  (ttl and class in either order)
        let mut j = 0;
        let mut middle: Vec<&str> = Vec::new();
        while j < rest.len() && j < 2 && (is_ttl(rest[j]) || is_class(rest[j])) {
            middle.push(rest[j]);
            j += 1;
        }
        if rest.len() < j + 2 {
            return Err(err(ln, "missing type or rhs"));
        }
        let rtype = rest[j];
        let rhs = &rest[j + 1..];
        let mut v = start;
        while v <= stop {
            out.push_str(&subst(lhs, v).map_err(|e| err(ln, e))?);
            for m in &middle {
                out.push(' ');
                out.push_str(m);
            }
            out.push(' ');
            out.push_str(rtype);
            for t in rhs {
                out.push(' ');
                out.push_str(&subst(t, v).map_err(|e| err(ln, e))?);
            }
            out.push('\n');
            v += step;
        }
    }
    Ok(Cow::Owned(out))
}

fn range(s: &str) -> Option<(u64, u64, u64)> {
    let (r, step) = match s.split_once('/') {
        Some((r, st)) => (r, st.parse().ok()?),
        None => (s, 1),
    };
    let (a, b) = r.split_once('-')?;
    let (a, b): (u64, u64) = (a.parse().ok()?, b.parse().ok()?);
    (step > 0 && a <= b && b <= u64::from(u32::MAX)).then_some((a, b, step))
}

fn is_class(s: &str) -> bool {
    matches!(s.to_ascii_uppercase().as_str(), "IN" | "CH" | "HS")
}

fn is_ttl(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || "smhdwSMHDW".contains(c)) && s.starts_with(|c: char| c.is_ascii_digit())
}

/// Replace `$`, `${...}` and `\$` in one token.
fn subst(t: &str, v: u64) -> Result<String, String> {
    let mut o = String::with_capacity(t.len() + 8);
    let mut chars = t.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' if t[i + 1..].starts_with('$') => {
                o.push('$');
                chars.next();
            }
            '$' if t[i + 1..].starts_with('{') => {
                let end = t[i..].find('}').ok_or("unterminated ${")? + i;
                let spec = &t[i + 2..end];
                o.push_str(&modifier(spec, v)?);
                while chars.peek().is_some_and(|(k, _)| *k <= end) {
                    chars.next();
                }
            }
            '$' => o.push_str(&v.to_string()),
            c => o.push(c),
        }
    }
    Ok(o)
}

fn modifier(spec: &str, v: u64) -> Result<String, String> {
    let parts: Vec<&str> = spec.split(',').map(str::trim).collect();
    if parts.len() > 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(format!("bad modifier ${{{spec}}}"));
    }
    let off: i64 = parts[0].parse().map_err(|_| format!("bad offset in ${{{spec}}}"))?;
    let width: usize = parts.get(1).map(|w| w.parse()).transpose().map_err(|_| format!("bad width in ${{{spec}}}"))?.unwrap_or(0);
    if width > 64 {
        return Err(format!("width too large in ${{{spec}}}"));
    }
    let base = parts.get(2).copied().unwrap_or("d");
    let n =
        i64::try_from(v).map_err(|_| "value too large")?.checked_add(off).filter(|n| *n >= 0).ok_or("offset makes the value negative")?
            as u64;
    Ok(match base {
        "d" => format!("{n:0width$}"),
        "o" => format!("{n:0width$o}"),
        "x" => format!("{n:0width$x}"),
        "X" => format!("{n:0width$X}"),
        "n" | "N" => {
            // width counts output characters ("a.b.c" = 5), as in BIND
            let digits = if width == 0 { format!("{n:x}").len() } else { width.div_ceil(2) };
            let hex = format!("{n:0digits$x}");
            let s: Vec<String> = hex.chars().rev().map(|c| c.to_string()).collect();
            let s = s.join(".");
            if base == "N" { s.to_ascii_uppercase() } else { s }
        }
        _ => return Err(format!("unknown base '{base}' in ${{{spec}}}")),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn bind_examples() {
        let t = "$ORIGIN 0.0.192.IN-ADDR.ARPA.\n$GENERATE 1-2 0 NS SERVER$.EXAMPLE.\n$GENERATE 1-3/2 $ CNAME $.0\n";
        let e = expand(t).unwrap();
        assert_eq!(e, "$ORIGIN 0.0.192.IN-ADDR.ARPA.\n0 NS SERVER1.EXAMPLE.\n0 NS SERVER2.EXAMPLE.\n1 CNAME 1.0\n3 CNAME 3.0\n");
        assert_eq!(
            expand("$GENERATE 1-2 host-${10,3,d} 300 IN A 192.0.2.$").unwrap(),
            "host-011 300 IN A 192.0.2.1\nhost-012 300 IN A 192.0.2.2\n"
        );
        assert_eq!(subst("${0,4,x}", 255).unwrap(), "00ff");
        assert_eq!(subst("${0,4,X}", 255).unwrap(), "00FF");
        assert_eq!(subst("${0,0,o}", 8).unwrap(), "10");
        assert_eq!(subst("${0,7,n}", 0x12a).unwrap(), "a.2.1.0");
        assert_eq!(subst("a\\$b$", 5).unwrap(), "a$b5");
        assert_eq!(subst("x${-1}", 5).unwrap(), "x4");
        assert_eq!(expand("no generate here\n").unwrap(), "no generate here\n");
    }

    #[test]
    fn errors_and_limits() {
        assert!(expand("$GENERATE 5-1 a A 1.2.3.$\n").is_err());
        assert!(expand("$GENERATE 1-2/0 a A 1.2.3.$\n").is_err());
        assert!(expand("$GENERATE 0-100000 a$ A 192.0.2.1\n").is_err());
        assert!(expand("$GENERATE 1-2 a${0,1,q} A 192.0.2.1\n").is_err());
        assert!(expand("$GENERATE 1-2 a${-5} A 192.0.2.1\n").is_err());
        assert!(expand("$GENERATE 1-2 a${0 A 192.0.2.1\n").is_err());
        assert!(expand("$GENERATE 1-2 a\n").is_err());
    }
}
