//! Just enough ELF reading to describe a program: machine, interpreter, and
//! the newest glibc / libstdc++ symbol versions it asks for; `#!` lines.

use std::cmp::Ordering;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version(pub Vec<u32>);

impl Version {
    pub fn parse(s: &str) -> Option<Self> {
        let parts: Option<Vec<u32>> = s.split('.').map(|p| p.parse().ok()).collect();
        let parts = parts?;
        (!parts.is_empty()).then_some(Self(parts))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        let n = self.0.len().max(other.0.len());
        for i in 0..n {
            let a = self.0.get(i).copied().unwrap_or(0);
            let b = other.0.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => continue,
                o => return o,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s: Vec<String> = self.0.iter().map(|p| p.to_string()).collect();
        f.write_str(&s.join("."))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfInfo {
    pub bits: u8,
    pub machine: u16,
    /// PT_INTERP, e.g. /lib64/ld-linux-x86-64.so.2. None for static files.
    pub interp: Option<String>,
    pub dynamic: bool,
    pub glibc: Option<Version>,
    pub glibcxx: Option<Version>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileKind {
    Elf(ElfInfo),
    /// `#!` line without the `#!`.
    Script(String),
    Other,
}

impl FileKind {
    /// The program that has to exist for this file to start: the ELF
    /// interpreter (dynamic loader) or the program of the `#!` line.
    pub fn needs(&self) -> Option<String> {
        match self {
            Self::Elf(e) => e.interp.clone(),
            Self::Script(line) => Some(shebang_program(line)),
            Self::Other => None,
        }
    }

    /// The wire form (`distroproof_protocol::InspectedFile` fields).
    pub fn to_facts(
        &self,
    ) -> (
        distroproof_protocol::FileKind,
        Option<distroproof_protocol::ElfFacts>,
        Option<String>,
    ) {
        use distroproof_protocol as p;
        match self {
            Self::Elf(e) => (
                p::FileKind::Elf,
                Some(p::ElfFacts {
                    bits: e.bits,
                    machine: e.machine,
                    interp: e.interp.clone(),
                    dynamic: e.dynamic,
                    glibc: e.glibc.as_ref().map(ToString::to_string),
                    glibcxx: e.glibcxx.as_ref().map(ToString::to_string),
                }),
                None,
            ),
            Self::Script(line) => (p::FileKind::Script, None, Some(line.clone())),
            Self::Other => (p::FileKind::Other, None, None),
        }
    }
}

/// The program a `#!` line runs: "/usr/bin/env python3 -u" -> "python3".
pub fn shebang_program(shebang: &str) -> String {
    let mut words = shebang.split_whitespace();
    let first = words.next().unwrap_or("");
    if first.rsplit('/').next() == Some("env") {
        let mut next = words.next().unwrap_or("");
        while next.starts_with('-') {
            next = words.next().unwrap_or("");
        }
        return next.to_string();
    }
    first.to_string()
}

pub fn inspect(data: &[u8]) -> FileKind {
    if let Some(rest) = data.strip_prefix(b"#!") {
        let line = rest.split(|b| *b == b'\n').next().unwrap_or(&[]);
        return FileKind::Script(String::from_utf8_lossy(line).trim().to_string());
    }
    match parse_elf(data) {
        Some(info) => FileKind::Elf(info),
        None => FileKind::Other,
    }
}

fn parse_elf(d: &[u8]) -> Option<ElfInfo> {
    if d.len() < 52 || &d[..4] != b"\x7fELF" {
        return None;
    }
    let bits = match d[4] {
        1 => 32,
        2 => 64,
        _ => return None,
    };
    let le = match d[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    let u16_at = |o: usize| -> Option<u16> {
        let b: [u8; 2] = d.get(o..o + 2)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    };
    let u32_at = |o: usize| -> Option<u32> {
        let b: [u8; 4] = d.get(o..o + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let u64_at = |o: usize| -> Option<u64> {
        let b: [u8; 8] = d.get(o..o + 8)?.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    };

    let machine = u16_at(18)?;
    let (phoff, phentsize, phnum) = if bits == 64 {
        (
            u64_at(32)? as usize,
            u16_at(54)? as usize,
            u16_at(56)? as usize,
        )
    } else {
        (
            u32_at(28)? as usize,
            u16_at(42)? as usize,
            u16_at(44)? as usize,
        )
    };

    let mut interp = None;
    let mut dynamic = false;
    for i in 0..phnum.min(256) {
        let ph = phoff.checked_add(i.checked_mul(phentsize)?)?;
        let Some(p_type) = u32_at(ph) else { break };
        let (offset, size) = if bits == 64 {
            (u64_at(ph + 8)? as usize, u64_at(ph + 32)? as usize)
        } else {
            (u32_at(ph + 4)? as usize, u32_at(ph + 16)? as usize)
        };
        match p_type {
            2 => dynamic = true,
            3 => {
                if let Some(raw) = d.get(offset..offset.saturating_add(size)) {
                    let s = raw.split(|b| *b == 0).next().unwrap_or(&[]);
                    interp = Some(String::from_utf8_lossy(s).into_owned());
                }
            }
            _ => {}
        }
    }

    Some(ElfInfo {
        bits,
        machine,
        interp,
        dynamic,
        glibc: max_version(d, b"GLIBC_"),
        glibcxx: max_version(d, b"GLIBCXX_"),
    })
}

/// Newest `PREFIX<digits.digits>` string in the file (symbol versions live
/// in .dynstr).
fn max_version(d: &[u8], prefix: &[u8]) -> Option<Version> {
    let mut best: Option<Version> = None;
    let mut i = 0;
    while let Some(pos) = find(&d[i..], prefix) {
        let start = i + pos + prefix.len();
        // "GLIBC_" must not be the tail of "GLIBCXX_" etc.
        let preceded_ok = i + pos == 0 || !d[i + pos - 1].is_ascii_alphanumeric();
        let mut end = start;
        while end < d.len() && (d[end].is_ascii_digit() || d[end] == b'.') && end - start < 16 {
            end += 1;
        }
        if preceded_ok && end > start && d.get(end).is_none_or(|b| *b == 0) {
            if let Some(v) = std::str::from_utf8(&d[start..end])
                .ok()
                .map(|s| s.trim_end_matches('.'))
                .and_then(Version::parse)
            {
                if best.as_ref().is_none_or(|b| v > *b) {
                    best = Some(v);
                }
            }
        }
        i = start;
    }
    best
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal 64-bit little-endian ELF with one PT_INTERP header.
    pub fn fake_elf(machine: u16, interp: Option<&str>, strings: &[&str]) -> Vec<u8> {
        let mut d = vec![0u8; 64 + 56];
        d[..4].copy_from_slice(b"\x7fELF");
        d[4] = 2;
        d[5] = 1;
        d[18..20].copy_from_slice(&machine.to_le_bytes());
        d[32..40].copy_from_slice(&64u64.to_le_bytes());
        d[54..56].copy_from_slice(&56u16.to_le_bytes());
        d[56..58].copy_from_slice(&(interp.is_some() as u16).to_le_bytes());
        if let Some(interp) = interp {
            let off = d.len() as u64;
            d[64..68].copy_from_slice(&3u32.to_le_bytes());
            d[64 + 8..64 + 16].copy_from_slice(&off.to_le_bytes());
            d[64 + 32..64 + 40].copy_from_slice(&(interp.len() as u64 + 1).to_le_bytes());
            d.extend_from_slice(interp.as_bytes());
            d.push(0);
        }
        for s in strings {
            d.extend_from_slice(s.as_bytes());
            d.push(0);
        }
        d
    }

    #[test]
    fn reads_machine_interp_and_versions() {
        let d = fake_elf(
            62,
            Some("/lib64/ld-linux-x86-64.so.2"),
            &[
                "GLIBC_2.2.5",
                "GLIBC_2.34",
                "GLIBC_2.39",
                "GLIBC_PRIVATE",
                "GLIBCXX_3.4.32",
                "GLIBCXX_3.4",
            ],
        );
        let FileKind::Elf(info) = inspect(&d) else {
            panic!("not elf")
        };
        assert_eq!(info.machine, 62);
        assert_eq!(info.interp.as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));
        assert_eq!(info.glibc, Version::parse("2.39"));
        assert_eq!(info.glibcxx, Version::parse("3.4.32"));
        let (kind, facts, _) = FileKind::Elf(info).to_facts();
        assert_eq!(kind, distroproof_protocol::FileKind::Elf);
        assert_eq!(facts.unwrap().glibc.as_deref(), Some("2.39"));
    }

    #[test]
    fn static_and_foreign_binaries() {
        let FileKind::Elf(info) = inspect(&fake_elf(183, None, &[])) else {
            panic!()
        };
        assert_eq!(info.machine, 183);
        assert!(info.interp.is_none() && !info.dynamic);
        assert_eq!(FileKind::Elf(info).needs(), None);
    }

    #[test]
    fn scripts_and_other_files() {
        assert_eq!(
            inspect(b"#!/bin/bash\necho"),
            FileKind::Script("/bin/bash".into())
        );
        assert_eq!(inspect(b"hello"), FileKind::Other);
        assert_eq!(
            inspect(b"#!/usr/bin/env -S python3 -u\n")
                .needs()
                .as_deref(),
            Some("python3")
        );
        assert_eq!(shebang_program("/bin/sh -e"), "/bin/sh");
        assert_eq!(shebang_program(""), "");
    }

    #[test]
    fn versions_compare_numerically() {
        assert!(Version::parse("2.39").unwrap() > Version::parse("2.4").unwrap());
        assert!(Version::parse("2.2.5").unwrap() < Version::parse("2.3").unwrap());
        assert_eq!(Version::parse("2.31").unwrap().to_string(), "2.31");
    }
}
