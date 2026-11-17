//! Archive uploads (tarballs in every compression, zip) are checked and
//! rewritten on the agent host before the test system starts:
//!
//! - the compression is recognised from the file's magic bytes (gzip, xz,
//!   bzip2, zstd, plain tar, zip), never from its name;
//! - every entry is checked: no absolute paths, no `..`, nothing written
//!   through a symlink, hard links only to earlier regular files, no device
//!   nodes or FIFOs, no encrypted zip members, limits on the unpacked size,
//!   the number of entries and path length and depth;
//! - what passes is written as one plain, uncompressed tar with root
//!   ownership and no setuid/setgid bits (`package.tar`), which the test
//!   system unpacks with its own `tar -xf`. The test system never sees the
//!   compressed upload, so it needs no xz/bzip2/zstd/unzip.
//!
//! Nothing from the archive is ever written to the host filesystem except
//! that output tar, so a hostile archive cannot reach host paths. Every
//! decoder is pure Rust (the agent is in the docker group), sizes are
//! checked before data is read (a bomb is refused at its first oversized
//! header), and metadata blocks (GNU long names, pax headers) are capped.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// File name of the normalised archive inside /dp.
pub const OUTPUT_NAME: &str = "package.tar";

/// Largest GNU long name / pax header block we read into memory.
const MAX_META_BYTES: u64 = 1 << 20;
/// Largest symlink target.
const MAX_LINK_BYTES: usize = 4096;

#[derive(Debug, Clone)]
pub struct Limits {
    /// Total bytes of all files once unpacked.
    pub max_bytes: u64,
    pub max_entries: u64,
    pub max_path_bytes: usize,
    pub max_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 1 << 30,
            max_entries: 50_000,
            max_path_bytes: 1024,
            max_depth: 64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    None,
    Gzip,
    Xz,
    Bzip2,
    Zstd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Tar(Compression),
    Zip,
}

impl Kind {
    pub fn describe(self) -> &'static str {
        match self {
            Self::Tar(Compression::None) => "tar",
            Self::Tar(Compression::Gzip) => "tar + gzip",
            Self::Tar(Compression::Xz) => "tar + xz",
            Self::Tar(Compression::Bzip2) => "tar + bzip2",
            Self::Tar(Compression::Zstd) => "tar + zstd",
            Self::Zip => "zip",
        }
    }
}

/// What the first bytes of a file say it is.
pub fn detect(head: &[u8]) -> Option<Kind> {
    let starts = |m: &[u8]| head.starts_with(m);
    Some(if starts(&[0x1f, 0x8b]) {
        Kind::Tar(Compression::Gzip)
    } else if starts(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        Kind::Tar(Compression::Xz)
    } else if starts(b"BZh") {
        Kind::Tar(Compression::Bzip2)
    } else if starts(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Kind::Tar(Compression::Zstd)
    } else if starts(b"PK\x03\x04") {
        Kind::Zip
    } else if head.len() >= 262 && &head[257..262] == b"ustar" {
        Kind::Tar(Compression::None)
    } else {
        return None;
    })
}

/// Why an archive was refused. Messages are shown to the user.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the file is not a tar or zip archive this runner can read (gzip, xz, bzip2, zstd, plain tar or zip)")]
    NotAnArchive,
    #[error("the archive is empty")]
    Empty,
    #[error("the archive unpacks to more than {} MB", limit >> 20)]
    TooLarge { limit: u64 },
    #[error("the archive has more than {limit} entries")]
    TooManyEntries { limit: u64 },
    #[error("entry {path:?} {why}")]
    UnsafePath { path: String, why: &'static str },
    #[error("entry {path:?} would be written through the symlink {link:?}")]
    ThroughSymlink { path: String, link: String },
    #[error("entry {path:?} is a {kind}; only files, directories and links are allowed")]
    SpecialFile { path: String, kind: &'static str },
    #[error(
        "hard link {path:?} points to {target:?}, which is not an earlier file in the archive"
    )]
    BadHardlink { path: String, target: String },
    #[error("zip entry {path:?} is encrypted")]
    Encrypted { path: String },
    #[error("zip entry {path:?} uses compression method {method}; use deflate or store")]
    ZipMethod { path: String, method: String },
    #[error("the archive is damaged or truncated ({0})")]
    Corrupt(String),
}

impl Refusal {
    /// Stable identifier of the reason, sent to the panel with the message.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAnArchive => "not_an_archive",
            Self::Empty => "empty",
            Self::TooLarge { .. } => "too_large",
            Self::TooManyEntries { .. } => "too_many_entries",
            Self::UnsafePath { .. } => "unsafe_path",
            Self::ThroughSymlink { .. } => "through_symlink",
            Self::SpecialFile { .. } => "special_file",
            Self::BadHardlink { .. } => "bad_hardlink",
            Self::Encrypted { .. } => "encrypted",
            Self::ZipMethod { .. } => "zip_method",
            Self::Corrupt(_) => "corrupt",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("{0}")]
    Refused(#[from] Refusal),
    /// Writing the output failed: a problem on our side.
    #[error("writing the checked archive failed: {0}")]
    Output(io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub kind: Kind,
    pub files: u64,
    pub dirs: u64,
    pub links: u64,
    pub bytes: u64,
}

impl Summary {
    pub fn describe(&self) -> String {
        format!(
            "{} archive: {} files, {} directories, {} links, {} bytes unpacked; paths, links and sizes checked",
            self.kind.describe(),
            self.files,
            self.dirs,
            self.links,
            self.bytes
        )
    }
}

fn corrupt(e: impl std::fmt::Display) -> Refusal {
    Refusal::Corrupt(e.to_string().chars().take(200).collect())
}

/// Check `input` and write the normalised tar to `output`.
pub fn normalize(input: &Path, output: &Path, limits: &Limits) -> Result<Summary, ArchiveError> {
    let mut file = File::open(input).map_err(|e| Refusal::Corrupt(e.to_string()))?;
    let mut head = [0u8; 512];
    let n = read_up_to(&mut file, &mut head).map_err(corrupt)?;
    let kind = detect(&head[..n]).ok_or(Refusal::NotAnArchive)?;
    file.seek(SeekFrom::Start(0)).map_err(corrupt)?;

    let out = File::create(output).map_err(ArchiveError::Output)?;
    let mut writer = Writer::new(BufWriter::new(out), limits.clone(), kind);
    match kind {
        Kind::Tar(c) => {
            let reader: Box<dyn Read> = match c {
                Compression::None => Box::new(BufReader::new(file)),
                Compression::Gzip => {
                    Box::new(flate2::read::MultiGzDecoder::new(BufReader::new(file)))
                }
                Compression::Xz => Box::new(lzma_rust2::XzReader::new(BufReader::new(file), true)),
                Compression::Bzip2 => {
                    Box::new(bzip2::read::MultiBzDecoder::new(BufReader::new(file)))
                }
                Compression::Zstd => Box::new(Zstd::new(BufReader::new(file))),
            };
            read_tar(reader, &mut writer)?;
        }
        Kind::Zip => read_zip(file, &mut writer)?,
    }
    writer.finish()
}

fn read_up_to<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

// ------------------------------------------------------------- paths --

/// Normalise an archive path: drop `.` and empty components, refuse
/// absolute paths and `..`. Ok(None) for the archive root itself.
pub fn clean_path(raw: &[u8], limits: &Limits) -> Result<Option<Vec<u8>>, Refusal> {
    let shown = || {
        String::from_utf8_lossy(raw)
            .chars()
            .take(200)
            .collect::<String>()
    };
    if raw.first() == Some(&b'/') {
        return Err(Refusal::UnsafePath {
            path: shown(),
            why: "is an absolute path",
        });
    }
    if raw.contains(&0) {
        return Err(Refusal::UnsafePath {
            path: shown(),
            why: "contains a NUL byte",
        });
    }
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in raw.split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                return Err(Refusal::UnsafePath {
                    path: shown(),
                    why: "contains `..`",
                })
            }
            p => parts.push(p),
        }
    }
    if parts.is_empty() {
        return Ok(None);
    }
    if parts.len() > limits.max_depth {
        return Err(Refusal::UnsafePath {
            path: shown(),
            why: "is nested too deeply",
        });
    }
    let path = parts.join(&b'/');
    if path.len() > limits.max_path_bytes {
        return Err(Refusal::UnsafePath {
            path: shown(),
            why: "has a path that is too long",
        });
    }
    Ok(Some(path))
}

fn show(path: &[u8]) -> String {
    String::from_utf8_lossy(path).chars().take(200).collect()
}

/// Every proper prefix of a cleaned path: "a/b/c" -> "a", "a/b".
fn parents(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|(_, b)| **b == b'/')
        .map(move |(i, _)| &path[..i])
}

// ------------------------------------------------------------ writer --

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Item {
    File { mode: u32, size: u64 },
    Dir { mode: u32 },
    Symlink,
    Hardlink,
}

struct Writer<W: Write> {
    tar: tar::Builder<W>,
    limits: Limits,
    entries: u64,
    summary: Summary,
    /// Paths that are symlinks; nothing may be written below them.
    symlinks: HashSet<Vec<u8>>,
    /// Paths used as directories (explicitly or as a parent).
    dirs: HashSet<Vec<u8>>,
    /// Regular files, for hard link targets.
    files: HashSet<Vec<u8>>,
}

impl<W: Write> Writer<W> {
    fn new(w: W, limits: Limits, kind: Kind) -> Self {
        let mut tar = tar::Builder::new(w);
        tar.mode(tar::HeaderMode::Deterministic);
        tar.follow_symlinks(false);
        Self {
            tar,
            limits,
            entries: 0,
            summary: Summary {
                kind,
                files: 0,
                dirs: 0,
                links: 0,
                bytes: 0,
            },
            symlinks: HashSet::new(),
            dirs: HashSet::new(),
            files: HashSet::new(),
        }
    }

    /// Check one entry before its data is read. Returns the cleaned path,
    /// or None to skip it (the archive root).
    fn admit(&mut self, raw: &[u8], item: Item) -> Result<Option<Vec<u8>>, Refusal> {
        self.entries += 1;
        if self.entries > self.limits.max_entries {
            return Err(Refusal::TooManyEntries {
                limit: self.limits.max_entries,
            });
        }
        let Some(path) = clean_path(raw, &self.limits)? else {
            return Ok(None);
        };
        for parent in parents(&path) {
            if self.symlinks.contains(parent) {
                return Err(Refusal::ThroughSymlink {
                    path: show(&path),
                    link: show(parent),
                });
            }
        }
        if self.symlinks.contains(&path) && !matches!(item, Item::Symlink) {
            // A file or directory replacing a symlink is fine for files
            // (tar unlinks first) but not for directories (tar follows).
            if matches!(item, Item::Dir { .. }) {
                return Err(Refusal::ThroughSymlink {
                    path: show(&path),
                    link: show(&path),
                });
            }
            self.symlinks.remove(&path);
        }
        if let Item::File { size, .. } = item {
            let total = self.summary.bytes.saturating_add(size);
            if total > self.limits.max_bytes {
                return Err(Refusal::TooLarge {
                    limit: self.limits.max_bytes,
                });
            }
            self.summary.bytes = total;
        }
        if matches!(item, Item::Symlink) && self.dirs.contains(&path) {
            return Err(Refusal::ThroughSymlink {
                path: show(&path),
                link: show(&path),
            });
        }
        for parent in parents(&path) {
            if !self.dirs.contains(parent) {
                self.dirs.insert(parent.to_vec());
            }
        }
        Ok(Some(path))
    }

    fn header(kind: tar::EntryType, mode: u32, size: u64, mtime: u64) -> tar::Header {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_mode(mode);
        h.set_size(size);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(mtime);
        h
    }

    fn file(
        &mut self,
        raw: &[u8],
        mode: u32,
        size: u64,
        mtime: u64,
        data: &mut dyn Read,
    ) -> Result<(), ArchiveError> {
        let Some(path) = self.admit(raw, Item::File { mode, size })? else {
            return Ok(());
        };
        let mode = mode & 0o777;
        let mut h = Self::header(tar::EntryType::Regular, mode, size, mtime);
        // Exactly `size` bytes; a short or long member is corrupt input.
        let mut exact = Exact {
            inner: data,
            left: size,
            failed: None,
        };
        let res = self.tar.append_data(
            &mut h,
            Path::new(std::ffi::OsStr::from_bytes(&path)),
            &mut exact,
        );
        if let Some(e) = exact.failed.take() {
            return Err(e.into());
        }
        res.map_err(ArchiveError::Output)?;
        let mut extra = [0u8; 1];
        if read_up_to(data, &mut extra).map_err(corrupt)? != 0 {
            return Err(Refusal::Corrupt(format!(
                "{} is longer than its header says",
                show(&path)
            ))
            .into());
        }
        self.files.insert(path);
        self.summary.files += 1;
        Ok(())
    }

    fn dir(&mut self, raw: &[u8], mode: u32, mtime: u64) -> Result<(), ArchiveError> {
        let Some(path) = self.admit(raw, Item::Dir { mode })? else {
            return Ok(());
        };
        let mut h = Self::header(tar::EntryType::Directory, (mode & 0o777) | 0o700, 0, mtime);
        self.tar
            .append_data(
                &mut h,
                Path::new(std::ffi::OsStr::from_bytes(&path)),
                io::empty(),
            )
            .map_err(ArchiveError::Output)?;
        self.dirs.insert(path);
        self.summary.dirs += 1;
        Ok(())
    }

    fn symlink(&mut self, raw: &[u8], target: &[u8], mtime: u64) -> Result<(), ArchiveError> {
        if target.is_empty() || target.len() > MAX_LINK_BYTES || target.contains(&0) {
            return Err(Refusal::UnsafePath {
                path: show(raw),
                why: "is a symlink with an empty, too long or invalid target",
            }
            .into());
        }
        let Some(path) = self.admit(raw, Item::Symlink)? else {
            return Ok(());
        };
        // The target may point anywhere (absolute targets are common, e.g.
        // to /usr/bin/env): nothing is ever written through a symlink.
        let mut h = Self::header(tar::EntryType::Symlink, 0o777, 0, mtime);
        self.tar
            .append_link(
                &mut h,
                Path::new(std::ffi::OsStr::from_bytes(&path)),
                Path::new(std::ffi::OsStr::from_bytes(target)),
            )
            .map_err(ArchiveError::Output)?;
        self.files.remove(&path);
        self.symlinks.insert(path);
        self.summary.links += 1;
        Ok(())
    }

    fn hardlink(&mut self, raw: &[u8], target: &[u8], mtime: u64) -> Result<(), ArchiveError> {
        let target_clean = clean_path(target, &self.limits)?;
        let Some(path) = self.admit(raw, Item::Hardlink)? else {
            return Ok(());
        };
        let Some(target_clean) = target_clean.filter(|t| self.files.contains(t)) else {
            return Err(Refusal::BadHardlink {
                path: show(&path),
                target: show(target),
            }
            .into());
        };
        let mut h = Self::header(tar::EntryType::Link, 0o644, 0, mtime);
        self.tar
            .append_link(
                &mut h,
                Path::new(std::ffi::OsStr::from_bytes(&path)),
                Path::new(std::ffi::OsStr::from_bytes(&target_clean)),
            )
            .map_err(ArchiveError::Output)?;
        self.files.insert(path);
        self.summary.links += 1;
        Ok(())
    }

    fn finish(self) -> Result<Summary, ArchiveError> {
        if self.summary.files + self.summary.dirs + self.summary.links == 0 {
            return Err(Refusal::Empty.into());
        }
        let mut w = self.tar.into_inner().map_err(ArchiveError::Output)?;
        w.flush().map_err(ArchiveError::Output)?;
        Ok(self.summary)
    }
}

/// Passes exactly `left` bytes; records (instead of hiding) a read error or
/// a short member, so input problems are not mistaken for output problems.
struct Exact<'a> {
    inner: &'a mut dyn Read,
    left: u64,
    failed: Option<Refusal>,
}

impl Read for Exact<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Ok(0);
        }
        let want = buf.len().min(self.left.min(usize::MAX as u64) as usize);
        match self.inner.read(&mut buf[..want]) {
            Ok(0) => {
                let e = Refusal::Corrupt("a member ends early".into());
                self.failed = Some(e.clone());
                Err(io::Error::new(io::ErrorKind::UnexpectedEof, e))
            }
            Ok(n) => {
                self.left -= n as u64;
                Ok(n)
            }
            Err(e) => {
                self.failed = Some(corrupt(&e));
                Err(e)
            }
        }
    }
}

// --------------------------------------------------------------- tar --

fn read_tar(reader: Box<dyn Read>, w: &mut Writer<impl Write>) -> Result<(), ArchiveError> {
    let mut archive = tar::Archive::new(reader);
    // Raw: we handle GNU long names and pax headers ourselves, with caps
    // (the tar crate would read them into memory whole).
    let entries = archive.entries().map_err(corrupt)?.raw(true);
    let mut long_name: Option<Vec<u8>> = None;
    let mut long_link: Option<Vec<u8>> = None;
    let mut pax_path: Option<Vec<u8>> = None;
    let mut pax_link: Option<Vec<u8>> = None;
    for entry in entries {
        let mut entry = entry.map_err(corrupt)?;
        let header = entry.header().clone();
        let kind = header.entry_type();
        let size = header.entry_size().map_err(corrupt)?;
        match kind {
            tar::EntryType::GNULongName => {
                long_name = Some(read_meta(&mut entry, size)?);
                continue;
            }
            tar::EntryType::GNULongLink => {
                long_link = Some(read_meta(&mut entry, size)?);
                continue;
            }
            tar::EntryType::XHeader => {
                let data = read_meta(&mut entry, size)?;
                for (key, value) in pax_records(&data)? {
                    match key.as_slice() {
                        b"path" => pax_path = Some(value),
                        b"linkpath" => pax_link = Some(value),
                        b"size" => {
                            let declared: Option<u64> = std::str::from_utf8(&value)
                                .ok()
                                .and_then(|s| s.parse().ok());
                            // Files over 8 GiB need a pax size; they are far
                            // over the limit anyway.
                            if declared.is_some_and(|d| d > w.limits.max_bytes) {
                                return Err(Refusal::TooLarge {
                                    limit: w.limits.max_bytes,
                                }
                                .into());
                            }
                            return Err(Refusal::Corrupt(
                                "pax size records are not supported".into(),
                            )
                            .into());
                        }
                        _ => {}
                    }
                }
                continue;
            }
            tar::EntryType::XGlobalHeader => {
                read_meta(&mut entry, size)?;
                continue;
            }
            _ => {}
        }
        let name = pax_path
            .take()
            .or_else(|| long_name.take())
            .unwrap_or_else(|| header.path_bytes().into_owned());
        let link = pax_link
            .take()
            .or_else(|| long_link.take())
            .or_else(|| header.link_name_bytes().map(|l| l.into_owned()));
        let mode = header.mode().unwrap_or(0o644);
        let mtime = header.mtime().unwrap_or(0);
        match kind {
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                w.file(&name, mode, size, mtime, &mut entry)?;
            }
            tar::EntryType::Directory => {
                w.dir(&name, mode, mtime)?;
            }
            tar::EntryType::Symlink => {
                let target = link.unwrap_or_default();
                w.symlink(&name, &target, mtime)?;
            }
            tar::EntryType::Link => {
                let target = link.unwrap_or_default();
                w.hardlink(&name, &target, mtime)?;
            }
            other => {
                let kind = match other {
                    tar::EntryType::Char => "character device",
                    tar::EntryType::Block => "block device",
                    tar::EntryType::Fifo => "FIFO",
                    tar::EntryType::GNUSparse => "sparse file",
                    _ => "special entry",
                };
                return Err(Refusal::SpecialFile {
                    path: show(&name),
                    kind,
                }
                .into());
            }
        }
    }
    Ok(())
}

fn read_meta(r: &mut impl Read, size: u64) -> Result<Vec<u8>, Refusal> {
    if size > MAX_META_BYTES {
        return Err(Refusal::Corrupt(format!(
            "a metadata block of {size} bytes is too large"
        )));
    }
    let mut data = Vec::with_capacity(size as usize);
    r.take(size).read_to_end(&mut data).map_err(corrupt)?;
    // GNU long names end with NUL.
    while data.last() == Some(&0) {
        data.pop();
    }
    Ok(data)
}

type PaxRecord = (Vec<u8>, Vec<u8>);

/// "<len> <key>=<value>\n" records.
fn pax_records(data: &[u8]) -> Result<Vec<PaxRecord>, Refusal> {
    let bad = || Refusal::Corrupt("unreadable pax header".into());
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let space = rest.iter().position(|b| *b == b' ').ok_or_else(bad)?;
        let len: usize = std::str::from_utf8(&rest[..space])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(bad)?;
        if len <= space + 1 || len > rest.len() {
            return Err(bad());
        }
        let record = &rest[space + 1..len];
        let record = record.strip_suffix(b"\n").ok_or_else(bad)?;
        let eq = record.iter().position(|b| *b == b'=').ok_or_else(bad)?;
        out.push((record[..eq].to_vec(), record[eq + 1..].to_vec()));
        rest = &rest[len..];
    }
    Ok(out)
}

// --------------------------------------------------------------- zip --

/// Number of entries the zip's end of central directory announces, read
/// before the zip crate builds its in-memory index.
fn zip_entry_count(file: &mut File) -> Result<u64, Refusal> {
    let len = file.seek(SeekFrom::End(0)).map_err(corrupt)?;
    let tail_len = len.min(66_000 + 22);
    file.seek(SeekFrom::Start(len - tail_len))
        .map_err(corrupt)?;
    let mut tail = vec![0u8; tail_len as usize];
    file.read_exact(&mut tail).map_err(corrupt)?;
    let eocd = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| tail[i..].starts_with(b"PK\x05\x06"))
        .ok_or_else(|| Refusal::Corrupt("no zip central directory".into()))?;
    let count = u16::from_le_bytes([tail[eocd + 10], tail[eocd + 11]]) as u64;
    if count != 0xffff {
        return Ok(count);
    }
    // Zip64: the locator sits right before the EOCD and points at the
    // zip64 end record.
    let loc = eocd
        .checked_sub(20)
        .filter(|&l| tail[l..].starts_with(b"PK\x06\x07"))
        .ok_or_else(|| Refusal::Corrupt("bad zip64 locator".into()))?;
    let mut off = [0u8; 8];
    off.copy_from_slice(&tail[loc + 8..loc + 16]);
    let off = u64::from_le_bytes(off);
    file.seek(SeekFrom::Start(off)).map_err(corrupt)?;
    let mut rec = [0u8; 40];
    file.read_exact(&mut rec).map_err(corrupt)?;
    if !rec.starts_with(b"PK\x06\x06") {
        return Err(Refusal::Corrupt("bad zip64 end record".into()));
    }
    let mut n = [0u8; 8];
    n.copy_from_slice(&rec[32..40]);
    Ok(u64::from_le_bytes(n))
}

fn read_zip(mut file: File, w: &mut Writer<impl Write>) -> Result<(), ArchiveError> {
    let count = zip_entry_count(&mut file)?;
    if count > w.limits.max_entries {
        return Err(Refusal::TooManyEntries {
            limit: w.limits.max_entries,
        }
        .into());
    }
    file.seek(SeekFrom::Start(0)).map_err(corrupt)?;
    let mut zip = zip::ZipArchive::new(BufReader::new(file)).map_err(corrupt)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for i in 0..zip.len() {
        let listed: String = zip
            .name_for_index(i)
            .and_then(Result::ok)
            .map(|n| n.chars().take(200).collect())
            .unwrap_or_else(|| "?".into());
        let mut member = match zip.by_index(i) {
            Ok(m) => m,
            Err(zip::result::ZipError::UnsupportedArchive(m))
                if m.contains("assword") || m.contains("ncrypt") =>
            {
                return Err(Refusal::Encrypted { path: listed }.into());
            }
            Err(zip::result::ZipError::UnsupportedArchive(m)) => {
                return Err(Refusal::ZipMethod {
                    path: listed,
                    method: m.to_string(),
                }
                .into());
            }
            Err(e) => return Err(corrupt(e).into()),
        };
        let name = member.name_raw().to_vec();
        if member.encrypted() {
            return Err(Refusal::Encrypted { path: show(&name) }.into());
        }
        // Windows tools write backslashes.
        let name: Vec<u8> = name
            .into_iter()
            .map(|b| if b == b'\\' { b'/' } else { b })
            .collect();
        let mode = member.unix_mode();
        // Zip times are local DOS times; the unpack time is good enough
        // and keeps tar from warning about implausible dates.
        let mtime = now;
        let is_link = mode.is_some_and(|m| m & 0o170000 == 0o120000);
        if member.is_dir() {
            w.dir(&name, mode.unwrap_or(0o755), mtime)?;
        } else if is_link {
            let mut target = Vec::new();
            (&mut member)
                .take(MAX_LINK_BYTES as u64 + 1)
                .read_to_end(&mut target)
                .map_err(corrupt)?;
            w.symlink(&name, &target, mtime)?;
        } else {
            // Members without Unix modes (made on Windows) unpack as 0644,
            // as unzip does.
            let mode = mode.unwrap_or(0o644);
            let size = member.size();
            w.file(&name, mode, size, mtime, &mut member)?;
        }
    }
    Ok(())
}

// -------------------------------------------------------------- zstd --

/// Reader that can look ahead a few bytes without consuming them.
struct Peek<R: Read> {
    inner: R,
    pending: Vec<u8>,
}

impl<R: Read> Peek<R> {
    /// The next 4 bytes; None at the end of the input.
    fn peek4(&mut self) -> io::Result<Option<[u8; 4]>> {
        let mut chunk = [0u8; 4];
        while self.pending.len() < 4 {
            let n = self.inner.read(&mut chunk[..4 - self.pending.len()])?;
            if n == 0 {
                break;
            }
            self.pending.extend_from_slice(&chunk[..n]);
        }
        match self.pending.len() {
            0 => Ok(None),
            1..=3 => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing data after the last zstd frame",
            )),
            _ => Ok(Some([
                self.pending[0],
                self.pending[1],
                self.pending[2],
                self.pending[3],
            ])),
        }
    }
}

impl<R: Read> Read for Peek<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pending.is_empty() {
            return self.inner.read(buf);
        }
        let n = buf.len().min(self.pending.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(n)
    }
}

type ZstdFrame<R> = ruzstd::decoding::StreamingDecoder<Peek<R>, ruzstd::decoding::FrameDecoder>;

/// zstd decoder over every frame of the input (pzstd and some tools write
/// several), skipping skippable frames.
struct Zstd<R: Read> {
    source: Option<Peek<R>>,
    decoder: Option<ZstdFrame<R>>,
}

impl<R: Read> Zstd<R> {
    fn new(source: R) -> Self {
        Self {
            source: Some(Peek {
                inner: source,
                pending: Vec::new(),
            }),
            decoder: None,
        }
    }

    /// Start the next frame; Ok(false) at the end of the input.
    fn next_frame(&mut self) -> io::Result<bool> {
        let Some(mut source) = self.source.take() else {
            return Ok(false);
        };
        while let Some(magic) = source.peek4()? {
            let m = u32::from_le_bytes(magic);
            if (0x184D_2A50..=0x184D_2A5F).contains(&m) {
                // Skippable frame: magic, 4-byte length, data.
                let mut hdr = [0u8; 8];
                source.read_exact(&mut hdr)?;
                let len = u64::from(u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]));
                let skipped = io::copy(&mut (&mut source).take(len), &mut io::sink())?;
                if skipped != len {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated zstd skippable frame",
                    ));
                }
                continue;
            }
            let decoder = ruzstd::decoding::StreamingDecoder::new(source)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            self.decoder = Some(decoder);
            return Ok(true);
        }
        Ok(false)
    }
}

impl<R: Read> Read for Zstd<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(d) = self.decoder.as_mut() {
                let n = d.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                if let Some(d) = self.decoder.take() {
                    self.source = Some(d.into_inner());
                }
            }
            if !self.next_frame()? {
                return Ok(0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn tar_with(build: impl FnOnce(&mut tar::Builder<Vec<u8>>)) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        build(&mut b);
        b.into_inner().unwrap()
    }

    fn add_file(b: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8], mode: u32) {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(mode);
        h.set_entry_type(tar::EntryType::Regular);
        b.append_data(&mut h, path, data).unwrap();
    }

    /// Write a raw header with any path (the builder refuses `..`).
    fn add_raw(
        b: &mut tar::Builder<Vec<u8>>,
        path: &[u8],
        kind: tar::EntryType,
        link: &[u8],
        data: &[u8],
    ) {
        let mut h = tar::Header::new_old();
        h.as_old_mut().name[..path.len()].copy_from_slice(path);
        h.as_old_mut().linkname[..link.len()].copy_from_slice(link);
        h.set_entry_type(kind);
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, data).unwrap();
    }

    type Unpacked = Vec<(String, tar::EntryType, u32, Vec<u8>)>;

    fn run(bytes: &[u8]) -> (Result<Summary, ArchiveError>, Unpacked) {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("in");
        let output = dir.path().join(OUTPUT_NAME);
        std::fs::write(&input, bytes).unwrap();
        let res = normalize(&input, &output, &Limits::default());
        let mut out = Vec::new();
        if res.is_ok() {
            let data = std::fs::read(&output).unwrap();
            let mut a = tar::Archive::new(Cursor::new(data));
            for e in a.entries().unwrap() {
                let mut e = e.unwrap();
                let mut body = Vec::new();
                e.read_to_end(&mut body).unwrap();
                out.push((
                    e.path().unwrap().display().to_string(),
                    e.header().entry_type(),
                    e.header().mode().unwrap(),
                    body,
                ));
            }
        }
        (res, out)
    }

    fn refusal(bytes: &[u8]) -> Refusal {
        match run(bytes).0 {
            Err(ArchiveError::Refused(r)) => r,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn detects_by_magic() {
        assert_eq!(detect(&[0x1f, 0x8b, 8]), Some(Kind::Tar(Compression::Gzip)));
        assert_eq!(
            detect(b"\xfd7zXZ\x00\x00"),
            Some(Kind::Tar(Compression::Xz))
        );
        assert_eq!(detect(b"BZh91AY"), Some(Kind::Tar(Compression::Bzip2)));
        assert_eq!(
            detect(&[0x28, 0xb5, 0x2f, 0xfd, 0]),
            Some(Kind::Tar(Compression::Zstd))
        );
        assert_eq!(detect(b"PK\x03\x04"), Some(Kind::Zip));
        let plain = tar_with(|b| add_file(b, "a", b"x", 0o644));
        assert_eq!(detect(&plain), Some(Kind::Tar(Compression::None)));
        assert_eq!(detect(b"\x7fELF"), None);
        assert_eq!(detect(b"PK\x05\x06"), None);
    }

    #[test]
    fn rewrites_a_good_tarball_with_root_owner_and_safe_modes() {
        let t = tar_with(|b| {
            add_file(b, "./app-1.0/bin/app", b"#!/bin/sh\necho hi\n", 0o4755);
            add_file(b, "app-1.0/README", b"readme", 0o644);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            b.append_link(&mut h, "app-1.0/bin/env", "/usr/bin/env")
                .unwrap();
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Link);
            h.set_size(0);
            b.append_link(&mut h, "app-1.0/bin/app2", "app-1.0/bin/app")
                .unwrap();
        });
        let (res, out) = run(&gzip(&t));
        let s = res.unwrap();
        assert_eq!((s.files, s.links), (2, 2));
        assert_eq!(s.kind, Kind::Tar(Compression::Gzip));
        assert_eq!(out[0].0, "app-1.0/bin/app");
        assert_eq!(out[0].2, 0o755, "setuid bit dropped");
        assert_eq!(out[0].3, b"#!/bin/sh\necho hi\n");
        assert_eq!(out[2].1, tar::EntryType::Symlink);
        assert_eq!(out[3].1, tar::EntryType::Link);
    }

    #[test]
    fn long_names_survive() {
        let long = format!("{}/tool", "d".repeat(150));
        let t = tar_with(|b| add_file(b, &long, b"x", 0o755));
        let (res, out) = run(&t);
        res.unwrap();
        assert_eq!(out[0].0, long);
    }

    #[test]
    fn refuses_traversal_absolute_and_symlink_escapes() {
        let t = tar_with(|b| add_raw(b, b"../evil", tar::EntryType::Regular, b"", b"x"));
        assert!(
            matches!(refusal(&gzip(&t)), Refusal::UnsafePath { why, .. } if why.contains(".."))
        );
        let t = tar_with(|b| add_raw(b, b"a/../../evil", tar::EntryType::Regular, b"", b"x"));
        assert!(matches!(refusal(&gzip(&t)), Refusal::UnsafePath { .. }));
        let t = tar_with(|b| add_raw(b, b"/etc/passwd", tar::EntryType::Regular, b"", b"x"));
        assert!(
            matches!(refusal(&gzip(&t)), Refusal::UnsafePath { why, .. } if why.contains("absolute"))
        );
        let t = tar_with(|b| {
            add_raw(b, b"link", tar::EntryType::Symlink, b"/etc", b"");
            add_raw(b, b"link/passwd", tar::EntryType::Regular, b"", b"x");
        });
        assert!(matches!(refusal(&gzip(&t)), Refusal::ThroughSymlink { .. }));
        let t = tar_with(|b| {
            add_raw(b, b"link", tar::EntryType::Symlink, b"/etc", b"");
            add_raw(b, b"link/", tar::EntryType::Directory, b"", b"");
        });
        assert!(matches!(refusal(&gzip(&t)), Refusal::ThroughSymlink { .. }));
        let t = tar_with(|b| {
            add_raw(b, b"dir/file", tar::EntryType::Regular, b"", b"x");
            add_raw(b, b"dir", tar::EntryType::Symlink, b"/", b"");
        });
        assert!(matches!(refusal(&gzip(&t)), Refusal::ThroughSymlink { .. }));
        let t = tar_with(|b| add_raw(b, b"h", tar::EntryType::Link, b"/etc/shadow", b""));
        assert!(matches!(refusal(&gzip(&t)), Refusal::UnsafePath { .. }));
        let t = tar_with(|b| add_raw(b, b"h", tar::EntryType::Link, b"missing", b""));
        assert!(matches!(refusal(&gzip(&t)), Refusal::BadHardlink { .. }));
        let t = tar_with(|b| add_raw(b, b"dev", tar::EntryType::Char, b"", b""));
        assert!(matches!(refusal(&gzip(&t)), Refusal::SpecialFile { .. }));
        let t = tar_with(|b| add_raw(b, b"fifo", tar::EntryType::Fifo, b"", b""));
        assert!(matches!(refusal(&gzip(&t)), Refusal::SpecialFile { .. }));
    }

    #[test]
    fn refuses_bombs_before_reading_them() {
        // A header claiming 2 GiB with no data: refused at the header.
        let mut h = tar::Header::new_gnu();
        h.set_path("big").unwrap();
        h.set_size(2 << 30);
        h.set_entry_type(tar::EntryType::Regular);
        h.set_mode(0o644);
        h.set_cksum();
        let mut t = h.as_bytes().to_vec();
        t.extend_from_slice(&[0u8; 1024]);
        assert!(matches!(refusal(&gzip(&t)), Refusal::TooLarge { .. }));

        // Real data over a small limit, highly compressible.
        let dir = tempfile::tempdir().unwrap();
        let zeros = vec![0u8; 3 << 20];
        let t = tar_with(|b| add_file(b, "zeros", &zeros, 0o644));
        std::fs::write(dir.path().join("in"), gzip(&t)).unwrap();
        let limits = Limits {
            max_bytes: 1 << 20,
            ..Limits::default()
        };
        let r = normalize(&dir.path().join("in"), &dir.path().join("out"), &limits);
        assert!(matches!(
            r,
            Err(ArchiveError::Refused(Refusal::TooLarge { .. }))
        ));

        let t = tar_with(|b| {
            for i in 0..30 {
                add_file(b, &format!("f{i}"), b"", 0o644);
            }
        });
        std::fs::write(dir.path().join("in"), &t).unwrap();
        let limits = Limits {
            max_entries: 20,
            ..Limits::default()
        };
        let r = normalize(&dir.path().join("in"), &dir.path().join("out"), &limits);
        assert!(matches!(
            r,
            Err(ArchiveError::Refused(Refusal::TooManyEntries { .. }))
        ));

        // A huge GNU long-name block is not read into memory.
        let mut h = tar::Header::new_gnu();
        h.set_path("././@LongLink").unwrap();
        h.set_entry_type(tar::EntryType::GNULongName);
        h.set_size(100 << 20);
        h.set_cksum();
        let mut t = h.as_bytes().to_vec();
        t.extend_from_slice(&[0u8; 1024]);
        assert!(matches!(refusal(&t), Refusal::Corrupt(_)));
    }

    #[test]
    fn refuses_garbage_empty_and_truncated() {
        assert_eq!(refusal(b"hello world"), Refusal::NotAnArchive);
        assert_eq!(refusal(&gzip(&[0u8; 1024])), Refusal::Empty);
        let t = tar_with(|b| add_file(b, "a", &[7u8; 4000], 0o644));
        let gz = gzip(&t);
        assert!(matches!(refusal(&gz[..gz.len() / 2]), Refusal::Corrupt(_)));
        let mut bad = gzip(&t);
        let n = bad.len();
        bad[n / 2] ^= 0xff;
        assert!(matches!(run(&bad).0, Err(ArchiveError::Refused(_))));
    }

    #[test]
    fn reads_every_compression() {
        let t = tar_with(|b| add_file(b, "bin/tool", b"#!/bin/sh\n", 0o755));
        // xz and zstd and bzip2 encoders are only dev-dependencies of the
        // test data; use the system tools when present.
        for (tool, args) in [
            ("xz", &["-c"][..]),
            ("bzip2", &["-c"][..]),
            ("zstd", &["-q", "-c"][..]),
        ] {
            let Ok(mut child) = std::process::Command::new(tool)
                .args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
            else {
                eprintln!("{tool} not installed; skipped");
                continue;
            };
            child.stdin.take().unwrap().write_all(&t).unwrap();
            let out = child.wait_with_output().unwrap().stdout;
            let (res, entries) = run(&out);
            let s = res.unwrap_or_else(|e| panic!("{tool}: {e}"));
            assert_eq!(s.files, 1, "{tool}");
            assert_eq!(entries[0].3, b"#!/bin/sh\n", "{tool}");
        }
        // Two zstd frames back to back, with a skippable frame between.
        if let Ok(mut child) = std::process::Command::new("zstd")
            .args(["-q", "-c"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
        {
            child.stdin.take().unwrap().write_all(&t[..512]).unwrap();
            let mut a = child.wait_with_output().unwrap().stdout;
            let mut child = std::process::Command::new("zstd")
                .args(["-q", "-c"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(&t[512..]).unwrap();
            let b = child.wait_with_output().unwrap().stdout;
            a.extend_from_slice(&0x184D2A50u32.to_le_bytes());
            a.extend_from_slice(&3u32.to_le_bytes());
            a.extend_from_slice(b"abc");
            a.extend_from_slice(&b);
            let (res, entries) = run(&a);
            assert_eq!(res.unwrap().files, 1);
            assert_eq!(entries[0].3, b"#!/bin/sh\n");
        }
    }

    fn zip_with(build: impl FnOnce(&mut zip::ZipWriter<Cursor<Vec<u8>>>)) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        build(&mut z);
        z.finish().unwrap().into_inner()
    }

    #[test]
    fn reads_zips_with_modes_and_symlinks() {
        let z = zip_with(|z| {
            let opts = zip::write::SimpleFileOptions::default().unix_permissions(0o755);
            z.add_directory("tool/", opts).unwrap();
            z.start_file("tool/bin/tool", opts).unwrap();
            z.write_all(b"#!/bin/sh\necho ok\n").unwrap();
            z.add_symlink("tool/bin/t", "tool", opts).unwrap();
            let plain = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            z.start_file("tool\\README.txt", plain).unwrap();
            z.write_all(b"hi").unwrap();
        });
        let (res, out) = run(&z);
        let s = res.unwrap();
        assert_eq!((s.files, s.dirs, s.links), (2, 1, 1));
        assert_eq!(out[1].0, "tool/bin/tool");
        assert_eq!(out[1].2, 0o755);
        assert_eq!(out[2].1, tar::EntryType::Symlink);
        assert_eq!(out[3].0, "tool/README.txt");
    }

    #[test]
    fn refuses_bad_zips() {
        let z = zip_with(|z| {
            let opts = zip::write::SimpleFileOptions::default();
            z.start_file("../../evil", opts).unwrap();
            z.write_all(b"x").unwrap();
        });
        assert!(matches!(refusal(&z), Refusal::UnsafePath { .. }));
        let z = zip_with(|z| {
            let opts = zip::write::SimpleFileOptions::default().unix_permissions(0o755);
            z.add_symlink("l", "/etc", opts).unwrap();
            z.start_file("l/cron.d/x", opts).unwrap();
            z.write_all(b"x").unwrap();
        });
        assert!(matches!(refusal(&z), Refusal::ThroughSymlink { .. }));
        let z = zip_with(|_| {});
        assert!(matches!(
            run(&z).0,
            Err(ArchiveError::Refused(
                Refusal::NotAnArchive | Refusal::Empty
            ))
        ));
        let dir = tempfile::tempdir().unwrap();
        let z = zip_with(|z| {
            for i in 0..30 {
                z.start_file(format!("f{i}"), zip::write::SimpleFileOptions::default())
                    .unwrap();
            }
        });
        std::fs::write(dir.path().join("in"), &z).unwrap();
        let limits = Limits {
            max_entries: 20,
            ..Limits::default()
        };
        let r = normalize(&dir.path().join("in"), &dir.path().join("out"), &limits);
        assert!(matches!(
            r,
            Err(ArchiveError::Refused(Refusal::TooManyEntries { .. }))
        ));
    }

    #[test]
    fn cleans_paths() {
        let l = Limits::default();
        assert_eq!(
            clean_path(b"./a//b/./c", &l).unwrap(),
            Some(b"a/b/c".to_vec())
        );
        assert_eq!(clean_path(b"./", &l).unwrap(), None);
        assert!(clean_path(b"a/..", &l).is_err());
        assert!(clean_path(b"/a", &l).is_err());
        assert!(clean_path("a/".repeat(100).as_bytes(), &l).is_err());
        assert_eq!(
            parents(b"a/b/c").collect::<Vec<_>>(),
            vec![&b"a"[..], &b"a/b"[..]]
        );
    }

    #[test]
    fn refusals_have_codes_and_messages() {
        let r = Refusal::TooLarge { limit: 1 << 30 };
        assert_eq!(r.code(), "too_large");
        assert!(r.to_string().contains("1024 MB"));
        assert_eq!(Refusal::Corrupt("x".into()).code(), "corrupt");
    }
}
