//! Crash-safe record of targets this agent holds. An entry is written
//! (atomically, fsynced) right after a claim and removed once the panel has
//! the result. Entries found at start belong to a process that died; they
//! are reported as errors so no target waits for the panel's expiry.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub target: u64,
    pub run: String,
    pub pid: u32,
    pub claimed_at: u64,
}

#[derive(Debug, Clone)]
pub struct Journal {
    dir: PathBuf,
}

impl Journal {
    pub fn open(dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(Self { dir })
    }

    fn path(&self, target: u64) -> PathBuf {
        self.dir.join(format!("{target}.json"))
    }

    /// Record a claim: write to a temp file, fsync, rename, fsync the dir.
    pub fn record(&self, entry: &Entry) -> std::io::Result<()> {
        let tmp = self.dir.join(format!(".{}.tmp", entry.target));
        let data = serde_json::to_vec(entry).map_err(std::io::Error::other)?;
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&data)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, self.path(entry.target))?;
        sync_dir(&self.dir)
    }

    pub fn remove(&self, target: u64) -> std::io::Result<()> {
        match std::fs::remove_file(self.path(target)) {
            Ok(()) => sync_dir(&self.dir),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Entries left by earlier processes. Unreadable files are dropped.
    pub fn leftovers(&self) -> Vec<Entry> {
        let Ok(dir) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for e in dir.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            match std::fs::read(&path)
                .ok()
                .and_then(|d| serde_json::from_slice::<Entry>(&d).ok())
            {
                Some(entry) => out.push(entry),
                None => {
                    tracing::warn!(file = %path.display(), "dropping unreadable journal entry");
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        out.sort_by_key(|e| e.target);
        out
    }
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_removes_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open(tmp.path().join("inflight")).unwrap();
        let e = Entry {
            target: 7,
            run: "01abc".into(),
            pid: 1,
            claimed_at: 2,
        };
        j.record(&e).unwrap();
        assert_eq!(j.leftovers(), vec![e.clone()]);
        let mode = std::fs::metadata(tmp.path().join("inflight/7.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        j.remove(7).unwrap();
        j.remove(7).unwrap();
        assert!(j.leftovers().is_empty());
    }

    #[test]
    fn drops_garbage() {
        let tmp = tempfile::tempdir().unwrap();
        let j = Journal::open(tmp.path()).unwrap();
        std::fs::write(tmp.path().join("9.json"), b"{not json").unwrap();
        std::fs::write(tmp.path().join(".9.tmp"), b"half").unwrap();
        assert!(j.leftovers().is_empty());
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }
}
