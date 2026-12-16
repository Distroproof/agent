//! `distroproof-agent stage`: runs as the init container of a Kubernetes
//! test pod. Reads a tar stream on stdin (the target's /dp, sent by the
//! agent over the attach subresource), unpacks it into the shared /dp
//! volume and gives /dp and /tmp the modes the docker backend's systems
//! have. It stops at the tar end marker, so it does not depend on stdin
//! being closed.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Unpack a tar stream into `dp`; returns the number of entries.
pub fn unpack(input: impl Read, dp: &Path, tmp: Option<&Path>) -> std::io::Result<u64> {
    if let Some(tmp) = tmp {
        std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o1777))?;
    }
    std::fs::set_permissions(dp, std::fs::Permissions::from_mode(0o755))?;
    let mut archive = tar::Archive::new(input);
    archive.set_preserve_permissions(true);
    archive.set_preserve_ownerships(false);
    archive.set_unpack_xattrs(false);
    archive.set_overwrite(true);
    let mut count = 0;
    for entry in archive.entries()? {
        let mut entry = entry?;
        // unpack_in refuses absolute paths and `..`.
        if !entry.unpack_in(dp)? {
            return Err(std::io::Error::other(format!(
                "refused path {}",
                entry.path()?.display()
            )));
        }
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpacks_a_directory_and_stops_at_the_end_marker() {
        let src = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("pkg.deb"), b"hello").unwrap();
        std::fs::create_dir(src.path().join("sub")).unwrap();
        std::fs::write(src.path().join("sub/x.sh"), b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            src.path().join("sub/x.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        builder.append_dir_all(".", src.path()).unwrap();
        let mut bytes = builder.into_inner().unwrap();
        // Garbage after the end marker is never read.
        bytes.extend_from_slice(&[0xff; 4096]);

        let dp = tempfile::tempdir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let n = unpack(&bytes[..], dp.path(), Some(tmp.path())).unwrap();
        assert!(n >= 3);
        assert_eq!(std::fs::read(dp.path().join("pkg.deb")).unwrap(), b"hello");
        let mode = std::fs::metadata(dp.path().join("sub/x.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        let tmp_mode = std::fs::metadata(tmp.path()).unwrap().permissions().mode();
        assert_eq!(tmp_mode & 0o7777, 0o1777);
    }

    #[test]
    fn refuses_paths_outside() {
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o644);
        let name = b"../evil";
        header.as_old_mut().name[..name.len()].copy_from_slice(name);
        header.set_cksum();
        let mut bytes = header.as_bytes().to_vec();
        bytes.extend_from_slice(b"x");
        bytes.resize(1024, 0);
        bytes.extend_from_slice(&[0; 1024]);
        let dp = tempfile::tempdir().unwrap();
        assert!(unpack(&bytes[..], dp.path(), None).is_err());
        assert!(!dp.path().parent().unwrap().join("evil").exists());
    }
}
