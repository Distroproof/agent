//! The vm backend: the machine the agent runs on is the clean system. Made
//! for a throwaway virtual machine that tests one target and is then
//! deleted (`distroproof-agent oneshot`): steps run directly on this host,
//! as root, through /bin/sh; /dp is a real directory, created fresh for the
//! test.
//!
//! Every step runs in its own process group (a timeout kills the group)
//! and, on cgroup v2 hosts, in a cgroup of its own for the test
//! (`/sys/fs/cgroup/distroproof-<target>`), which gives the CPU use of
//! everything the test started (also daemons that left the process group)
//! and a way to stop all of it. Without cgroup v2 the CPU reading is
//! skipped. Disk use is the growth of the root filesystem since the test
//! started. Cleanup and the janitor have nothing to do: the machine is
//! thrown away.

use std::collections::HashSet;
use std::ffi::CString;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::AsyncReadExt;

use super::capture::CappedOutput;
use super::{
    Backend, ExecOutput, ExecRequest, ImageInfo, Sandbox, SandboxError, SandboxSpec, PROCESS_LIST,
};

/// The test's directory on the machine.
pub const DP: &str = "/dp";
const EXEC_HEAD: usize = 300 * 1024;
const EXEC_TAIL: usize = 300 * 1024;
/// After a step's process exits, output is still read this long: a
/// background process that keeps the pipe open must not hold the step.
const DRAIN_AFTER_EXIT: Duration = Duration::from_secs(2);
/// PATH of every step (a container image's usual PATH).
const BASE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Passed through from the agent's environment, so a machine behind a
/// proxy can still install packages.
const PASS_ENV: &[&str] = &[
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
];
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// What the machine has, reported as the test's limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub cpus: usize,
    pub memory_mib: Option<u64>,
    /// Size of the root filesystem.
    pub disk_gib: Option<u64>,
}

pub fn machine() -> Machine {
    let memory_mib = std::fs::read_to_string("/proc/meminfo").ok().and_then(|t| {
        let line = t.lines().find(|l| l.starts_with("MemTotal:"))?;
        let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some(kb / 1024)
    });
    Machine {
        cpus: std::thread::available_parallelism().map_or(1, |n| n.get()),
        memory_mib,
        disk_gib: fs_stats(Path::new("/")).map(|s| (s.total + (1 << 29)) >> 30),
    }
}

/// The system's name and version from /etc/os-release (NAME, VERSION).
pub fn os_name() -> Option<String> {
    let text = std::fs::read_to_string("/etc/os-release").ok()?;
    let get = |key: &str| {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once('=')?;
            let v = v.trim().trim_matches('"').trim_matches('\'').trim();
            (k.trim() == key && !v.is_empty()).then(|| v.to_string())
        })
    };
    let name = get("NAME")?;
    Some(match get("VERSION") {
        Some(v) => format!("{name} {v}"),
        None => name,
    })
}

#[derive(Debug, Clone, Copy)]
struct FsStats {
    total: u64,
    used: u64,
}

fn fs_stats(path: &Path) -> Option<FsStats> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs is plain data; zeroed is a valid value for it.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c is a valid NUL-terminated path and st a valid out pointer.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let frsize = st.f_frsize as u64;
    let blocks = st.f_blocks as u64;
    let free = st.f_bfree as u64;
    Some(FsStats {
        total: blocks.saturating_mul(frsize),
        used: blocks.saturating_sub(free).saturating_mul(frsize),
    })
}

pub struct VmBackend {
    dp: PathBuf,
    require_root: bool,
}

impl Default for VmBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl VmBackend {
    /// The real thing: /dp, root required.
    pub fn new() -> Self {
        Self {
            dp: PathBuf::from(DP),
            require_root: true,
        }
    }

    /// Tests: another directory instead of /dp, any user.
    pub fn at(dp: impl Into<PathBuf>) -> Self {
        Self {
            dp: dp.into(),
            require_root: false,
        }
    }
}

#[async_trait]
impl Backend for VmBackend {
    fn name(&self) -> &'static str {
        "vm"
    }

    async fn ready(&self) -> Result<(), SandboxError> {
        // SAFETY: geteuid has no preconditions.
        if self.require_root && unsafe { libc::geteuid() } != 0 {
            return Err(SandboxError::Command {
                command: "vm backend".into(),
                detail: "test steps run as root: start the agent as root".into(),
            });
        }
        if !Path::new("/bin/sh").exists() {
            return Err(SandboxError::Command {
                command: "vm backend".into(),
                detail: "/bin/sh is missing".into(),
            });
        }
        Ok(())
    }

    /// No image to pull: the machine is the system. The "image" (an AMI
    /// id) is described with the machine's os-release name.
    async fn ensure_image(&self, image: &str) -> Result<ImageInfo, SandboxError> {
        Ok(ImageInfo {
            reference: image.to_string(),
            id: os_name().unwrap_or_else(|| "this machine".into()),
            digest: None,
        })
    }

    async fn has_image(&self, image: &str) -> Result<Option<ImageInfo>, SandboxError> {
        self.ensure_image(image).await.map(Some)
    }

    async fn create(
        &self,
        spec: &SandboxSpec,
        host_dir: &Path,
    ) -> Result<Box<dyn Sandbox>, SandboxError> {
        let (src, dp) = (host_dir.to_path_buf(), self.dp.clone());
        tokio::task::spawn_blocking(move || fresh_dp(&src, &dp))
            .await
            .map_err(|e| SandboxError::Command {
                command: "preparing /dp".into(),
                detail: e.to_string(),
            })?
            .map_err(|e| SandboxError::Command {
                command: "preparing /dp".into(),
                detail: e.to_string(),
            })?;
        relabel(&self.dp).await;
        let cgroup = if self.require_root {
            Cgroup::create(spec.target_id)
        } else {
            None
        };
        tracing::info!(
            dp = %self.dp.display(),
            cgroup = cgroup.as_ref().map(|c| c.dir.display().to_string()).unwrap_or_else(|| "none (no cgroup v2)".into()),
            "test runs on this machine"
        );
        Ok(Box::new(VmSandbox {
            id: format!("vm-{}", spec.target_id),
            cgroup: cgroup.map(Arc::new),
            groups: Arc::new(Mutex::new(Groups::default())),
            disk_baseline: fs_stats(Path::new("/")).map(|s| s.used),
        }))
    }

    async fn cleanup_target(&self, _target_id: u64) {}

    async fn janitor(&self) -> Result<usize, SandboxError> {
        Ok(0)
    }

    async fn maintain(&self, _images: &[String]) -> Result<(), SandboxError> {
        Ok(())
    }
}

/// Replace `dp` with a new 0755 directory holding a copy of `src`. A
/// symlink at `dp` is removed, never followed.
fn fresh_dp(src: &Path, dp: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(dp) {
        Ok(m) if m.file_type().is_dir() => std::fs::remove_dir_all(dp)?,
        Ok(_) => std::fs::remove_file(dp)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    std::fs::create_dir(dp)?;
    std::fs::set_permissions(dp, std::fs::Permissions::from_mode(0o755))?;
    copy_tree(src, dp)
}

/// Directories and regular files (with their modes); anything else is
/// skipped (staging writes only plain files).
fn copy_tree(src: &Path, dest: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let to = dest.join(entry.file_name());
        if kind.is_dir() {
            std::fs::create_dir(&to)?;
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o755))?;
            copy_tree(&entry.path(), &to)?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

/// SELinux: give /dp the policy's default labels (best effort).
async fn relabel(dp: &Path) {
    if !Path::new("/sys/fs/selinux/enforce").exists() {
        return;
    }
    let Some(restorecon) = ["/usr/sbin/restorecon", "/sbin/restorecon"]
        .into_iter()
        .find(|p| Path::new(p).exists())
    else {
        return;
    };
    let dp = dp.to_string_lossy();
    if let Err(e) = super::docker::cli(restorecon, &["-R", &dp], Duration::from_secs(60)).await {
        tracing::warn!(error = %e, "restorecon on the test directory failed");
    }
}

/// The test's cgroup (v2 only).
struct Cgroup {
    dir: PathBuf,
    /// cgroup.procs, for the child to move itself in before exec.
    procs: CString,
}

impl Cgroup {
    fn create(target: u64) -> Option<Self> {
        let root = Path::new(CGROUP_ROOT);
        if !root.join("cgroup.controllers").exists() {
            return None;
        }
        let dir = root.join(format!("distroproof-{target}"));
        match std::fs::create_dir(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                tracing::info!(error = %e, "no cgroup for the test; CPU use will not be measured");
                return None;
            }
        }
        let procs = CString::new(dir.join("cgroup.procs").as_os_str().as_bytes()).ok()?;
        Some(Self { dir, procs })
    }

    fn usage_usec(&self) -> Option<u64> {
        let text = std::fs::read_to_string(self.dir.join("cpu.stat")).ok()?;
        text.lines().find_map(|l| {
            let mut w = l.split_whitespace();
            (w.next()? == "usage_usec").then(|| w.next()?.parse().ok())?
        })
    }

    fn pids(&self) -> Vec<i32> {
        std::fs::read_to_string(self.dir.join("cgroup.procs"))
            .map(|t| t.lines().filter_map(|l| l.trim().parse().ok()).collect())
            .unwrap_or_default()
    }

    /// SIGKILL everything in it: cgroup.kill (Linux 5.14+), else each
    /// process a few times over (new forks).
    fn kill(&self) {
        if std::fs::write(self.dir.join("cgroup.kill"), "1").is_ok() {
            return;
        }
        for _ in 0..5 {
            let pids = self.pids();
            if pids.is_empty() {
                return;
            }
            for pid in pids {
                // SAFETY: kill has no memory preconditions.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Remove it once its processes are gone (best effort).
    async fn remove(&self) {
        for _ in 0..30 {
            if std::fs::remove_dir(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tracing::warn!(cgroup = %self.dir.display(), "could not remove the test's cgroup");
    }
}

/// Process groups of the test's steps.
#[derive(Default)]
struct Groups {
    running: HashSet<i32>,
    all: HashSet<i32>,
}

fn kill_group(pgid: i32) {
    if pgid > 1 {
        // SAFETY: kill has no memory preconditions; a negative pid names
        // the process group.
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
    }
}

/// Kills the step's process group when the exec is dropped half-way (the
/// test was stopped).
struct GroupGuard {
    pgid: i32,
    groups: Arc<Mutex<Groups>>,
    finished: bool,
}

impl Drop for GroupGuard {
    fn drop(&mut self) {
        if !self.finished {
            kill_group(self.pgid);
        }
        if let Ok(mut g) = self.groups.lock() {
            g.running.remove(&self.pgid);
        }
    }
}

pub struct VmSandbox {
    id: String,
    cgroup: Option<Arc<Cgroup>>,
    groups: Arc<Mutex<Groups>>,
    disk_baseline: Option<u64>,
}

impl VmSandbox {
    fn kill_all(&self, only_running: bool) {
        let pgids: Vec<i32> = match self.groups.lock() {
            Ok(g) if only_running => g.running.iter().copied().collect(),
            Ok(g) => g.all.iter().copied().collect(),
            Err(_) => Vec::new(),
        };
        for pgid in pgids {
            kill_group(pgid);
        }
        if let Some(c) = &self.cgroup {
            c.kill();
        }
    }
}

fn spawn_error(source: std::io::Error) -> SandboxError {
    SandboxError::Spawn {
        command: "test step".into(),
        source,
    }
}

fn set_nonblocking(fd: &OwnedFd) -> std::io::Result<()> {
    // SAFETY: fcntl on a valid, owned descriptor.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: as above.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Exit code as a container runtime reports it: 128 + signal when the
/// process was killed by a signal.
fn exit_code(status: std::process::ExitStatus) -> Option<i32> {
    status.code().or_else(|| status.signal().map(|s| 128 + s))
}

#[async_trait]
impl Sandbox for VmSandbox {
    fn id(&self) -> &str {
        &self.id
    }

    async fn exec(&self, req: ExecRequest) -> Result<ExecOutput, SandboxError> {
        let started = Instant::now();
        let Some((program, args)) = req.argv.split_first() else {
            return Err(SandboxError::Command {
                command: "test step".into(),
                detail: "empty command".into(),
            });
        };
        // stdout and stderr share one pipe, so the output keeps its order.
        let (reader, writer) = std::io::pipe().map_err(spawn_error)?;
        let writer_err = writer.try_clone().map_err(spawn_error)?;
        let mut child = {
            let mut cmd = tokio::process::Command::new(program);
            cmd.args(args)
                .env_clear()
                .env("PATH", BASE_PATH)
                .env("HOME", "/root");
            for k in PASS_ENV {
                if let Some(v) = std::env::var_os(k) {
                    cmd.env(k, v);
                }
            }
            for (k, v) in &req.env {
                cmd.env(k, v);
            }
            cmd.current_dir(req.workdir.as_deref().unwrap_or("/"))
                .stdin(Stdio::null())
                .stdout(Stdio::from(writer))
                .stderr(Stdio::from(writer_err))
                .process_group(0)
                .kill_on_drop(true);
            let procs = self.cgroup.as_ref().map(|c| c.procs.clone());
            // SAFETY: only async-signal-safe calls (open, write, close,
            // umask) between fork and exec.
            unsafe {
                cmd.pre_exec(move || {
                    if let Some(p) = &procs {
                        let fd = libc::open(p.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                        if fd >= 0 {
                            // "0" moves the writing process (best effort).
                            libc::write(fd, b"0".as_ptr().cast(), 1);
                            libc::close(fd);
                        }
                    }
                    libc::umask(0o022);
                    Ok(())
                });
            }
            cmd.spawn().map_err(spawn_error)?
            // The parent's copies of the write end close here.
        };
        let pgid = child.id().map_or(0, |p| p as i32);
        if let Ok(mut g) = self.groups.lock() {
            g.running.insert(pgid);
            g.all.insert(pgid);
        }
        let mut guard = GroupGuard {
            pgid,
            groups: self.groups.clone(),
            finished: false,
        };

        let fd = OwnedFd::from(reader);
        set_nonblocking(&fd).map_err(spawn_error)?;
        let mut rx = tokio::net::unix::pipe::Receiver::from_owned_fd(fd).map_err(spawn_error)?;
        let mut out = CappedOutput::new(EXEC_HEAD, EXEC_TAIL);
        let mut chunk = vec![0u8; 32 * 1024];
        let mut eof = false;
        let deadline = tokio::time::sleep(req.timeout);
        tokio::pin!(deadline);

        // Until the process exits or the time is up.
        let status = loop {
            tokio::select! {
                r = rx.read(&mut chunk), if !eof => match r {
                    Ok(0) | Err(_) => eof = true,
                    Ok(n) => out.push(&chunk[..n]),
                },
                s = child.wait() => break Some(s),
                _ = &mut deadline => break None,
            }
        };
        let timed_out = status.is_none();
        let status = match status {
            Some(s) => s.map_err(spawn_error)?,
            None => {
                kill_group(pgid);
                if let Some(c) = &self.cgroup {
                    c.kill();
                }
                match tokio::time::timeout(Duration::from_secs(10), child.wait()).await {
                    Ok(s) => s.map_err(spawn_error)?,
                    Err(_) => {
                        return Err(SandboxError::Command {
                            command: "test step".into(),
                            detail: "the process did not stop after SIGKILL".into(),
                        })
                    }
                }
            }
        };
        guard.finished = true;
        drop(guard);

        // What is still in the pipe (a background process may hold it).
        let drain = async {
            while !eof {
                match rx.read(&mut chunk).await {
                    Ok(0) | Err(_) => eof = true,
                    Ok(n) => out.push(&chunk[..n]),
                }
            }
        };
        let grace = if timed_out {
            Duration::from_millis(500)
        } else {
            DRAIN_AFTER_EXIT
        };
        let _ = tokio::time::timeout(grace, drain).await;

        Ok(ExecOutput {
            exit_code: if timed_out { None } else { exit_code(status) },
            output: out.into_string(),
            timed_out,
            duration: started.elapsed(),
        })
    }

    async fn read_file(&self, path: &str, max: u64) -> Result<Option<Vec<u8>>, SandboxError> {
        let path = path.to_string();
        Ok(
            tokio::task::spawn_blocking(move || read_regular(&path, max))
                .await
                .unwrap_or(None),
        )
    }

    async fn disk_usage(&self) -> Result<Option<u64>, SandboxError> {
        let now = fs_stats(Path::new("/")).map(|s| s.used);
        Ok(match (self.disk_baseline, now) {
            (Some(base), Some(now)) => Some(now.saturating_sub(base)),
            _ => None,
        })
    }

    async fn cpu_percent(&self) -> Result<Option<f64>, SandboxError> {
        let Some(c) = &self.cgroup else {
            return Ok(None);
        };
        let (Some(a), t0) = (c.usage_usec(), Instant::now()) else {
            return Ok(None);
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        let Some(b) = c.usage_usec() else {
            return Ok(None);
        };
        let wall = t0.elapsed().as_micros().max(1) as f64;
        Ok(Some(b.saturating_sub(a) as f64 * 100.0 / wall))
    }

    async fn processes(&self) -> String {
        if let Some(c) = &self.cgroup {
            let mut text = String::from("PID COMMAND\n");
            for pid in c.pids() {
                let cmd = std::fs::read(format!("/proc/{pid}/cmdline"))
                    .map(|b| {
                        String::from_utf8_lossy(&b)
                            .replace('\0', " ")
                            .trim()
                            .to_string()
                    })
                    .unwrap_or_default();
                text.push_str(&format!("{pid} {cmd}\n"));
            }
            return text;
        }
        let req = ExecRequest::script(PROCESS_LIST, &[], Duration::from_secs(15));
        self.exec(req).await.map(|o| o.output).unwrap_or_default()
    }

    async fn kill(&self) {
        self.kill_all(true);
    }

    /// Stop whatever the test left running (as removing a container
    /// would). /dp stays: the machine is thrown away.
    async fn destroy(&self) {
        self.kill_all(false);
        if let Some(c) = &self.cgroup {
            c.remove().await;
        }
    }
}

/// A regular file (the last path component must not be a symlink), at
/// most `max` bytes.
fn read_regular(path: &str, max: u64) -> Option<Vec<u8>> {
    if !path.starts_with('/') {
        return None;
    }
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > max {
        return None;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(max + 1).read_to_end(&mut data).ok()?;
    (data.len() as u64 <= max).then_some(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backend() -> (tempfile::TempDir, VmBackend) {
        let dir = tempfile::tempdir().unwrap();
        let b = VmBackend::at(dir.path().canonicalize().unwrap().join("dp"));
        (dir, b)
    }

    async fn sandbox(b: &VmBackend, files: &[(&str, &str)]) -> Box<dyn Sandbox> {
        let src = tempfile::tempdir().unwrap();
        for (name, body) in files {
            std::fs::write(src.path().join(name), body).unwrap();
        }
        let spec = SandboxSpec {
            target_id: 7,
            image: "ami-0123456789abcdef0".into(),
            max_duration: Duration::from_secs(60),
        };
        b.create(&spec, src.path()).await.expect("create")
    }

    fn script(s: &str, secs: u64) -> ExecRequest {
        ExecRequest::script(s, &[], Duration::from_secs(secs))
    }

    #[tokio::test]
    async fn creates_a_fresh_dp_with_the_staged_files() {
        let (dir, b) = backend();
        let dp = dir.path().join("dp");
        std::fs::create_dir(&dp).unwrap();
        std::fs::write(dp.join("old"), "stale").unwrap();
        let s = sandbox(&b, &[("pkg.deb", "package")]).await;
        assert!(!dp.join("old").exists());
        assert_eq!(
            std::fs::read_to_string(dp.join("pkg.deb")).unwrap(),
            "package"
        );
        let mode = std::fs::metadata(&dp).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        assert_eq!(s.id(), "vm-7");

        // A symlink at /dp is replaced, its target left alone.
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("keep"), "x").unwrap();
        std::fs::remove_dir_all(&dp).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &dp).unwrap();
        let _s = sandbox(&b, &[("a", "b")]).await;
        assert!(elsewhere.join("keep").exists());
        assert!(std::fs::symlink_metadata(&dp).unwrap().is_dir());
    }

    #[tokio::test]
    async fn runs_steps_with_env_workdir_and_combined_output() {
        let (dir, b) = backend();
        let s = sandbox(&b, &[]).await;
        let dp = dir.path().canonicalize().unwrap().join("dp");
        let req = ExecRequest::script(
            "echo out; echo err >&2; echo \"$DP_X|$1|$(pwd)|$PATH\"; exit 3",
            &["arg one"],
            Duration::from_secs(20),
        )
        .env("DP_X", "value")
        .workdir(dp.to_string_lossy());
        let out = s.exec(req).await.unwrap();
        assert_eq!(out.exit_code, Some(3));
        assert!(!out.timed_out);
        let want = format!("out\nerr\nvalue|arg one|{}|{BASE_PATH}\n", dp.display());
        assert_eq!(out.output, want);
        // The agent's own environment does not leak into steps.
        std::env::set_var("DP_AGENT_SECRET_FOR_TEST", "nope");
        let out = s.exec(script("env", 20)).await.unwrap();
        assert!(!out.output.contains("DP_AGENT_SECRET_FOR_TEST"));
        assert!(out.output.contains("HOME=/root"));
    }

    #[tokio::test]
    async fn a_timeout_kills_the_whole_process_group() {
        let (dir, b) = backend();
        let s = sandbox(&b, &[]).await;
        let marker = dir.path().join("survived");
        let started = Instant::now();
        let out = s
            .exec(ExecRequest::script(
                "echo started; (sleep 3; touch \"$1\") & sleep 30",
                &[&marker.to_string_lossy()],
                Duration::from_secs(1),
            ))
            .await
            .unwrap();
        assert!(out.timed_out);
        assert_eq!(out.exit_code, None);
        assert!(out.output.contains("started"), "{}", out.output);
        assert!(started.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert!(!marker.exists(), "a child of the step survived the timeout");
    }

    #[tokio::test]
    async fn a_background_process_holding_the_pipe_does_not_hold_the_step() {
        let (_dir, b) = backend();
        let s = sandbox(&b, &[]).await;
        let started = Instant::now();
        let out = s.exec(script("sleep 20 & echo done", 30)).await.unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(out.output.contains("done"));
        assert!(started.elapsed() < Duration::from_secs(10));
        s.destroy().await;
    }

    #[tokio::test]
    async fn signals_are_reported_like_a_container_runtime() {
        let (_dir, b) = backend();
        let s = sandbox(&b, &[]).await;
        let out = s.exec(script("kill -9 $$", 20)).await.unwrap();
        assert_eq!(out.exit_code, Some(137));
    }

    #[tokio::test]
    async fn kill_stops_a_running_step() {
        let (_dir, b) = backend();
        let s: Arc<dyn Sandbox> = Arc::from(sandbox(&b, &[]).await);
        let s2 = s.clone();
        let run = tokio::spawn(async move { s2.exec(script("sleep 30", 60)).await });
        tokio::time::sleep(Duration::from_millis(500)).await;
        s.kill().await;
        let out = tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .expect("exec returned")
            .unwrap()
            .unwrap();
        assert_eq!(out.exit_code, Some(137));
    }

    #[tokio::test]
    async fn reads_regular_files_only() {
        let (dir, b) = backend();
        let s = sandbox(&b, &[]).await;
        let file = dir.path().join("f");
        std::fs::write(&file, b"\x7fELF data").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let p = |p: &Path| p.to_string_lossy().into_owned();
        assert_eq!(
            s.read_file(&p(&file), 100).await.unwrap(),
            Some(b"\x7fELF data".to_vec())
        );
        assert_eq!(s.read_file(&p(&file), 3).await.unwrap(), None);
        assert_eq!(s.read_file(&p(&link), 100).await.unwrap(), None);
        assert_eq!(s.read_file(&p(dir.path()), 100).await.unwrap(), None);
        assert_eq!(
            s.read_file(&p(&dir.path().join("missing")), 100)
                .await
                .unwrap(),
            None
        );
        assert_eq!(s.read_file("relative/path", 100).await.unwrap(), None);
    }

    #[tokio::test]
    async fn describes_the_machine() {
        let (_dir, b) = backend();
        let info = b.ensure_image("ami-0123456789abcdef0").await.unwrap();
        assert!(info.describe().starts_with("ami-0123456789abcdef0 ("));
        let m = machine();
        assert!(m.cpus >= 1);
        assert!(m.disk_gib.unwrap_or(0) >= 1);
        let s = sandbox(&b, &[]).await;
        assert!(s.disk_usage().await.unwrap().is_some());
        assert_eq!(b.janitor().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn an_empty_command_is_a_backend_error() {
        let (_dir, b) = backend();
        let s = sandbox(&b, &[]).await;
        let req = ExecRequest {
            argv: Vec::new(),
            env: Vec::new(),
            workdir: None,
            timeout: Duration::from_secs(1),
        };
        assert!(s.exec(req).await.is_err());
    }
}
