//! Sandbox backends: where a target's clean system comes from. Docker (one
//! container per target on this host), Kubernetes (one pod per target in a
//! namespace) and vm (the machine itself, a throwaway VM) implement the
//! same two traits, so the pipeline and worker do not change.
//!
//! Contract for implementations:
//! - `create` returns a running system whose /dp holds exactly the files of
//!   the given host directory; nothing from the host is mounted.
//! - `exec` runs argv as root with the given env and workdir, stdin closed,
//!   stderr and stdout captured (bounded), and enforces the timeout by
//!   stopping the whole system. Err is only for backend failures.
//! - every system is labelled with its target id, so `cleanup_target` and
//!   `janitor` can always find leftovers.
//! - nothing beyond `/bin/sh` and `tail` is needed inside the image.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::config::{BackendKind, Config};
use crate::custom_image::{CustomImageError, Reference};

pub mod capture;
pub mod docker;
pub mod fake;
pub mod kubernetes;
pub mod vm;

/// The backend the config selects.
pub async fn from_config(config: &Config) -> Result<Arc<dyn Backend>, SandboxError> {
    Ok(match config.backend {
        BackendKind::Docker => Arc::new(docker::DockerBackend::new(config)),
        BackendKind::Kubernetes => Arc::new(kubernetes::KubernetesBackend::new(config).await?),
        BackendKind::Vm => Arc::new(vm::VmBackend::new()),
    })
}

/// Process list from inside the system: `ps` when the image has it, else
/// /proc (shell builtins only).
pub const PROCESS_LIST: &str = r#"ps -eo pid,pcpu,etime,args 2>/dev/null && exit 0
echo "PID COMMAND"
for d in /proc/[0-9]*; do
  [ -r "$d/comm" ] || continue
  read -r c < "$d/comm" || continue
  echo "${d#/proc/} $c"
done
true
"#;

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("{command} failed: {detail}")]
    Command { command: String, detail: String },
    /// No node can run the test system (Kubernetes: the scheduler's
    /// verdict, held for the schedule timeout).
    #[error("{detail}")]
    Unschedulable { detail: String },
    #[error("{command} did not finish within {seconds}s")]
    Timeout { command: String, seconds: u64 },
    #[error("could not run {command}: {source}")]
    Spawn {
        command: String,
        source: std::io::Error,
    },
}

/// What to start for one target.
#[derive(Debug, Clone)]
pub struct SandboxSpec {
    pub target_id: u64,
    pub image: String,
    /// The test's whole time limit: a backstop for backends that can stop
    /// a system on their own (Kubernetes activeDeadlineSeconds).
    pub max_duration: Duration,
}

/// The exact image a test used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageInfo {
    pub reference: String,
    /// Local image id (sha256:...).
    pub id: String,
    /// Registry digest (name@sha256:...), when known.
    pub digest: Option<String>,
}

impl ImageInfo {
    pub fn describe(&self) -> String {
        match &self.digest {
            Some(d) => d.clone(),
            None => format!("{} ({})", self.reference, self.id),
        }
    }
}

/// One command run inside a sandbox. User-controlled values go in `env`
/// or as extra argv entries, never into the script text.
#[derive(Debug, Clone)]
pub struct ExecRequest {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub workdir: Option<String>,
    pub timeout: Duration,
}

impl ExecRequest {
    /// `/bin/sh -c script argv0 args...` with stderr folded into stdout.
    pub fn script(script: &str, args: &[&str], timeout: Duration) -> Self {
        let mut argv = vec![
            "/bin/sh".to_string(),
            "-c".into(),
            format!("exec 2>&1\n{script}"),
            "distroproof".into(),
        ];
        argv.extend(args.iter().map(|a| a.to_string()));
        Self {
            argv,
            env: Vec::new(),
            workdir: None,
            timeout,
        }
    }

    pub fn env(mut self, key: &str, value: impl Into<String>) -> Self {
        self.env.push((key.to_string(), value.into()));
        self
    }

    pub fn workdir(mut self, dir: impl Into<String>) -> Self {
        self.workdir = Some(dir.into());
        self
    }
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    /// None when the process was stopped by the timeout or killed.
    pub exit_code: Option<i32>,
    /// Combined output, head and tail kept when it is very long.
    pub output: String,
    pub timed_out: bool,
    pub duration: Duration,
}

impl ExecOutput {
    pub fn ok(&self) -> bool {
        self.exit_code == Some(0)
    }
}

#[async_trait]
pub trait Backend: Send + Sync {
    fn name(&self) -> &'static str;

    /// Check the backend works and create what tests need (networks).
    async fn ready(&self) -> Result<(), SandboxError>;

    /// Make sure the image is available (pull when missing) and say exactly
    /// which one it is.
    async fn ensure_image(&self, image: &str) -> Result<ImageInfo, SandboxError>;

    /// Images present locally (for the doctor).
    async fn has_image(&self, image: &str) -> Result<Option<ImageInfo>, SandboxError>;

    /// Create and start a clean system with `host_dir`'s contents at /dp.
    async fn create(
        &self,
        spec: &SandboxSpec,
        host_dir: &Path,
    ) -> Result<Box<dyn Sandbox>, SandboxError>;

    /// Remove whatever is left of one target (after cancellation or a
    /// panic).
    async fn cleanup_target(&self, target_id: u64);

    /// Remove every leftover system of this runner. Returns how many.
    async fn janitor(&self) -> Result<usize, SandboxError>;

    /// Daily upkeep: refresh images, prune what is unused.
    async fn maintain(&self, images: &[String]) -> Result<(), SandboxError>;

    /// Get a custom image (already checked against the policy) ready
    /// within `budget`: on docker, ask the registry for its size and
    /// platform, then pull it under the size and disk limits. Default:
    /// nothing to do (Kubernetes: the kubelet pulls with the cluster's
    /// pull secrets). Every Ok must be followed by `release_custom_image`.
    async fn prepare_custom_image(
        &self,
        _image: &Reference,
        _budget: Duration,
    ) -> Result<(), CustomImageError> {
        Ok(())
    }

    /// The test of a custom image is over: drop the image when no other
    /// test uses it (the box keeps only the configured systems' images).
    async fn release_custom_image(&self, _image: &Reference) {}
}

#[async_trait]
pub trait Sandbox: Send + Sync {
    fn id(&self) -> &str;

    /// The exact image the system runs, when the backend learns it only
    /// once the system started (Kubernetes pulls images itself).
    fn image(&self) -> Option<ImageInfo> {
        None
    }

    /// Run a command; see the module docs.
    async fn exec(&self, req: ExecRequest) -> Result<ExecOutput, SandboxError>;

    /// Read a regular file, at most `max` bytes. Ok(None) when it does not
    /// exist, is not a regular file or is too large.
    async fn read_file(&self, path: &str, max: u64) -> Result<Option<Vec<u8>>, SandboxError>;

    /// Bytes the test has written to the system's own filesystem, when the
    /// backend can tell (the runtime guard stops a test over the limit).
    async fn disk_usage(&self) -> Result<Option<u64>, SandboxError> {
        Ok(None)
    }

    /// CPU use of everything in the system right now, in percent of one
    /// CPU, when the backend can tell.
    async fn cpu_percent(&self) -> Result<Option<f64>, SandboxError> {
        Ok(None)
    }

    /// Processes running in the system, as text (for abuse reports).
    async fn processes(&self) -> String {
        String::new()
    }

    /// Connections to mining-pool ports that the host's egress firewall
    /// dropped for this system, as "203.0.113.9:3333 (connecting)". The
    /// host-side view works whatever the runtime shows inside the system
    /// (gVisor's /proc/net/tcp has no remote address while connecting).
    async fn blocked_mining(&self) -> Vec<String> {
        Vec::new()
    }

    /// Stop every process in the system at once. A running `exec` returns
    /// soon after. Never fails.
    async fn kill(&self) {}

    /// Stop and delete the system. Never fails; problems are logged and the
    /// janitor catches what is left.
    async fn destroy(&self);
}
