//! `distroproof-agent oneshot`: test exactly one target on this machine
//! and exit. Made for a throwaway VM that the panel starts for one target:
//! its user-data downloads the agent and runs
//!
//! ```sh
//! distroproof-agent oneshot --api-url https://app.distroproof.com/api/runner/v2 \
//!     --token-file /run/distroproof/token --shutdown
//! ```
//!
//! No config file. The token file is read and deleted at once. The agent
//! claims (the panel binds the token to one target and answers 204 until
//! it is ready, up to `--max-wait`), runs the steps on this machine with
//! the vm backend, reports the facts (with retries) and exits. With
//! `--shutdown` the machine is powered off at the end, whatever happened
//! (errors and panics included); a watchdog does the same if the agent
//! hangs.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::api::{AgentSelf, ApiClient, ApiError, Backoff, Claim, ClaimStatus, Secret};
use crate::config::Config;
use crate::journal::Journal;
use crate::sandbox::Backend;
use crate::telemetry::Metrics;
use crate::worker::{self, Runner};

/// Exit codes.
pub const EXIT_REPORTED: i32 = 0;
pub const EXIT_FAILED: i32 = 1;
pub const EXIT_USAGE: i32 = 2;

/// Extra time the watchdog allows beyond the test's own limit: package
/// download, result upload retries and slack.
const WATCHDOG_SLACK: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone)]
pub struct Options {
    pub api_url: String,
    pub token_file: PathBuf,
    pub max_wait: Duration,
    /// Claim polling while the panel has no target ready yet.
    pub poll: Duration,
    pub work_dir: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum OneshotError {
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Failed(String),
}

impl OneshotError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => EXIT_USAGE,
            Self::Failed(_) => EXIT_FAILED,
        }
    }
}

/// Read the token and delete the file, whatever its content.
pub fn take_token(path: &Path) -> Result<Secret, OneshotError> {
    let read = std::fs::read_to_string(path);
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "could not delete the token file")
        }
    }
    let token = read.map_err(|e| {
        OneshotError::Usage(format!("reading the token file {}: {e}", path.display()))
    })?;
    let token = token.trim();
    if token.is_empty() {
        return Err(OneshotError::Usage(format!(
            "the token file {} is empty",
            path.display()
        )));
    }
    Ok(Secret::new(token))
}

/// This agent's name in the facts: "vm-<hostname>".
pub fn agent_name() -> String {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .unwrap_or_default();
    let host: String = host
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(90)
        .collect();
    if host.is_empty() {
        "vm".into()
    } else {
        format!("vm-{host}")
    }
}

/// Deadline of the watchdog, in seconds since `start` (0: disarmed).
pub struct Watchdog {
    start: Instant,
    deadline_s: AtomicU64,
}

impl Watchdog {
    /// Fires `on_fire` once the deadline passes (checked every second).
    pub fn start(initial: Duration, on_fire: impl FnOnce() + Send + 'static) -> Arc<Self> {
        let w = Arc::new(Self {
            start: Instant::now(),
            deadline_s: AtomicU64::new(initial.as_secs().max(1)),
        });
        let watch = w.clone();
        std::thread::Builder::new()
            .name("watchdog".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                let d = watch.deadline_s.load(Ordering::Relaxed);
                if d > 0 && watch.start.elapsed().as_secs() >= d {
                    on_fire();
                    return;
                }
            })
            .ok();
        w
    }

    /// Allow `more` from now on.
    pub fn extend(&self, more: Duration) {
        let d = self.start.elapsed().as_secs() + more.as_secs().max(1);
        self.deadline_s.store(d, Ordering::Relaxed);
    }

    pub fn disarm(&self) {
        self.deadline_s.store(0, Ordering::Relaxed);
    }
}

/// Claim until the bound target arrives or `max_wait` is over.
pub async fn wait_for_claim(
    api: &ApiClient,
    status: &ClaimStatus,
    max_wait: Duration,
    poll: Duration,
) -> Result<Claim, OneshotError> {
    let started = Instant::now();
    let failing = Backoff {
        base: poll.max(Duration::from_millis(10)),
        max: Duration::from_secs(15),
        max_elapsed: Duration::MAX,
    };
    let mut fails = 0u32;
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        let delay = match api.claim(None, status).await {
            Ok(Some(claim)) => return Ok(claim),
            Ok(None) => {
                fails = 0;
                if attempts == 1 {
                    tracing::info!("no target for this machine yet; waiting");
                }
                poll
            }
            Err(e @ ApiError::Incompatible(_)) => return Err(OneshotError::Failed(e.to_string())),
            Err(e) => {
                fails = fails.saturating_add(1);
                let delay = failing.delay(fails);
                tracing::warn!(error = %e, retry_in_ms = delay.as_millis() as u64, "claim failed");
                delay
            }
        };
        let left = max_wait.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(OneshotError::Failed(format!(
                "no target arrived within {}s ({attempts} claims)",
                max_wait.as_secs()
            )));
        }
        tokio::time::sleep(delay.min(left)).await;
    }
}

/// The whole oneshot flow with a given backend (tests pass a fake one).
pub async fn run_with(
    options: &Options,
    token: Secret,
    backend: Arc<dyn Backend>,
    watchdog: Option<&Watchdog>,
) -> Result<(), OneshotError> {
    let config = Config::oneshot(&options.api_url, &agent_name(), &options.work_dir)
        .map_err(|e| OneshotError::Usage(e.to_string()))?;
    let api = ApiClient::new(&config.api_url, token, config.api_timeouts())
        .map_err(|e| OneshotError::Failed(e.to_string()))?;
    let io = |what: &str, e: std::io::Error| OneshotError::Failed(format!("{what}: {e}"));
    let targets = config.work_dir.join("targets");
    std::fs::create_dir_all(&targets).map_err(|e| io("creating the work directory", e))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config.work_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| io("securing the work directory", e))?;
    }
    let journal = Journal::open(config.work_dir.join("inflight"))
        .map_err(|e| io("opening the journal", e))?;
    backend
        .ready()
        .await
        .map_err(|e| OneshotError::Failed(format!("this machine cannot run tests: {e}")))?;

    let status = ClaimStatus {
        agent: Some(AgentSelf::new(backend.name(), 1, false, false)),
        capacity: Some(1),
        ..ClaimStatus::default()
    };
    tracing::info!(api = %api.base(), max_wait_s = options.max_wait.as_secs(), "claiming this machine's target");
    let claim = wait_for_claim(&api, &status, options.max_wait, options.poll).await?;
    if let Some(w) = watchdog {
        w.extend(
            Duration::from_secs(claim.target.timeout_minutes.clamp(1, 120) * 60) + WATCHDOG_SLACK,
        );
    }
    tracing::info!(
        target_id = claim.target.id,
        run_id = %claim.run.id,
        distro = %claim.target.distro,
        image = %claim.target.image,
        timeout_minutes = claim.target.timeout_minutes,
        "claimed"
    );

    let runner = Arc::new(Runner {
        backend,
        metrics: Metrics::new(),
        config,
        api,
        stop: CancellationToken::new(),
        abort: CancellationToken::new(),
    });
    if worker::run_claim(runner, journal, claim).await {
        Ok(())
    } else {
        Err(OneshotError::Failed(
            "the result could not be reported".into(),
        ))
    }
}

/// Power the machine off: `poweroff`, then `shutdown -h now`, `systemctl
/// poweroff`, `halt -p`; if the machine is still up after that, a forced
/// `poweroff -f` and finally the kernel's sysrq power-off. Never returns.
pub fn power_off() -> ! {
    // SAFETY: sync has no preconditions.
    unsafe { libc::sync() };
    let attempts: [&[&str]; 4] = [
        &["poweroff"],
        &["shutdown", "-h", "now"],
        &["systemctl", "poweroff"],
        &["halt", "-p"],
    ];
    for argv in attempts {
        tracing::warn!(command = %argv.join(" "), "powering off");
        if run_quiet(argv, Duration::from_secs(30)) {
            // init stops us on the way down.
            std::thread::sleep(Duration::from_secs(120));
            break;
        }
    }
    tracing::error!("still running after the power-off request; forcing it");
    run_quiet(&["poweroff", "-f"], Duration::from_secs(30));
    std::thread::sleep(Duration::from_secs(20));
    // SAFETY: sync has no preconditions.
    unsafe { libc::sync() };
    let _ = std::fs::write("/proc/sysrq-trigger", "o");
    std::thread::sleep(Duration::from_secs(60));
    std::process::exit(EXIT_FAILED);
}

/// Run a command, true when it exits 0 within `timeout`.
fn run_quiet(argv: &[&str], timeout: Duration) -> bool {
    let Some((program, args)) = argv.split_first() else {
        return false;
    };
    let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(s)) => return s.success(),
            Ok(None) if started.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(200))
            }
            _ => {
                let _ = child.kill();
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_the_token_and_deletes_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "  secret-token\n").unwrap();
        let t = take_token(&path).unwrap();
        assert!(!path.exists());
        assert!(!format!("{t:?}").contains("secret"));

        std::fs::write(&path, "\n").unwrap();
        assert!(matches!(take_token(&path), Err(OneshotError::Usage(_))));
        assert!(!path.exists());
        let e = take_token(&path).unwrap_err();
        assert_eq!(e.exit_code(), EXIT_USAGE);
    }

    #[test]
    fn names_the_agent_after_the_host() {
        let n = agent_name();
        assert!(n == "vm" || n.starts_with("vm-"), "{n}");
        assert!(n.len() <= 100);
    }

    #[test]
    fn the_watchdog_fires_and_can_be_extended_or_disarmed() {
        let (tx, rx) = std::sync::mpsc::channel();
        let w = Watchdog::start(Duration::from_secs(1), move || {
            let _ = tx.send(());
        });
        assert!(rx.recv_timeout(Duration::from_secs(5)).is_ok());

        let (tx, rx) = std::sync::mpsc::channel();
        let w2 = Watchdog::start(Duration::from_secs(1), move || {
            let _ = tx.send(());
        });
        w2.extend(Duration::from_secs(3));
        assert!(rx.recv_timeout(Duration::from_millis(2000)).is_err());
        w2.disarm();
        assert!(rx.recv_timeout(Duration::from_millis(3000)).is_err());
        drop(w);
    }
}
