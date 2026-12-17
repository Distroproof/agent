//! The service loop. One dispatcher claims work while a semaphore permit
//! is free and resources allow; every claimed target runs in its own task
//! (a panic there is caught, reported as a failure and cleaned up, and the
//! process keeps going). Cancellation: `stop` ends claiming, `abort` stops
//! running tests (after the shutdown grace).

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use distroproof_protocol::{AgentInfo, Facts, FailureKind};

use crate::api::{
    AgentSelf, ApiClient, ApiError, Backoff, Claim, ClaimStatus, DownloadError, ReportOutcome,
    UNKNOWN_STATUS,
};
use crate::config::{BackendKind, Config};
use crate::custom_image;
use crate::executor::{self, Job};
use crate::journal::{Entry, Journal};
use crate::sandbox::{Backend, SandboxError};
use crate::telemetry::Metrics;
use crate::version;

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("preparing {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("sandbox backend not ready: {0}")]
    Backend(#[from] SandboxError),
}

pub struct Runner {
    pub config: Config,
    pub api: ApiClient,
    pub backend: Arc<dyn Backend>,
    pub metrics: Arc<Metrics>,
    /// Cancelled on shutdown: stop claiming new work.
    pub stop: CancellationToken,
    /// Cancelled when the shutdown grace is over: stop running tests.
    pub abort: CancellationToken,
}

impl Runner {
    pub fn agent_info(&self) -> AgentInfo {
        AgentInfo {
            name: self.config.name.clone(),
            version: version::long(),
            backend: Some(self.backend.name().to_string()),
        }
    }

    fn failed(&self, kind: FailureKind, detail: Option<String>, started: Option<Instant>) -> Facts {
        Facts {
            duration_seconds: started.map(|s| s.elapsed().as_secs()),
            ..Facts::failed(self.agent_info(), kind, detail)
        }
    }

    fn targets_dir(&self) -> PathBuf {
        self.config.work_dir.join("targets")
    }

    fn journal_dir(&self) -> PathBuf {
        self.config.work_dir.join("inflight")
    }
}

/// Run until `stop` is cancelled and all running targets are done.
pub async fn serve(runner: Arc<Runner>) -> Result<(), ServeError> {
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| ServeError::Io { path, source }
    };
    let targets = runner.targets_dir();
    std::fs::create_dir_all(&targets).map_err(io(&targets))?;
    std::fs::set_permissions(&targets, std::fs::Permissions::from_mode(0o700))
        .map_err(io(&targets))?;
    let journal_dir = runner.journal_dir();
    let journal = Journal::open(&journal_dir).map_err(io(&journal_dir))?;

    runner.backend.ready().await?;
    let removed = runner.backend.janitor().await?;
    if removed > 0 {
        tracing::warn!(
            removed,
            "removed leftover test systems from an earlier start"
        );
    }
    if let Ok(entries) = std::fs::read_dir(&targets) {
        for e in entries.flatten() {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
    recover(&runner, &journal).await;

    tracing::info!(
        agent = %runner.config.name,
        concurrency = runner.config.concurrency,
        distros = runner.config.distros.len(),
        api = %runner.api.base(),
        "agent started"
    );
    dispatch(runner, journal).await;
    tracing::info!("agent stopped");
    Ok(())
}

/// Report targets an earlier process held and never finished.
async fn recover(runner: &Runner, journal: &Journal) {
    for entry in journal.leftovers() {
        let facts = runner.failed(FailureKind::Crashed, None, None);
        match runner
            .api
            .report(
                entry.target,
                &facts,
                Duration::from_secs(runner.config.timeouts.report_on_shutdown.max(30)),
            )
            .await
        {
            Ok(outcome) => {
                tracing::warn!(target_id = entry.target, run_id = %entry.run, ?outcome, "reported a target left over from an earlier start");
                runner.metrics.record_result("error", None);
                let _ = journal.remove(entry.target);
            }
            Err(e) => {
                tracing::error!(target_id = entry.target, error = %e, "could not report a leftover target; will retry at next start");
            }
        }
    }
}

/// Free memory as the kernel estimates it (MemAvailable), in bytes.
pub fn available_memory() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|l| l.starts_with("MemAvailable:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

pub fn free_disk(path: &Path) -> std::io::Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: statvfs is plain data; zeroed is a valid value for it.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c is a valid NUL-terminated path and stat a valid out pointer.
    if unsafe { libc::statvfs(c.as_ptr(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(stat.f_bavail as u64 * stat.f_frsize as u64)
}

/// Why claiming is paused, if it is. Only for the docker backend: on
/// Kubernetes the agent's pod does not see the nodes that run the tests
/// (the scheduler and the kubelet's eviction handle their resources).
fn backpressure(config: &Config) -> Option<String> {
    if config.backend != BackendKind::Docker {
        return None;
    }
    let root = if config.docker_root.exists() {
        config.docker_root.as_path()
    } else {
        Path::new("/")
    };
    if let Ok(free) = free_disk(root) {
        let gb = free / 1_000_000_000;
        if gb < config.min_free_disk_gb {
            return Some(format!(
                "LOW DISK SPACE: {gb} GB free on {} (minimum {} GB); run `distroproof-agent maintain` or docker system prune",
                root.display(),
                config.min_free_disk_gb
            ));
        }
    }
    if let Some(avail) = available_memory() {
        let need = config.test_memory_bytes() + config.min_free_memory_mb * (1 << 20);
        if avail < need {
            return Some(format!(
                "low memory: {} MB available, a new test needs {} MB",
                avail >> 20,
                need >> 20
            ));
        }
    }
    None
}

async fn sleep_or(token: &CancellationToken, d: Duration) {
    tokio::select! {
        _ = token.cancelled() => {}
        _ = tokio::time::sleep(d) => {}
    }
}

async fn dispatch(runner: Arc<Runner>, journal: Journal) {
    let permits = Arc::new(Semaphore::new(runner.config.concurrency));
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut held: HashMap<tokio::task::Id, Claim> = HashMap::new();
    let distros: Vec<String> = runner.config.distros.keys().cloned().collect();
    let p = &runner.config.polling;
    let idle = Backoff {
        base: Duration::from_millis(p.idle_min_ms),
        max: Duration::from_millis(p.idle_max_ms),
        max_elapsed: Duration::MAX,
    };
    let failing = Backoff {
        base: Duration::from_millis(p.error_min_ms),
        max: Duration::from_millis(p.error_max_ms),
        max_elapsed: Duration::MAX,
    };
    let (mut idle_n, mut fail_n) = (0u32, 0u32);
    let mut last_error: Option<String> = None;

    loop {
        let permit: OwnedSemaphorePermit = tokio::select! {
            biased;
            _ = runner.stop.cancelled() => break,
            Some(done) = tasks.join_next_with_id(), if !tasks.is_empty() => {
                finished(&runner, &journal, &mut held, done).await;
                continue;
            }
            p = permits.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
        };

        if let Some(reason) = backpressure(&runner.config) {
            if !runner.metrics.throttled.swap(true, Ordering::Relaxed) {
                tracing::error!(reason = %reason, "not claiming tests");
            }
            drop(permit);
            sleep_or(&runner.stop, Duration::from_secs(30)).await;
            continue;
        }
        if runner.metrics.throttled.swap(false, Ordering::Relaxed) {
            tracing::info!("resources available again, claiming");
        }

        let docker = runner.config.backend == BackendKind::Docker;
        let status = ClaimStatus {
            agent: Some(AgentSelf::new(
                runner.backend.name(),
                runner.config.concurrency,
                runner.config.custom_images.enabled,
                runner.config.custom_images.internal_registries(),
            )),
            capacity: Some(runner.config.concurrency),
            disk_free_bytes: docker
                .then(|| free_disk(&runner.config.docker_root).ok())
                .flatten(),
            last_error: last_error.clone(),
        };
        match runner.api.claim(Some(&distros), &status).await {
            Ok(Some(claim)) => {
                (idle_n, fail_n) = (0, 0);
                last_error = None;
                let r = runner.clone();
                let j = journal.clone();
                let span = tracing::info_span!("target", target_id = claim.target.id, run_id = %claim.run.id, distro = %claim.target.distro);
                let c = claim.clone();
                let handle = tasks.spawn(
                    async move {
                        let _permit = permit;
                        handle_claim(&r, &j, c).await;
                    }
                    .instrument(span),
                );
                held.insert(handle.id(), claim);
            }
            Ok(None) => {
                drop(permit);
                runner.metrics.idle_polls.fetch_add(1, Ordering::Relaxed);
                idle_n = idle_n.saturating_add(1);
                sleep_or(&runner.stop, idle.delay(idle_n)).await;
            }
            Err(e) => {
                drop(permit);
                runner.metrics.claim_errors.fetch_add(1, Ordering::Relaxed);
                fail_n = fail_n.saturating_add(1);
                let delay = failing.delay(fail_n);
                last_error = Some(e.to_string().chars().take(500).collect());
                let level_error = matches!(
                    e,
                    ApiError::Unauthorized | ApiError::NotFound | ApiError::Incompatible(_)
                );
                if level_error {
                    tracing::error!(error = %e, retry_in_s = delay.as_secs(), "claim failed");
                } else {
                    tracing::warn!(error = %e, retry_in_s = delay.as_secs(), "claim failed");
                }
                sleep_or(&runner.stop, delay).await;
            }
        }
    }

    if !tasks.is_empty() {
        tracing::info!(
            running = tasks.len(),
            grace_s = runner.config.shutdown_grace_seconds,
            "waiting for running tests"
        );
    }
    while let Some(done) = tasks.join_next_with_id().await {
        finished(&runner, &journal, &mut held, done).await;
    }
}

/// A target task ended. A panic is reported as an error for its target.
async fn finished(
    runner: &Runner,
    journal: &Journal,
    held: &mut HashMap<tokio::task::Id, Claim>,
    done: Result<(tokio::task::Id, ()), tokio::task::JoinError>,
) {
    let (id, panic) = match done {
        Ok((id, ())) => (id, None),
        Err(e) => (e.id(), Some(e)),
    };
    let claim = held.remove(&id);
    let (Some(e), Some(claim)) = (panic, claim) else {
        return;
    };
    report_panic(runner, journal, &claim, &e).await;
}

/// Test one claim in a task of its own (`distroproof-agent oneshot`): a
/// panic is caught and reported like in the service. True when the panel
/// has the result.
pub async fn run_claim(runner: Arc<Runner>, journal: Journal, claim: Claim) -> bool {
    let span = tracing::info_span!("target", target_id = claim.target.id, run_id = %claim.run.id, distro = %claim.target.distro);
    let (r, j, c) = (runner.clone(), journal.clone(), claim.clone());
    let task = tokio::spawn(async move { handle_claim(&r, &j, c).await }.instrument(span));
    match task.await {
        Ok(reported) => reported,
        Err(e) => report_panic(&runner, &journal, &claim, &e).await,
    }
}

/// A target's task panicked: clean up and report an error for it.
async fn report_panic(
    runner: &Runner,
    journal: &Journal,
    claim: &Claim,
    e: &tokio::task::JoinError,
) -> bool {
    let target = claim.target.id;
    runner.metrics.panics.fetch_add(1, Ordering::Relaxed);
    tracing::error!(target_id = target, error = %e, "target task failed; reporting an error");
    runner.backend.cleanup_target(target).await;
    let _ = std::fs::remove_dir_all(runner.targets_dir().join(target.to_string()));
    let give_up = Duration::from_secs(runner.config.timeouts.report);
    let facts = runner.failed(FailureKind::Panic, None, None);
    match runner.api.report(target, &facts, give_up).await {
        Ok(_) => {
            runner.metrics.record_result("error", None);
            let _ = journal.remove(target);
            true
        }
        Err(e) => {
            runner
                .metrics
                .report_failures
                .fetch_add(1, Ordering::Relaxed);
            tracing::error!(target_id = target, error = %e, "could not report after a failure; the next start will");
            false
        }
    }
}

struct RunningGuard(Arc<Metrics>);

impl RunningGuard {
    fn new(m: &Arc<Metrics>) -> Self {
        m.running.fetch_add(1, Ordering::Relaxed);
        Self(m.clone())
    }
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Test a claim and report it. True when the panel has the result.
async fn handle_claim(r: &Runner, journal: &Journal, claim: Claim) -> bool {
    let started = Instant::now();
    let id = claim.target.id;
    let _running = RunningGuard::new(&r.metrics);
    r.metrics.claims.fetch_add(1, Ordering::Relaxed);
    if let Some(w) = claim.target.queued_seconds {
        r.metrics.record_queue_wait(w);
    }
    tracing::info!(
        package = %claim.run.package.name,
        format = %claim.run.package.format,
        image = %claim.target.image,
        queued_s = ?claim.target.queued_seconds,
        "claimed"
    );

    let entry = Entry {
        target: id,
        run: claim.run.id.clone(),
        pid: std::process::id(),
        claimed_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    if let Err(e) = journal.record(&entry) {
        tracing::error!(error = %e, "could not write the in-flight journal");
    }
    let dir = r.targets_dir().join(id.to_string());

    let facts = tokio::select! {
        biased;
        _ = r.abort.cancelled() => {
            tracing::warn!("stopping a running test for shutdown");
            r.backend.cleanup_target(id).await;
            r.failed(FailureKind::Stopped, None, Some(started))
        }
        facts = test_claim(r, &claim, &dir, started) => facts,
    };

    let give_up = Duration::from_secs(if r.stop.is_cancelled() {
        r.config.timeouts.report_on_shutdown
    } else {
        r.config.timeouts.report
    });
    match r.api.report(id, &facts, give_up).await {
        Ok(outcome) => {
            let ack = match &outcome {
                ReportOutcome::Accepted(ack) => Some(ack.clone()),
                ReportOutcome::AlreadyFinished => None,
            };
            let status = ack
                .as_ref()
                .and_then(|a| a.status.clone())
                .unwrap_or_else(|| UNKNOWN_STATUS.into());
            r.metrics.record_result(&status, facts.duration_seconds);
            tracing::info!(
                status = %status,
                install = %ack.as_ref().and_then(|a| a.install.as_deref()).unwrap_or(""),
                run = %ack.as_ref().and_then(|a| a.run.as_deref()).unwrap_or(""),
                exit_code = ?ack.as_ref().and_then(|a| a.exit_code),
                duration_s = ?facts.duration_seconds,
                failure = ?facts.failure.as_ref().map(|f| f.kind),
                accepted = ack.is_some(),
                "reported"
            );
            if let Err(e) = journal.remove(id) {
                tracing::warn!(error = %e, "could not clear the journal entry");
            }
            let _ = tokio::fs::remove_dir_all(&dir).await;
            true
        }
        Err(e) => {
            // The journal entry stays: the next start reports a crash.
            r.metrics.report_failures.fetch_add(1, Ordering::Relaxed);
            tracing::error!(error = %e, "could not report the result");
            let _ = tokio::fs::remove_dir_all(&dir).await;
            false
        }
    }
}

async fn test_claim(r: &Runner, claim: &Claim, dir: &Path, started: Instant) -> Facts {
    let target = &claim.target;
    let refuse = |kind: FailureKind, detail: Option<String>| {
        tracing::error!(
            ?kind,
            detail = detail.as_deref().unwrap_or(""),
            "refusing claim"
        );
        r.failed(kind, detail, Some(started))
    };
    if let Err(m) = claim.validate(r.api.base()) {
        return refuse(FailureKind::ClaimInvalid, Some(m));
    }
    let Some(custom) = &target.custom else {
        if r.config.backend == BackendKind::Vm {
            // The machine itself is the system (its "image" is the AMI it
            // was started from), and its token can claim only this target.
            return download_and_run(r, claim, &target.image, dir, started).await;
        }
        match r.config.distros.get(&target.distro) {
            Some(image) if *image == target.image => {}
            Some(image) => return refuse(FailureKind::ImageMismatch, Some(image.clone())),
            None => return refuse(FailureKind::DistroNotConfigured, None),
        }
        return download_and_run(r, claim, &target.image, dir, started).await;
    };

    // A custom image: the policy instead of the configured systems.
    let reference = match custom_image::check(&r.config.custom_images, &target.image) {
        Ok(reference) => reference,
        Err(e) => return refuse(e.kind, Some(e.detail)),
    };
    tracing::info!(name = %custom.name, base = %custom.base, image = %reference.canonical(), "custom image target");
    // The pull may use up to half of the test's time.
    let limit = Duration::from_secs(target.timeout_minutes.max(1) * 60);
    let budget = limit.saturating_sub(started.elapsed()) / 2;
    if let Err(e) = r
        .backend
        .prepare_custom_image(&reference, budget.max(Duration::from_secs(30)))
        .await
    {
        return refuse(e.kind, Some(e.detail));
    }
    let mut facts = download_and_run(r, claim, &reference.canonical(), dir, started).await;
    r.backend.release_custom_image(&reference).await;
    if let Some(f) = facts.failure.as_mut() {
        if custom_pull_failure(f.kind, f.detail.as_deref().unwrap_or("")) {
            f.kind = FailureKind::CustomImagePullFailed;
        }
    }
    facts
}

/// A start or image failure that is the custom image's pull (Kubernetes
/// pulls while the pod starts; docker create pulls a missing image).
fn custom_pull_failure(kind: FailureKind, detail: &str) -> bool {
    matches!(kind, FailureKind::Start | FailureKind::Image)
        && [
            "ErrImagePull",
            "ImagePullBackOff",
            "InvalidImageName",
            "ErrImageNeverPull",
            "pull access denied",
            "manifest unknown",
            "docker pull",
        ]
        .iter()
        .any(|p| detail.contains(p))
}

async fn download_and_run(
    r: &Runner,
    claim: &Claim,
    image: &str,
    dir: &Path,
    started: Instant,
) -> Facts {
    let target = &claim.target;
    let input = dir.join("in");
    let prepared = std::fs::create_dir_all(&input).and_then(|_| {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(&input, std::fs::Permissions::from_mode(0o755))
    });
    if let Err(e) = prepared {
        tracing::error!(error = %e, "could not create the work directory");
        return r.failed(FailureKind::Workdir, Some(e.to_string()), Some(started));
    }
    // Downloaded outside the staging directory: the executor puts the
    // package (or the checked archive) into `in` (/dp).
    let file = dir.join("upload");

    match r.api.download(&claim.run.package, &file).await {
        Ok(()) => {}
        Err(DownloadError::Mismatch(m)) => {
            tracing::error!(reason = %m, "package did not match the claim");
            return r.failed(FailureKind::DownloadMismatch, Some(m), Some(started));
        }
        Err(e) => {
            tracing::error!(error = %e, "package download failed");
            return r.failed(FailureKind::Download, Some(e.to_string()), Some(started));
        }
    }
    let job = Job {
        target_id: target.id,
        image: image.to_string(),
        timeout_minutes: target.timeout_minutes,
        plan: claim.plan.clone(),
        upload: file,
        dir: input,
        agent: r.agent_info(),
        limits: r.config.effective_limits(),
        helper_timeout: Duration::from_secs(r.config.timeouts.helper),
        guard_seconds: r.config.timeouts.guard,
    };
    executor::run(r.backend.as_ref(), &job, started).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_custom_image_pull_failures() {
        assert!(custom_pull_failure(
            FailureKind::Start,
            "test container: ErrImagePull: not found"
        ));
        assert!(custom_pull_failure(
            FailureKind::Image,
            "docker pull failed: manifest unknown"
        ));
        assert!(!custom_pull_failure(
            FailureKind::Start,
            "docker start failed: oom"
        ));
        assert!(!custom_pull_failure(FailureKind::Sandbox, "ErrImagePull"));
    }

    #[test]
    fn reads_free_disk_and_memory() {
        assert!(free_disk(Path::new("/")).unwrap_or(0) > 0);
        if cfg!(target_os = "linux") {
            assert!(available_memory().unwrap_or(0) > 0);
        }
    }
}
