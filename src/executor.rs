//! One target from start to facts: stage the package, start a clean system,
//! run the plan's steps, collect what happened, tear the system down.
//!
//! The executor knows nothing about package formats or distributions: every
//! script, argument and time limit comes from the plan the panel sent. It
//! only enforces the rules every step shares (deadline, runtime guard,
//! capture of marker lines) and reports raw results. Problems on the
//! agent's side end the test with `Facts::failure`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use distroproof_protocol::{
    AgentInfo, ArchiveFacts, ArchiveRefusal, BackgroundCpu, Capture, Exec, Facts, Failure,
    FailureKind, GuardStop, InspectedFile, LimitsInfo, OnFailure, OnTimeout, Plan, StepResult,
    StepTimeout, PLAN_SCHEMA,
};

use crate::archive::{self, ArchiveError};
use crate::config::Limits;
use crate::elf;
use crate::guard;
use crate::sandbox::{Backend, ExecOutput, ExecRequest, Sandbox, SandboxError, SandboxSpec};
use crate::timefmt::utc_timestamp;

/// Time kept back from the claim's limit for teardown and reporting.
const RESERVE: Duration = Duration::from_secs(20);
/// Most steps a plan may have.
const MAX_STEPS: usize = 32;

/// Network sockets of the whole system (one network namespace per test),
/// for the mining-pool check. Shell builtins only: some images have no cat.
pub const NET_PROBE: &str = r#"for f in /proc/net/tcp /proc/net/tcp6; do
  [ -r "$f" ] || continue
  while IFS= read -r l; do echo "$l"; done < "$f"
done
true
"#;

pub struct Job {
    pub target_id: u64,
    pub image: String,
    pub timeout_minutes: u64,
    pub plan: Plan,
    /// The downloaded package, as uploaded.
    pub upload: PathBuf,
    /// Empty host directory the package is staged in (becomes /dp).
    pub dir: PathBuf,
    pub agent: AgentInfo,
    pub limits: Limits,
    /// Helper commands and `StepTimeout::Helper` steps.
    pub helper_timeout: Duration,
    /// Runtime guard interval.
    pub guard_seconds: u64,
}

/// A problem on the agent's side that ends the test.
type Fail = Failure;

fn fail(kind: FailureKind, detail: impl ToString) -> Fail {
    Failure {
        kind,
        detail: Some(detail.to_string()),
    }
}

/// Run the target and always produce facts.
pub async fn run(backend: &dyn Backend, job: &Job, started: Instant) -> Facts {
    let limit = Duration::from_secs(job.timeout_minutes.max(1) * 60);
    let deadline = started + limit.saturating_sub(RESERVE);
    let mut facts = Facts::new(AgentInfo {
        backend: Some(backend.name().to_string()),
        ..job.agent.clone()
    });
    facts.started_at = Some(utc_timestamp(SystemTime::now()));
    facts.limits = Some(LimitsInfo {
        cpus: job.limits.cpus.clone(),
        memory: job.limits.memory.clone(),
        pids: job.limits.pids,
        tmp_size: job.limits.tmp_size.clone(),
        disk: job.limits.disk.clone(),
        helper_timeout_seconds: job.helper_timeout.as_secs(),
    });
    if let Err(f) = attempt(backend, job, deadline, &mut facts).await {
        tracing::error!(kind = ?f.kind, detail = f.detail.as_deref().unwrap_or(""), "test could not finish (agent side)");
        facts.failure = Some(f);
    }
    facts.duration_seconds = Some(started.elapsed().as_secs());
    facts
}

fn remaining(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_secs(1))
}

/// Checks the agent makes on any plan before acting on it.
pub fn validate_plan(plan: &Plan) -> Result<(), String> {
    if plan.schema != PLAN_SCHEMA {
        return Err(format!(
            "plan schema {} (this agent runs schema {PLAN_SCHEMA})",
            plan.schema
        ));
    }
    if !safe_file_name(&plan.package.file) {
        return Err("the package file name is not a safe file name".into());
    }
    if plan.steps.is_empty() || plan.steps.len() > MAX_STEPS {
        return Err(format!("{} steps", plan.steps.len()));
    }
    let mut execs: Vec<&Exec> = plan.steps.iter().map(|s| &s.exec).collect();
    if let Some(i) = &plan.inspect {
        execs.push(&i.candidates);
        execs.push(&i.interpreter);
    }
    for e in execs {
        if let Some(bad) = e.env.keys().chain(e.env_vars.keys()).find(|k| !env_name(k)) {
            return Err(format!("invalid environment name {bad:?}"));
        }
    }
    Ok(())
}

/// Letters, digits and `._+-`, no leading dot or dash, at most 128 bytes.
pub fn safe_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with(['.', '-'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

pub fn env_name(k: &str) -> bool {
    let mut b = k.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

async fn attempt(
    backend: &dyn Backend,
    job: &Job,
    deadline: Instant,
    facts: &mut Facts,
) -> Result<(), Fail> {
    validate_plan(&job.plan).map_err(|m| fail(FailureKind::ClaimInvalid, m))?;

    if !stage_package(job, facts).await? {
        return Ok(());
    }

    let image = backend
        .ensure_image(&job.image)
        .await
        .map_err(|e| fail(FailureKind::Image, e))?;
    facts.image = Some(image.describe());

    let spec = SandboxSpec {
        target_id: job.target_id,
        image: job.image.clone(),
        max_duration: Duration::from_secs(job.timeout_minutes.max(1) * 60),
    };
    let sandbox = backend
        .create(&spec, &job.dir)
        .await
        .map_err(|e| fail(FailureKind::Start, e))?;
    let image = sandbox.image().unwrap_or(image);
    facts.image = Some(image.describe());
    tracing::info!(container = sandbox.id(), image = %image.describe(), "test system started");

    let result = steps(sandbox.as_ref(), job, deadline, facts).await;
    if let (Ok(true), Some(check)) = (&result, &job.plan.cpu_check) {
        facts.background_cpu = background_cpu(sandbox.as_ref(), check).await;
    }
    sandbox.destroy().await;
    result.map(|_| ())
}

/// Put the package into the (empty) directory that becomes /dp. Archives
/// are checked and rewritten as one plain tar (`archive`). Returns false
/// when the archive was refused: that is the package's result, recorded in
/// `facts.archive`, and no system starts.
async fn stage_package(job: &Job, facts: &mut Facts) -> Result<bool, Fail> {
    use std::os::unix::fs::PermissionsExt;
    let dest = job.dir.join(&job.plan.package.file);
    if job.plan.package.archive {
        let (src, out, limits) = (job.upload.clone(), dest.clone(), job.limits.archive());
        let checked = tokio::task::spawn_blocking(move || archive::normalize(&src, &out, &limits))
            .await
            .map_err(|e| fail(FailureKind::Stage, format!("archive check stopped: {e}")))?;
        match checked {
            Ok(summary) => {
                facts.archive = Some(ArchiveFacts {
                    summary: Some(summary.describe()),
                    refusal: None,
                })
            }
            Err(ArchiveError::Refused(r)) => {
                let _ = std::fs::remove_file(&dest);
                facts.archive = Some(ArchiveFacts {
                    summary: None,
                    refusal: Some(ArchiveRefusal {
                        code: r.code().into(),
                        message: r.to_string(),
                    }),
                });
                return Ok(false);
            }
            Err(ArchiveError::Output(e)) => return Err(fail(FailureKind::Stage, e)),
        }
    } else {
        std::fs::copy(&job.upload, &dest).map_err(|e| fail(FailureKind::Stage, e))?;
    }
    std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| fail(FailureKind::Stage, e))?;
    Ok(true)
}

/// Variables captured from marker lines.
#[derive(Debug, Default)]
pub struct Vars(BTreeMap<String, Vec<String>>);

impl Vars {
    pub fn joined(&self, name: &str) -> String {
        self.0.get(name).map(|v| v.join(":")).unwrap_or_default()
    }

    pub fn last(&self, name: &str) -> Option<&str> {
        self.0.get(name).and_then(|v| v.last()).map(String::as_str)
    }

    /// Take capture lines out of `output` into variables; returns the rest.
    pub fn capture(&mut self, output: &str, captures: &[Capture]) -> String {
        if captures.is_empty() {
            return output.to_string();
        }
        let mut clean = String::with_capacity(output.len());
        'lines: for line in output.split_inclusive('\n') {
            let bare = line.trim_end_matches(['\n', '\r']);
            for c in captures {
                if let Some(value) = bare.strip_prefix(c.prefix.as_str()) {
                    let list = self.0.entry(c.var.clone()).or_default();
                    if c.append {
                        if !list.iter().any(|x| x == value) {
                            list.push(value.to_string());
                        }
                    } else {
                        *list = vec![value.to_string()];
                    }
                    continue 'lines;
                }
            }
            clean.push_str(line);
        }
        clean
    }
}

/// The request for an `Exec`, with variables filled in.
pub fn request(exec: &Exec, vars: &Vars, timeout: Duration) -> ExecRequest {
    let args: Vec<&str> = exec.args.iter().map(String::as_str).collect();
    let mut req = ExecRequest::script(&exec.script, &args, timeout);
    for (k, v) in &exec.env {
        req = req.env(k, v.clone());
    }
    for (k, var) in &exec.env_vars {
        req = req.env(k, vars.joined(var));
    }
    let workdir = exec
        .workdir_var
        .as_deref()
        .and_then(|v| vars.last(v))
        .map(str::to_string)
        .or_else(|| exec.workdir.clone());
    match workdir {
        Some(w) => req.workdir(w),
        None => req,
    }
}

/// Run the steps. Ok(true) when the system is still alive afterwards (no
/// time limit hit, no guard stop): then the CPU check may run.
async fn steps(
    sandbox: &dyn Sandbox,
    job: &Job,
    deadline: Instant,
    facts: &mut Facts,
) -> Result<bool, Fail> {
    let mut vars = Vars::default();
    for step in &job.plan.steps {
        let timeout = match step.timeout {
            StepTimeout::Deadline => remaining(deadline),
            StepTimeout::Helper => remaining(deadline).min(job.helper_timeout),
        };
        let req = request(&step.exec, &vars, timeout);
        let (out, stop) = if step.guard {
            guarded(sandbox, req, job, deadline).await
        } else {
            (sandbox.exec(req).await, None)
        };
        if let Some(stop) = stop {
            let out = out.ok();
            facts.steps.push(StepResult {
                id: step.id.clone(),
                exit_code: out.as_ref().and_then(|o| o.exit_code),
                timed_out: out.as_ref().is_some_and(|o| o.timed_out),
                duration_ms: out.as_ref().map_or(0, |o| millis(o.duration)),
                output: out.map(|o| o.output),
                stopped: Some(stop),
            });
            return Ok(false);
        }
        let out = out.map_err(|e| fail(FailureKind::Sandbox, e))?;
        let output = vars.capture(&out.output, &step.captures);
        facts.steps.push(result(&step.id, &out, output));

        if out.timed_out {
            match step.on_timeout {
                OnTimeout::Stop => return Ok(false),
                OnTimeout::Continue => continue,
            }
        }
        if !out.ok() {
            match step.on_failure {
                OnFailure::Continue => {}
                OnFailure::Stop => return Ok(false),
                OnFailure::Inspect => {
                    if let Some(spec) = &job.plan.inspect {
                        facts.inspected = inspect(sandbox, spec, &vars, job.helper_timeout).await;
                    }
                    return Ok(true);
                }
            }
        }
    }
    Ok(true)
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn result(id: &str, out: &ExecOutput, output: String) -> StepResult {
    StepResult {
        id: id.to_string(),
        exit_code: out.exit_code,
        timed_out: out.timed_out,
        duration_ms: millis(out.duration),
        output: Some(output),
        stopped: None,
    }
}

/// Run a step while the guard watches disk use and mining-pool
/// connections. On a finding the system is killed and the step returns.
async fn guarded(
    sandbox: &dyn Sandbox,
    req: ExecRequest,
    job: &Job,
    deadline: Instant,
) -> (Result<ExecOutput, SandboxError>, Option<GuardStop>) {
    let exec = sandbox.exec(req);
    tokio::pin!(exec);
    let watch = watch(sandbox, job, deadline);
    tokio::pin!(watch);
    tokio::select! {
        out = &mut exec => (out, None),
        stop = &mut watch => {
            tracing::warn!(?stop, "runtime guard stopped the test system");
            sandbox.kill().await;
            (exec.await, Some(stop))
        }
    }
}

/// Never returns unless it finds a reason to stop the system.
async fn watch(sandbox: &dyn Sandbox, job: &Job, deadline: Instant) -> GuardStop {
    let every = Duration::from_secs(job.guard_seconds.max(1));
    let limit = job.limits.disk_bytes();
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tick.tick().await;
        // A slow or failing check is skipped, never fatal: the outer
        // timeout drops it without killing the system.
        if let Ok(Ok(Some(used))) =
            tokio::time::timeout(job.helper_timeout, sandbox.disk_usage()).await
        {
            if used > limit {
                return GuardStop::Disk { used, limit };
            }
        }
        let probe = ExecRequest::script(NET_PROBE, &[], remaining(deadline));
        let mut hits = match tokio::time::timeout(job.helper_timeout, sandbox.exec(probe)).await {
            Ok(Ok(out)) => guard::mining_connections(&out.output),
            _ => Vec::new(),
        };
        if let Ok(logged) = tokio::time::timeout(job.helper_timeout, sandbox.blocked_mining()).await
        {
            for hit in logged {
                if !hits.contains(&hit) {
                    hits.push(hit);
                }
            }
        }
        if !hits.is_empty() {
            return GuardStop::MiningPort {
                detail: hits.join(", "),
            };
        }
    }
}

/// After the steps: two CPU readings `gap_seconds` apart, both at or above
/// the threshold, are reported with the process list.
async fn background_cpu(
    sandbox: &dyn Sandbox,
    check: &distroproof_protocol::CpuCheck,
) -> Option<BackgroundCpu> {
    let first = sandbox.cpu_percent().await.ok().flatten()?;
    if first < check.threshold_percent {
        return None;
    }
    tokio::time::sleep(Duration::from_secs(check.gap_seconds)).await;
    let second = sandbox.cpu_percent().await.ok().flatten()?;
    if second < check.threshold_percent {
        return None;
    }
    let processes = sandbox.processes().await;
    tracing::warn!(first, second, "processes still busy after the test");
    Some(BackgroundCpu {
        first_percent: first,
        second_percent: second,
        processes,
    })
}

/// Read the files the plan's candidate script names and describe them.
async fn inspect(
    sandbox: &dyn Sandbox,
    spec: &distroproof_protocol::Inspect,
    vars: &Vars,
    helper: Duration,
) -> Vec<InspectedFile> {
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(out) = sandbox.exec(request(&spec.candidates, vars, helper)).await {
        for line in out.output.lines() {
            if line.starts_with('/') && !candidates.iter().any(|c| c == line) {
                candidates.push(line.to_string());
            }
        }
    }
    let mut files = Vec::new();
    for path in candidates.into_iter().take(spec.max_files) {
        let Ok(Some(data)) = sandbox.read_file(&path, spec.max_bytes).await else {
            continue;
        };
        let kind = elf::inspect(&data);
        let interp_present = match kind.needs() {
            Some(n) if !n.is_empty() => {
                let mut exec = spec.interpreter.clone();
                exec.args = vec![n];
                // When we cannot tell, assume present.
                sandbox
                    .exec(request(&exec, vars, helper))
                    .await
                    .map(|o| o.ok())
                    .unwrap_or(true)
            }
            _ => true,
        };
        let (kind, elf, shebang) = kind.to_facts();
        files.push(InspectedFile {
            path,
            kind,
            elf,
            shebang,
            interp_present,
        });
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::fake::{FakeBackend, FakeExec};
    use distroproof_protocol::{CpuCheck, Inspect, Staging, Step};
    use std::sync::atomic::Ordering;

    fn exec(script: &str) -> Exec {
        Exec {
            script: script.into(),
            ..Exec::default()
        }
    }

    fn step(id: &str, script: &str) -> Step {
        Step {
            id: id.into(),
            exec: exec(script),
            timeout: StepTimeout::Deadline,
            guard: false,
            on_timeout: OnTimeout::Stop,
            on_failure: OnFailure::Stop,
            captures: Vec::new(),
        }
    }

    fn plan(file: &str, archive: bool, steps: Vec<Step>) -> Plan {
        Plan {
            schema: PLAN_SCHEMA,
            package: Staging {
                file: file.into(),
                archive,
            },
            steps,
            inspect: None,
            cpu_check: None,
        }
    }

    fn job(dir: &tempfile::TempDir, data: &[u8], plan: Plan) -> Job {
        let upload = dir.path().join("upload");
        std::fs::write(&upload, data).unwrap();
        let input = dir.path().join("in");
        std::fs::create_dir_all(&input).unwrap();
        Job {
            target_id: 7,
            image: "img:1".into(),
            timeout_minutes: 30,
            plan,
            upload,
            dir: input,
            agent: AgentInfo {
                name: "test".into(),
                version: "0".into(),
                backend: None,
            },
            limits: Limits::default(),
            helper_timeout: Duration::from_secs(5),
            guard_seconds: 1,
        }
    }

    #[tokio::test]
    async fn runs_steps_in_order_and_reports_raw_results() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeBackend::new(|req| {
            if FakeBackend::script_of(req).contains("second") {
                FakeExec::fail(3, "boom\n")
            } else {
                FakeExec::ok("hi\n")
            }
        });
        let p = plan(
            "tool",
            false,
            vec![step("a", "first"), step("b", "second"), step("c", "third")],
        );
        let facts = run(&backend, &job(&dir, b"x", p), Instant::now()).await;
        assert!(facts.failure.is_none());
        let ids: Vec<&str> = facts.steps.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["a", "b"]);
        assert_eq!(facts.steps[1].exit_code, Some(3));
        assert_eq!(facts.steps[1].output.as_deref(), Some("boom\n"));
        assert_eq!(facts.agent.backend.as_deref(), Some("fake"));
        assert!(facts.image.is_some() && facts.duration_seconds.is_some());
        assert_eq!(
            *backend.calls.copied.lock().unwrap(),
            vec!["tool".to_string()]
        );
        assert_eq!(backend.calls.destroyed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn captures_feed_later_steps_and_leave_the_output() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeBackend::new(|req| {
            if FakeBackend::script_of(req).contains("install") {
                FakeExec::ok("$ x\n::p::/a/bin\n::p::/a/bin\n::p::/b/bin\n::w::/a\ndone\n")
            } else {
                FakeExec::ok("")
            }
        });
        let mut install = step("install", "install");
        install.captures = vec![
            Capture {
                prefix: "::p::".into(),
                var: "paths".into(),
                append: true,
            },
            Capture {
                prefix: "::w::".into(),
                var: "wd".into(),
                append: false,
            },
        ];
        let mut cmd = step("command", "cmd");
        cmd.exec.env_vars.insert("EXTRA".into(), "paths".into());
        cmd.exec.env.insert("HOME".into(), "/root".into());
        cmd.exec.workdir = Some("/dp".into());
        cmd.exec.workdir_var = Some("wd".into());
        cmd.exec.args = vec!["echo ${HOME}".into()];
        let facts = run(
            &backend,
            &job(&dir, b"x", plan("t", false, vec![install, cmd])),
            Instant::now(),
        )
        .await;
        assert_eq!(facts.steps[0].output.as_deref(), Some("$ x\ndone\n"));
        let execs = backend.calls.execs.lock().unwrap();
        let c = execs.last().unwrap();
        assert!(c
            .env
            .contains(&("EXTRA".to_string(), "/a/bin:/b/bin".to_string())));
        assert_eq!(c.workdir.as_deref(), Some("/a"));
        // Arguments are passed as they are, never templated.
        assert_eq!(c.argv.last().map(String::as_str), Some("echo ${HOME}"));
    }

    #[tokio::test]
    async fn timeouts_and_continue_policies() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeBackend::new(|req| {
            if FakeBackend::script_of(req).contains("slow") {
                FakeExec::slow(Duration::from_secs(30))
            } else {
                FakeExec::fail(1, "")
            }
        });
        let mut a = step("facts", "slow");
        a.timeout = StepTimeout::Helper;
        a.on_timeout = OnTimeout::Continue;
        let mut b = step("b", "x");
        b.on_failure = OnFailure::Continue;
        let c = step("c", "slow");
        let mut j = job(&dir, b"x", plan("t", false, vec![a, b, c]));
        j.helper_timeout = Duration::from_millis(200);
        j.timeout_minutes = 1;
        // Claimed 38 s ago: 1 minute less the 20 s reserve leaves ~2 s.
        let started = Instant::now() - Duration::from_secs(38);
        let facts = run(&backend, &j, started).await;
        assert!(facts.steps[0].timed_out);
        assert_eq!(facts.steps.len(), 3);
        assert!(
            facts.steps[2].timed_out,
            "deadline step stops at the claim's limit"
        );
        assert!(started.elapsed() < Duration::from_secs(45));
    }

    #[tokio::test]
    async fn a_refused_archive_starts_no_system() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeBackend::new(|_| FakeExec::ok(""));
        let facts = run(
            &backend,
            &job(
                &dir,
                b"not an archive",
                plan("package.tar", true, vec![step("a", "x")]),
            ),
            Instant::now(),
        )
        .await;
        let r = facts.archive.unwrap().refusal.unwrap();
        assert_eq!(r.code, "not_an_archive");
        assert!(facts.steps.is_empty() && facts.image.is_none());
        assert!(backend.calls.created.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn archives_reach_the_system_as_a_checked_plain_tar() {
        let dir = tempfile::tempdir().unwrap();
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(3);
        h.set_mode(0o755);
        b.append_data(&mut h, "tool/bin/tool", &b"x\n\n"[..])
            .unwrap();
        let tar = b.into_inner().unwrap();
        let backend = FakeBackend::new(|_| FakeExec::ok(""));
        let facts = run(
            &backend,
            &job(&dir, &tar, plan("package.tar", true, vec![step("a", "x")])),
            Instant::now(),
        )
        .await;
        assert!(facts.archive.unwrap().summary.unwrap().contains("1 files"));
        assert_eq!(
            *backend.calls.copied.lock().unwrap(),
            vec!["package.tar".to_string()]
        );
    }

    #[tokio::test]
    async fn the_guard_stops_a_step_that_fills_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeBackend::new(|req| {
            if FakeBackend::script_of(req).contains("install") {
                FakeExec::slow(Duration::from_secs(20))
            } else {
                FakeExec::ok("")
            }
        });
        backend.usage.lock().unwrap().disk = Some(20 << 30);
        let mut s = step("install", "install");
        s.guard = true;
        let mut p = plan("t", false, vec![s, step("never", "x")]);
        p.cpu_check = Some(CpuCheck {
            threshold_percent: 50.0,
            gap_seconds: 0,
        });
        let started = Instant::now();
        let facts = run(&backend, &job(&dir, b"x", p), started).await;
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(facts.steps.len(), 1);
        assert!(matches!(
            facts.steps[0].stopped,
            Some(GuardStop::Disk { limit, .. }) if limit == 8 << 30
        ));
        assert!(facts.background_cpu.is_none());
        assert!(backend.calls.killed.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn the_guard_reports_mining_pool_connections() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeBackend::new(|req| {
            let script = FakeBackend::script_of(req);
            if script.contains("/proc/net/tcp") {
                FakeExec::ok("  sl  local_address rem_address   st\n   1: 0200A8C0:A1B2 0971CBCB:0D05 02 00000001:00000000\n")
            } else if script.contains("mine") {
                FakeExec::slow(Duration::from_secs(20))
            } else {
                FakeExec::ok("")
            }
        });
        let mut s = step("command", "mine");
        s.guard = true;
        let facts = run(
            &backend,
            &job(&dir, b"x", plan("t", false, vec![s])),
            Instant::now(),
        )
        .await;
        match &facts.steps[0].stopped {
            Some(GuardStop::MiningPort { detail }) => {
                assert!(detail.contains("203.203.113.9:3333"))
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn the_guard_reports_mining_attempts_the_firewall_logged() {
        // gVisor: /proc/net/tcp shows no remote address while connecting,
        // the host's firewall log does.
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeBackend::new(|req| {
            let script = FakeBackend::script_of(req);
            if script.contains("/proc/net/tcp") {
                FakeExec::ok("  sl  local_address rem_address   st\n   6: 020012AC:D5C3 00000000:0000 02 00000000:00000000\n")
            } else if script.contains("mine") {
                FakeExec::slow(Duration::from_secs(20))
            } else {
                FakeExec::ok("")
            }
        });
        backend.usage.lock().unwrap().blocked = vec!["1.1.1.1:3333 (connecting)".into()];
        let mut s = step("command", "mine");
        s.guard = true;
        let facts = run(
            &backend,
            &job(&dir, b"x", plan("t", false, vec![s])),
            Instant::now(),
        )
        .await;
        match &facts.steps[0].stopped {
            Some(GuardStop::MiningPort { detail }) => {
                assert_eq!(detail, "1.1.1.1:3333 (connecting)")
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn busy_systems_after_the_steps_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeBackend::new(|_| FakeExec::ok(""));
        backend.usage.lock().unwrap().cpu = Some(99.0);
        let mut p = plan("t", false, vec![step("a", "x")]);
        p.cpu_check = Some(CpuCheck {
            threshold_percent: 50.0,
            gap_seconds: 0,
        });
        let facts = run(&backend, &job(&dir, b"x", p.clone()), Instant::now()).await;
        let cpu = facts.background_cpu.expect("reported");
        assert!(cpu.processes.contains("./miner"));

        let quiet = FakeBackend::new(|_| FakeExec::ok(""));
        quiet.usage.lock().unwrap().cpu = Some(0.5);
        let facts = run(
            &quiet,
            &job(&tempfile::tempdir().unwrap(), b"x", p),
            Instant::now(),
        )
        .await;
        assert!(facts.background_cpu.is_none());
    }

    #[tokio::test]
    async fn failures_with_inspect_read_candidate_files() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeBackend::new(|req| {
            let script = FakeBackend::script_of(req);
            if script.contains("candidates") {
                FakeExec::ok(
                    "/usr/local/bin/tool\nrelative\n/usr/local/bin/tool\n/opt/run.sh\n/missing\n",
                )
            } else if script.contains("exists") {
                if req.argv.last().map(String::as_str) == Some("/lib64/ld-linux-x86-64.so.2") {
                    FakeExec::fail(1, "")
                } else {
                    FakeExec::ok("")
                }
            } else {
                FakeExec::fail(127, "tool: not found\n")
            }
        });
        backend.files.lock().unwrap().extend([
            (
                "/usr/local/bin/tool".to_string(),
                crate::sandbox::fake::elf_with_interp("/lib64/ld-linux-x86-64.so.2"),
            ),
            ("/opt/run.sh".to_string(), b"#!/usr/bin/env bash\n".to_vec()),
        ]);
        let mut s = step("command", "run");
        s.on_failure = OnFailure::Inspect;
        let mut p = plan("t", false, vec![s]);
        p.inspect = Some(Inspect {
            candidates: exec("candidates"),
            max_files: 6,
            max_bytes: 1 << 20,
            interpreter: exec("exists"),
        });
        p.cpu_check = Some(CpuCheck {
            threshold_percent: 50.0,
            gap_seconds: 0,
        });
        let facts = run(&backend, &job(&dir, b"x", p), Instant::now()).await;
        assert_eq!(facts.inspected.len(), 2);
        let tool = &facts.inspected[0];
        assert_eq!(tool.kind, distroproof_protocol::FileKind::Elf);
        assert!(!tool.interp_present);
        let script = &facts.inspected[1];
        assert_eq!(script.shebang.as_deref(), Some("/usr/bin/env bash"));
        assert!(script.interp_present);
    }

    #[tokio::test]
    async fn backend_failures_end_the_test_on_our_side() {
        let dir = tempfile::tempdir().unwrap();
        let mut backend = FakeBackend::new(|_| FakeExec::ok(""));
        backend.fail_create = true;
        let facts = run(
            &backend,
            &job(&dir, b"x", plan("t", false, vec![step("a", "x")])),
            Instant::now(),
        )
        .await;
        assert_eq!(facts.failure.unwrap().kind, FailureKind::Start);
    }

    #[test]
    fn plans_are_checked() {
        let ok = plan("tool_1.0.deb", false, vec![step("a", "x")]);
        assert!(validate_plan(&ok).is_ok());
        for bad in ["../x", ".hidden", "-rf", "a b", "", "a/b"] {
            let p = plan(bad, false, vec![step("a", "x")]);
            assert!(validate_plan(&p).is_err(), "{bad}");
        }
        assert!(validate_plan(&plan("t", false, vec![])).is_err());
        let mut p = ok.clone();
        p.schema = 99;
        assert!(validate_plan(&p).unwrap_err().contains("schema 99"));
        let mut p = ok;
        p.steps[0].exec.env.insert("A=B".into(), "x".into());
        assert!(validate_plan(&p).is_err());
    }
}
