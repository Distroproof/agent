//! Wire types between the Distroproof agent and the panel.
//!
//! The panel answers a claim with a [`Plan`]: the package's file name in the
//! test system and a list of steps (shell scripts with arguments,
//! environment, time limits and what to do when they fail). The agent runs
//! the steps in a fresh container and answers with [`Facts`]: what each step
//! printed and returned, files it looked at, and anything that stopped the
//! test. Turning facts into a verdict happens on the panel.
//!
//! Both schemas are versioned ([`PLAN_SCHEMA`], [`FACTS_SCHEMA`]); the agent
//! sends the versions it speaks with every claim and the panel refuses
//! agents it cannot serve. Unknown fields are ignored, so optional fields
//! can be added without a new version; anything that changes meaning gets a
//! new version.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Plan schema this crate describes.
pub const PLAN_SCHEMA: u32 = 1;
/// Facts schema this crate describes.
pub const FACTS_SCHEMA: u32 = 1;

// ------------------------------------------------------------------ plan --

/// What to do with one claimed target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub schema: u32,
    pub package: Staging,
    pub steps: Vec<Step>,
    /// What to look at when a step with `on_failure: inspect` fails.
    #[serde(default)]
    pub inspect: Option<Inspect>,
    /// CPU check after the steps.
    #[serde(default)]
    pub cpu_check: Option<CpuCheck>,
}

/// How the uploaded file is put into the test system's `/dp` directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Staging {
    /// File name inside `/dp`. Must be a plain, safe file name.
    pub file: String,
    /// Check the upload on the host as a tar or zip archive and write what
    /// passes as one plain tar named `file`. A refused archive ends the test
    /// before any container starts (reported in [`Facts::archive`]).
    #[serde(default)]
    pub archive: bool,
}

/// One script run inside the test system as root, as
/// `/bin/sh -c "exec 2>&1\n<script>" distroproof <args...>`, stdin closed.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Exec {
    pub script: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Environment from variables captured by earlier steps: ENV -> variable
    /// name. A list variable is joined with `:`; unset is empty.
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default)]
    pub workdir: Option<String>,
    /// Working directory from a variable (its last value) when it is set;
    /// otherwise `workdir`.
    #[serde(default)]
    pub workdir_var: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    /// Opaque label, echoed in [`StepResult::id`].
    pub id: String,
    pub exec: Exec,
    pub timeout: StepTimeout,
    /// Watch disk use and network sockets while the step runs; a finding
    /// stops the whole system.
    #[serde(default)]
    pub guard: bool,
    pub on_timeout: OnTimeout,
    pub on_failure: OnFailure,
    /// Marker lines taken out of the output into variables.
    #[serde(default)]
    pub captures: Vec<Capture>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepTimeout {
    /// Until the claim's time limit (less a reserve for reporting).
    Deadline,
    /// The agent's helper timeout, capped by the deadline.
    Helper,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnTimeout {
    Stop,
    Continue,
}

/// When the exit code is not 0 (or the process was killed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnFailure {
    Stop,
    Continue,
    /// Collect file facts (`Plan::inspect`), then stop.
    Inspect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    /// Whole output lines starting with this are removed from the output;
    /// the rest of the line is stored in `var`.
    pub prefix: String,
    pub var: String,
    /// Add to a list without duplicates; otherwise the last value wins.
    #[serde(default)]
    pub append: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inspect {
    /// Prints absolute paths of files worth looking at, one per line.
    pub candidates: Exec,
    pub max_files: usize,
    pub max_bytes: u64,
    /// Exit 0 when the interpreter or loader given as `$1` exists.
    pub interpreter: Exec,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpuCheck {
    pub threshold_percent: f64,
    pub gap_seconds: u64,
}

// ----------------------------------------------------------------- facts --

/// Everything the agent observed for one target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Facts {
    pub schema: u32,
    pub agent: AgentInfo,
    /// When the test started (RFC 3339, UTC).
    #[serde(default)]
    pub started_at: Option<String>,
    /// Wall-clock seconds from the claim to the end of the test. None when
    /// unknown (a target found in the journal after a crash).
    #[serde(default)]
    pub duration_seconds: Option<u64>,
    #[serde(default)]
    pub limits: Option<LimitsInfo>,
    #[serde(default)]
    pub archive: Option<ArchiveFacts>,
    /// The exact image used (registry digest when known).
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub steps: Vec<StepResult>,
    #[serde(default)]
    pub inspected: Vec<InspectedFile>,
    #[serde(default)]
    pub background_cpu: Option<BackgroundCpu>,
    /// The agent could not finish for a reason that is not the package's.
    #[serde(default)]
    pub failure: Option<Failure>,
}

impl Facts {
    pub fn new(agent: AgentInfo) -> Self {
        Self {
            schema: FACTS_SCHEMA,
            agent,
            started_at: None,
            duration_seconds: None,
            limits: None,
            archive: None,
            image: None,
            steps: Vec::new(),
            inspected: Vec::new(),
            background_cpu: None,
            failure: None,
        }
    }

    /// Facts that say only that the agent could not test the target.
    pub fn failed(agent: AgentInfo, kind: FailureKind, detail: Option<String>) -> Self {
        Self {
            failure: Some(Failure { kind, detail }),
            ..Self::new(agent)
        }
    }

    pub fn step(&self, id: &str) -> Option<&StepResult> {
        self.steps.iter().find(|s| s.id == id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub backend: Option<String>,
}

/// The resource limits every test system gets on this agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitsInfo {
    pub cpus: String,
    pub memory: String,
    pub pids: u32,
    pub tmp_size: String,
    pub disk: String,
    pub helper_timeout_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveFacts {
    /// What the checked archive held (when it passed).
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub refusal: Option<ArchiveRefusal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveRefusal {
    /// not_an_archive, empty, too_large, too_many_entries, unsafe_path,
    /// through_symlink, special_file, bad_hardlink, encrypted, zip_method,
    /// corrupt.
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepResult {
    pub id: String,
    /// None when the process was stopped by the time limit or killed.
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub duration_ms: u64,
    /// Combined stdout and stderr (head and tail kept when very long),
    /// capture lines removed. None when the backend failed to return it.
    #[serde(default)]
    pub output: Option<String>,
    /// The runtime guard stopped the system during this step.
    #[serde(default)]
    pub stopped: Option<GuardStop>,
}

impl StepResult {
    pub fn ok(&self) -> bool {
        self.exit_code == Some(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GuardStop {
    /// The system wrote more than `limit` bytes to its own filesystem.
    Disk { used: u64, limit: u64 },
    /// A socket to a mining-pool port, e.g. "203.0.113.9:3333 (connecting)".
    MiningPort { detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectedFile {
    pub path: String,
    pub kind: FileKind,
    #[serde(default)]
    pub elf: Option<ElfFacts>,
    /// The `#!` line without `#!`.
    #[serde(default)]
    pub shebang: Option<String>,
    /// Whether the ELF interpreter or script interpreter exists in the
    /// system (true when it could not be told).
    pub interp_present: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Elf,
    Script,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfFacts {
    pub bits: u8,
    /// ELF e_machine.
    pub machine: u16,
    /// PT_INTERP. None for static files.
    #[serde(default)]
    pub interp: Option<String>,
    pub dynamic: bool,
    /// Newest GLIBC_x.y symbol version it needs.
    #[serde(default)]
    pub glibc: Option<String>,
    /// Newest GLIBCXX_x.y.z symbol version it needs.
    #[serde(default)]
    pub glibcxx: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackgroundCpu {
    pub first_percent: f64,
    pub second_percent: f64,
    pub processes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub kind: FailureKind,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// The claim or its plan failed validation.
    ClaimInvalid,
    /// This agent has no image configured for the target's system.
    DistroNotConfigured,
    /// The claim names another image than the agent's config (detail: the
    /// configured image).
    ImageMismatch,
    /// The local work directory could not be prepared.
    Workdir,
    Download,
    /// The download did not match the claim's size or SHA-256.
    DownloadMismatch,
    /// The image is not available.
    Image,
    /// The system could not be started.
    Start,
    /// The backend failed while a step ran.
    Sandbox,
    /// The package could not be put into the system.
    Stage,
    /// The agent was stopped (restart, maintenance) during the test.
    Stopped,
    /// The agent found the target in its journal after a crash.
    Crashed,
    /// The agent hit an internal error.
    Panic,
    /// The panel refused the agent's facts (422); sent as a minimal retry.
    Rejected,
    /// A custom image (bring your own image) was refused by the agent's
    /// policy: custom images disabled, a reference that is not pinned by
    /// digest, a registry that is not allowed, or no image for this
    /// agent's platform. Detail: why, in plain words.
    CustomImageRefused,
    /// A custom image is larger than the agent allows (detail: sizes).
    CustomImageTooLarge,
    /// A custom image could not be pulled (not found, needs credentials,
    /// network or timeout). Detail: the registry's or runtime's message.
    CustomImagePullFailed,
    /// A kind this version does not know.
    #[serde(other)]
    Other,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_round_trip_with_defaults() {
        let json = r#"{
            "schema": 1,
            "package": {"file": "a.deb"},
            "steps": [{"id": "x", "exec": {"script": "true"}, "timeout": "helper",
                       "on_timeout": "stop", "on_failure": "inspect", "future_field": 1}]
        }"#;
        let plan: Plan = serde_json::from_str(json).unwrap();
        assert!(!plan.package.archive);
        assert_eq!(plan.steps[0].on_failure, OnFailure::Inspect);
        assert!(plan.steps[0].exec.env.is_empty() && !plan.steps[0].guard);
        let back: Plan = serde_json::from_str(&serde_json::to_string(&plan).unwrap()).unwrap();
        assert_eq!(back, plan);
    }

    #[test]
    fn facts_tag_guard_stops_and_tolerate_unknown_failures() {
        let s = StepResult {
            id: "install".into(),
            exit_code: None,
            timed_out: false,
            duration_ms: 5,
            output: None,
            stopped: Some(GuardStop::Disk { used: 2, limit: 1 }),
        };
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["stopped"]["kind"], "disk");
        let f: Failure = serde_json::from_str(r#"{"kind": "something_new"}"#).unwrap();
        assert_eq!(f.kind, FailureKind::Other);
        let f: Failure =
            serde_json::from_str(r#"{"kind": "download_mismatch", "detail": "x"}"#).unwrap();
        assert_eq!(f.kind, FailureKind::DownloadMismatch);
    }

    #[test]
    fn custom_image_failures_have_stable_codes() {
        for (kind, code) in [
            (FailureKind::CustomImageRefused, "custom_image_refused"),
            (FailureKind::CustomImageTooLarge, "custom_image_too_large"),
            (
                FailureKind::CustomImagePullFailed,
                "custom_image_pull_failed",
            ),
        ] {
            assert_eq!(serde_json::to_value(kind).unwrap(), code);
            let back: FailureKind = serde_json::from_value(code.into()).unwrap();
            assert_eq!(back, kind);
        }
    }
}
