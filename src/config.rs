//! Agent configuration, read from /etc/distroproof-agent/config.toml.
//! Every key except api_url, name and distros has a default; see
//! deploy/config.example.toml for the reference (and
//! charts/distroproof-agent for the `backend = "kubernetes"` keys).

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::api::{ApiTimeouts, Backoff, Secret};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("parsing config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid config: {0}")]
    Invalid(String),
    #[error("token file {path} is readable by group or others (mode {mode:o}); run chmod 600")]
    TokenPermissions { path: PathBuf, mode: u32 },
    #[error("token file {path} must be owned by root or the agent's user")]
    TokenOwner { path: PathBuf },
    #[error("token file {0} is empty")]
    TokenEmpty(PathBuf),
    #[error("environment variable {0} (token_env) is empty or not set")]
    TokenEnvEmpty(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Base URL of the agent API, e.g. https://app.distroproof.com/api/runner/v2
    pub api_url: String,
    /// This agent's name in logs and facts (the panel knows the agent by
    /// its token).
    #[serde(alias = "runner_name")]
    pub name: String,
    #[serde(default = "default_token_file")]
    pub token_file: PathBuf,
    /// Read the token from this environment variable instead of
    /// token_file (Kubernetes: a Secret passed with secretKeyRef).
    #[serde(default)]
    pub token_env: Option<String>,
    /// Where test systems run: "docker" (default) or "kubernetes".
    #[serde(default)]
    pub backend: BackendKind,
    /// Most targets tested at the same time.
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    /// Private state: downloads and the in-flight journal.
    #[serde(default = "default_work_dir")]
    pub work_dir: PathBuf,
    /// Filesystem whose free space is guarded (Docker's data root).
    #[serde(default = "default_docker_root")]
    pub docker_root: PathBuf,
    /// Do not claim while less disk than this is free.
    #[serde(default = "default_min_free_disk_gb")]
    pub min_free_disk_gb: u64,
    /// Do not claim while less memory than this (plus one test's limit) is
    /// available.
    #[serde(default = "default_min_free_memory_mb")]
    pub min_free_memory_mb: u64,
    /// On stop, running tests may continue this long; then they are stopped
    /// and reported as errors. systemd's TimeoutStopSec must be larger.
    #[serde(default = "default_shutdown_grace_seconds")]
    pub shutdown_grace_seconds: u64,
    /// Docker network for test containers (egress filtered by
    /// distroproof-firewall) and its Linux bridge name.
    #[serde(default = "default_network")]
    pub network: String,
    #[serde(default = "default_bridge")]
    pub bridge: String,
    /// OCI runtime for test containers, passed to `docker create
    /// --runtime` (e.g. "runsc" for gVisor). Unset: Docker's default
    /// (runc). It must be registered in /etc/docker/daemon.json.
    #[serde(default)]
    pub runtime: Option<String>,
    /// IPv4 name servers written to each test system's /etc/resolv.conf
    /// under gVisor, whose own network stack cannot reach Docker's
    /// embedded DNS (127.0.0.11). Empty: the host's upstream servers
    /// (/run/systemd/resolve/resolv.conf, else /etc/resolv.conf).
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub polling: Polling,
    #[serde(default)]
    pub telemetry: Telemetry,
    /// Settings of the kubernetes backend.
    #[serde(default)]
    pub kubernetes: Kubernetes,
    /// Custom images (a team's own image as a test system).
    #[serde(default)]
    pub custom_images: CustomImages,
    /// Systems this agent tests: panel system key -> image. A claim must
    /// name the same image, so the panel cannot make the agent run
    /// arbitrary images.
    #[serde(default)]
    pub distros: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub memory: String,
    pub memory_swap: String,
    pub cpus: String,
    pub pids: u32,
    pub tmp_size: String,
    pub nofile: u32,
    /// Most a test may write to its system's own filesystem; the runtime
    /// guard stops the test above it (overlay2 on ext4 has no quota).
    pub disk: String,
    /// Uploaded archives: most bytes once unpacked, and most entries.
    pub archive_size: String,
    pub archive_entries: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory: "1536m".into(),
            memory_swap: "2g".into(),
            cpus: "1".into(),
            pids: 512,
            tmp_size: "1g".into(),
            nofile: 4096,
            disk: "8g".into(),
            archive_size: "1g".into(),
            archive_entries: 50_000,
        }
    }
}

impl Limits {
    pub fn disk_bytes(&self) -> u64 {
        parse_size(&self.disk).unwrap_or(8 << 30)
    }

    pub fn archive(&self) -> crate::archive::Limits {
        crate::archive::Limits {
            max_bytes: parse_size(&self.archive_size).unwrap_or(1 << 30),
            max_entries: self.archive_entries,
            ..crate::archive::Limits::default()
        }
    }
}

/// Custom images: a team registers its own image (pinned by digest) as a
/// test system. See `custom_image` for the checks.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CustomImages {
    /// Accept custom-image targets (the agent tells the panel in each
    /// claim; the panel sends none to an agent without it).
    pub enabled: bool,
    /// Docker backend: largest compressed image (config + layers, as the
    /// registry reports them) in MiB, checked before the pull.
    pub max_size_mb: u64,
    /// Docker backend: largest image once unpacked, in MiB (0: three times
    /// max_size_mb). Checked after the pull; bigger images are removed.
    pub max_unpacked_mb: u64,
    /// Registry hosts custom images may come from: "ghcr.io",
    /// "registry.example.com:5000" or "*.example.com". Empty: any public
    /// registry.
    pub allowed_registries: Vec<String>,
    /// Registry hosts refused even when allowed.
    pub blocked_registries: Vec<String>,
    /// Also accept internal registries (`registry:5000`, `.internal`,
    /// `.local`, private IP addresses): for a team's own runner, whose
    /// host or cluster pulls inside the team's network. Loopback,
    /// link-local and metadata addresses stay refused.
    pub allow_internal_registries: bool,
}

impl Default for CustomImages {
    fn default() -> Self {
        Self {
            enabled: false,
            max_size_mb: 2048,
            max_unpacked_mb: 0,
            allowed_registries: Vec::new(),
            blocked_registries: Vec::new(),
            allow_internal_registries: false,
        }
    }
}

impl CustomImages {
    /// Internal registries are accepted (custom images on, and allowed).
    pub fn internal_registries(&self) -> bool {
        self.enabled && self.allow_internal_registries
    }
}

impl CustomImages {
    pub fn max_bytes(&self) -> u64 {
        self.max_size_mb.saturating_mul(1 << 20)
    }

    pub fn max_unpacked_bytes(&self) -> u64 {
        let mb = if self.max_unpacked_mb == 0 {
            self.max_size_mb.saturating_mul(3)
        } else {
            self.max_unpacked_mb
        };
        mb.saturating_mul(1 << 20)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendKind {
    /// One container per test on this host's Docker daemon.
    #[default]
    Docker,
    /// One pod per test in a Kubernetes namespace.
    Kubernetes,
    /// The machine itself is the clean system: steps run directly on this
    /// host as root (a throwaway VM, `distroproof-agent oneshot`).
    #[serde(alias = "local")]
    Vm,
}

impl BackendKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Kubernetes => "kubernetes",
            Self::Vm => "vm",
        }
    }
}

/// The kubernetes backend: where and how test pods run.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Kubernetes {
    /// Namespace of the test pods. Empty: the agent's own namespace
    /// (in a cluster) or the kubeconfig's.
    pub namespace: String,
    /// Image of the init container that copies /dp into each test pod: the
    /// agent's own image (it runs `distroproof-agent stage`).
    pub stage_image: String,
    /// RuntimeClass of the test pods (e.g. "gvisor"). Empty: the cluster
    /// default.
    pub runtime_class: String,
    /// Kubernetes resource limits and requests of the test container
    /// (cpu, memory, ephemeral-storage). Requests default to the limits.
    pub limits: BTreeMap<String, String>,
    pub requests: BTreeMap<String, String>,
    pub node_selector: BTreeMap<String, String>,
    /// Pod tolerations, as in a pod spec.
    pub tolerations: Vec<serde_json::Value>,
    /// Secrets for pulling test images (and the stage image).
    pub image_pull_secrets: Vec<String>,
    /// Pull policy of the test images: "Always" (default: tests get the
    /// current image of a tag, like the daily refresh on docker hosts),
    /// "IfNotPresent" or "Never" (air-gapped clusters with pre-pulled
    /// images).
    pub image_pull_policy: String,
    /// Run test pods in their own user namespace (`hostUsers: false`):
    /// root in the pod is an unprivileged uid on the node. Needs Kubernetes
    /// 1.33+ (or the UserNamespacesSupport gate) and node support.
    pub user_namespace: bool,
    /// Seconds a test pod may stay unschedulable (the scheduler found no
    /// node: not enough cpu or memory, a node selector or taint that no
    /// node matches) before the target fails with the scheduler's message.
    /// Raise it when a cluster autoscaler adds nodes on demand.
    pub schedule_timeout: u64,
    /// Extra labels and annotations on every test pod.
    pub pod_labels: BTreeMap<String, String>,
    pub pod_annotations: BTreeMap<String, String>,
}

impl Default for Kubernetes {
    fn default() -> Self {
        Self {
            namespace: String::new(),
            stage_image: String::new(),
            runtime_class: String::new(),
            limits: [
                ("cpu", "2"),
                ("memory", "2Gi"),
                ("ephemeral-storage", "10Gi"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
            requests: BTreeMap::new(),
            node_selector: BTreeMap::new(),
            tolerations: Vec::new(),
            image_pull_secrets: Vec::new(),
            image_pull_policy: "Always".into(),
            user_namespace: false,
            schedule_timeout: 30,
            pod_labels: BTreeMap::new(),
            pod_annotations: BTreeMap::new(),
        }
    }
}

/// Every timeout, in seconds.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Timeouts {
    pub http_connect: u64,
    pub http_request: u64,
    pub download: u64,
    /// Retry window for a result upload (network/5xx).
    pub report: u64,
    /// Retry window for a result upload while shutting down.
    pub report_on_shutdown: u64,
    pub image_pull: u64,
    pub container_start: u64,
    /// Small helper commands (facts, file inspection).
    pub helper: u64,
    pub docker_cli: u64,
    /// How often the runtime guard checks disk use and network sockets
    /// while the install and the command run.
    pub guard: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            http_connect: 15,
            http_request: 60,
            download: 600,
            report: 300,
            report_on_shutdown: 30,
            image_pull: 900,
            container_start: 120,
            helper: 60,
            docker_cli: 120,
            guard: 15,
        }
    }
}

/// Claim polling, in milliseconds.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Polling {
    pub idle_min_ms: u64,
    pub idle_max_ms: u64,
    pub error_min_ms: u64,
    pub error_max_ms: u64,
    pub retry_base_ms: u64,
    pub retry_max_ms: u64,
}

impl Default for Polling {
    fn default() -> Self {
        Self {
            idle_min_ms: 3_000,
            idle_max_ms: 20_000,
            error_min_ms: 10_000,
            error_max_ms: 300_000,
            retry_base_ms: 2_000,
            retry_max_ms: 30_000,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Telemetry {
    /// "json" (default, for journald and log shipping) or "text".
    pub log_format: String,
    /// Health and metrics endpoint; empty disables it. Keep it on loopback.
    pub listen: String,
    /// Summary log line every this many seconds (0 = off).
    pub summary_seconds: u64,
}

impl Default for Telemetry {
    fn default() -> Self {
        Self {
            log_format: "json".into(),
            listen: "127.0.0.1:9187".into(),
            summary_seconds: 900,
        }
    }
}

fn default_token_file() -> PathBuf {
    PathBuf::from("/etc/distroproof-agent/token")
}
fn default_concurrency() -> usize {
    3
}
fn default_work_dir() -> PathBuf {
    PathBuf::from("/var/lib/distroproof-agent")
}
fn default_docker_root() -> PathBuf {
    PathBuf::from("/var/lib/docker")
}
fn default_min_free_disk_gb() -> u64 {
    10
}
fn default_min_free_memory_mb() -> u64 {
    512
}
fn default_shutdown_grace_seconds() -> u64 {
    60
}
fn default_network() -> String {
    "distroproof-test".into()
}
fn default_bridge() -> String {
    "dp0".into()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut config: Config = toml::from_str(text)?;
        config.api_url = config.api_url.trim_end_matches('/').to_string();
        let invalid = |m: &str| Err(ConfigError::Invalid(m.to_string()));
        if !config.api_url.starts_with("https://") && !config.api_url.starts_with("http://") {
            return invalid("api_url must be an http(s) URL");
        }
        if config.name.trim().is_empty() || config.name.len() > 100 {
            return invalid("name must be 1 to 100 characters");
        }
        if config.concurrency == 0 || config.concurrency > 32 {
            return invalid("concurrency must be between 1 and 32");
        }
        // The vm backend tests the machine it runs on: no images to map,
        // and one test at a time (/dp is the machine's own directory).
        if config.distros.is_empty() && config.backend != BackendKind::Vm {
            return invalid("distros must list at least one system");
        }
        if config.backend == BackendKind::Vm && config.concurrency != 1 {
            return invalid("the vm backend runs one test at a time (concurrency = 1)");
        }
        if parse_size(&config.limits.memory).is_none() {
            return invalid("limits.memory must look like 1536m or 2g");
        }
        for (key, value) in [
            ("limits.disk", &config.limits.disk),
            ("limits.archive_size", &config.limits.archive_size),
        ] {
            if parse_size(value).is_none_or(|b| b < 1 << 20) {
                return Err(ConfigError::Invalid(format!(
                    "{key} must look like 8g or 512m"
                )));
            }
        }
        if config.limits.archive_entries == 0 || config.timeouts.guard == 0 {
            return invalid("limits.archive_entries and timeouts.guard must be > 0");
        }
        if let Some(runtime) = &config.runtime {
            let ok = !runtime.is_empty()
                && runtime.len() <= 64
                && runtime
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
            if !ok {
                return invalid("runtime must be a Docker runtime name like runsc");
            }
        }
        if config
            .dns
            .iter()
            .any(|d| d.parse::<std::net::Ipv4Addr>().is_err())
        {
            return invalid("dns must list IPv4 addresses");
        }
        if !matches!(config.telemetry.log_format.as_str(), "json" | "text") {
            return invalid("telemetry.log_format must be json or text");
        }
        if let Some(var) = &config.token_env {
            if !crate::executor::env_name(var) {
                return invalid("token_env must be an environment variable name");
            }
        }
        if config.backend == BackendKind::Kubernetes {
            let k = &config.kubernetes;
            if k.stage_image.trim().is_empty() {
                return invalid(
                    "kubernetes.stage_image must name the agent's own image (for the init container)",
                );
            }
            for (key, value) in k.limits.iter().chain(&k.requests) {
                if !matches!(key.as_str(), "cpu" | "memory" | "ephemeral-storage")
                    || value.trim().is_empty()
                {
                    return Err(ConfigError::Invalid(format!(
                        "kubernetes.limits/requests: {key} = {value:?} (cpu, memory and ephemeral-storage only)"
                    )));
                }
            }
            if !matches!(
                k.image_pull_policy.as_str(),
                "Always" | "IfNotPresent" | "Never"
            ) {
                return invalid(
                    "kubernetes.image_pull_policy must be Always, IfNotPresent or Never",
                );
            }
            if !k.limits.contains_key("memory") {
                return invalid("kubernetes.limits.memory is required");
            }
            if let Err(e) = crate::sandbox::kubernetes::tolerations(&k.tolerations) {
                return Err(ConfigError::Invalid(format!("kubernetes.tolerations: {e}")));
            }
        }
        let ci = &config.custom_images;
        if ci.max_size_mb == 0 || ci.max_size_mb > 1 << 20 {
            return invalid("custom_images.max_size_mb must be between 1 and 1048576");
        }
        if ci.max_unpacked_mb != 0 && ci.max_unpacked_mb < ci.max_size_mb {
            return invalid("custom_images.max_unpacked_mb must be 0 or at least max_size_mb");
        }
        if let Some(bad) = ci
            .allowed_registries
            .iter()
            .chain(&ci.blocked_registries)
            .find(|p| !crate::custom_image::pattern_valid(p))
        {
            return Err(ConfigError::Invalid(format!(
                "custom_images: {bad:?} is not a registry host (host, host:port or *.domain)"
            )));
        }
        let p = &config.polling;
        if p.idle_min_ms == 0 || p.idle_min_ms > p.idle_max_ms || p.error_min_ms > p.error_max_ms {
            return invalid("polling: min values must be > 0 and <= max values");
        }
        Ok(config)
    }

    /// Where the token comes from, for messages.
    pub fn token_source(&self) -> String {
        match &self.token_env {
            Some(var) => format!("environment variable {var}"),
            None => format!("{} (mode 600)", self.token_file.display()),
        }
    }

    /// Read the token (from token_env when set), refusing a file that
    /// others can read.
    pub fn token(&self) -> Result<Secret, ConfigError> {
        if let Some(var) = &self.token_env {
            let token = std::env::var(var).unwrap_or_default();
            let token = token.trim();
            if token.is_empty() {
                return Err(ConfigError::TokenEnvEmpty(var.clone()));
            }
            return Ok(Secret::new(token));
        }
        let path = &self.token_file;
        let read_err = |source| ConfigError::Read {
            path: path.clone(),
            source,
        };
        let meta = std::fs::metadata(path).map_err(read_err)?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(ConfigError::TokenPermissions {
                path: path.clone(),
                mode,
            });
        }
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        // Root (doctor, deploy) may read the service user's file.
        if euid != 0 && meta.uid() != 0 && meta.uid() != euid {
            return Err(ConfigError::TokenOwner { path: path.clone() });
        }
        let token = std::fs::read_to_string(path).map_err(read_err)?;
        let token = token.trim();
        if token.is_empty() {
            return Err(ConfigError::TokenEmpty(path.clone()));
        }
        Ok(Secret::new(token))
    }

    pub fn images(&self) -> Vec<String> {
        let mut images: Vec<String> = self.distros.values().cloned().collect();
        images.sort();
        images.dedup();
        images
    }

    pub fn api_timeouts(&self) -> ApiTimeouts {
        let t = &self.timeouts;
        ApiTimeouts {
            connect: Duration::from_secs(t.http_connect),
            request: Duration::from_secs(t.http_request),
            download: Duration::from_secs(t.download),
            retry: Backoff {
                base: Duration::from_millis(self.polling.retry_base_ms),
                max: Duration::from_millis(self.polling.retry_max_ms),
                max_elapsed: Duration::from_secs(t.report),
            },
        }
    }

    /// The limits as reported in the facts: on kubernetes the pod's cpu,
    /// memory and ephemeral-storage limits replace the Docker ones.
    pub fn effective_limits(&self) -> Limits {
        let mut limits = self.limits.clone();
        if self.backend == BackendKind::Kubernetes {
            let k = &self.kubernetes.limits;
            limits.cpus = k.get("cpu").cloned().unwrap_or_else(|| "unlimited".into());
            limits.memory = k.get("memory").cloned().unwrap_or_default();
            limits.disk = k
                .get("ephemeral-storage")
                .cloned()
                .unwrap_or_else(|| "unlimited".into());
        }
        if self.backend == BackendKind::Vm {
            // The whole machine is the test system: report what it has.
            let machine = crate::sandbox::vm::machine();
            limits.cpus = machine.cpus.to_string();
            limits.memory = machine
                .memory_mib
                .map_or_else(|| "unknown".into(), |m| format!("{m}m"));
            limits.pids = 0;
            limits.tmp_size = "-".into();
            if let Some(g) = machine.disk_gib {
                limits.disk = format!("{g}g");
            }
        }
        limits
    }

    /// The config of `distroproof-agent oneshot`: no file, the vm backend,
    /// one test, no metrics endpoint, text logs.
    pub fn oneshot(api_url: &str, name: &str, work_dir: &Path) -> Result<Self, ConfigError> {
        let mut config = Self::parse(&format!(
            "api_url = {}\nname = {}\nbackend = \"vm\"\nconcurrency = 1\nwork_dir = {}\n\
             [telemetry]\nlog_format = \"text\"\nlisten = \"\"\nsummary_seconds = 0\n",
            toml_string(api_url),
            toml_string(name),
            toml_string(&work_dir.to_string_lossy()),
        ))?;
        config.token_file = PathBuf::new();
        Ok(config)
    }

    /// Memory one test may use, in bytes.
    pub fn test_memory_bytes(&self) -> u64 {
        parse_size(&self.limits.memory).unwrap_or(1536 << 20)
    }
}

/// A TOML basic string.
fn toml_string(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

/// "1536m", "2g", "512k", "1048576" -> bytes (binary units; Kubernetes'
/// "1Gi", "512Mi" mean the same).
pub fn parse_size(s: &str) -> Option<u64> {
    let mut s = s.trim().to_ascii_lowercase();
    if s.len() > 2 && s.ends_with('i') && matches!(s.as_bytes()[s.len() - 2], b'k' | b'm' | b'g') {
        s.pop();
    }
    let (num, mult) = match s.chars().last()? {
        'k' => (&s[..s.len() - 1], 1u64 << 10),
        'm' => (&s[..s.len() - 1], 1 << 20),
        'g' => (&s[..s.len() - 1], 1 << 30),
        'b' => (&s[..s.len() - 1], 1),
        _ => (s.as_str(), 1),
    };
    num.parse::<u64>().ok()?.checked_mul(mult)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parses_the_example_config() {
        let config = Config::parse(include_str!("../deploy/config.example.toml")).unwrap();
        assert_eq!(config.concurrency, 2);
        assert_eq!(config.distros["ubuntu-24.04"], "ubuntu:24.04");
        assert_eq!(config.limits.pids, 512);
        assert_eq!(config.timeouts.report, 300);
        assert!(!config.api_url.ends_with('/'));
        assert_eq!(config.test_memory_bytes(), 1536 << 20);
        assert_eq!(config.limits.disk_bytes(), 8 << 30);
        assert_eq!(config.limits.archive().max_bytes, 1 << 30);
        assert_eq!(config.limits.archive().max_entries, 50_000);
        assert_eq!(config.timeouts.guard, 15);
        assert_eq!(config.runtime.as_deref(), Some("runsc"));
    }

    #[test]
    fn minimal_config_gets_defaults() {
        let c = Config::parse("api_url='https://x/api'\nname='r'\n[distros]\na='b'\n").unwrap();
        assert_eq!(c.concurrency, 3);
        assert_eq!(c.telemetry.listen, "127.0.0.1:9187");
        assert_eq!(c.runtime, None);
    }

    #[test]
    fn the_vm_backend_needs_no_distros_and_runs_one_test() {
        let base = "api_url = \"https://x/api\"\nname = \"n\"\n";
        for kind in ["vm", "local"] {
            let c =
                Config::parse(&format!("{base}backend = \"{kind}\"\nconcurrency = 1\n")).unwrap();
            assert_eq!(c.backend, BackendKind::Vm);
            assert!(c.distros.is_empty());
        }
        assert!(Config::parse(&format!("{base}backend = \"vm\"\nconcurrency = 2\n")).is_err());
        assert!(Config::parse(&format!("{base}backend = \"vm\"\n")).is_err());
        assert!(Config::parse(base).is_err(), "docker still needs distros");

        let work = Path::new("/tmp/with \"quotes\"");
        let c = Config::oneshot("http://panel:8080/api/runner/v2/", "vm-host\"x", work).unwrap();
        assert_eq!(c.backend, BackendKind::Vm);
        assert_eq!(c.api_url, "http://panel:8080/api/runner/v2");
        assert_eq!(c.name, "vm-host\"x");
        assert_eq!(c.work_dir, work);
        assert_eq!(c.concurrency, 1);
        assert!(c.telemetry.listen.is_empty());
        assert!(!c.custom_images.enabled);
        let limits = c.effective_limits();
        assert_eq!(limits.pids, 0);
        assert!(limits.cpus.parse::<usize>().unwrap() >= 1);
        assert!(Config::oneshot("ftp://x", "n", work).is_err());
    }

    #[test]
    fn parses_the_runtime() {
        let base = "api_url='https://x'\nname='r'\n";
        let c = Config::parse(&format!("{base}runtime='runsc'\n[distros]\na='b'\n")).unwrap();
        assert_eq!(c.runtime.as_deref(), Some("runsc"));
        let c = Config::parse(&format!("{base}dns=['1.1.1.1']\n[distros]\na='b'\n")).unwrap();
        assert_eq!(c.dns, vec!["1.1.1.1".to_string()]);
        assert!(Config::parse(&format!("{base}dns=['one.one']\n[distros]\na='b'\n")).is_err());
        for bad in ["''", "'runsc --debug'", "'../runsc'"] {
            assert!(
                Config::parse(&format!("{base}runtime={bad}\n[distros]\na='b'\n")).is_err(),
                "{bad} accepted"
            );
        }
    }

    #[test]
    fn rejects_unknown_keys_and_bad_values() {
        assert!(
            Config::parse("api_url='https://x'\nname='r'\nconcurency=2\n[distros]\na='b'\n")
                .is_err()
        );
        assert!(Config::parse("api_url='ftp://x'\nname='r'\n[distros]\na='b'\n").is_err());
        assert!(
            Config::parse("api_url='https://x'\nname='r'\nconcurrency=0\n[distros]\na='b'\n")
                .is_err()
        );
        assert!(Config::parse("api_url='https://x'\nname='r'\n[distros]\n").is_err());
        // Old runner configs still parse their name.
        assert_eq!(
            Config::parse("api_url='https://x'\nrunner_name='old'\n[distros]\na='b'\n")
                .unwrap()
                .name,
            "old"
        );
    }

    #[test]
    fn parses_the_kubernetes_backend() {
        let base = "api_url='https://x'\nname='r'\n";
        let c = Config::parse(&format!("{base}[distros]\na='b'\n")).unwrap();
        assert_eq!(c.backend, BackendKind::Docker);
        assert_eq!(c.effective_limits().memory, "1536m");
        // The stage image is required.
        assert!(Config::parse(&format!("{base}backend='kubernetes'\n[distros]\na='b'\n")).is_err());
        let k8s = format!(
            "{base}backend='kubernetes'\ntoken_env='DP_TOKEN'\n[kubernetes]\nstage_image='ghcr.io/distroproof/agent:0.2.0'\nruntime_class='gvisor'\n[[kubernetes.tolerations]]\nkey='k'\noperator='Exists'\ntolerationSeconds=60.0\n[distros]\na='b'\n"
        );
        let c = Config::parse(&k8s).unwrap();
        assert_eq!(c.backend, BackendKind::Kubernetes);
        assert_eq!(c.kubernetes.runtime_class, "gvisor");
        assert_eq!(c.kubernetes.image_pull_policy, "Always");
        assert_eq!(c.kubernetes.limits["memory"], "2Gi");
        assert_eq!(c.kubernetes.schedule_timeout, 30);
        let limits = c.effective_limits();
        assert_eq!(
            (
                limits.cpus.as_str(),
                limits.memory.as_str(),
                limits.disk.as_str()
            ),
            ("2", "2Gi", "10Gi")
        );
        assert!(c.token_source().contains("DP_TOKEN"));
        for bad in [
            "[kubernetes.limits]\ngpu='1'\n",
            "image_pull_policy='Sometimes'\n",
        ] {
            let text = k8s.replace(
                "runtime_class='gvisor'\n",
                &format!("runtime_class='gvisor'\n{bad}"),
            );
            assert!(Config::parse(&text).is_err(), "{bad} accepted");
        }
        assert!(Config::parse(&k8s.replace("DP_TOKEN", "DP TOKEN")).is_err());
    }

    #[test]
    fn parses_custom_images() {
        let base = "api_url='https://x'\nname='r'\n";
        let c = Config::parse(&format!("{base}[distros]\na='b'\n")).unwrap();
        assert!(!c.custom_images.enabled);
        assert!(!c.custom_images.allow_internal_registries);
        assert_eq!(c.custom_images.max_bytes(), 2048 << 20);
        assert_eq!(c.custom_images.max_unpacked_bytes(), 3 * (2048 << 20));
        let c = Config::parse(&format!(
            "{base}[custom_images]\nenabled=true\nmax_size_mb=100\nmax_unpacked_mb=500\nallowed_registries=['ghcr.io','*.amazonaws.com']\nblocked_registries=['registry.example.com:5000']\n[distros]\na='b'\n"
        ))
        .unwrap();
        assert!(c.custom_images.enabled);
        assert_eq!(c.custom_images.max_unpacked_bytes(), 500 << 20);
        assert_eq!(c.custom_images.allowed_registries.len(), 2);
        assert!(!c.custom_images.internal_registries());
        let c = Config::parse(&format!(
            "{base}[custom_images]\nenabled=true\nallow_internal_registries=true\nallowed_registries=['registry:5000','*.corp.internal','10.1.2.3:5000']\n[distros]\na='b'\n"
        ))
        .unwrap();
        assert!(c.custom_images.internal_registries());
        for bad in [
            "max_size_mb=0",
            "max_size_mb=10\nmax_unpacked_mb=5",
            "allowed_registries=['https://ghcr.io']",
            "blocked_registries=['']",
            "size=1",
        ] {
            assert!(
                Config::parse(&format!("{base}[custom_images]\n{bad}\n[distros]\na='b'\n"))
                    .is_err(),
                "{bad} accepted"
            );
        }
    }

    #[test]
    fn reads_the_token_from_the_environment() {
        let mut c = Config::parse("api_url='https://x'\nname='r'\n[distros]\na='b'\n").unwrap();
        c.token_env = Some("DISTROPROOF_TEST_TOKEN_UNSET_42".into());
        assert!(matches!(c.token(), Err(ConfigError::TokenEnvEmpty(_))));
        c.token_env = Some("PATH".into());
        assert!(c.token().is_ok());
    }

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_size("1536m"), Some(1536 << 20));
        assert_eq!(parse_size("2G"), Some(2 << 30));
        assert_eq!(parse_size("100"), Some(100));
        assert_eq!(parse_size("1Gi"), Some(1 << 30));
        assert_eq!(parse_size("512Mi"), Some(512 << 20));
        assert_eq!(parse_size("i"), None);
        assert_eq!(parse_size("lots"), None);
    }

    #[test]
    fn refuses_a_readable_token_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "abc").unwrap();
        let mut c = Config::parse("api_url='https://x'\nname='r'\n[distros]\na='b'\n").unwrap();
        c.token_file = path.clone();

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            c.token(),
            Err(ConfigError::TokenPermissions { .. })
        ));

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(c.token().is_ok());
    }
}
