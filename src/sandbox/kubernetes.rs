//! Kubernetes backend: one locked-down pod per target in the test
//! namespace, driven through the API server (kube-rs, rustls).
//!
//! A test pod has two containers:
//!
//! - `stage` (init container, the agent's own image): reads a tar stream on
//!   stdin (`distroproof-agent stage`), unpacks it into the shared emptyDir
//!   `/dp`, sets the modes of `/dp` and `/tmp` and exits. The agent streams
//!   the target's directory to it over the attach subresource. Nothing is
//!   needed in the distro image for this, and /dp is complete before the
//!   first process of the test system starts (like `docker cp` before
//!   `docker start`).
//! - `test` (the distro image): `tail -f /dev/null` as root, like the docker
//!   backend. Steps run through the exec subresource (websocket); output is
//!   bounded with `capture`, exit codes come from the status channel, a
//!   timeout deletes the pod. Files are read back with `tail -c +1` inside
//!   the system (the docker backend already needs `tail`), so the agent
//!   never needs access to other processes' filesystems.
//!
//! `shareProcessNamespace` makes the pause container PID 1, which reaps
//! orphaned processes the way `docker run --init` does.
//!
//! Isolation (see README "Run on your Kubernetes cluster"): no privileged
//! mode, no host namespaces or mounts, no service account token, seccomp
//! RuntimeDefault, no privilege escalation, Docker's default capabilities
//! minus NET_RAW, MKNOD and AUDIT_WRITE, cpu/memory/ephemeral-storage
//! limits, an optional RuntimeClass (gVisor), an optional user namespace,
//! activeDeadlineSeconds as a backstop. Egress is filtered by the chart's
//! NetworkPolicy, which only works with a CNI that enforces it.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, SelfSubjectAccessReview, SelfSubjectAccessReviewSpec,
};
use k8s_openapi::api::core::v1::{
    Capabilities, Container, ContainerStatus, EmptyDirVolumeSource, LocalObjectReference, Pod,
    PodDNSConfig, PodSecurityContext, PodSpec, ResourceRequirements, SeccompProfile,
    SecurityContext, Toleration, Volume, VolumeMount,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Status};
use kube::api::{Api, AttachParams, DeleteParams, ListParams, PostParams};
use kube::Client;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use super::capture::read_capped;
use super::{
    Backend, ExecOutput, ExecRequest, ImageInfo, Sandbox, SandboxError, SandboxSpec, PROCESS_LIST,
};
use crate::config::{parse_size, Config, Timeouts};

/// Where the agent's binary is in its image (the stage init container).
pub const AGENT_BINARY: &str = "/usr/local/bin/distroproof-agent";

pub const LABEL_MANAGED_BY: &str = "app.kubernetes.io/managed-by";
pub const MANAGED_BY: &str = "distroproof-agent";
/// "test" on every test pod (the chart's NetworkPolicy selects it).
pub const LABEL_ROLE: &str = "distroproof.com/role";
pub const LABEL_AGENT: &str = "distroproof.com/agent";
pub const LABEL_TARGET: &str = "distroproof.com/target";
const ANNOTATION_AGENT_NAME: &str = "distroproof.com/agent-name";

const TEST_CONTAINER: &str = "test";
const STAGE_CONTAINER: &str = "stage";
const DP_VOLUME: &str = "dp";
const TMP_VOLUME: &str = "tmp";
/// Where the stage container sees the test system's /tmp volume.
const STAGE_TMP: &str = "/dp-tmp";

/// Keep this much of each command's output (head + tail), as docker does.
const EXEC_HEAD: usize = 300 * 1024;
const EXEC_TAIL: usize = 300 * 1024;
/// Pipe buffer between the websocket and the readers.
const STREAM_BUF: usize = 64 * 1024;

/// A pod older than this is a leftover (the longest test is 2 h).
const LEFTOVER_AGE: Duration = Duration::from_secs(3 * 60 * 60);
/// Added to the test's time limit for activeDeadlineSeconds: staging and
/// teardown. The agent deletes the pod long before; this is the backstop.
const DEADLINE_SLACK: Duration = Duration::from_secs(15 * 60);
const POLL: Duration = Duration::from_millis(500);

/// Capabilities of the test container: Docker's default set minus NET_RAW,
/// MKNOD and AUDIT_WRITE, as in the docker backend (package managers unpack
/// files for many owners, set setuid bits and file capabilities, and some
/// run scripts in a chroot). All are in the Pod Security "baseline" set.
pub const CAPABILITIES: &[&str] = &[
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "NET_BIND_SERVICE",
    "SYS_CHROOT",
    "SETFCAP",
];

/// What the agent's service account must be allowed in the test
/// namespace: (resource, subresource, verb).
pub const REQUIRED_ACCESS: &[(&str, &str, &str)] = &[
    ("pods", "", "create"),
    ("pods", "", "get"),
    ("pods", "", "list"),
    ("pods", "", "delete"),
    ("pods", "exec", "create"),
    ("pods", "attach", "create"),
];

/// Everything that goes into a test pod besides the target, from the
/// config.
#[derive(Debug, Clone)]
pub struct PodSettings {
    pub agent_name: String,
    pub stage_image: String,
    pub runtime_class: Option<String>,
    pub limits: BTreeMap<String, String>,
    pub requests: BTreeMap<String, String>,
    pub node_selector: BTreeMap<String, String>,
    pub tolerations: Vec<Toleration>,
    pub image_pull_secrets: Vec<String>,
    pub image_pull_policy: String,
    pub user_namespace: bool,
    pub tmp_bytes: u64,
    pub nameservers: Vec<String>,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
}

impl PodSettings {
    pub fn from_config(config: &Config) -> Result<Self, String> {
        let k = &config.kubernetes;
        Ok(Self {
            agent_name: config.name.clone(),
            stage_image: k.stage_image.clone(),
            runtime_class: Some(k.runtime_class.trim().to_string()).filter(|s| !s.is_empty()),
            limits: k.limits.clone(),
            requests: k.requests.clone(),
            node_selector: k.node_selector.clone(),
            tolerations: tolerations(&k.tolerations)?,
            image_pull_secrets: k.image_pull_secrets.clone(),
            image_pull_policy: k.image_pull_policy.clone(),
            user_namespace: k.user_namespace,
            tmp_bytes: parse_size(&config.limits.tmp_size).unwrap_or(1 << 30),
            nameservers: config.dns.clone(),
            labels: k.pod_labels.clone(),
            annotations: k.pod_annotations.clone(),
        })
    }
}

/// Tolerations from the config. TOML written by Helm turns every number
/// into a float (`tolerationSeconds = 300.0`), so whole floats become
/// integers before the strict pod-spec types read them.
pub fn tolerations(values: &[serde_json::Value]) -> Result<Vec<Toleration>, String> {
    fn whole_numbers(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Number(n) => match n.as_f64() {
                Some(f) if n.is_f64() && f.fract() == 0.0 && f.abs() < 9e15 => {
                    serde_json::Value::from(f as i64)
                }
                _ => v.clone(),
            },
            serde_json::Value::Object(m) => serde_json::Value::Object(
                m.iter()
                    .map(|(k, v)| (k.clone(), whole_numbers(v)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    values
        .iter()
        .map(|v| serde_json::from_value::<Toleration>(whole_numbers(v)).map_err(|e| e.to_string()))
        .collect()
}

/// A label value for the agent's name: the name itself when it is a valid
/// label value, else a cleaned prefix and a hash (so two names never share
/// a value by accident).
pub fn agent_label(name: &str) -> String {
    let valid = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.as_bytes()[name.len() - 1].is_ascii_alphanumeric();
    if valid {
        return name.to_string();
    }
    let clean: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(40)
        .collect();
    let clean = clean.trim_matches('-');
    let hash = hex::encode(&Sha256::digest(name.as_bytes())[..4]);
    if clean.is_empty() {
        format!("agent-{hash}")
    } else {
        format!("{clean}-{hash}")
    }
}

fn quantities(map: &BTreeMap<String, String>) -> Option<BTreeMap<String, Quantity>> {
    (!map.is_empty()).then(|| {
        map.iter()
            .map(|(k, v)| (k.clone(), Quantity(v.clone())))
            .collect()
    })
}

fn mount(volume: &str, path: &str) -> VolumeMount {
    VolumeMount {
        name: volume.into(),
        mount_path: path.into(),
        ..VolumeMount::default()
    }
}

/// The pod for one target. Pure, so the security settings are unit-tested.
pub fn pod_manifest(name: &str, spec: &SandboxSpec, s: &PodSettings) -> Pod {
    let mut labels = s.labels.clone();
    labels.insert(LABEL_MANAGED_BY.into(), MANAGED_BY.into());
    labels.insert(LABEL_ROLE.into(), "test".into());
    labels.insert(LABEL_AGENT.into(), agent_label(&s.agent_name));
    labels.insert(LABEL_TARGET.into(), spec.target_id.to_string());
    let mut annotations = s.annotations.clone();
    annotations.insert(ANNOTATION_AGENT_NAME.into(), s.agent_name.clone());

    let stage = Container {
        name: STAGE_CONTAINER.into(),
        image: Some(s.stage_image.clone()),
        image_pull_policy: Some("IfNotPresent".into()),
        command: Some(
            [AGENT_BINARY, "stage", "--dp", "/dp", "--tmp", STAGE_TMP]
                .map(String::from)
                .to_vec(),
        ),
        stdin: Some(true),
        stdin_once: Some(true),
        // Root without any capability: owns the fresh emptyDirs, can do
        // nothing else.
        security_context: Some(SecurityContext {
            run_as_user: Some(0),
            run_as_group: Some(0),
            privileged: Some(false),
            allow_privilege_escalation: Some(false),
            read_only_root_filesystem: Some(true),
            capabilities: Some(Capabilities {
                drop: Some(vec!["ALL".into()]),
                add: None,
            }),
            ..SecurityContext::default()
        }),
        resources: Some(ResourceRequirements {
            requests: quantities(
                &[("cpu", "50m"), ("memory", "32Mi")]
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .into(),
            ),
            limits: quantities(
                &[("cpu", "1"), ("memory", "128Mi")]
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .into(),
            ),
            ..ResourceRequirements::default()
        }),
        termination_message_policy: Some("FallbackToLogsOnError".into()),
        volume_mounts: Some(vec![mount(DP_VOLUME, "/dp"), mount(TMP_VOLUME, STAGE_TMP)]),
        ..Container::default()
    };

    let test = Container {
        name: TEST_CONTAINER.into(),
        image: Some(spec.image.clone()),
        image_pull_policy: Some(s.image_pull_policy.clone()),
        command: Some(["tail", "-f", "/dev/null"].map(String::from).to_vec()),
        security_context: Some(SecurityContext {
            // Steps run as root (the contract), whatever USER the image has.
            run_as_user: Some(0),
            run_as_group: Some(0),
            privileged: Some(false),
            allow_privilege_escalation: Some(false),
            read_only_root_filesystem: Some(false),
            capabilities: Some(Capabilities {
                drop: Some(vec!["ALL".into()]),
                add: Some(CAPABILITIES.iter().map(|c| c.to_string()).collect()),
            }),
            ..SecurityContext::default()
        }),
        resources: Some(ResourceRequirements {
            limits: quantities(&s.limits),
            requests: quantities(&s.requests),
            ..ResourceRequirements::default()
        }),
        volume_mounts: Some(vec![mount(DP_VOLUME, "/dp"), mount(TMP_VOLUME, "/tmp")]),
        ..Container::default()
    };

    let deadline = spec.max_duration + DEADLINE_SLACK;
    let (dns_policy, dns_config) = if s.nameservers.is_empty() {
        (None, None)
    } else {
        (
            Some("None".to_string()),
            Some(PodDNSConfig {
                nameservers: Some(s.nameservers.clone()),
                ..PodDNSConfig::default()
            }),
        )
    };

    Pod {
        metadata: ObjectMeta {
            name: Some(name.into()),
            labels: Some(labels),
            annotations: Some(annotations),
            ..ObjectMeta::default()
        },
        spec: Some(PodSpec {
            restart_policy: Some("Never".into()),
            automount_service_account_token: Some(false),
            enable_service_links: Some(false),
            share_process_namespace: Some(true),
            host_network: Some(false),
            host_pid: Some(false),
            host_ipc: Some(false),
            host_users: s.user_namespace.then_some(false),
            hostname: Some("distroproof-test".into()),
            active_deadline_seconds: Some(deadline.as_secs() as i64),
            termination_grace_period_seconds: Some(0),
            runtime_class_name: s.runtime_class.clone(),
            node_selector: (!s.node_selector.is_empty()).then(|| s.node_selector.clone()),
            tolerations: (!s.tolerations.is_empty()).then(|| s.tolerations.clone()),
            image_pull_secrets: (!s.image_pull_secrets.is_empty()).then(|| {
                s.image_pull_secrets
                    .iter()
                    .map(|n| LocalObjectReference { name: n.clone() })
                    .collect()
            }),
            dns_policy,
            dns_config,
            security_context: Some(PodSecurityContext {
                seccomp_profile: Some(SeccompProfile {
                    type_: "RuntimeDefault".into(),
                    localhost_profile: None,
                }),
                ..PodSecurityContext::default()
            }),
            init_containers: Some(vec![stage]),
            containers: vec![test],
            volumes: Some(vec![
                Volume {
                    name: DP_VOLUME.into(),
                    empty_dir: Some(EmptyDirVolumeSource::default()),
                    ..Volume::default()
                },
                Volume {
                    name: TMP_VOLUME.into(),
                    // A tmpfs like docker's --tmpfs /tmp (counts as memory).
                    empty_dir: Some(EmptyDirVolumeSource {
                        medium: Some("Memory".into()),
                        size_limit: Some(Quantity(s.tmp_bytes.to_string())),
                    }),
                    ..Volume::default()
                },
            ]),
            ..PodSpec::default()
        }),
        ..Pod::default()
    }
}

fn kube_error(command: &str, e: kube::Error) -> SandboxError {
    let detail = match &e {
        kube::Error::Api(s) => format!("{} ({})", s.message, s.code),
        other => other.to_string(),
    };
    SandboxError::Command {
        command: command.into(),
        detail: detail.chars().take(1000).collect(),
    }
}

fn is_not_found(e: &kube::Error) -> bool {
    matches!(e, kube::Error::Api(s) if s.code == 404)
}

fn container<'a>(
    statuses: &'a Option<Vec<ContainerStatus>>,
    name: &str,
) -> Option<&'a ContainerStatus> {
    statuses.as_ref()?.iter().find(|c| c.name == name)
}

/// Waiting reasons that will not fix themselves in time for this test.
const FATAL_WAITING: &[&str] = &[
    "ErrImagePull",
    "ImagePullBackOff",
    "InvalidImageName",
    "ErrImageNeverPull",
    "CreateContainerConfigError",
    "CreateContainerError",
    "RunContainerError",
];

/// Why a starting pod will not come up, if it will not.
pub fn start_failure(pod: &Pod) -> Option<String> {
    let status = pod.status.as_ref()?;
    if status.phase.as_deref() == Some("Failed") {
        return Some(format!(
            "pod failed: {} {}",
            status.reason.as_deref().unwrap_or(""),
            status.message.as_deref().unwrap_or("")
        ));
    }
    let all = status
        .init_container_statuses
        .iter()
        .flatten()
        .chain(status.container_statuses.iter().flatten());
    for c in all {
        let Some(state) = &c.state else { continue };
        if let Some(w) = &state.waiting {
            let reason = w.reason.as_deref().unwrap_or("");
            if FATAL_WAITING.contains(&reason) {
                return Some(format!(
                    "{} container: {reason}: {}",
                    c.name,
                    w.message.as_deref().unwrap_or("")
                ));
            }
        }
        if let Some(t) = &state.terminated {
            if t.exit_code != 0 || c.name == TEST_CONTAINER {
                return Some(format!(
                    "{} container exited with {}: {} {}",
                    c.name,
                    t.exit_code,
                    t.reason.as_deref().unwrap_or(""),
                    t.message.as_deref().unwrap_or("").trim()
                ));
            }
        }
    }
    None
}

/// A short description of where a pod is, for timeouts (e.g. the
/// scheduler's "0/3 nodes are available" message).
pub fn pod_progress(pod: &Pod) -> String {
    let Some(status) = &pod.status else {
        return "no status yet".into();
    };
    let mut parts = vec![status.phase.clone().unwrap_or_else(|| "Unknown".into())];
    for c in status.conditions.iter().flatten() {
        if c.status != "True" {
            if let Some(m) = &c.message {
                parts.push(format!("{}: {m}", c.type_));
            }
        }
    }
    for c in status
        .init_container_statuses
        .iter()
        .flatten()
        .chain(status.container_statuses.iter().flatten())
    {
        if let Some(w) = c.state.as_ref().and_then(|s| s.waiting.as_ref()) {
            parts.push(format!(
                "{} waiting: {}",
                c.name,
                w.reason.as_deref().unwrap_or("?")
            ));
        }
    }
    parts.join("; ")
}

/// The pod is not scheduled (yet), for any reason (also scheduling gates).
pub fn not_scheduled(pod: &Pod) -> bool {
    pod.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|c| {
            c.iter()
                .any(|c| c.type_ == "PodScheduled" && c.status == "False")
        })
}

/// The scheduler's message when it found no node that fits the pod
/// (`PodScheduled=False`, reason `Unschedulable`), e.g. "0/1 nodes are
/// available: 1 Insufficient cpu."
pub fn unschedulable(pod: &Pod) -> Option<String> {
    let c = pod
        .status
        .as_ref()?
        .conditions
        .as_ref()?
        .iter()
        .find(|c| c.type_ == "PodScheduled" && c.status == "False")?;
    (c.reason.as_deref() == Some("Unschedulable")).then(|| {
        c.message
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .unwrap_or("no node fits the pod")
            .to_string()
    })
}

/// What a target reports when its pod stayed unschedulable.
pub fn unschedulable_detail(message: &str, waited: Duration) -> String {
    format!(
        "the cluster could not schedule the test pod within {}s: {message} \
         (check tests.resources.requests, nodeSelector and tolerations; \
         raise tests.scheduleTimeout when an autoscaler adds nodes)",
        waited.as_secs()
    )
}

pub fn stage_running(pod: &Pod) -> bool {
    pod.status
        .as_ref()
        .and_then(|s| container(&s.init_container_statuses, STAGE_CONTAINER))
        .and_then(|c| c.state.as_ref())
        .is_some_and(|s| s.running.is_some())
}

pub fn test_running(pod: &Pod) -> bool {
    pod.status
        .as_ref()
        .and_then(|s| container(&s.container_statuses, TEST_CONTAINER))
        .and_then(|c| c.state.as_ref())
        .is_some_and(|s| s.running.is_some())
}

/// The image the test container runs, from its status.
pub fn image_info(pod: &Pod, reference: &str) -> Option<ImageInfo> {
    let c = pod
        .status
        .as_ref()
        .and_then(|s| container(&s.container_statuses, TEST_CONTAINER))?;
    let id = c.image_id.trim();
    if id.is_empty() {
        return None;
    }
    let id = id.strip_prefix("docker-pullable://").unwrap_or(id);
    Some(ImageInfo {
        reference: reference.to_string(),
        id: id.to_string(),
        digest: id.contains("@sha256:").then(|| id.to_string()),
    })
}

/// Exit code from the exec status channel. Ok(None): no status (the
/// connection ended, e.g. because the pod was deleted). Err: the exec
/// itself failed (no such program, container gone).
pub fn exit_code(status: Option<&Status>) -> Result<Option<i32>, String> {
    let Some(s) = status else {
        return Ok(None);
    };
    if s.status.as_deref() == Some("Success") {
        return Ok(Some(0));
    }
    if s.reason.as_deref() == Some("NonZeroExitCode") {
        let code = s
            .details
            .as_ref()
            .and_then(|d| d.causes.as_ref())
            .and_then(|c| c.iter().find(|c| c.reason.as_deref() == Some("ExitCode")))
            .and_then(|c| c.message.as_deref()?.trim().parse().ok());
        if let Some(code) = code {
            return Ok(Some(code));
        }
    }
    Err(match &s.message {
        Some(m) if !m.is_empty() => m.clone(),
        _ => format!(
            "{} ({})",
            s.reason.as_deref().unwrap_or("exec failed"),
            s.code.unwrap_or(0)
        ),
    })
}

/// Runs argv with env and workdir: the exec subresource has neither, so
/// a POSIX shell sets them. Values are arguments, never script text.
const WITH_ENV: &str = r#"n=$1 d=$2
shift 2
while [ "$n" -gt 0 ]; do
  export "$1=$2"
  shift 2
  n=$((n - 1))
done
if [ -n "$d" ]; then
  cd "$d" || { echo "distroproof: cannot change to $d" >&2; exit 126; }
fi
exec "$@"
"#;

/// The argv the exec subresource gets for a request.
pub fn exec_argv(req: &ExecRequest) -> Vec<String> {
    if req.env.is_empty() && req.workdir.is_none() {
        return req.argv.clone();
    }
    let mut argv = vec![
        "/bin/sh".to_string(),
        "-c".into(),
        WITH_ENV.into(),
        "distroproof-exec".into(),
        req.env.len().to_string(),
        req.workdir.clone().unwrap_or_default(),
    ];
    for (k, v) in &req.env {
        argv.push(k.clone());
        argv.push(v.clone());
    }
    argv.extend(req.argv.iter().cloned());
    argv
}

/// Prints a regular file (not a symlink) to stdout; exit 3 otherwise.
const READ_FILE: &str = r#"[ -f "$1" ] && [ ! -L "$1" ] || exit 3
exec tail -c +1 -- "$1"
"#;

/// CPU time of the test container's cgroup: "usec N" (cgroup v2) or
/// "nsec N" (v1). Shell builtins only.
const CPU_USAGE: &str = r#"f=/sys/fs/cgroup/cpu.stat
if [ -r "$f" ]; then
  while read -r k v; do [ "$k" = usage_usec ] && echo "usec $v"; done < "$f"
  exit 0
fi
f=/sys/fs/cgroup/cpuacct/cpuacct.usage
if [ -r "$f" ]; then read -r v < "$f"; echo "nsec $v"; fi
true
"#;

/// Microseconds from CPU_USAGE's output.
pub fn parse_cpu_usage(out: &str) -> Option<u64> {
    let line = out
        .lines()
        .find(|l| l.starts_with("usec ") || l.starts_with("nsec "))?;
    let (unit, value) = line.split_once(' ')?;
    let value: u64 = value.trim().parse().ok()?;
    Some(if unit == "nsec" { value / 1000 } else { value })
}

pub struct KubernetesBackend {
    client: Client,
    pods: Api<Pod>,
    namespace: String,
    settings: PodSettings,
    agent_label: String,
    timeouts: Timeouts,
    schedule_timeout: Duration,
}

impl KubernetesBackend {
    /// Connect with the in-cluster service account (or the kubeconfig
    /// outside a cluster).
    pub async fn new(config: &Config) -> Result<Self, SandboxError> {
        let settings =
            PodSettings::from_config(config).map_err(|detail| SandboxError::Command {
                command: "kubernetes config".into(),
                detail,
            })?;
        let client = Client::try_default()
            .await
            .map_err(|e| kube_error("kubernetes client", e))?;
        let namespace = if config.kubernetes.namespace.trim().is_empty() {
            client.default_namespace().to_string()
        } else {
            config.kubernetes.namespace.trim().to_string()
        };
        Ok(Self {
            pods: Api::namespaced(client.clone(), &namespace),
            client,
            namespace,
            agent_label: agent_label(&settings.agent_name),
            settings,
            timeouts: config.timeouts.clone(),
            schedule_timeout: Duration::from_secs(config.kubernetes.schedule_timeout),
        })
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn runtime_class(&self) -> Option<&str> {
        self.settings.runtime_class.as_deref()
    }

    fn api_timeout(&self) -> Duration {
        Duration::from_secs(self.timeouts.docker_cli)
    }

    fn selector(&self, target: Option<u64>) -> String {
        let mut s = format!(
            "{LABEL_MANAGED_BY}={MANAGED_BY},{LABEL_AGENT}={}",
            self.agent_label
        );
        if let Some(t) = target {
            s.push_str(&format!(",{LABEL_TARGET}={t}"));
        }
        s
    }

    async fn list(&self, target: Option<u64>) -> Result<Vec<Pod>, SandboxError> {
        let lp = ListParams::default().labels(&self.selector(target));
        tokio::time::timeout(self.api_timeout(), self.pods.list(&lp))
            .await
            .map_err(|_| SandboxError::Timeout {
                command: "list pods".into(),
                seconds: self.api_timeout().as_secs(),
            })?
            // Pods already being deleted are not leftovers.
            .map(|l| {
                l.items
                    .into_iter()
                    .filter(|p| p.metadata.deletion_timestamp.is_none())
                    .collect()
            })
            .map_err(|e| kube_error("list pods", e))
    }

    async fn delete_all(&self, pods: &[Pod]) {
        for pod in pods {
            if let Some(name) = &pod.metadata.name {
                delete_pod(&self.pods, name, self.api_timeout()).await;
            }
        }
    }

    /// Which of REQUIRED_ACCESS the service account lacks.
    pub async fn missing_access(&self) -> Result<Vec<String>, SandboxError> {
        let reviews: Api<SelfSubjectAccessReview> = Api::all(self.client.clone());
        let mut missing = Vec::new();
        for (resource, sub, verb) in REQUIRED_ACCESS {
            let review = SelfSubjectAccessReview {
                spec: SelfSubjectAccessReviewSpec {
                    resource_attributes: Some(ResourceAttributes {
                        namespace: Some(self.namespace.clone()),
                        resource: Some(resource.to_string()),
                        subresource: (!sub.is_empty()).then(|| sub.to_string()),
                        verb: Some(verb.to_string()),
                        ..ResourceAttributes::default()
                    }),
                    ..SelfSubjectAccessReviewSpec::default()
                },
                ..SelfSubjectAccessReview::default()
            };
            let answer = reviews
                .create(&PostParams::default(), &review)
                .await
                .map_err(|e| kube_error("access review", e))?;
            if !answer.status.is_some_and(|s| s.allowed) {
                let what = if sub.is_empty() {
                    resource.to_string()
                } else {
                    format!("{resource}/{sub}")
                };
                missing.push(format!("{verb} {what}"));
            }
        }
        Ok(missing)
    }

    /// Poll the pod until `done` says so, `failed` finds a reason, or the
    /// deadline passes. A pod the scheduler cannot place fails once
    /// `schedule_by` passed (with the scheduler's message); one that is
    /// unscheduled for another reason (scheduling gates) gets more room.
    async fn wait(
        &self,
        name: &str,
        created: Instant,
        deadline: Instant,
        what: &str,
        done: impl Fn(&Pod) -> bool,
    ) -> Result<Pod, SandboxError> {
        let mut last;
        let schedule_by = created + self.schedule_timeout;
        let gated_by = created
            + Duration::from_secs(self.timeouts.container_start * 3).max(self.schedule_timeout);
        loop {
            match tokio::time::timeout(self.api_timeout(), self.pods.get(name)).await {
                Ok(Ok(pod)) => {
                    if done(&pod) {
                        return Ok(pod);
                    }
                    if let Some(why) = start_failure(&pod) {
                        return Err(SandboxError::Command {
                            command: what.into(),
                            detail: why,
                        });
                    }
                    let now = Instant::now();
                    if let Some(message) = unschedulable(&pod) {
                        if now >= schedule_by {
                            return Err(SandboxError::Unschedulable {
                                detail: unschedulable_detail(&message, now - created),
                            });
                        }
                    }
                    last = pod_progress(&pod);
                    if now >= gated_by && not_scheduled(&pod) {
                        return Err(SandboxError::Command {
                            command: what.into(),
                            detail: format!("not scheduled: {last}"),
                        });
                    }
                }
                Ok(Err(e)) if is_not_found(&e) => {
                    return Err(SandboxError::Command {
                        command: what.into(),
                        detail: "the pod was deleted".into(),
                    })
                }
                Ok(Err(e)) => last = kube_error("get pod", e).to_string(),
                Err(_) => last = "the API server did not answer".into(),
            }
            if Instant::now() >= deadline {
                return Err(SandboxError::Command {
                    command: what.into(),
                    detail: format!("timed out: {last}"),
                });
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Stream `host_dir` as tar to the stage container and wait until it
    /// unpacked everything and exited.
    async fn stage(&self, name: &str, host_dir: &Path) -> Result<(), SandboxError> {
        let ap = AttachParams::default()
            .container(STAGE_CONTAINER)
            .stdin(true)
            .stdout(true)
            .stderr(true)
            .max_stdin_buf_size(STREAM_BUF)
            .max_stdout_buf_size(STREAM_BUF)
            .max_stderr_buf_size(STREAM_BUF);
        let bytes = dir_size(host_dir);
        // Start limit plus 1 s per MB (staging goes through the API server).
        let limit = Duration::from_secs(self.timeouts.container_start + bytes / 1_000_000);
        let run = async {
            let mut attached = self
                .pods
                .attach(name, &ap)
                .await
                .map_err(|e| kube_error("attach stage", e))?;
            let (Some(stdin), stdout, stderr) =
                (attached.stdin(), attached.stdout(), attached.stderr())
            else {
                return Err(SandboxError::Command {
                    command: "attach stage".into(),
                    detail: "no stdin stream".into(),
                });
            };
            let dir = host_dir.to_path_buf();
            let send = async move {
                let mut bridge = tokio_util::io::SyncIoBridge::new(stdin);
                let mut writer = tokio::task::spawn_blocking(move || {
                    let mut tar = tar::Builder::new(&mut bridge);
                    tar.follow_symlinks(false);
                    tar.append_dir_all(".", &dir)?;
                    tar.finish()?;
                    drop(tar);
                    std::io::Write::flush(&mut bridge)?;
                    Ok::<_, std::io::Error>(bridge.into_inner())
                })
                .await
                .map_err(std::io::Error::other)??;
                writer.shutdown().await
            };
            let (sent, out, err) =
                tokio::join!(send, read_opt(stdout, 8 * 1024), read_opt(stderr, 8 * 1024));
            let _ = attached.join().await;
            sent.map_err(|e| SandboxError::Command {
                command: "stage /dp".into(),
                detail: format!("{e}; stage said: {}{}", out.trim(), err.trim()),
            })
        };
        tokio::time::timeout(limit, run)
            .await
            .map_err(|_| SandboxError::Timeout {
                command: "stage /dp".into(),
                seconds: limit.as_secs(),
            })?
    }

    async fn start(
        &self,
        name: &str,
        created: Instant,
        spec: &SandboxSpec,
        host_dir: &Path,
    ) -> Result<Option<ImageInfo>, SandboxError> {
        // Image pulls happen while the pod starts.
        let start = Duration::from_secs(self.timeouts.image_pull + self.timeouts.container_start);
        let deadline = created + start;
        self.wait(name, created, deadline, "start test pod", stage_running)
            .await?;
        self.stage(name, host_dir).await?;
        let pod = self
            .wait(name, created, deadline, "start test pod", test_running)
            .await?;
        Ok(image_info(&pod, &spec.image))
    }
}

/// Bytes under a directory (regular files), for the staging timeout.
fn dir_size(dir: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(e.path()),
                Ok(t) if t.is_file() => total += e.metadata().map(|m| m.len()).unwrap_or(0),
                _ => {}
            }
        }
    }
    total
}

async fn read_opt<R: AsyncRead + Unpin>(r: Option<R>, max: usize) -> String {
    match r {
        Some(r) => read_capped(r, max, max).await.into_string(),
        None => String::new(),
    }
}

async fn delete_pod(pods: &Api<Pod>, name: &str, timeout: Duration) {
    let dp = DeleteParams::default().grace_period(0);
    match tokio::time::timeout(timeout, pods.delete(name, &dp)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) if is_not_found(&e) => {}
        Ok(Err(e)) => {
            tracing::warn!(pod = name, error = %kube_error("delete pod", e), "pod removal failed; the janitor will retry")
        }
        Err(_) => tracing::warn!(pod = name, "pod removal timed out; the janitor will retry"),
    }
}

#[async_trait]
impl Backend for KubernetesBackend {
    fn name(&self) -> &'static str {
        "kubernetes"
    }

    async fn ready(&self) -> Result<(), SandboxError> {
        let version = self
            .client
            .apiserver_version()
            .await
            .map_err(|e| kube_error("kubernetes API", e))?;
        let missing = self.missing_access().await?;
        if !missing.is_empty() {
            return Err(SandboxError::Command {
                command: "kubernetes RBAC".into(),
                detail: format!(
                    "the agent's service account may not {} in namespace {} (see the chart's Role)",
                    missing.join(", "),
                    self.namespace
                ),
            });
        }
        tracing::info!(
            kubernetes = %version.git_version,
            namespace = %self.namespace,
            runtime_class = self.settings.runtime_class.as_deref().unwrap_or("default"),
            "kubernetes backend ready (RBAC ok)"
        );
        Ok(())
    }

    async fn ensure_image(&self, image: &str) -> Result<ImageInfo, SandboxError> {
        // The kubelet pulls when the pod starts; the sandbox reports the
        // digest it got (`Sandbox::image`).
        Ok(ImageInfo {
            reference: image.to_string(),
            id: "pulled by the cluster".into(),
            digest: None,
        })
    }

    async fn has_image(&self, _image: &str) -> Result<Option<ImageInfo>, SandboxError> {
        Ok(None)
    }

    async fn create(
        &self,
        spec: &SandboxSpec,
        host_dir: &Path,
    ) -> Result<Box<dyn Sandbox>, SandboxError> {
        let name = format!(
            "dp-t{}-{:06x}",
            spec.target_id,
            rand::random::<u32>() & 0xff_ffff
        );
        let pod = pod_manifest(&name, spec, &self.settings);
        let created = Instant::now();
        tokio::time::timeout(
            self.api_timeout(),
            self.pods.create(&PostParams::default(), &pod),
        )
        .await
        .map_err(|_| SandboxError::Timeout {
            command: "create pod".into(),
            seconds: self.api_timeout().as_secs(),
        })?
        .map_err(|e| kube_error("create pod", e))?;
        let mut sandbox = KubeSandbox {
            pods: self.pods.clone(),
            name,
            image: None,
            api_timeout: self.api_timeout(),
        };
        match self.start(&sandbox.name, created, spec, host_dir).await {
            Ok(image) => {
                sandbox.image = image;
                Ok(Box::new(sandbox))
            }
            Err(e) => {
                sandbox.destroy().await;
                Err(e)
            }
        }
    }

    async fn cleanup_target(&self, target_id: u64) {
        match self.list(Some(target_id)).await {
            Ok(pods) => self.delete_all(&pods).await,
            Err(e) => tracing::warn!(target = target_id, error = %e, "listing test pods failed"),
        }
    }

    async fn janitor(&self) -> Result<usize, SandboxError> {
        let pods = self.list(None).await?;
        self.delete_all(&pods).await;
        Ok(pods.len())
    }

    async fn maintain(&self, _images: &[String]) -> Result<(), SandboxError> {
        // The kubelet pulls and garbage-collects images. Remove pods of
        // this agent that ended or are far older than any test.
        let now = k8s_openapi::jiff::Timestamp::now();
        let old: Vec<Pod> = self
            .list(None)
            .await?
            .into_iter()
            .filter(|p| {
                let ended = p
                    .status
                    .as_ref()
                    .and_then(|s| s.phase.as_deref())
                    .is_some_and(|ph| ph == "Succeeded" || ph == "Failed");
                let age = p
                    .metadata
                    .creation_timestamp
                    .as_ref()
                    .map(|t| now.duration_since(t.0).as_secs().max(0) as u64)
                    .unwrap_or(0);
                ended || age > LEFTOVER_AGE.as_secs()
            })
            .collect();
        if !old.is_empty() {
            tracing::warn!(count = old.len(), "removing ended or old test pods");
            self.delete_all(&old).await;
        }
        Ok(())
    }
}

pub struct KubeSandbox {
    pods: Api<Pod>,
    name: String,
    image: Option<ImageInfo>,
    api_timeout: Duration,
}

impl KubeSandbox {
    fn params(&self) -> AttachParams {
        AttachParams::default()
            .container(TEST_CONTAINER)
            .stdin(false)
            .stdout(true)
            .stderr(true)
            .max_stdout_buf_size(STREAM_BUF)
            .max_stderr_buf_size(STREAM_BUF)
    }

    /// Run a small helper script and return its output when it exits 0.
    async fn helper(&self, script: &str, args: &[&str]) -> Option<String> {
        let req = ExecRequest::script(script, args, self.api_timeout);
        match self.exec(req).await {
            Ok(out) if out.ok() => Some(out.output),
            _ => None,
        }
    }
}

#[async_trait]
impl Sandbox for KubeSandbox {
    fn id(&self) -> &str {
        &self.name
    }

    fn image(&self) -> Option<ImageInfo> {
        self.image.clone()
    }

    async fn exec(&self, req: ExecRequest) -> Result<ExecOutput, SandboxError> {
        let started = Instant::now();
        let argv = exec_argv(&req);
        let ap = self.params();
        let run = async {
            let mut attached = self
                .pods
                .exec(&self.name, argv, &ap)
                .await
                .map_err(|e| kube_error("exec", e))?;
            let (stdout, stderr, status) =
                (attached.stdout(), attached.stderr(), attached.take_status());
            let (out, err) = tokio::join!(
                async {
                    match stdout {
                        Some(s) => Some(read_capped(s, EXEC_HEAD, EXEC_TAIL).await),
                        None => None,
                    }
                },
                read_opt(stderr, 16 * 1024),
            );
            let status = match status {
                Some(s) => s.await,
                None => None,
            };
            let _ = attached.join().await;
            Ok::<_, SandboxError>((out, err, status))
        };
        match tokio::time::timeout(req.timeout, run).await {
            Ok(Ok((out, err, status))) => {
                let code = exit_code(status.as_ref()).map_err(|detail| SandboxError::Command {
                    command: "exec".into(),
                    detail,
                })?;
                let mut output = out.map(|o| o.into_string()).unwrap_or_default();
                if !err.trim().is_empty() {
                    output.push_str(&err);
                }
                Ok(ExecOutput {
                    exit_code: code,
                    output,
                    timed_out: false,
                    duration: started.elapsed(),
                })
            }
            Ok(Err(e)) => Err(e),
            Err(_) => {
                // The process keeps running when the stream ends: stop the
                // whole system.
                delete_pod(&self.pods, &self.name, self.api_timeout).await;
                Ok(ExecOutput {
                    exit_code: None,
                    output: String::new(),
                    timed_out: true,
                    duration: started.elapsed(),
                })
            }
        }
    }

    async fn read_file(&self, path: &str, max: u64) -> Result<Option<Vec<u8>>, SandboxError> {
        let argv = ExecRequest::script(READ_FILE, &[path], self.api_timeout).argv;
        let ap = self.params();
        let run = async {
            let mut attached = self
                .pods
                .exec(&self.name, argv, &ap)
                .await
                .map_err(|e| kube_error("exec", e))?;
            let (stdout, stderr, status) =
                (attached.stdout(), attached.stderr(), attached.take_status());
            let Some(mut stdout) = stdout else {
                return Ok(None);
            };
            let read = async {
                let mut buf = Vec::new();
                let mut chunk = vec![0u8; STREAM_BUF];
                loop {
                    match stdout.read(&mut chunk).await {
                        Ok(0) => return Some(buf),
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.len() as u64 > max {
                                return None;
                            }
                        }
                        Err(_) => return None,
                    }
                }
            };
            let (data, _) = tokio::join!(read, read_opt(stderr, 4096));
            let Some(data) = data else {
                // Too large: stop the stream.
                attached.abort();
                return Ok(None);
            };
            let status = match status {
                Some(s) => s.await,
                None => None,
            };
            let _ = attached.join().await;
            Ok(match exit_code(status.as_ref()) {
                Ok(Some(0)) => Some(data),
                _ => None,
            })
        };
        tokio::time::timeout(self.api_timeout, run)
            .await
            .unwrap_or(Ok(None))
    }

    async fn cpu_percent(&self) -> Result<Option<f64>, SandboxError> {
        let Some(first) = self.helper(CPU_USAGE, &[]).await else {
            return Ok(None);
        };
        let t0 = Instant::now();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let Some(second) = self.helper(CPU_USAGE, &[]).await else {
            return Ok(None);
        };
        let (Some(a), Some(b)) = (parse_cpu_usage(&first), parse_cpu_usage(&second)) else {
            return Ok(None);
        };
        let wall = t0.elapsed().as_micros().max(1) as f64;
        Ok(Some(b.saturating_sub(a) as f64 / wall * 100.0))
    }

    async fn processes(&self) -> String {
        match self.helper(PROCESS_LIST, &[]).await {
            Some(out) => out.chars().take(4000).collect(),
            None => "(process list failed)".into(),
        }
    }

    async fn kill(&self) {
        delete_pod(&self.pods, &self.name, self.api_timeout).await;
    }

    async fn destroy(&self) {
        delete_pod(&self.pods, &self.name, self.api_timeout).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> PodSettings {
        PodSettings {
            agent_name: "my-cluster".into(),
            stage_image: "ghcr.io/distroproof/agent:0.2.0".into(),
            runtime_class: None,
            limits: [
                ("cpu", "2"),
                ("memory", "2Gi"),
                ("ephemeral-storage", "10Gi"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .into(),
            requests: BTreeMap::new(),
            node_selector: BTreeMap::new(),
            tolerations: Vec::new(),
            image_pull_secrets: Vec::new(),
            image_pull_policy: "Always".into(),
            user_namespace: false,
            tmp_bytes: 1 << 30,
            nameservers: Vec::new(),
            labels: BTreeMap::new(),
            annotations: BTreeMap::new(),
        }
    }

    fn spec() -> SandboxSpec {
        SandboxSpec {
            target_id: 42,
            image: "debian:12".into(),
            max_duration: Duration::from_secs(1800),
        }
    }

    fn json(pod: &Pod) -> serde_json::Value {
        serde_json::to_value(pod).unwrap()
    }

    #[test]
    fn pods_are_labelled_for_cleanup() {
        let pod = pod_manifest("dp-t42-abc", &spec(), &settings());
        let labels = pod.metadata.labels.unwrap();
        assert_eq!(labels[LABEL_MANAGED_BY], "distroproof-agent");
        assert_eq!(labels[LABEL_ROLE], "test");
        assert_eq!(labels[LABEL_AGENT], "my-cluster");
        assert_eq!(labels[LABEL_TARGET], "42");
        assert_eq!(
            pod.metadata.annotations.unwrap()[ANNOTATION_AGENT_NAME],
            "my-cluster"
        );
    }

    #[test]
    fn pods_are_locked_down() {
        let v = json(&pod_manifest("dp-t42-abc", &spec(), &settings()));
        let s = &v["spec"];
        assert_eq!(s["automountServiceAccountToken"], false);
        assert_eq!(s["enableServiceLinks"], false);
        assert_eq!(s["hostNetwork"], false);
        assert_eq!(s["hostPID"], false);
        assert_eq!(s["hostIPC"], false);
        assert_eq!(s["restartPolicy"], "Never");
        assert_eq!(s["shareProcessNamespace"], true);
        assert_eq!(
            s["securityContext"]["seccompProfile"]["type"],
            "RuntimeDefault"
        );
        assert_eq!(s["activeDeadlineSeconds"], 1800 + 900);
        assert!(s.get("runtimeClassName").is_none());
        assert!(s.get("hostUsers").is_none());

        let test = &s["containers"][0];
        assert_eq!(test["name"], "test");
        assert_eq!(test["image"], "debian:12");
        assert_eq!(
            test["command"],
            serde_json::json!(["tail", "-f", "/dev/null"])
        );
        let sc = &test["securityContext"];
        assert_eq!(sc["privileged"], false);
        assert_eq!(sc["allowPrivilegeEscalation"], false);
        assert_eq!(sc["runAsUser"], 0);
        assert_eq!(sc["capabilities"]["drop"], serde_json::json!(["ALL"]));
        let added: Vec<&str> = sc["capabilities"]["add"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        for cap in [
            "NET_RAW",
            "MKNOD",
            "AUDIT_WRITE",
            "SYS_ADMIN",
            "SYS_PTRACE",
            "NET_ADMIN",
        ] {
            assert!(!added.contains(&cap), "{cap} added");
        }
        assert!(added.contains(&"CHOWN") && added.contains(&"SETUID"));
        let limits = &test["resources"]["limits"];
        assert_eq!(limits["cpu"], "2");
        assert_eq!(limits["memory"], "2Gi");
        assert_eq!(limits["ephemeral-storage"], "10Gi");

        let stage = &s["initContainers"][0];
        assert_eq!(stage["image"], "ghcr.io/distroproof/agent:0.2.0");
        assert_eq!(stage["stdin"], true);
        assert_eq!(stage["stdinOnce"], true);
        assert_eq!(stage["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(
            stage["securityContext"]["capabilities"]["drop"],
            serde_json::json!(["ALL"])
        );
        assert!(stage["securityContext"]["capabilities"]
            .get("add")
            .is_none());

        // Only emptyDirs: nothing from the node.
        let text = v.to_string();
        for forbidden in [
            "hostPath",
            "\"privileged\":true",
            "Unconfined",
            "docker.sock",
        ] {
            assert!(!text.contains(forbidden), "{forbidden} in {text}");
        }
        let volumes = s["volumes"].as_array().unwrap();
        assert_eq!(volumes.len(), 2);
        assert!(volumes.iter().all(|v| v.get("emptyDir").is_some()));
        assert_eq!(volumes[1]["emptyDir"]["medium"], "Memory");
        assert_eq!(volumes[1]["emptyDir"]["sizeLimit"], "1073741824");
    }

    #[test]
    fn optional_settings_reach_the_pod() {
        let mut s = settings();
        s.runtime_class = Some("gvisor".into());
        s.user_namespace = true;
        s.node_selector.insert("pool".into(), "tests".into());
        s.image_pull_secrets.push("regcred".into());
        s.nameservers = vec!["1.1.1.1".into()];
        s.requests.insert("cpu".into(), "500m".into());
        s.tolerations = tolerations(&[serde_json::json!({
            "key": "dedicated", "operator": "Equal", "value": "tests",
            "effect": "NoExecute", "tolerationSeconds": 300.0
        })])
        .unwrap();
        let v = json(&pod_manifest("p", &spec(), &s));
        let spec = &v["spec"];
        assert_eq!(spec["runtimeClassName"], "gvisor");
        assert_eq!(spec["hostUsers"], false);
        assert_eq!(spec["nodeSelector"]["pool"], "tests");
        assert_eq!(spec["imagePullSecrets"][0]["name"], "regcred");
        assert_eq!(spec["dnsPolicy"], "None");
        assert_eq!(spec["dnsConfig"]["nameservers"][0], "1.1.1.1");
        assert_eq!(spec["tolerations"][0]["tolerationSeconds"], 300);
        assert_eq!(
            spec["containers"][0]["resources"]["requests"]["cpu"],
            "500m"
        );
    }

    #[test]
    fn agent_labels_are_valid_label_values() {
        assert_eq!(agent_label("my-cluster"), "my-cluster");
        for name in ["My Cluster (prod)", "-x-", &"a".repeat(100), "ü", ""] {
            let l = agent_label(name);
            assert!(l.len() <= 63, "{l}");
            assert!(
                l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "{l}"
            );
            assert!(l.as_bytes()[0].is_ascii_alphanumeric(), "{l}");
            assert!(l.as_bytes()[l.len() - 1].is_ascii_alphanumeric(), "{l}");
        }
        assert_ne!(agent_label("a b"), agent_label("a-b"));
    }

    #[test]
    fn exec_argv_passes_env_and_workdir_as_arguments() {
        let req = ExecRequest::script("echo hi", &["x"], Duration::from_secs(1));
        assert_eq!(exec_argv(&req), req.argv);
        let req = req.env("A", "$(rm -rf /)").workdir("/dp");
        let argv = exec_argv(&req);
        assert_eq!(argv[0], "/bin/sh");
        assert_eq!(&argv[4..9], ["1", "/dp", "A", "$(rm -rf /)", "/bin/sh"]);
        assert!(!argv[2].contains("rm -rf"));
    }

    #[test]
    fn exit_codes_come_from_the_status() {
        let status = |v: serde_json::Value| serde_json::from_value::<Status>(v).unwrap();
        let ok = status(serde_json::json!({"status": "Success"}));
        assert_eq!(exit_code(Some(&ok)), Ok(Some(0)));
        let failed = status(serde_json::json!({
            "status": "Failure", "reason": "NonZeroExitCode",
            "message": "command terminated with non-zero exit code: error executing command [sh -c exit 42], exit code 42",
            "details": {"causes": [{"reason": "ExitCode", "message": "42"}]}
        }));
        assert_eq!(exit_code(Some(&failed)), Ok(Some(42)));
        let broken = status(serde_json::json!({
            "status": "Failure", "reason": "InternalError",
            "message": "exec: \"nope\": executable file not found in $PATH"
        }));
        assert!(exit_code(Some(&broken)).unwrap_err().contains("not found"));
        assert_eq!(exit_code(None), Ok(None));
    }

    #[test]
    fn reads_cgroup_cpu_usage() {
        assert_eq!(parse_cpu_usage("usec 1500\n"), Some(1500));
        assert_eq!(parse_cpu_usage("nsec 3000000\n"), Some(3000));
        assert_eq!(parse_cpu_usage(""), None);
    }

    #[test]
    fn start_failures_are_recognised() {
        let pod: Pod = serde_json::from_value(serde_json::json!({
            "status": {"phase": "Pending", "containerStatuses": [{
                "name": "test", "image": "nope:1", "imageID": "", "ready": false, "restartCount": 0,
                "state": {"waiting": {"reason": "ErrImagePull", "message": "not found"}}
            }]}
        }))
        .unwrap();
        assert!(start_failure(&pod).unwrap().contains("ErrImagePull"));

        let pending: Pod = serde_json::from_value(serde_json::json!({
            "status": {"phase": "Pending", "conditions": [{
                "type": "PodScheduled", "status": "False", "reason": "Unschedulable",
                "message": "0/3 nodes are available: 3 Insufficient memory."
            }]}
        }))
        .unwrap();
        assert_eq!(start_failure(&pending), None);
        assert_eq!(
            unschedulable(&pending).as_deref(),
            Some("0/3 nodes are available: 3 Insufficient memory.")
        );
        assert!(not_scheduled(&pending));
        assert_eq!(unschedulable(&pod), None);
        assert!(!not_scheduled(&pod));
        assert!(pod_progress(&pending).contains("Insufficient memory"));

        // Scheduling gates are not the scheduler's verdict.
        let gated: Pod = serde_json::from_value(serde_json::json!({
            "status": {"phase": "Pending", "conditions": [{
                "type": "PodScheduled", "status": "False", "reason": "SchedulingGated",
                "message": "Scheduling is blocked due to non-empty scheduling gates"
            }]}
        }))
        .unwrap();
        assert_eq!(unschedulable(&gated), None);
        assert!(not_scheduled(&gated));
        let bare: Pod = serde_json::from_value(serde_json::json!({
            "status": {"phase": "Pending", "conditions": [{
                "type": "PodScheduled", "status": "False", "reason": "Unschedulable"
            }]}
        }))
        .unwrap();
        assert_eq!(
            unschedulable(&bare).as_deref(),
            Some("no node fits the pod")
        );
        let detail = unschedulable_detail(
            "0/1 nodes are available: 1 Insufficient cpu.",
            Duration::from_secs(30),
        );
        assert!(detail.contains("within 30s: 0/1 nodes are available: 1 Insufficient cpu."));
        assert!(detail.contains("tests.scheduleTimeout"));

        let running: Pod = serde_json::from_value(serde_json::json!({
            "status": {"phase": "Running", "containerStatuses": [{
                "name": "test", "image": "debian:12",
                "imageID": "docker.io/library/debian@sha256:abc", "ready": true, "restartCount": 0,
                "state": {"running": {}}
            }]}
        }))
        .unwrap();
        assert!(test_running(&running));
        let info = image_info(&running, "debian:12").unwrap();
        assert_eq!(
            info.digest.as_deref(),
            Some("docker.io/library/debian@sha256:abc")
        );
    }
}
