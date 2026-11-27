//! Docker backend: one locked-down container per target, driven through the
//! docker CLI. The CLI keeps this small and its behaviour is easy to check
//! by hand on the box (`docker inspect`, `docker exec`); bollard would add
//! a large dependency tree for the same handful of calls.
//!
//! Isolation (see README "Security model"): the daemon runs with
//! userns-remap, so root in a container is an unprivileged host uid; the
//! container gets the default seccomp and AppArmor profiles,
//! no-new-privileges, a reduced capability set, memory/swap/CPU/pids/nofile
//! limits, a size-limited /tmp, no host mounts and no Docker socket, on a
//! dedicated bridge whose egress the distroproof-firewall unit filters.
//! With `runtime = "runsc"` the container runs under gVisor: its system
//! calls go to gVisor's user-space kernel instead of the host kernel (see
//! README "Kernel isolation (gVisor)").

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::capture::read_capped;
use super::{Backend, ExecOutput, ExecRequest, ImageInfo, Sandbox, SandboxError, SandboxSpec};
use crate::config::{Config, Limits, Timeouts};

/// Label on every container (and the network) this runner creates.
pub const LABEL: &str = "com.distroproof.agent";
const LABEL_TARGET: &str = "com.distroproof.target";
const LABEL_CREATED: &str = "com.distroproof.created";

/// Keep this much of each command's output (head + tail).
const EXEC_HEAD: usize = 300 * 1024;
const EXEC_TAIL: usize = 300 * 1024;

/// A container older than this is a leftover (the longest test is 30 min).
const LEFTOVER_AGE: Duration = Duration::from_secs(60 * 60);

/// Capabilities removed from Docker's default set. Kept on purpose:
/// CHOWN, DAC_OVERRIDE, FOWNER, FSETID, SETUID, SETGID (package managers
/// unpack files for many owners and set setuid bits), SETFCAP (package
/// scripts run setcap), SYS_CHROOT (some package managers run scripts in a
/// chroot), KILL, NET_BIND_SERVICE, SETPCAP (harmless inside a user
/// namespace). Removed: raw sockets, device nodes, audit.
pub const DROPPED_CAPS: &[&str] = &["NET_RAW", "MKNOD", "AUDIT_WRITE"];

pub struct DockerBackend {
    network: String,
    bridge: String,
    runtime: Option<String>,
    /// gVisor: its own network stack and process table (see DockerSandbox).
    gvisor: bool,
    /// Written to /etc/resolv.conf under gVisor.
    nameservers: Vec<String>,
    limits: Limits,
    timeouts: Timeouts,
}

impl DockerBackend {
    pub fn new(config: &Config) -> Self {
        Self {
            network: config.network.clone(),
            bridge: config.bridge.clone(),
            runtime: config.runtime.clone(),
            gvisor: config.runtime.as_deref() == Some(GVISOR_RUNTIME),
            nameservers: if config.dns.is_empty() {
                host_nameservers()
            } else {
                config.dns.clone()
            },
            limits: config.limits.clone(),
            timeouts: config.timeouts.clone(),
        }
    }

    /// Name servers the test systems get under gVisor (empty under runc:
    /// Docker's embedded DNS serves them).
    pub fn gvisor_nameservers(&self) -> &[String] {
        if self.gvisor {
            &self.nameservers
        } else {
            &[]
        }
    }

    fn cli_timeout(&self) -> Duration {
        Duration::from_secs(self.timeouts.docker_cli)
    }

    async fn ensure_network(&self) -> Result<(), SandboxError> {
        let inspect = docker(&["network", "inspect", &self.network], self.cli_timeout()).await?;
        if inspect.status == 0 {
            return Ok(());
        }
        let bridge_opt = format!("com.docker.network.bridge.name={}", self.bridge);
        let label = format!("{LABEL}=1");
        docker(
            &[
                "network",
                "create",
                "--driver",
                "bridge",
                "--opt",
                &bridge_opt,
                "--opt",
                "com.docker.network.bridge.enable_icc=false",
                "--label",
                &label,
                &self.network,
            ],
            self.cli_timeout(),
        )
        .await?
        .check("docker network create")?;
        tracing::info!(network = %self.network, bridge = %self.bridge, "created test network");
        Ok(())
    }

    async fn remove(&self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        let mut args = vec!["rm", "-f", "-v"];
        args.extend(ids.iter().map(String::as_str));
        match docker(&args, self.cli_timeout())
            .await
            .and_then(|o| o.check("docker rm"))
        {
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "removing containers failed"),
        }
    }

    /// (id, created unix time) of this runner's containers matching filter.
    async fn list(&self, filter: &str) -> Result<Vec<(String, u64)>, SandboxError> {
        let format = format!("{{{{.ID}}}} {{{{.Label \"{LABEL_CREATED}\"}}}}");
        let out = docker(
            &["ps", "-a", "--filter", filter, "--format", &format],
            self.cli_timeout(),
        )
        .await?
        .check("docker ps")?;
        Ok(out
            .stdout
            .lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                let id = parts.next()?.to_string();
                let created = parts.next().and_then(|c| c.parse().ok()).unwrap_or(0);
                Some((id, created))
            })
            .collect())
    }
}

#[async_trait]
impl Backend for DockerBackend {
    fn name(&self) -> &'static str {
        "docker"
    }

    async fn ready(&self) -> Result<(), SandboxError> {
        let version = docker(
            &["version", "--format", "{{.Server.Version}}"],
            self.cli_timeout(),
        )
        .await?
        .check("docker version")?;
        if let Some(runtime) = &self.runtime {
            let runtimes = docker(
                &["info", "--format", "{{json .Runtimes}}"],
                self.cli_timeout(),
            )
            .await?
            .check("docker info")?;
            if !runtime_registered(&runtimes.stdout, runtime) {
                return Err(SandboxError::Command {
                    command: "docker info".into(),
                    detail: format!(
                        "runtime {runtime} is not registered in /etc/docker/daemon.json"
                    ),
                });
            }
        }
        tracing::info!(
            docker = %version.stdout.trim(),
            runtime = self.runtime.as_deref().unwrap_or("default"),
            "docker backend ready"
        );
        self.ensure_network().await
    }

    async fn has_image(&self, image: &str) -> Result<Option<ImageInfo>, SandboxError> {
        let out = docker(
            &[
                "image",
                "inspect",
                "--format",
                "{{.Id}} {{range .RepoDigests}}{{.}} {{end}}",
                image,
            ],
            self.cli_timeout(),
        )
        .await?;
        if out.status != 0 {
            return Ok(None);
        }
        let mut parts = out.stdout.split_whitespace();
        let id = parts.next().unwrap_or("").to_string();
        Ok(Some(ImageInfo {
            reference: image.to_string(),
            id,
            digest: parts.next().map(str::to_string),
        }))
    }

    async fn ensure_image(&self, image: &str) -> Result<ImageInfo, SandboxError> {
        if let Some(info) = self.has_image(image).await? {
            return Ok(info);
        }
        tracing::info!(image, "pulling missing image");
        docker(
            &["pull", "-q", image],
            Duration::from_secs(self.timeouts.image_pull),
        )
        .await?
        .check("docker pull")?;
        self.has_image(image)
            .await?
            .ok_or_else(|| SandboxError::Command {
                command: "docker pull".into(),
                detail: format!("{image} is still missing after the pull"),
            })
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
        let created = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let args = create_args(
            &name,
            spec,
            &self.network,
            self.runtime.as_deref(),
            &self.limits,
            created,
        );
        let args_ref: Vec<&str> = args.iter().map(String::as_str).collect();
        let start_timeout = Duration::from_secs(self.timeouts.container_start);
        docker(&args_ref, start_timeout)
            .await?
            .check("docker create")?;

        let mut container = DockerSandbox {
            name,
            cli_timeout: self.cli_timeout(),
            own_process_view: self.gvisor,
            ip: None,
            started: String::new(),
        };
        // Copy the package in before start: nothing from the host is mounted.
        let src = format!("{}/.", host_dir.display());
        let dest = format!("{}:/dp", container.name);
        let started = async {
            docker(&["cp", &src, &dest], start_timeout)
                .await?
                .check("docker cp")?;
            container.started = journal_time(SystemTime::now());
            docker(&["start", &container.name], start_timeout)
                .await?
                .check("docker start")?;
            if self.gvisor {
                container
                    .set_nameservers(&self.nameservers, start_timeout)
                    .await?;
            }
            docker(
                &[
                    "container",
                    "inspect",
                    "--format",
                    "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                    &container.name,
                ],
                start_timeout,
            )
            .await?
            .check("docker inspect")
        }
        .await;
        match started {
            Ok(out) => {
                container.ip = out.stdout.split_whitespace().next().map(String::from);
                Ok(Box::new(container))
            }
            Err(e) => {
                container.destroy().await;
                Err(e)
            }
        }
    }

    async fn cleanup_target(&self, target_id: u64) {
        let filter = format!("label={LABEL_TARGET}={target_id}");
        match self.list(&filter).await {
            Ok(list) => {
                let ids: Vec<String> = list.into_iter().map(|(id, _)| id).collect();
                self.remove(&ids).await;
            }
            Err(e) => tracing::warn!(target = target_id, error = %e, "listing containers failed"),
        }
    }

    async fn janitor(&self) -> Result<usize, SandboxError> {
        let ids: Vec<String> = self
            .list(&format!("label={LABEL}"))
            .await?
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        self.remove(&ids).await;
        Ok(ids.len())
    }

    async fn maintain(&self, images: &[String]) -> Result<(), SandboxError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let old: Vec<String> = self
            .list(&format!("label={LABEL}"))
            .await?
            .into_iter()
            .filter(|(_, created)| now.saturating_sub(*created) > LEFTOVER_AGE.as_secs())
            .map(|(id, _)| id)
            .collect();
        if !old.is_empty() {
            tracing::warn!(count = old.len(), "removing old leftover test containers");
            self.remove(&old).await;
        }

        let mut failed = Vec::new();
        for image in images {
            let pull = docker(
                &["pull", "-q", image],
                Duration::from_secs(self.timeouts.image_pull),
            )
            .await
            .and_then(|o| o.check("docker pull"));
            match pull {
                Ok(_) => {
                    let digest = self
                        .has_image(image)
                        .await
                        .ok()
                        .flatten()
                        .map(|i| i.describe());
                    tracing::info!(
                        image,
                        digest = digest.as_deref().unwrap_or("?"),
                        "image up to date"
                    );
                }
                Err(e) => {
                    tracing::error!(image, error = %e, "image pull failed");
                    failed.push(image.clone());
                }
            }
        }

        for args in [
            &[
                "container",
                "prune",
                "-f",
                "--filter",
                "label=com.distroproof.agent",
            ][..],
            &["image", "prune", "-f"][..],
            &["builder", "prune", "-f"][..],
            &["volume", "prune", "-f"][..],
        ] {
            match docker(args, Duration::from_secs(600)).await {
                Ok(out) => {
                    let last = out.stdout.lines().last().unwrap_or("").to_string();
                    tracing::info!(command = %args.join(" "), result = %last, "pruned");
                }
                Err(e) => tracing::warn!(error = %e, "prune failed"),
            }
        }

        if failed.is_empty() {
            Ok(())
        } else {
            Err(SandboxError::Command {
                command: "docker pull".into(),
                detail: format!("could not pull {}", failed.join(", ")),
            })
        }
    }
}

/// `docker create` arguments for one target's container.
pub fn create_args(
    name: &str,
    spec: &SandboxSpec,
    network: &str,
    runtime: Option<&str>,
    limits: &Limits,
    created: u64,
) -> Vec<String> {
    let mut args: Vec<String> = vec!["create".into(), "--name".into(), name.into()];
    let mut push = |a: &str, b: String| {
        args.push(a.into());
        args.push(b);
    };
    push("--label", format!("{LABEL}=1"));
    push("--label", format!("{LABEL_TARGET}={}", spec.target_id));
    push("--label", format!("{LABEL_CREATED}={created}"));
    push("--hostname", "distroproof-test".into());
    push("--network", network.into());
    if let Some(runtime) = runtime {
        push("--runtime", runtime.into());
    }
    push("--memory", limits.memory.clone());
    push("--memory-swap", limits.memory_swap.clone());
    push("--cpus", limits.cpus.clone());
    push("--pids-limit", limits.pids.to_string());
    push("--security-opt", "no-new-privileges".into());
    for cap in DROPPED_CAPS {
        push("--cap-drop", (*cap).into());
    }
    // exec: AppImages extract themselves into /tmp and run from there.
    push(
        "--tmpfs",
        format!(
            "/tmp:rw,exec,nosuid,nodev,size={},mode=1777",
            limits.tmp_size
        ),
    );
    push("--ulimit", format!("nofile={0}:{0}", limits.nofile));
    push("--log-driver", "none".into());
    push("--entrypoint", "tail".into());
    args.push("--init".into());
    args.push(spec.image.clone());
    args.push("-f".into());
    args.push("/dev/null".into());
    args
}

pub struct DockerSandbox {
    name: String,
    cli_timeout: Duration,
    /// The runtime keeps its own process table (gVisor), so `docker top`
    /// cannot see the processes; ask inside the system instead.
    own_process_view: bool,
    /// The system's address on the test network.
    ip: Option<String>,
    /// When the system started, for journalctl --since.
    started: String,
}

impl DockerSandbox {
    /// gVisor's network stack cannot reach Docker's embedded DNS server
    /// (127.0.0.11 is served from the host side of the container's network
    /// namespace), so point the system at the upstream servers directly.
    async fn set_nameservers(
        &self,
        nameservers: &[String],
        timeout: Duration,
    ) -> Result<(), SandboxError> {
        if nameservers.is_empty() {
            return Err(SandboxError::Command {
                command: "resolv.conf".into(),
                detail: "no IPv4 name servers on the host; set dns in the config".into(),
            });
        }
        let args: Vec<&str> = nameservers.iter().map(String::as_str).collect();
        let out = self
            .exec(ExecRequest::script(WRITE_RESOLV_CONF, &args, timeout))
            .await?;
        if out.ok() {
            Ok(())
        } else {
            Err(SandboxError::Command {
                command: "resolv.conf".into(),
                detail: format!("could not write /etc/resolv.conf: {}", out.output.trim()),
            })
        }
    }
}

#[async_trait]
impl Sandbox for DockerSandbox {
    fn id(&self) -> &str {
        &self.name
    }

    async fn exec(&self, req: ExecRequest) -> Result<ExecOutput, SandboxError> {
        let mut cmd = Command::new("docker");
        cmd.arg("exec");
        for (k, v) in &req.env {
            cmd.arg("-e").arg(format!("{k}={v}"));
        }
        if let Some(dir) = &req.workdir {
            cmd.arg("-w").arg(dir);
        }
        cmd.arg(&self.name).args(&req.argv);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let started = Instant::now();
        let mut child = cmd.spawn().map_err(|source| SandboxError::Spawn {
            command: "docker exec".into(),
            source,
        })?;
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            return Err(SandboxError::Command {
                command: "docker exec".into(),
                detail: "no output pipes".into(),
            });
        };

        let collect = async {
            let (out, err) = tokio::join!(
                read_capped(stdout, EXEC_HEAD, EXEC_TAIL),
                read_capped(stderr, 16 * 1024, 16 * 1024),
            );
            let status = child.wait().await;
            (out, err, status)
        };

        match tokio::time::timeout(req.timeout, collect).await {
            Ok((out, err, status)) => {
                let status = status.map_err(|source| SandboxError::Spawn {
                    command: "docker exec".into(),
                    source,
                })?;
                let code = status.code();
                let err = err.into_string();
                // The CLI's own stderr (in-container output is folded into
                // stdout). 125-127 with a daemon/runtime message means the
                // exec never ran.
                if matches!(code, Some(125..=127) | None) && is_docker_failure(&err) {
                    return Err(SandboxError::Command {
                        command: "docker exec".into(),
                        detail: err.trim().to_string(),
                    });
                }
                let mut output = out.into_string();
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
            Err(_) => {
                // The exec'd process keeps running after the CLI is killed,
                // so stop the whole container.
                if let Err(e) = docker(&["kill", &self.name], self.cli_timeout).await {
                    tracing::warn!(container = %self.name, error = %e, "docker kill after timeout failed");
                }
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
        let src = format!("{}:{}", self.name, path);
        let mut child = Command::new("docker")
            .args(["cp", &src, "-"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|source| SandboxError::Spawn {
                command: "docker cp".into(),
                source,
            })?;
        let Some(mut stdout) = child.stdout.take() else {
            return Ok(None);
        };
        let limit = max + 64 * 1024;
        let mut buf = Vec::new();
        let read = tokio::time::timeout(self.cli_timeout, async {
            let mut chunk = vec![0u8; 64 * 1024];
            loop {
                let n = stdout.read(&mut chunk).await?;
                if n == 0 {
                    return Ok::<bool, std::io::Error>(true);
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() as u64 > limit {
                    return Ok(false);
                }
            }
        })
        .await;
        if !matches!(read, Ok(Ok(true))) {
            let _ = child.kill().await;
            return Ok(None);
        }
        if !child.wait().await.map(|s| s.success()).unwrap_or(false) {
            return Ok(None);
        }
        Ok(first_regular_file(&buf, max))
    }

    async fn disk_usage(&self) -> Result<Option<u64>, SandboxError> {
        // SizeRw: bytes in the container's writable layer (the daemon walks
        // it; cheap enough every few seconds for a handful of containers).
        let out = docker(
            &[
                "container",
                "inspect",
                "--size",
                "--format",
                "{{.SizeRw}}",
                &self.name,
            ],
            self.cli_timeout,
        )
        .await?
        .check("docker inspect --size")?;
        Ok(out.stdout.trim().parse().ok())
    }

    async fn cpu_percent(&self) -> Result<Option<f64>, SandboxError> {
        let out = docker(
            &[
                "stats",
                "--no-stream",
                "--format",
                "{{.CPUPerc}}",
                &self.name,
            ],
            self.cli_timeout,
        )
        .await?
        .check("docker stats")?;
        Ok(parse_percent(&out.stdout))
    }

    async fn processes(&self) -> String {
        if self.own_process_view {
            let req = ExecRequest::script(PROCESS_LIST, &[], self.cli_timeout);
            return match self.exec(req).await {
                Ok(out) => out.output.chars().take(4000).collect(),
                Err(e) => format!("(process list failed: {e})"),
            };
        }
        match docker(
            &["top", &self.name, "-eo", "pid,pcpu,etime,args"],
            self.cli_timeout,
        )
        .await
        {
            Ok(out) if out.status == 0 => out.stdout.chars().take(4000).collect(),
            Ok(out) => format!("(docker top failed: {})", out.stderr.trim()),
            Err(e) => format!("(docker top failed: {e})"),
        }
    }

    async fn blocked_mining(&self) -> Vec<String> {
        let Some(ip) = &self.ip else {
            return Vec::new();
        };
        let since = format!("@{}", self.started);
        let out = cli(
            "journalctl",
            &[
                "-k",
                "-q",
                "--no-pager",
                "-o",
                "cat",
                "--since",
                &since,
                "--grep",
                crate::guard::MINING_LOG_PREFIX,
            ],
            self.cli_timeout,
        )
        .await;
        match out {
            Ok(out) => crate::guard::mining_log_hits(&out.stdout, ip),
            Err(e) => {
                tracing::warn!(error = %e, "reading the firewall's kernel log failed");
                Vec::new()
            }
        }
    }

    async fn kill(&self) {
        if let Err(e) = docker(&["kill", &self.name], self.cli_timeout).await {
            tracing::warn!(container = %self.name, error = %e, "docker kill failed");
        }
    }

    async fn destroy(&self) {
        if let Err(e) = docker(&["rm", "-f", "-v", &self.name], self.cli_timeout)
            .await
            .and_then(|o| o.check("docker rm"))
        {
            tracing::warn!(container = %self.name, error = %e, "container removal failed; the janitor will retry");
        }
    }
}

/// The name the gVisor runtime is registered under in daemon.json.
pub const GVISOR_RUNTIME: &str = "runsc";

/// The host's upstream IPv4 name servers (what Docker's embedded DNS
/// forwards to), loopback excluded.
fn host_nameservers() -> Vec<String> {
    ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"]
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .map(|text| nameservers_in(&text))
        .find(|n| !n.is_empty())
        .unwrap_or_default()
}

/// IPv4 `nameserver` lines of a resolv.conf, loopback excluded, at most 3.
pub fn nameservers_in(resolv_conf: &str) -> Vec<String> {
    resolv_conf
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|v| v.trim().parse::<std::net::Ipv4Addr>().ok())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .map(|ip| ip.to_string())
        .take(3)
        .collect()
}

/// Writes /etc/resolv.conf: one `nameserver` line per argument.
const WRITE_RESOLV_CONF: &str = r#"{ for ns in "$@"; do echo "nameserver $ns"; done; } > /etc/resolv.conf
"#;

/// Process list from inside the system: `ps` when the image has it, else
/// /proc (shell builtins only).
const PROCESS_LIST: &str = r#"ps -eo pid,pcpu,etime,args 2>/dev/null && exit 0
echo "PID COMMAND"
for d in /proc/[0-9]*; do
  [ -r "$d/comm" ] || continue
  read -r c < "$d/comm" || continue
  echo "${d#/proc/} $c"
done
true
"#;

/// Whether `docker info --format '{{json .Runtimes}}'` lists `name`.
pub fn runtime_registered(runtimes_json: &str, name: &str) -> bool {
    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(runtimes_json.trim())
        .is_ok_and(|m| m.contains_key(name))
}

/// Seconds since the epoch with microseconds, as journalctl --since @…
/// takes it.
fn journal_time(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    format!("{}.{:06}", d.as_secs(), d.subsec_micros())
}

/// "97.53%" -> 97.53
fn parse_percent(s: &str) -> Option<f64> {
    s.trim().trim_end_matches('%').trim().parse().ok()
}

fn is_docker_failure(stderr: &str) -> bool {
    [
        "Error response from daemon",
        "OCI runtime exec failed",
        "Cannot connect to the Docker daemon",
    ]
    .iter()
    .any(|m| stderr.contains(m))
}

/// The first entry of a `docker cp -` tar stream, if it is a regular file
/// of at most `max` bytes.
fn first_regular_file(tar_bytes: &[u8], max: u64) -> Option<Vec<u8>> {
    let mut archive = tar::Archive::new(tar_bytes);
    let mut entry = archive.entries().ok()?.next()?.ok()?;
    if entry.header().entry_type() != tar::EntryType::Regular || entry.size() > max {
        return None;
    }
    let mut data = Vec::with_capacity(entry.size() as usize);
    std::io::Read::read_to_end(&mut entry, &mut data).ok()?;
    Some(data)
}

pub struct CliOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CliOutput {
    fn check(self, command: &str) -> Result<Self, SandboxError> {
        if self.status == 0 {
            Ok(self)
        } else {
            Err(SandboxError::Command {
                command: command.into(),
                detail: self.stderr.trim().chars().take(1000).collect(),
            })
        }
    }
}

/// Run a docker CLI command to completion with a timeout.
pub async fn docker(args: &[&str], timeout: Duration) -> Result<CliOutput, SandboxError> {
    cli("docker", args, timeout).await
}

/// Run a host command with a timeout and collect its output.
pub async fn cli(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<CliOutput, SandboxError> {
    let command = format!("{program} {}", args.first().copied().unwrap_or(""));
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(timeout, child)
        .await
        .map_err(|_| SandboxError::Timeout {
            command: command.clone(),
            seconds: timeout.as_secs(),
        })?
        .map_err(|source| SandboxError::Spawn { command, source })?;
    Ok(CliOutput {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containers_are_locked_down_and_labelled() {
        let spec = SandboxSpec {
            target_id: 42,
            image: "ubuntu:24.04".into(),
        };
        let args = create_args(
            "dp-t42-abc",
            &spec,
            "distroproof-test",
            None,
            &Limits::default(),
            7,
        );
        let joined = args.join(" ");
        for expected in [
            "--label com.distroproof.agent=1",
            "--label com.distroproof.target=42",
            "--hostname distroproof-test",
            "--network distroproof-test",
            "--memory 1536m",
            "--memory-swap 2g",
            "--cpus 1",
            "--pids-limit 512",
            "--security-opt no-new-privileges",
            "--cap-drop NET_RAW",
            "--cap-drop MKNOD",
            "--cap-drop AUDIT_WRITE",
            "--tmpfs /tmp:rw,exec,nosuid,nodev,size=1g,mode=1777",
            "--ulimit nofile=4096:4096",
            "--init",
        ] {
            assert!(joined.contains(expected), "missing {expected} in {joined}");
        }
        for forbidden in [
            "--privileged",
            "-v ",
            "--volume",
            "--mount",
            "docker.sock",
            "--cap-add",
            "seccomp=unconfined",
            "--userns=host",
            "--network host",
            "--pid=",
            "--pid host",
            "--ipc",
        ] {
            assert!(!joined.contains(forbidden), "{forbidden} in {joined}");
        }
        assert!(joined.ends_with("ubuntu:24.04 -f /dev/null"));
        assert!(!joined.contains("--runtime"));
    }

    #[test]
    fn the_configured_runtime_is_used() {
        let spec = SandboxSpec {
            target_id: 42,
            image: "ubuntu:24.04".into(),
        };
        let args = create_args(
            "dp-t42-abc",
            &spec,
            "distroproof-test",
            Some("runsc"),
            &Limits::default(),
            7,
        );
        let joined = args.join(" ");
        assert!(joined.contains("--runtime runsc"), "{joined}");
        assert!(joined.contains("--security-opt no-new-privileges"));
        assert!(joined.ends_with("ubuntu:24.04 -f /dev/null"));
    }

    #[test]
    fn finds_registered_runtimes() {
        let info = r#"{"io.containerd.runc.v2":{"path":"runc"},"runc":{"path":"runc"},"runsc":{"path":"/usr/bin/runsc","runtimeArgs":["--overlay2=none"]}}"#;
        assert!(runtime_registered(info, "runsc"));
        assert!(runtime_registered(&format!("{info}\n"), "runc"));
        assert!(!runtime_registered(info, "kata"));
        assert!(!runtime_registered("garbage", "runsc"));
    }

    #[test]
    fn reads_upstream_name_servers() {
        let conf = "# generated\nnameserver 127.0.0.53\nnameserver 172.239.142.86\nnameserver 2600:3c00::5\nnameserver 9.9.9.9\nsearch x\n";
        assert_eq!(nameservers_in(conf), vec!["172.239.142.86", "9.9.9.9"]);
        assert!(nameservers_in("nameserver 127.0.0.11\n").is_empty());
    }

    #[test]
    fn journal_times_have_microseconds() {
        let t = UNIX_EPOCH + Duration::from_micros(1_700_000_000_000_042);
        assert_eq!(journal_time(t), "1700000000.000042");
    }

    #[test]
    fn reads_the_first_file_of_a_tar_stream() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(5);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, "hello", &b"\x7fELF!"[..])
            .unwrap();
        let bytes = builder.into_inner().unwrap();
        assert_eq!(first_regular_file(&bytes, 100), Some(b"\x7fELF!".to_vec()));
        assert_eq!(first_regular_file(&bytes, 2), None);
        assert_eq!(first_regular_file(b"not a tar", 100), None);
    }

    #[test]
    fn parses_cpu_percent() {
        assert_eq!(parse_percent("97.53%\n"), Some(97.53));
        assert_eq!(parse_percent("0.00%"), Some(0.0));
        assert_eq!(parse_percent("--"), None);
    }

    #[test]
    fn recognises_docker_cli_failures() {
        assert!(is_docker_failure(
            "Error response from daemon: container is not running"
        ));
        assert!(!is_docker_failure("bash: foo: command not found"));
    }
}
