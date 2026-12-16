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

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::capture::read_capped;
use super::{
    Backend, ExecOutput, ExecRequest, ImageInfo, Sandbox, SandboxError, SandboxSpec, PROCESS_LIST,
};
use crate::config::{Config, CustomImages, Limits, Timeouts};
use crate::custom_image::{self, mib, CustomImageError, Reference};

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
    custom: CustomImages,
    /// One file per pulled custom image (its reference), so the image is
    /// removed after its test or, at the latest, by `maintain`.
    custom_dir: PathBuf,
    docker_root: PathBuf,
    min_free_disk_gb: u64,
    /// Running tests per custom image reference.
    custom_in_use: Mutex<HashMap<String, usize>>,
}

impl DockerBackend {
    pub fn new(config: &Config) -> Self {
        Self {
            custom: config.custom_images.clone(),
            custom_dir: config.work_dir.join("custom-images"),
            docker_root: config.docker_root.clone(),
            min_free_disk_gb: config.min_free_disk_gb,
            custom_in_use: Mutex::new(HashMap::new()),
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

impl DockerBackend {
    fn record_path(&self, image: &str) -> PathBuf {
        use sha2::Digest;
        self.custom_dir
            .join(hex::encode(sha2::Sha256::digest(image.as_bytes())))
    }

    /// Custom images pulled and not yet removed: (record file, reference).
    pub fn custom_records(&self) -> Vec<(PathBuf, String)> {
        let Ok(entries) = std::fs::read_dir(&self.custom_dir) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|e| {
                let text = std::fs::read_to_string(e.path()).ok()?;
                let image = text.trim().to_string();
                (!image.is_empty()).then(|| (e.path(), image))
            })
            .collect()
    }

    /// Remove a custom image unless a container still uses it. Returns
    /// whether it is gone.
    async fn remove_custom(&self, image: &str) -> bool {
        match docker(&["image", "rm", image], self.cli_timeout()).await {
            Ok(out) if out.status == 0 || out.stderr.contains("No such image") => {
                let _ = std::fs::remove_file(self.record_path(image));
                tracing::info!(image, "removed custom image");
                true
            }
            Ok(out) => {
                tracing::info!(image, reason = %out.stderr.trim(), "custom image kept for now");
                false
            }
            Err(e) => {
                tracing::warn!(image, error = %e, "removing custom image failed");
                false
            }
        }
    }

    /// Remove every recorded custom image no container uses.
    pub async fn prune_custom_images(&self) -> usize {
        let mut removed = 0;
        for (path, image) in self.custom_records() {
            if self
                .custom_in_use
                .lock()
                .map(|m| m.contains_key(&image))
                .unwrap_or(false)
            {
                continue;
            }
            if self.remove_custom(&image).await {
                removed += 1;
            } else if self.has_image(&image).await.ok().flatten().is_none() {
                let _ = std::fs::remove_file(path);
            }
        }
        removed
    }

    fn free_bytes(&self) -> Option<u64> {
        let root = if self.docker_root.exists() {
            self.docker_root.as_path()
        } else {
            Path::new("/")
        };
        crate::worker::free_disk(root).ok()
    }

    /// Bytes an image takes on disk once unpacked. `image inspect` gives
    /// that with the classic storage drivers but the compressed content
    /// size with the containerd image store, where `image ls` gives the
    /// unpacked size; the larger of both is used.
    pub async fn image_disk_size(&self, image: &str, digest: &str) -> Option<u64> {
        let inspect = docker(
            &["image", "inspect", "--format", "{{.Size}}", image],
            self.cli_timeout(),
        )
        .await
        .ok()
        .and_then(|o| o.stdout.trim().parse::<u64>().ok());
        let listed = docker(
            &[
                "image",
                "ls",
                "--digests",
                "--no-trunc",
                "--format",
                "{{.Digest}} {{.Size}}",
            ],
            self.cli_timeout(),
        )
        .await
        .ok()
        .and_then(|o| {
            o.stdout.lines().find_map(|l| {
                let (d, size) = l.split_once(' ')?;
                (d == digest).then(|| parse_human_size(size)).flatten()
            })
        });
        inspect.max(listed)
    }

    /// Size and platform from the registry, before the pull (public
    /// registries only).
    async fn probe_custom(
        &self,
        r: &Reference,
        image: &str,
        floor: u64,
    ) -> Result<(), CustomImageError> {
        let platform = crate::api::platform();
        let http = custom_image::probe_client(Duration::from_secs(30))?;
        let probe = tokio::time::timeout(
            Duration::from_secs(90),
            custom_image::RegistryClient::new(&http, r).probe(&r.digest_ref(), platform),
        )
        .await
        .map_err(|_| CustomImageError::pull_failed("the registry did not answer in time"))??;
        tracing::info!(
            image = %image,
            compressed_mb = mib(probe.compressed_bytes),
            platform = %probe.platform,
            manifest = %probe.manifest_digest,
            "custom image probed"
        );
        let max = self.custom.max_bytes();
        if probe.compressed_bytes > max {
            return Err(CustomImageError::too_large(format!(
                "the image is {} MiB compressed for {platform}; this runner accepts custom images up to {} MiB",
                mib(probe.compressed_bytes),
                mib(max)
            )));
        }
        if let Some(free) = self.free_bytes() {
            // Unpacked images are usually 2-3 times their compressed size.
            if free < floor.saturating_add(probe.compressed_bytes.saturating_mul(3)) {
                return Err(CustomImageError::pull_failed(format!(
                    "the runner has too little free disk space for this image right now ({} GB free); this is a problem on our side",
                    free / 1_000_000_000
                )));
            }
        }
        Ok(())
    }

    async fn pull_custom(&self, r: &Reference, budget: Duration) -> Result<(), CustomImageError> {
        let image = r.canonical();
        if self.has_image(&image).await.ok().flatten().is_some() {
            tracing::info!(image = %image, "custom image already present");
            return Ok(());
        }
        let floor = self.min_free_disk_gb * 1_000_000_000;
        if r.internal {
            // An internal registry (allow_internal_registries): this host's
            // daemon pulls it inside the team's network. No registry probe
            // (it may be plain http or need the daemon's credentials); the
            // pull is bounded by the disk reserve and max_unpacked_mb.
            tracing::info!(image = %image, "custom image from an internal registry, not probed");
            if self.free_bytes().is_some_and(|f| f < floor) {
                return Err(CustomImageError::pull_failed(
                    "the runner has too little free disk space for a custom image right now",
                ));
            }
        } else {
            self.probe_custom(r, &image, floor).await?;
        }
        std::fs::create_dir_all(&self.custom_dir)
            .and_then(|_| std::fs::write(self.record_path(&image), format!("{image}\n")))
            .map_err(|e| {
                CustomImageError::pull_failed(format!("recording the custom image: {e}"))
            })?;
        let timeout = budget.min(Duration::from_secs(self.timeouts.image_pull));
        let args = ["pull", "-q", image.as_str()];
        let pull = docker(&args, timeout);
        tokio::pin!(pull);
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        let out = loop {
            tokio::select! {
                out = &mut pull => break out,
                _ = tick.tick() => {
                    if self.free_bytes().is_some_and(|f| f < floor) {
                        // Dropping the pull stops the CLI; the daemon then
                        // cancels the pull.
                        return Err(CustomImageError::too_large(format!(
                            "pulling the image filled the runner's disk below its {} GB reserve; the pull was stopped",
                            self.min_free_disk_gb
                        )));
                    }
                }
            }
        };
        match out {
            Ok(o) if o.status == 0 => {}
            Ok(o) => {
                let detail: String = o.stderr.trim().chars().take(500).collect();
                return Err(CustomImageError::pull_failed(format!(
                    "docker pull failed: {detail}"
                )));
            }
            Err(SandboxError::Timeout { seconds, .. }) => {
                return Err(CustomImageError::pull_failed(format!(
                    "the image pull did not finish within {seconds} s"
                )))
            }
            Err(e) => return Err(CustomImageError::pull_failed(e.to_string())),
        }

        let size = self.image_disk_size(&image, &r.digest_ref()).await;
        let max_unpacked = self.custom.max_unpacked_bytes();
        if let Some(size) = size.filter(|s| *s > max_unpacked) {
            return Err(CustomImageError::too_large(format!(
                "the image is {} MiB unpacked; this runner accepts custom images up to {} MiB unpacked",
                mib(size),
                mib(max_unpacked)
            )));
        }
        tracing::info!(image = %image, unpacked_mb = size.map(mib), "custom image pulled");
        Ok(())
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

    async fn prepare_custom_image(
        &self,
        image: &Reference,
        budget: Duration,
    ) -> Result<(), CustomImageError> {
        if let Ok(mut m) = self.custom_in_use.lock() {
            *m.entry(image.canonical()).or_insert(0) += 1;
        }
        let result = self.pull_custom(image, budget).await;
        if result.is_err() {
            self.release_custom_image(image).await;
        }
        result
    }

    async fn release_custom_image(&self, image: &Reference) {
        let image = image.canonical();
        let last = match self.custom_in_use.lock() {
            Ok(mut m) => match m.get_mut(&image) {
                Some(n) if *n > 1 => {
                    *n -= 1;
                    false
                }
                _ => {
                    m.remove(&image);
                    true
                }
            },
            Err(_) => true,
        };
        if last && self.record_path(&image).exists() {
            self.remove_custom(&image).await;
        }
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

        let custom = self.prune_custom_images().await;
        if custom > 0 {
            tracing::info!(removed = custom, "removed custom images");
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

/// Docker's human sizes ("13.4MB", "1.2GB", "512kB", "100B"; decimal
/// units) -> bytes.
pub fn parse_human_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let split = s.find(|c: char| c.is_ascii_alphabetic())?;
    let (num, unit) = s.split_at(split);
    let n: f64 = num.trim().parse().ok()?;
    let mult = match unit.to_ascii_lowercase().as_str() {
        "b" => 1.0,
        "kb" => 1e3,
        "mb" => 1e6,
        "gb" => 1e9,
        "tb" => 1e12,
        _ => return None,
    };
    Some((n * mult) as u64)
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
            max_duration: Duration::from_secs(1800),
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
            max_duration: Duration::from_secs(1800),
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
    fn parses_human_sizes() {
        assert_eq!(parse_human_size("13.4MB"), Some(13_400_000));
        assert_eq!(parse_human_size("1.2GB"), Some(1_200_000_000));
        assert_eq!(parse_human_size("512kB"), Some(512_000));
        assert_eq!(parse_human_size("100B"), Some(100));
        assert_eq!(parse_human_size("N/A"), None);
        assert_eq!(parse_human_size("12"), None);
    }

    #[test]
    fn recognises_docker_cli_failures() {
        assert!(is_docker_failure(
            "Error response from daemon: container is not running"
        ));
        assert!(!is_docker_failure("bash: foo: command not found"));
    }
}
