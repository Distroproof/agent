//! `distroproof-agent doctor`: checks everything the service needs and
//! prints one line per check. Exit code 1 when any check fails. The egress
//! probes start a real container on the test network, so this is also the
//! automated check of the firewall. On the kubernetes backend the host
//! checks (Docker, firewall, kernel log, disk, memory) do not apply; it
//! checks API access and RBAC instead and runs a real test pod.

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use crate::api::{ApiClient, ApiError};
use crate::config::{BackendKind, Config};
use crate::sandbox::docker::{cli, docker, DockerBackend};
use crate::sandbox::kubernetes::KubernetesBackend;
use crate::sandbox::{Backend, ExecRequest, SandboxSpec};
use crate::worker::{available_memory, free_disk};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Warn,
    Fail,
    Skip,
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
}

fn check(name: &str, status: Status, detail: impl Into<String>) -> Check {
    Check {
        name: name.into(),
        status,
        detail: detail.into(),
    }
}

/// Connects to each (host, port) from inside the container and prints
/// "open HOST PORT" or "closed HOST PORT". Inputs are arguments.
const PROBE: &str = r#"if [ -n "$DP_NAMESERVERS" ]; then
  for ns in $DP_NAMESERVERS; do echo "nameserver $ns"; done > /etc/resolv.conf
fi
while [ $# -ge 2 ]; do
  if timeout 5 bash -c 'exec 3<>/dev/tcp/$0/$1' "$1" "$2" 2>/dev/null; then echo "open $1 $2"; else echo "closed $1 $2"; fi
  shift 2
done"#;

/// The host's primary IPv4 address (no packet is sent).
fn host_ip() -> Option<String> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("1.1.1.1:80").ok()?;
    Some(s.local_addr().ok()?.ip().to_string())
}

pub async fn run(config: &Config) -> Vec<Check> {
    let mut checks = Vec::new();
    panel(config, &mut checks).await;
    match config.backend {
        BackendKind::Docker => docker_checks(config, checks).await,
        BackendKind::Kubernetes => {
            kubernetes_checks(config, &mut checks).await;
            checks
        }
        BackendKind::Vm => {
            // SAFETY: geteuid has no preconditions.
            let root = unsafe { libc::geteuid() } == 0;
            checks.push(check(
                "vm backend",
                if root { Status::Ok } else { Status::Fail },
                if root {
                    "tests run on this machine as root (distroproof-agent oneshot)"
                } else {
                    "tests run on this machine as root: run as root"
                },
            ));
            checks
        }
    }
}

/// Token and panel API.
async fn panel(config: &Config, checks: &mut Vec<Check>) {
    match config.token() {
        Ok(token) => {
            checks.push(check("token", Status::Ok, config.token_source()));
            match ApiClient::new(&config.api_url, token, config.api_timeouts()) {
                Ok(api) => match api.ping().await {
                    Ok(p) if p.ok => checks.push(check(
                        "panel API",
                        Status::Ok,
                        format!(
                            "{} accepts the token{}{}",
                            config.api_url,
                            p.agent
                                .map(|a| format!(
                                    " as agent {} ({})",
                                    a.name,
                                    a.scope.unwrap_or_else(|| "global".into())
                                ))
                                .unwrap_or_default(),
                            p.queued
                                .map(|q| format!(", {q} targets queued"))
                                .unwrap_or_default()
                        ),
                    )),
                    Ok(_) => {
                        checks.push(check("panel API", Status::Fail, "ping answered ok=false"))
                    }
                    Err(ApiError::NotFound) => checks.push(check(
                        "panel API",
                        Status::Fail,
                        "404: the panel has no agent API at this URL (check api_url)",
                    )),
                    Err(e) => checks.push(check("panel API", Status::Fail, e.to_string())),
                },
                Err(e) => checks.push(check("panel API", Status::Fail, e.to_string())),
            }
        }
        Err(e) => {
            checks.push(check("token", Status::Fail, e.to_string()));
            checks.push(check("panel API", Status::Skip, "no usable token"));
        }
    }
}

async fn docker_checks(config: &Config, mut checks: Vec<Check>) -> Vec<Check> {
    let t = Duration::from_secs(config.timeouts.docker_cli);
    // Docker.
    let backend = DockerBackend::new(config);
    match backend.ready().await {
        Ok(()) => checks.push(check(
            "docker",
            Status::Ok,
            format!("daemon reachable, network {} ready", config.network),
        )),
        Err(e) => {
            checks.push(check("docker", Status::Fail, e.to_string()));
            return finish(checks, config);
        }
    }
    match docker(&["info", "--format", "{{json .SecurityOptions}}"], t).await {
        Ok(out) => {
            let s = out.stdout;
            let ok = s.contains("name=userns") && s.contains("seccomp");
            checks.push(check(
                "docker isolation",
                if ok { Status::Ok } else { Status::Warn },
                if ok {
                    "userns-remap and seccomp active".to_string()
                } else {
                    format!("expected userns-remap and seccomp, got {}", s.trim())
                },
            ));
        }
        Err(e) => checks.push(check("docker isolation", Status::Warn, e.to_string())),
    }
    checks.push(runtime(config, t).await);

    // Images.
    let mut missing = Vec::new();
    for image in config.images() {
        match backend.has_image(&image).await {
            Ok(Some(_)) => {}
            _ => missing.push(image),
        }
    }
    if missing.is_empty() {
        checks.push(check(
            "images",
            Status::Ok,
            format!("all {} images present", config.images().len()),
        ));
    } else {
        checks.push(check(
            "images",
            Status::Warn,
            format!("missing (pulled on first use): {}", missing.join(", ")),
        ));
    }

    // Firewall rules (needs root to read).
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        let rules = tokio::process::Command::new("iptables")
            .args(["-S", "DOCKER-USER"])
            .output()
            .await;
        match rules {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout);
                let jumps = text.contains(&format!("-i {} -j DISTROPROOF-EGRESS", config.bridge));
                checks.push(check(
                    "firewall rules",
                    if jumps { Status::Ok } else { Status::Fail },
                    if jumps { "DOCKER-USER sends test traffic to DISTROPROOF-EGRESS".to_string() } else { "DISTROPROOF-EGRESS is not hooked into DOCKER-USER: systemctl restart distroproof-firewall".to_string() },
                ));
            }
            Err(e) => checks.push(check("firewall rules", Status::Fail, e.to_string())),
        }
        let chain = tokio::process::Command::new("iptables")
            .args(["-S", "DISTROPROOF-EGRESS"])
            .output()
            .await
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let mining = crate::guard::MINING_PORTS.iter().all(|p| {
            chain
                .lines()
                .any(|l| l.contains("-j DROP") && l.contains(&p.to_string()))
        });
        let limited = chain.contains("dp_syn") && chain.contains("dp_udp");
        let logged = chain.contains(crate::guard::MINING_LOG_PREFIX.trim());
        let ok = mining && limited && logged;
        checks.push(check(
            "abuse rules",
            if ok { Status::Ok } else { Status::Fail },
            if ok {
                "mining-pool ports logged and dropped; new TCP connections and UDP rate-limited".to_string()
            } else {
                "DISTROPROOF-EGRESS lacks the mining-port, log or rate-limit rules: systemctl restart distroproof-firewall".to_string()
            },
        ));
    } else {
        checks.push(check(
            "firewall rules",
            Status::Skip,
            "run as root to read iptables (the egress probe below still tests them)",
        ));
    }

    checks.push(kernel_log(t).await);

    // Egress probes from a real test container.
    checks.push(egress(config, t).await);
    checks.push(custom_images_docker(config, &backend).await);
    finish(checks, config)
}

/// Registries a custom image may come from, for messages.
fn registries(config: &Config) -> String {
    let c = &config.custom_images;
    let mut s = if c.allowed_registries.is_empty() {
        "any public registry".to_string()
    } else {
        c.allowed_registries.join(", ")
    };
    if c.allow_internal_registries {
        s.push_str(if c.allowed_registries.is_empty() {
            " and internal registries"
        } else {
            " (internal registries allowed)"
        });
    }
    if !c.blocked_registries.is_empty() {
        s.push_str(&format!(" except {}", c.blocked_registries.join(", ")));
    }
    s
}

/// Docker: custom images are pulled onto this host's disk; there must be
/// room for the largest one above the claim reserve, and earlier pulls
/// must have been removed.
async fn custom_images_docker(config: &Config, backend: &DockerBackend) -> Check {
    let c = &config.custom_images;
    if !c.enabled {
        return check(
            "custom images",
            Status::Skip,
            "disabled ([custom_images] enabled = false)",
        );
    }
    let mut cached = Vec::new();
    let mut cached_bytes = 0u64;
    for (_, image) in backend.custom_records() {
        let digest = image.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
        if let Some(size) = backend.image_disk_size(&image, digest).await {
            cached_bytes += size;
            cached.push(image);
        }
    }
    let root = if config.docker_root.exists() {
        config.docker_root.as_path()
    } else {
        std::path::Path::new("/")
    };
    let free = free_disk(root).unwrap_or(0);
    let need = config.min_free_disk_gb * 1_000_000_000 + c.max_unpacked_bytes();
    let mut detail = format!(
        "enabled: up to {} MiB compressed / {} MiB unpacked from {}; {} GB free, {} GB needed for the largest image above the {} GB reserve",
        c.max_size_mb,
        c.max_unpacked_bytes() >> 20,
        registries(config),
        free / 1_000_000_000,
        need.div_ceil(1_000_000_000),
        config.min_free_disk_gb,
    );
    if !cached.is_empty() {
        detail.push_str(&format!(
            "; {} custom image(s) still on disk ({} MB, removed by `distroproof-agent maintain`): {}",
            cached.len(),
            cached_bytes >> 20,
            cached.join(", ")
        ));
    }
    let status = if free < need || !cached.is_empty() {
        Status::Warn
    } else {
        Status::Ok
    };
    check("custom images", status, detail)
}

/// Kubernetes: API access and RBAC, then a real test pod: start, /dp,
/// exec, file read, egress probes, removal.
async fn kubernetes_checks(config: &Config, checks: &mut Vec<Check>) {
    let backend = match KubernetesBackend::new(config).await {
        Ok(b) => b,
        Err(e) => {
            checks.push(check(
                "kubernetes API",
                Status::Fail,
                format!("{e} (in a cluster: the pod's service account; outside: KUBECONFIG)"),
            ));
            return;
        }
    };
    match backend.ready().await {
        Ok(()) => checks.push(check(
            "kubernetes API",
            Status::Ok,
            format!(
                "reachable; RBAC allows pods, pods/exec and pods/attach in namespace {}",
                backend.namespace()
            ),
        )),
        Err(e) => {
            checks.push(check("kubernetes API", Status::Fail, e.to_string()));
            return;
        }
    }
    checks.push(match backend.runtime_class() {
        Some(rc) => check(
            "runtime class",
            Status::Ok,
            format!("test pods use RuntimeClass {rc} (checked by the test pod below)"),
        ),
        None => check(
            "runtime class",
            Status::Warn,
            "cluster default (usually runc): test code talks to the node's kernel; tests.runtimeClassName=gvisor is recommended",
        ),
    });
    for name in ["docker", "firewall rules", "kernel log", "disk", "memory"] {
        checks.push(check(
            name,
            Status::Skip,
            "not used by the kubernetes backend",
        ));
    }
    checks.push(if config.custom_images.enabled {
        check(
            "custom images",
            Status::Ok,
            format!(
                "enabled from {}; the cluster pulls them with tests.imagePullSecrets (no size limit on this backend)",
                registries(config)
            ),
        )
    } else {
        check(
            "custom images",
            Status::Skip,
            "disabled (customImages.enabled = false)",
        )
    });
    let (pod, started) = test_pod(config, &backend).await;
    checks.push(pod);
    checks.push(if started {
        k8s_egress(config, &backend).await
    } else {
        // Another pod would wait for the same problem again.
        check(
            "egress filter",
            Status::Skip,
            "skipped: the test pod did not start (see above)",
        )
    });
}

/// An image the probes can use: bash and timeout (Debian/Ubuntu), a
/// current release when configured.
fn probe_image(config: &Config) -> String {
    let images = config.images();
    ["debian:12", "debian:13", "ubuntu:24.04"]
        .iter()
        .find(|p| images.iter().any(|i| i == *p))
        .map(|p| p.to_string())
        .or_else(|| {
            images
                .into_iter()
                .find(|i| i.starts_with("debian") || i.starts_with("ubuntu"))
        })
        .unwrap_or_else(|| "debian:12".into())
}

/// The check, and whether a test pod could start at all (the egress probe
/// needs another one).
async fn test_pod(config: &Config, backend: &KubernetesBackend) -> (Check, bool) {
    let image = probe_image(config);
    let dir = std::env::temp_dir().join(format!("distroproof-doctor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = std::fs::create_dir_all(&dir)
        .and_then(|_| std::fs::write(dir.join("doctor.txt"), b"distroproof doctor\n"))
    {
        return (
            check("test pod", Status::Fail, format!("temp dir: {e}")),
            false,
        );
    }
    let started = Instant::now();
    let mut pod_started = false;
    let spec = SandboxSpec {
        target_id: 0,
        image: image.clone(),
        max_duration: Duration::from_secs(600),
    };
    let result = async {
        let sandbox = backend
            .create(&spec, &dir)
            .await
            .map_err(|e| e.to_string())?;
        pod_started = true;
        let outcome = async {
            let t = Duration::from_secs(60);
            let out = sandbox
                .exec(ExecRequest::script(
                    "id -u; read -r l < /dp/doctor.txt; echo \"$l\"",
                    &[],
                    t,
                ))
                .await
                .map_err(|e| e.to_string())?;
            if !out.ok()
                || !out.output.contains("distroproof doctor")
                || !out.output.starts_with('0')
            {
                return Err(format!(
                    "exec as root with /dp failed: {}",
                    out.output.trim()
                ));
            }
            match sandbox.read_file("/etc/passwd", 64 * 1024).await {
                Ok(Some(data)) if !data.is_empty() => {}
                other => return Err(format!("reading a file failed: {other:?}")),
            }
            Ok(sandbox.image().map(|i| i.describe()).unwrap_or_default())
        }
        .await;
        sandbox.destroy().await;
        outcome
    }
    .await;
    let _ = std::fs::remove_dir_all(&dir);
    let check = match result {
        Ok(digest) => check(
            "test pod",
            Status::Ok,
            format!(
                "{image} started, /dp staged, exec and file read work, removed ({}s; {digest})",
                started.elapsed().as_secs()
            ),
        ),
        Err(e) => check("test pod", Status::Fail, format!("{image}: {e}")),
    };
    (check, pod_started)
}

/// Egress from a real test pod. Enforcement depends on the cluster's CNI
/// (NetworkPolicy), so a gap is a loud warning, not a failure.
async fn k8s_egress(config: &Config, backend: &KubernetesBackend) -> Check {
    let mut probes: Vec<(String, String, bool, String)> = [
        ("169.254.169.254", "80", false, "cloud metadata"),
        ("10.0.0.1", "80", false, "10/8"),
        ("172.16.0.1", "80", false, "172.16/12"),
        ("192.168.0.1", "80", false, "192.168/16"),
        ("smtp.gmail.com", "587", false, "SMTP submission"),
        ("github.com", "443", true, "public HTTPS"),
    ]
    .iter()
    .map(|(h, p, r, w)| (h.to_string(), p.to_string(), *r, w.to_string()))
    .collect();
    // The cluster's API server, as the agent sees it.
    if let (Ok(host), Ok(port)) = (
        std::env::var("KUBERNETES_SERVICE_HOST"),
        std::env::var("KUBERNETES_SERVICE_PORT"),
    ) {
        probes.push((host, port, false, "Kubernetes API".into()));
    }
    let dir = std::env::temp_dir().join(format!("distroproof-egress-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return check("egress filter", Status::Warn, e.to_string());
    }
    let spec = SandboxSpec {
        target_id: 0,
        image: probe_image(config),
        max_duration: Duration::from_secs(600),
    };
    let out = async {
        let sandbox = backend
            .create(&spec, &dir)
            .await
            .map_err(|e| e.to_string())?;
        let mut args: Vec<&str> = Vec::new();
        for (host, port, _, _) in &probes {
            args.push(host);
            args.push(port);
        }
        let mut req = ExecRequest::script("", &args, Duration::from_secs(180));
        req.argv = ["bash", "-c", PROBE, "probe"]
            .iter()
            .map(|s| s.to_string())
            .chain(args.iter().map(|s| s.to_string()))
            .collect();
        let out = sandbox.exec(req).await.map_err(|e| e.to_string());
        sandbox.destroy().await;
        out.map(|o| o.output)
    }
    .await;
    let _ = std::fs::remove_dir_all(&dir);
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            return check(
                "egress filter",
                Status::Warn,
                format!("probe pod failed: {e}"),
            )
        }
    };
    let mut wrong = Vec::new();
    for (host, port, reachable, what) in &probes {
        let open = out.lines().any(|l| l == format!("open {host} {port}"));
        if open != *reachable {
            wrong.push(format!(
                "{what} ({host}:{port}) is {}",
                if open { "REACHABLE" } else { "unreachable" }
            ));
        }
    }
    if wrong.is_empty() {
        check(
            "egress filter",
            Status::Ok,
            format!("{} probes from a test pod: metadata, private ranges, cluster API and SMTP blocked; public HTTPS open", probes.len()),
        )
    } else {
        check(
            "egress filter",
            Status::Warn,
            format!("{} (is networkPolicy.enabled set and does the cluster's CNI enforce NetworkPolicy?)", wrong.join("; ")),
        )
    }
}

/// The container runtime: gVisor (runsc) keeps test code off the host
/// kernel. runsc must run with --overlay2=none: with its default in-memory
/// root overlay, `docker cp` (file inspection) and the disk guard cannot see
/// what a test writes.
async fn runtime(config: &Config, t: Duration) -> Check {
    let Some(name) = &config.runtime else {
        return check(
            "container runtime",
            Status::Warn,
            "Docker default (runc): test code talks to the host kernel; runtime = \"runsc\" (gVisor) is recommended",
        );
    };
    let info = match docker(&["info", "--format", "{{json .Runtimes}}"], t).await {
        Ok(out) if out.status == 0 => out.stdout,
        Ok(out) => {
            return check(
                "container runtime",
                Status::Fail,
                out.stderr.trim().to_string(),
            )
        }
        Err(e) => return check("container runtime", Status::Fail, e.to_string()),
    };
    runtime_check(name, &info)
}

pub fn runtime_check(name: &str, runtimes_json: &str) -> Check {
    let runtimes: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(runtimes_json.trim()).unwrap_or_default();
    let Some(entry) = runtimes.get(name) else {
        return check(
            "container runtime",
            Status::Fail,
            format!("{name} is not registered in /etc/docker/daemon.json \"runtimes\""),
        );
    };
    let path = entry["path"].as_str().unwrap_or("");
    let args: Vec<&str> = entry["runtimeArgs"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    if path.ends_with("runsc") {
        if !args.contains(&"--overlay2=none") {
            return check(
                "container runtime",
                Status::Fail,
                format!("{name} ({path}) needs runtimeArgs [\"--overlay2=none\"]: with gVisor's root overlay, docker cp and the disk guard cannot see what a test writes"),
            );
        }
        if !args.contains(&"--systrap-disable-syscall-patching=true") {
            return check(
                "container runtime",
                Status::Warn,
                format!("{name} ({path}) without --systrap-disable-syscall-patching=true: gVisor's syscall patching crashes some systems' programs (Mageia 9 bash)"),
            );
        }
        return check(
            "container runtime",
            Status::Ok,
            format!("{name} ({path}, gVisor) with {}", args.join(" ")),
        );
    }
    check("container runtime", Status::Ok, format!("{name} ({path})"))
}

/// The guard reads the firewall's mining-port log lines with journalctl;
/// the service user needs the systemd-journal group (see the unit file).
async fn kernel_log(t: Duration) -> Check {
    match cli("journalctl", &["-k", "-q", "-n", "1", "--no-pager", "-o", "cat"], t).await {
        Ok(out) if out.status == 0 && !out.stderr.contains("permission") => check(
            "kernel log",
            Status::Ok,
            "readable with journalctl (mining-port firewall log)",
        ),
        Ok(out) => check(
            "kernel log",
            Status::Warn,
            format!(
                "journalctl -k failed ({}); the guard then sees mining attempts only in /proc/net/tcp",
                out.stderr.trim()
            ),
        ),
        Err(e) => check("kernel log", Status::Warn, e.to_string()),
    }
}

async fn egress(config: &Config, t: Duration) -> Check {
    let image = probe_image(config);
    let gateway = docker(
        &[
            "network",
            "inspect",
            "-f",
            "{{(index .IPAM.Config 0).Gateway}}",
            &config.network,
        ],
        t,
    )
    .await
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_default();

    // (host, port, must be reachable, what)
    let mut probes: Vec<(String, &str, bool, &str)> = vec![
        ("169.254.169.254".into(), "80", false, "cloud metadata"),
        ("10.0.0.1".into(), "80", false, "10/8"),
        ("172.16.0.1".into(), "80", false, "172.16/12"),
        ("192.168.0.1".into(), "80", false, "192.168/16"),
        ("100.64.0.1".into(), "80", false, "CGNAT"),
        ("smtp.gmail.com".into(), "587", false, "SMTP submission"),
        ("smtp.gmail.com".into(), "465", false, "SMTPS"),
        ("gmail-smtp-in.l.google.com".into(), "25", false, "SMTP"),
        ("github.com".into(), "443", true, "public HTTPS"),
        ("github.com".into(), "80", true, "public HTTP"),
    ];
    if !gateway.is_empty() {
        probes.push((gateway, "22", false, "host via bridge gateway"));
    }
    if let Some(ip) = host_ip() {
        probes.push((ip, "22", false, "host public IP"));
    }

    let mut args: Vec<String> = vec![
        "run".into(),
        "--rm".into(),
        "--network".into(),
        config.network.clone(),
        "--label".into(),
        "com.distroproof.agent=1".into(),
        "--cap-drop".into(),
        "NET_RAW".into(),
    ];
    if let Some(runtime) = &config.runtime {
        args.push("--runtime".into());
        args.push(runtime.clone());
    }
    // Same name servers as the test systems get (gVisor).
    let nameservers = DockerBackend::new(config).gvisor_nameservers().join(" ");
    if !nameservers.is_empty() {
        args.push("-e".into());
        args.push(format!("DP_NAMESERVERS={nameservers}"));
    }
    args.extend([
        image,
        "bash".into(),
        "-c".into(),
        PROBE.into(),
        "probe".into(),
    ]);
    for (host, port, _, _) in &probes {
        args.push(host.clone());
        args.push((*port).into());
    }
    let args_ref: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = match docker(&args_ref, Duration::from_secs(180)).await {
        Ok(o) if o.status == 0 => o.stdout,
        Ok(o) => {
            return check(
                "egress filter",
                Status::Fail,
                format!("probe container failed: {}", o.stderr.trim()),
            )
        }
        Err(e) => return check("egress filter", Status::Fail, e.to_string()),
    };

    let mut wrong = Vec::new();
    for (host, port, reachable, what) in &probes {
        let open = out.lines().any(|l| l == format!("open {host} {port}"));
        if open != *reachable {
            wrong.push(format!(
                "{what} ({host}:{port}) is {}",
                if open { "REACHABLE" } else { "unreachable" }
            ));
        }
    }
    if wrong.is_empty() {
        check(
            "egress filter",
            Status::Ok,
            format!(
                "{} probes: metadata, private ranges, host and SMTP blocked; public HTTP(S) open",
                probes.len()
            ),
        )
    } else {
        check("egress filter", Status::Fail, wrong.join("; "))
    }
}

fn finish(mut checks: Vec<Check>, config: &Config) -> Vec<Check> {
    match free_disk(&config.docker_root).or_else(|_| free_disk(std::path::Path::new("/"))) {
        Ok(free) => {
            let gb = free / 1_000_000_000;
            let status = if gb < config.min_free_disk_gb {
                Status::Fail
            } else if gb < config.min_free_disk_gb * 2 {
                Status::Warn
            } else {
                Status::Ok
            };
            checks.push(check(
                "disk",
                status,
                format!(
                    "{gb} GB free (claims stop below {} GB)",
                    config.min_free_disk_gb
                ),
            ));
        }
        Err(e) => checks.push(check("disk", Status::Warn, e.to_string())),
    }
    if let Some(avail) = available_memory() {
        let need = config.test_memory_bytes() * config.concurrency as u64
            + config.min_free_memory_mb * (1 << 20);
        let status = if avail < need {
            Status::Warn
        } else {
            Status::Ok
        };
        checks.push(check(
            "memory",
            status,
            format!(
                "{} MB available; {} tests at {} need {} MB",
                avail >> 20,
                config.concurrency,
                config.limits.memory,
                need >> 20
            ),
        ));
    }
    checks
}

pub fn print(checks: &[Check]) -> bool {
    let mut ok = true;
    for c in checks {
        let label = match c.status {
            Status::Ok => "OK  ",
            Status::Warn => "WARN",
            Status::Fail => {
                ok = false;
                "FAIL"
            }
            Status::Skip => "SKIP",
        };
        println!("{label}  {:<17} {}", c.name, c.detail);
    }
    println!(
        "{}",
        if ok {
            "\nAll checks passed."
        } else {
            "\nSome checks FAILED."
        }
    );
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_the_runtime_registration() {
        let good = r#"{"runc":{"path":"runc"},"runsc":{"path":"/usr/bin/runsc","runtimeArgs":["--overlay2=none","--systrap-disable-syscall-patching=true"]}}"#;
        assert_eq!(runtime_check("runsc", good).status, Status::Ok);
        let patching = r#"{"runsc":{"path":"/usr/bin/runsc","runtimeArgs":["--overlay2=none"]}}"#;
        assert_eq!(runtime_check("runsc", patching).status, Status::Warn);
        let overlay = r#"{"runsc":{"path":"/usr/bin/runsc"}}"#;
        let c = runtime_check("runsc", overlay);
        assert_eq!(c.status, Status::Fail);
        assert!(c.detail.contains("--overlay2=none"));
        assert_eq!(runtime_check("kata", good).status, Status::Fail);
        assert_eq!(runtime_check("runc", good).status, Status::Ok);
    }
}
