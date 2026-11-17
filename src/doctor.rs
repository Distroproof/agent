//! `distroproof-agent doctor`: checks everything the service needs and
//! prints one line per check. Exit code 1 when any check fails. The egress
//! probes start a real container on the test network, so this is also the
//! automated check of the firewall.

use std::net::UdpSocket;
use std::time::Duration;

use crate::api::{ApiClient, ApiError};
use crate::config::Config;
use crate::sandbox::docker::{docker, DockerBackend};
use crate::sandbox::Backend;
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
const PROBE: &str = r#"while [ $# -ge 2 ]; do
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
    let t = Duration::from_secs(config.timeouts.docker_cli);

    // Token and API.
    match config.token() {
        Ok(token) => {
            checks.push(check(
                "token file",
                Status::Ok,
                format!("{} (mode 600)", config.token_file.display()),
            ));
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
            checks.push(check("token file", Status::Fail, e.to_string()));
            checks.push(check("panel API", Status::Skip, "no usable token"));
        }
    }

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
        checks.push(check(
            "abuse rules",
            if mining && limited { Status::Ok } else { Status::Fail },
            if mining && limited {
                "mining-pool ports dropped; new TCP connections and UDP rate-limited".to_string()
            } else {
                "DISTROPROOF-EGRESS lacks the mining-port or rate-limit rules: systemctl restart distroproof-firewall".to_string()
            },
        ));
    } else {
        checks.push(check(
            "firewall rules",
            Status::Skip,
            "run as root to read iptables (the egress probe below still tests them)",
        ));
    }

    // Egress probes from a real test container.
    checks.push(egress(config, t).await);
    finish(checks, config)
}

async fn egress(config: &Config, t: Duration) -> Check {
    let image = config
        .distros
        .values()
        .find(|i| i.starts_with("debian") || i.starts_with("ubuntu"))
        .cloned()
        .unwrap_or_else(|| "debian:12".into());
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
        image,
        "bash".into(),
        "-c".into(),
        PROBE.into(),
        "probe".into(),
    ];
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
