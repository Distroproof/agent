//! distroproof-agent: see README.md.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;

use distroproof_agent::api::ApiClient;
use distroproof_agent::config::BackendKind;
use distroproof_agent::config::Config;
use distroproof_agent::executor::{self, Job};
use distroproof_agent::protocol::{AgentInfo, Plan};
use distroproof_agent::sandbox;
use distroproof_agent::{doctor, stage, telemetry, version, worker};

#[derive(Parser)]
#[command(name = "distroproof-agent", version = version::GIT_SHA, about = "Runs Distroproof package tests in isolated containers and reports the raw results")]
struct Cli {
    #[arg(
        long,
        global = true,
        default_value = "/etc/distroproof-agent/config.toml"
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the service: claim, test, report (default).
    Run,
    /// Check config, token, panel API, Docker, images, firewall, egress,
    /// disk and memory. Exit code 1 on any failure.
    Doctor,
    /// Remove every leftover test container of this agent.
    Janitor,
    /// Daily upkeep: pull the configured images and prune unused data.
    Maintain,
    /// Print version and git commit.
    Version,
    /// Check the config file and exit (no network).
    CheckConfig,
    /// Kubernetes test pods only (init container): unpack the tar stream
    /// on stdin into /dp. Needs no config.
    #[command(hide = true)]
    Stage {
        #[arg(long)]
        dp: PathBuf,
        #[arg(long)]
        tmp: Option<PathBuf>,
    },
    /// Run a plan (JSON file, as the panel would send it) against a local
    /// package file on one image, without the panel; prints the facts as
    /// JSON.
    Exec {
        /// Plan JSON file.
        #[arg(long)]
        plan: PathBuf,
        /// Package file.
        #[arg(long)]
        file: PathBuf,
        /// Image to test on (must be in the config's [distros]).
        #[arg(long)]
        image: String,
        /// Time limit for all steps together.
        #[arg(long, default_value_t = 30)]
        timeout_minutes: u64,
    },
}

fn main() {
    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Command::Run);
    if let Command::Version = command {
        println!("distroproof-agent {}", version::long());
        return;
    }
    if let Command::Stage { dp, tmp } = &command {
        match stage::unpack(std::io::stdin().lock(), dp, tmp.as_deref()) {
            Ok(n) => {
                println!("staged {n} entries into {}", dp.display());
                return;
            }
            Err(e) => {
                eprintln!("distroproof-agent stage: {e}");
                std::process::exit(1);
            }
        }
    }
    let config = match Config::load(&cli.config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("distroproof-agent: {e}");
            std::process::exit(2);
        }
    };
    let format = match command {
        Command::Run | Command::Maintain | Command::Janitor => config.telemetry.log_format.clone(),
        _ => "text".into(),
    };
    telemetry::init_logging(&format);

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("distroproof-agent: cannot start the async runtime: {e}");
            std::process::exit(2);
        }
    };
    let result = runtime.block_on(async move {
        match command {
            Command::Run => run(config).await,
            Command::Doctor => {
                let checks = doctor::run(&config).await;
                if !doctor::print(&checks) {
                    std::process::exit(1);
                }
                Ok(())
            }
            Command::Janitor => {
                let removed = sandbox::from_config(&config).await?.janitor().await?;
                tracing::info!(removed, "janitor done");
                Ok(())
            }
            Command::Maintain => {
                sandbox::from_config(&config)
                    .await?
                    .maintain(&config.images())
                    .await?;
                if config.backend == BackendKind::Docker {
                    let free = worker::free_disk(&config.docker_root).unwrap_or(0) / 1_000_000_000;
                    tracing::info!(free_gb = free, "maintenance done");
                } else {
                    tracing::info!("maintenance done");
                }
                Ok(())
            }
            Command::Exec {
                plan,
                file,
                image,
                timeout_minutes,
            } => exec_local(&config, &plan, &file, &image, timeout_minutes).await,
            Command::CheckConfig => {
                println!(
                    "config OK: backend {}, {} systems, concurrency {}",
                    config.backend.name(),
                    config.distros.len(),
                    config.concurrency
                );
                Ok(())
            }
            Command::Version | Command::Stage { .. } => Ok(()),
        }
    });
    if let Err(e) = result {
        tracing::error!(error = %format!("{e:#}"), "failed");
        std::process::exit(1);
    }
}

async fn run(config: Config) -> Result<()> {
    // Refuses a token file others can read.
    let token = config.token()?;
    let api = ApiClient::new(&config.api_url, token, config.api_timeouts())?;
    let grace = Duration::from_secs(config.shutdown_grace_seconds);
    let telemetry_stop = CancellationToken::new();
    let backend = sandbox::from_config(&config).await?;
    let runner = Arc::new(worker::Runner {
        backend,
        metrics: telemetry::Metrics::new(),
        config,
        api,
        stop: CancellationToken::new(),
        abort: CancellationToken::new(),
    });
    tracing::info!(version = %version::long(), "starting");

    if !runner.config.telemetry.listen.is_empty() {
        tokio::spawn(telemetry::serve_http(
            runner.config.telemetry.listen.clone(),
            runner.metrics.clone(),
            telemetry_stop.clone(),
        ));
    }
    tokio::spawn(telemetry::summary_loop(
        Duration::from_secs(runner.config.telemetry.summary_seconds),
        runner.metrics.clone(),
        telemetry_stop.clone(),
    ));

    let signals = {
        let stop = runner.stop.clone();
        let abort = runner.abort.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let (Ok(mut term), Ok(mut int)) = (
                signal(SignalKind::terminate()),
                signal(SignalKind::interrupt()),
            ) else {
                tracing::error!("cannot install signal handlers");
                return;
            };
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
            tracing::info!(
                grace_s = grace.as_secs(),
                "stopping: no new claims, running tests may finish"
            );
            stop.cancel();
            tokio::select! {
                _ = tokio::time::sleep(grace) => tracing::warn!("grace period over: stopping running tests"),
                _ = term.recv() => tracing::warn!("second signal: stopping running tests"),
                _ = int.recv() => tracing::warn!("second signal: stopping running tests"),
            }
            abort.cancel();
        })
    };

    let result = worker::serve(runner.clone()).await;
    signals.abort();
    telemetry_stop.cancel();
    tracing::info!(summary = %runner.metrics.summary(), "final summary");
    result.map_err(Into::into)
}

async fn exec_local(
    config: &Config,
    plan: &Path,
    file: &Path,
    image: &str,
    timeout_minutes: u64,
) -> Result<()> {
    if !config.images().iter().any(|i| i == image) {
        anyhow::bail!("{image} is not in the config's [distros]");
    }
    let plan: Plan = serde_json::from_slice(
        &std::fs::read(plan).with_context(|| format!("reading {}", plan.display()))?,
    )
    .context("parsing the plan")?;
    executor::validate_plan(&plan).map_err(anyhow::Error::msg)?;

    let dir = std::env::temp_dir().join(format!("distroproof-exec-{}", std::process::id()));
    let input = dir.join("in");
    std::fs::create_dir_all(&input)?;
    std::fs::set_permissions(&input, std::fs::Permissions::from_mode(0o755))?;
    let upload = dir.join("upload");
    std::fs::copy(file, &upload).with_context(|| format!("reading {}", file.display()))?;

    let backend = sandbox::from_config(config).await?;
    backend.ready().await?;
    let job = Job {
        target_id: 900_000_000 + u64::from(std::process::id()),
        image: image.to_string(),
        timeout_minutes,
        plan,
        upload,
        dir: input,
        agent: AgentInfo {
            name: config.name.clone(),
            version: version::long(),
            backend: None,
        },
        limits: config.effective_limits(),
        helper_timeout: Duration::from_secs(config.timeouts.helper),
        guard_seconds: config.timeouts.guard,
    };
    let facts = executor::run(backend.as_ref(), &job, Instant::now()).await;
    let _ = std::fs::remove_dir_all(&dir);
    println!("{}", serde_json::to_string_pretty(&facts)?);
    Ok(())
}
