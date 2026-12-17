//! The whole service loop against a mock panel (wiremock) and the scripted
//! fake backend: claim -> download -> run the plan -> facts, idle polling,
//! 409, 422, 426, 5xx retries, checksum mismatch, shutdown mid-run, crash
//! recovery and panic isolation.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use distroproof_agent::api::{ApiClient, Secret};
use distroproof_agent::config::Config;
use distroproof_agent::journal::{Entry, Journal};
use distroproof_agent::sandbox::fake::{FakeBackend, FakeExec};
use distroproof_agent::sandbox::ExecRequest;
use distroproof_agent::telemetry::Metrics;
use distroproof_agent::worker::{self, Runner};

const PACKAGE: &[u8] = b"\x7fELF fake binary for tests";
const API: &str = "/api/runner/v2";

struct Panel {
    server: MockServer,
}

impl Panel {
    async fn start() -> Self {
        Self {
            server: MockServer::start().await,
        }
    }

    fn api(&self) -> String {
        format!("{}{API}", self.server.uri())
    }

    fn claim(&self, target: u64, command: Option<&str>, sha: Option<&str>) -> Value {
        let sha = sha
            .map(str::to_string)
            .unwrap_or_else(|| hex::encode(Sha256::digest(PACKAGE)));
        let mut steps = vec![
            serde_json::json!({"id": "facts", "exec": {"script": "facts-script"}, "timeout": "helper",
                               "on_timeout": "stop", "on_failure": "continue"}),
            serde_json::json!({"id": "install", "exec": {"script": "install-script", "env": {"DP_PKG": "hello"}, "workdir": "/dp"},
                               "timeout": "deadline", "guard": true, "on_timeout": "stop", "on_failure": "inspect"}),
        ];
        if let Some(c) = command {
            steps.push(serde_json::json!({"id": "command", "exec": {"script": "run-command", "args": [c]},
                                          "timeout": "deadline", "guard": true, "on_timeout": "stop", "on_failure": "inspect"}));
        }
        serde_json::json!({
            "schema": 1,
            "target": {"id": target, "distro": "ubuntu-24.04", "image": "ubuntu:24.04", "family": "deb", "libc": "glibc", "timeout_minutes": 30, "queued_seconds": 4},
            "run": {"id": format!("run-{target}"),
                    "package": {"name": "hello", "format": "binary", "size": PACKAGE.len(), "sha256": sha,
                                "url": format!("{}/targets/{target}/package", self.api())}},
            "plan": {"schema": 1, "package": {"file": "hello"}, "steps": steps,
                     "inspect": {"candidates": {"script": "candidates"}, "max_files": 6, "max_bytes": 1000000,
                                 "interpreter": {"script": "exists"}},
                     "cpu_check": {"threshold_percent": 50.0, "gap_seconds": 0}}
        })
    }

    /// One claim answered with `claim`, then 204 forever.
    async fn queue(&self, claim: Value) {
        Mock::given(method("POST"))
            .and(path(format!("{API}/claim")))
            .respond_with(ResponseTemplate::new(200).set_body_json(claim))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&self.server)
            .await;
        self.idle().await;
    }

    async fn idle(&self) {
        Mock::given(method("POST"))
            .and(path(format!("{API}/claim")))
            .respond_with(ResponseTemplate::new(204))
            .with_priority(10)
            .mount(&self.server)
            .await;
    }

    async fn package(&self, target: u64, body: &[u8]) {
        Mock::given(method("GET"))
            .and(path(format!("{API}/targets/{target}/package")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
            .mount(&self.server)
            .await;
    }

    async fn result(&self, target: u64, status: u16) {
        Mock::given(method("POST"))
            .and(path(format!("{API}/targets/{target}/result")))
            .respond_with(ResponseTemplate::new(status).set_body_json(
                serde_json::json!({"ok": status == 200, "status": "passed", "install": "ok", "run": "ok", "exit_code": 0}),
            ))
            .with_priority(5)
            .mount(&self.server)
            .await;
    }

    async fn requests(&self, suffix: &str) -> Vec<Request> {
        self.server
            .received_requests()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|r| r.url.path().ends_with(suffix))
            .collect()
    }

    /// Wait until `n` requests to `suffix` arrived.
    async fn wait_for(&self, suffix: &str, n: usize) -> Vec<Request> {
        for _ in 0..200 {
            let r = self.requests(suffix).await;
            if r.len() >= n {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("timed out waiting for {n} requests to {suffix}");
    }
}

fn config(panel: &Panel, work: &std::path::Path) -> Config {
    let text = format!(
        r#"
api_url = "{api}"
name = "test-agent"
concurrency = 2
work_dir = "{work}"
docker_root = "/"
min_free_disk_gb = 0
min_free_memory_mb = 0
shutdown_grace_seconds = 1
[limits]
memory = "1m"
[timeouts]
report = 5
report_on_shutdown = 2
helper = 5
[polling]
idle_min_ms = 20
idle_max_ms = 50
error_min_ms = 20
error_max_ms = 50
retry_base_ms = 10
retry_max_ms = 20
[telemetry]
listen = ""
[distros]
"ubuntu-24.04" = "ubuntu:24.04"
"#,
        api = panel.api(),
        work = work.display()
    );
    Config::parse(&text).expect("test config")
}

fn passing(req: &ExecRequest) -> FakeExec {
    if FakeBackend::script_of(req).contains("facts-script") {
        FakeExec::ok("system: Test Linux 1.0\n")
    } else {
        FakeExec::ok("hello 1.0\n")
    }
}

/// The step results of a facts body as (id, exit code).
fn steps(r: &Value) -> Vec<(String, Option<i64>)> {
    r["steps"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|s| {
                    (
                        s["id"].as_str().unwrap_or("").to_string(),
                        s["exit_code"].as_i64(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

struct Harness {
    runner: Arc<Runner>,
    backend: Arc<FakeBackend>,
    task: tokio::task::JoinHandle<()>,
    _work: tempfile::TempDir,
}

impl Harness {
    fn start(panel: &Panel, backend: FakeBackend) -> Self {
        let work = tempfile::tempdir().expect("tempdir");
        Self::start_in(panel, backend, work)
    }

    fn start_in(panel: &Panel, backend: FakeBackend, work: tempfile::TempDir) -> Self {
        Self::start_with(panel, backend, work, |_| {})
    }

    fn start_with(
        panel: &Panel,
        backend: FakeBackend,
        work: tempfile::TempDir,
        edit: impl FnOnce(&mut Config),
    ) -> Self {
        let mut config = config(panel, work.path());
        edit(&mut config);
        let api = ApiClient::new(
            &config.api_url,
            Secret::new("test-token"),
            config.api_timeouts(),
        )
        .expect("client");
        let backend = Arc::new(backend);
        let runner = Arc::new(Runner {
            config,
            api,
            backend: backend.clone(),
            metrics: Metrics::new(),
            stop: CancellationToken::new(),
            abort: CancellationToken::new(),
        });
        let r = runner.clone();
        let task = tokio::spawn(async move {
            worker::serve(r).await.expect("serve");
        });
        Self {
            runner,
            backend,
            task,
            _work: work,
        }
    }

    async fn stop(self) -> Arc<Runner> {
        self.runner.stop.cancel();
        self.runner.abort.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(10), self.task).await;
        self.runner
    }

    fn journal(&self) -> Vec<Entry> {
        Journal::open(self.runner.config.work_dir.join("inflight"))
            .map(|j| j.leftovers())
            .unwrap_or_default()
    }
}

fn body(r: &Request) -> Value {
    serde_json::from_slice(&r.body).expect("json body")
}

#[tokio::test]
async fn claims_downloads_tests_and_reports() {
    let panel = Panel::start().await;
    panel
        .queue(panel.claim(1, Some("hello --version"), None))
        .await;
    panel.package(1, PACKAGE).await;
    panel.result(1, 200).await;

    let h = Harness::start(&panel, FakeBackend::new(passing));
    let results = panel.wait_for("/targets/1/result", 1).await;
    let r = body(&results[0]);
    assert_eq!(r["schema"], 1);
    assert_eq!(r["agent"]["name"], "test-agent");
    assert_eq!(r["agent"]["backend"], "fake");
    assert!(r["duration_seconds"].is_u64());
    assert!(r["image"]
        .as_str()
        .unwrap_or_default()
        .contains("ubuntu:24.04@sha256:"));
    assert!(r["failure"].is_null());
    assert_eq!(
        steps(&r),
        vec![
            ("facts".to_string(), Some(0)),
            ("install".to_string(), Some(0)),
            ("command".to_string(), Some(0))
        ]
    );
    assert!(r["steps"][0]["output"]
        .as_str()
        .unwrap_or_default()
        .contains("Test Linux 1.0"));
    assert_eq!(r["limits"]["helper_timeout_seconds"], 5);

    let claims = panel.requests("/claim").await;
    let claim_body = body(&claims[0]);
    assert_eq!(claim_body["schemas"], serde_json::json!([1]));
    assert!(claim_body["agent_version"]
        .as_str()
        .unwrap_or_default()
        .starts_with("0."));
    assert_eq!(claim_body["capacity"], 2);
    assert_eq!(claim_body["agent"]["backend"], "fake");
    assert_eq!(claim_body["agent"]["capacity"], 2);
    assert!(claim_body["agent"]["platform"]
        .as_str()
        .unwrap_or_default()
        .starts_with("linux/"));
    assert!(claim_body["agent"]["version"]
        .as_str()
        .unwrap_or_default()
        .starts_with("0."));
    assert_eq!(claim_body["distros"], serde_json::json!(["ubuntu-24.04"]));
    assert!(claims[0].headers.get("authorization").is_some());
    let execs = h
        .backend
        .calls
        .execs
        .lock()
        .map(|e| e.clone())
        .unwrap_or_default();
    let cmd = execs
        .iter()
        .find(|e| FakeBackend::script_of(e).contains("run-command"))
        .expect("command ran");
    assert_eq!(cmd.argv.last().map(String::as_str), Some("hello --version"));

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(h.journal().is_empty(), "journal cleared after the report");
    assert_eq!(
        h.backend
            .calls
            .copied
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default(),
        vec!["hello".to_string()]
    );
    assert_eq!(h.backend.calls.destroyed.load(Ordering::SeqCst), 1);
    let runner = h.stop().await;
    assert_eq!(runner.metrics.passed.load(Ordering::Relaxed), 1);
    assert_eq!(
        runner
            .metrics
            .queue_wait_seconds_sum
            .load(Ordering::Relaxed),
        4
    );
}

#[tokio::test]
async fn ping_sends_the_agent_version_and_schemas() {
    let panel = Panel::start().await;
    Mock::given(method("GET"))
        .and(path(format!("{API}/ping")))
        .and(query_param("schemas", "1"))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"ok": true, "queued": 3, "agent": {"name": "a1", "scope": "global"}}),
        ))
        .expect(1)
        .mount(&panel.server)
        .await;
    let work = tempfile::tempdir().expect("tempdir");
    let config = config(&panel, work.path());
    let api = ApiClient::new(
        &config.api_url,
        Secret::new("test-token"),
        config.api_timeouts(),
    )
    .expect("client");
    let ping = api.ping().await.expect("ping");
    assert!(ping.ok);
    assert_eq!(ping.queued, Some(3));
    assert_eq!(ping.agent.map(|a| a.name).as_deref(), Some("a1"));
}

#[tokio::test]
async fn an_incompatible_agent_is_told_why_and_keeps_polling() {
    let panel = Panel::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/claim")))
        .respond_with(ResponseTemplate::new(426).set_body_json(serde_json::json!(
            {"error": {"code": "agent_incompatible", "message": "This panel needs plan schema 2."}}
        )))
        .mount(&panel.server)
        .await;
    let work = tempfile::tempdir().expect("tempdir");
    let config = config(&panel, work.path());
    let api =
        ApiClient::new(&config.api_url, Secret::new("t"), config.api_timeouts()).expect("client");
    let err = api
        .claim(Some(&[]), &Default::default())
        .await
        .expect_err("426");
    assert!(err.to_string().contains("plan schema 2"), "{err}");
    let h = Harness::start(&panel, FakeBackend::new(passing));
    panel.wait_for("/claim", 3).await;
    let runner = h.stop().await;
    assert!(runner.metrics.claim_errors.load(Ordering::Relaxed) >= 1);
}

#[tokio::test]
async fn idles_on_204_without_reporting() {
    let panel = Panel::start().await;
    panel.idle().await;
    let h = Harness::start(&panel, FakeBackend::new(passing));
    panel.wait_for("/claim", 4).await;
    assert!(panel.requests("/result").await.is_empty());
    let runner = h.stop().await;
    assert!(runner.metrics.idle_polls.load(Ordering::Relaxed) >= 3);
}

#[tokio::test]
async fn a_409_result_is_dropped() {
    let panel = Panel::start().await;
    panel.queue(panel.claim(2, None, None)).await;
    panel.package(2, PACKAGE).await;
    panel.result(2, 409).await;
    let h = Harness::start(&panel, FakeBackend::new(passing));
    panel.wait_for("/targets/2/result", 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        panel.requests("/targets/2/result").await.len(),
        1,
        "no retry after 409"
    );
    assert!(h.journal().is_empty());
    h.stop().await;
}

#[tokio::test]
async fn server_errors_are_retried() {
    let panel = Panel::start().await;
    panel.queue(panel.claim(3, None, None)).await;
    panel.package(3, PACKAGE).await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/targets/3/result")))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(2)
        .with_priority(1)
        .mount(&panel.server)
        .await;
    panel.result(3, 200).await;
    let h = Harness::start(&panel, FakeBackend::new(passing));
    let results = panel.wait_for("/targets/3/result", 3).await;
    assert_eq!(body(&results[2])["steps"][1]["id"], "install");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(h.journal().is_empty());
    h.stop().await;
}

#[tokio::test]
async fn a_checksum_mismatch_is_a_failure_without_starting_a_system() {
    let panel = Panel::start().await;
    panel
        .queue(panel.claim(4, None, Some(&"0".repeat(64))))
        .await;
    panel.package(4, PACKAGE).await;
    panel.result(4, 200).await;
    let h = Harness::start(&panel, FakeBackend::new(passing));
    let results = panel.wait_for("/targets/4/result", 1).await;
    let r = body(&results[0]);
    assert_eq!(r["failure"]["kind"], "download_mismatch");
    assert!(
        r["failure"]["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("SHA-256"),
        "{r}"
    );
    assert!(r["steps"].as_array().is_some_and(|s| s.is_empty()));
    assert!(h
        .backend
        .calls
        .created
        .lock()
        .map(|c| c.is_empty())
        .unwrap_or(false));
    h.stop().await;
}

#[tokio::test]
async fn failures_collect_file_facts() {
    let panel = Panel::start().await;
    panel.queue(panel.claim(5, Some("hello"), None)).await;
    panel.package(5, PACKAGE).await;
    panel.result(5, 200).await;
    let backend = FakeBackend::new(|req: &ExecRequest| {
        let s = FakeBackend::script_of(req);
        if s.contains("run-command") {
            FakeExec::fail(1, "hello: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.39' not found (required by hello)\n")
        } else if s.contains("candidates") {
            FakeExec::ok("/usr/local/bin/hello\n")
        } else {
            passing(req)
        }
    });
    backend.files.lock().expect("files").insert(
        "/usr/local/bin/hello".into(),
        distroproof_agent::sandbox::fake::elf_with_interp("/lib64/ld-linux-x86-64.so.2"),
    );
    let h = Harness::start(&panel, backend);
    let r = body(&panel.wait_for("/targets/5/result", 1).await[0]);
    assert_eq!(steps(&r).last(), Some(&("command".to_string(), Some(1))));
    assert!(r["steps"][2]["output"]
        .as_str()
        .unwrap_or_default()
        .contains("GLIBC_2.39"));
    assert_eq!(r["inspected"][0]["path"], "/usr/local/bin/hello");
    assert_eq!(r["inspected"][0]["kind"], "elf");
    assert_eq!(r["inspected"][0]["elf"]["machine"], 62);
    assert_eq!(r["inspected"][0]["interp_present"], true);
    // No diagnosis in the agent: the facts carry no verdict.
    assert!(r.get("status").is_none() && r.get("cause").is_none());
    h.stop().await;
}

#[tokio::test]
async fn refused_facts_are_answered_with_minimal_facts() {
    let panel = Panel::start().await;
    panel.queue(panel.claim(10, None, None)).await;
    panel.package(10, PACKAGE).await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/targets/10/result")))
        .respond_with(ResponseTemplate::new(422).set_body_string("{\"message\":\"bad\"}"))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&panel.server)
        .await;
    panel.result(10, 200).await;
    let h = Harness::start(&panel, FakeBackend::new(passing));
    let results = panel.wait_for("/targets/10/result", 2).await;
    let r = body(&results[1]);
    assert_eq!(r["failure"]["kind"], "rejected");
    assert!(r["steps"].as_array().is_some_and(|s| s.is_empty()));
    h.stop().await;
}

#[tokio::test]
async fn shutdown_lets_a_running_test_finish_within_the_grace() {
    let panel = Panel::start().await;
    panel.queue(panel.claim(6, Some("hello"), None)).await;
    panel.package(6, PACKAGE).await;
    panel.result(6, 200).await;
    let backend = FakeBackend::new(|req: &ExecRequest| {
        if FakeBackend::script_of(req).contains("run-command") {
            FakeExec {
                exit: 0,
                output: "done".into(),
                delay: Duration::from_millis(300),
            }
        } else {
            passing(req)
        }
    });
    let h = Harness::start(&panel, backend);
    // Wait until the command is running, then stop claiming only.
    for _ in 0..100 {
        if h.backend
            .calls
            .execs
            .lock()
            .map(|e| e.len() >= 3)
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    h.runner.stop.cancel();
    let r = body(&panel.wait_for("/targets/6/result", 1).await[0]);
    assert!(r["failure"].is_null());
    assert_eq!(r["steps"][2]["output"], "done");
    let _ = tokio::time::timeout(Duration::from_secs(5), h.task).await;
}

#[tokio::test]
async fn shutdown_past_the_grace_reports_an_error_and_cleans_up() {
    let panel = Panel::start().await;
    panel.queue(panel.claim(7, Some("sleep 600"), None)).await;
    panel.package(7, PACKAGE).await;
    panel.result(7, 200).await;
    let backend = FakeBackend::new(|req: &ExecRequest| {
        if FakeBackend::script_of(req).contains("run-command") {
            FakeExec::slow(Duration::from_secs(600))
        } else {
            passing(req)
        }
    });
    let h = Harness::start(&panel, backend);
    for _ in 0..100 {
        if h.backend
            .calls
            .execs
            .lock()
            .map(|e| e.len() >= 3)
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let backend = h.backend.clone();
    let journal_dir = h.runner.config.work_dir.join("inflight");
    let runner = h.stop().await;
    let r = body(&panel.wait_for("/targets/7/result", 1).await[0]);
    assert_eq!(r["failure"]["kind"], "stopped");
    assert!(r["duration_seconds"].is_u64());
    assert_eq!(
        backend
            .calls
            .cleaned
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default(),
        vec![7]
    );
    assert!(Journal::open(journal_dir)
        .map(|j| j.leftovers().is_empty())
        .unwrap_or(false));
    // The mock panel answered "passed"; the agent counts what the panel says.
    assert_eq!(runner.metrics.passed.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn targets_left_by_a_crash_are_reported_at_start() {
    let panel = Panel::start().await;
    panel.idle().await;
    panel.result(77, 200).await;
    let work = tempfile::tempdir().expect("tempdir");
    let journal = Journal::open(work.path().join("inflight")).expect("journal");
    journal
        .record(&Entry {
            target: 77,
            run: "run-77".into(),
            pid: 1,
            claimed_at: 0,
        })
        .expect("record");
    let h = Harness::start_in(&panel, FakeBackend::new(passing), work);
    let r = body(&panel.wait_for("/targets/77/result", 1).await[0]);
    assert_eq!(r["failure"]["kind"], "crashed");
    assert!(r["duration_seconds"].is_null());
    assert!(h.journal().is_empty());
    h.stop().await;
}

#[tokio::test]
async fn a_panicking_target_is_reported_and_the_agent_keeps_going() {
    let panel = Panel::start().await;
    panel.queue(panel.claim(8, Some("hello"), None)).await;
    panel.package(8, PACKAGE).await;
    panel.result(8, 200).await;
    let backend = FakeBackend::new(|req: &ExecRequest| {
        if FakeBackend::script_of(req).contains("run-command") {
            panic!("simulated bug");
        }
        passing(req)
    });
    let h = Harness::start(&panel, backend);
    let r = body(&panel.wait_for("/targets/8/result", 1).await[0]);
    assert_eq!(r["failure"]["kind"], "panic");
    // Still polling after the panic.
    let before = panel.requests("/claim").await.len();
    panel.wait_for("/claim", before + 2).await;
    assert!(!h.task.is_finished());
    let runner = h.stop().await;
    assert_eq!(runner.metrics.panics.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_wrong_image_is_refused() {
    let panel = Panel::start().await;
    let mut claim = panel.claim(9, None, None);
    claim["target"]["image"] = "evil/image:latest".into();
    panel.queue(claim).await;
    panel.result(9, 200).await;
    let h = Harness::start(&panel, FakeBackend::new(passing));
    let r = body(&panel.wait_for("/targets/9/result", 1).await[0]);
    assert_eq!(r["failure"]["kind"], "image_mismatch");
    assert_eq!(r["failure"]["detail"], "ubuntu:24.04");
    assert!(
        panel.requests("/package").await.is_empty(),
        "nothing downloaded"
    );
    h.stop().await;
}

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn custom_claim(panel: &Panel, target: u64, image: &str) -> Value {
    let mut claim = panel.claim(target, None, None);
    claim["target"]["distro"] = "custom/golden-rhel9".into();
    claim["target"]["image"] = image.into();
    claim["target"]["custom"] = serde_json::json!({"name": "Golden RHEL 9", "base": "rocky-9"});
    claim
}

fn with_custom(c: &mut Config) {
    c.custom_images.enabled = true;
}

#[tokio::test]
async fn a_custom_image_runs_without_a_configured_system() {
    let panel = Panel::start().await;
    let image = format!("ghcr.io/acme/golden-rhel9@sha256:{DIGEST}");
    panel.queue(custom_claim(&panel, 21, &image)).await;
    panel.package(21, PACKAGE).await;
    panel.result(21, 200).await;
    let work = tempfile::tempdir().unwrap();
    let h = Harness::start_with(&panel, FakeBackend::new(passing), work, with_custom);
    let r = body(&panel.wait_for("/targets/21/result", 1).await[0]);
    assert!(r["failure"].is_null(), "{r}");
    assert!(r["image"].as_str().unwrap_or_default().starts_with(&image));
    assert_eq!(steps(&r).len(), 2);
    let claim_body = body(&panel.requests("/claim").await[0]);
    assert_eq!(claim_body["agent"]["custom_images"], true);
    assert_eq!(claim_body["agent"]["internal_registries"], false);
    // The distros list stays the configured systems.
    assert_eq!(claim_body["distros"], serde_json::json!(["ubuntu-24.04"]));
    let calls = h.backend.calls.custom.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![format!("prepare {image}"), format!("release {image}")]
    );
    h.stop().await;
}

#[tokio::test]
async fn custom_images_are_refused_when_disabled_or_not_pinned() {
    let panel = Panel::start().await;
    let pinned = format!("ghcr.io/acme/golden-rhel9@sha256:{DIGEST}");
    panel.queue(custom_claim(&panel, 22, &pinned)).await;
    panel.result(22, 200).await;
    // Disabled (the default).
    let h = Harness::start(&panel, FakeBackend::new(passing));
    let r = body(&panel.wait_for("/targets/22/result", 1).await[0]);
    assert_eq!(r["failure"]["kind"], "custom_image_refused");
    assert!(r["failure"]["detail"]
        .as_str()
        .unwrap_or_default()
        .contains("disabled"));
    let claim_body = body(&panel.requests("/claim").await[0]);
    assert_eq!(claim_body["agent"]["custom_images"], false);
    h.stop().await;

    for (id, image, want) in [
        (
            23,
            "ghcr.io/acme/golden-rhel9:latest".to_string(),
            "not pinned by digest",
        ),
        (
            24,
            format!("10.0.0.7:5000/acme/x@sha256:{DIGEST}"),
            "IP address",
        ),
        (
            25,
            format!("registry.internal/acme/x@sha256:{DIGEST}"),
            ".internal",
        ),
    ] {
        let panel = Panel::start().await;
        panel.queue(custom_claim(&panel, id, &image)).await;
        panel.result(id, 200).await;
        let work = tempfile::tempdir().unwrap();
        let h = Harness::start_with(&panel, FakeBackend::new(passing), work, with_custom);
        let r = body(&panel.wait_for(&format!("/targets/{id}/result"), 1).await[0]);
        assert_eq!(r["failure"]["kind"], "custom_image_refused", "{image}");
        assert!(
            r["failure"]["detail"]
                .as_str()
                .unwrap_or_default()
                .contains(want),
            "{image}: {}",
            r["failure"]["detail"]
        );
        assert!(
            panel.requests("/package").await.is_empty(),
            "nothing downloaded"
        );
        assert!(h.backend.calls.custom.lock().unwrap().is_empty());
        assert!(h.backend.calls.created.lock().unwrap().is_empty());
        h.stop().await;
    }
}

#[tokio::test]
async fn internal_registries_run_when_the_agent_allows_them() {
    let panel = Panel::start().await;
    let image = format!("registry:5000/team/golden-rhel9@sha256:{DIGEST}");
    panel.queue(custom_claim(&panel, 27, &image)).await;
    panel.package(27, PACKAGE).await;
    panel.result(27, 200).await;
    let work = tempfile::tempdir().unwrap();
    let h = Harness::start_with(&panel, FakeBackend::new(passing), work, |c| {
        c.custom_images.enabled = true;
        c.custom_images.allow_internal_registries = true;
    });
    let r = body(&panel.wait_for("/targets/27/result", 1).await[0]);
    assert!(r["failure"].is_null(), "{r}");
    let claim_body = body(&panel.requests("/claim").await[0]);
    assert_eq!(claim_body["agent"]["internal_registries"], true);
    assert_eq!(
        h.backend.calls.custom.lock().unwrap().clone(),
        vec![format!("prepare {image}"), format!("release {image}")]
    );
    h.stop().await;

    // Metadata addresses stay refused with the switch on.
    let panel = Panel::start().await;
    let image = format!("169.254.169.254/team/x@sha256:{DIGEST}");
    panel.queue(custom_claim(&panel, 28, &image)).await;
    panel.result(28, 200).await;
    let work = tempfile::tempdir().unwrap();
    let h = Harness::start_with(&panel, FakeBackend::new(passing), work, |c| {
        c.custom_images.enabled = true;
        c.custom_images.allow_internal_registries = true;
    });
    let r = body(&panel.wait_for("/targets/28/result", 1).await[0]);
    assert_eq!(r["failure"]["kind"], "custom_image_refused");
    assert!(h.backend.calls.custom.lock().unwrap().is_empty());
    h.stop().await;
}

#[tokio::test]
async fn an_oversized_custom_image_is_refused_before_the_download() {
    let panel = Panel::start().await;
    let image = format!("docker.io/acme/huge@sha256:{DIGEST}");
    panel.queue(custom_claim(&panel, 26, &image)).await;
    panel.result(26, 200).await;
    let mut backend = FakeBackend::new(passing);
    backend.custom_fail = Some(distroproof_agent::custom_image::CustomImageError::too_large(
        "the image is 4096 MiB compressed for linux/amd64; this runner accepts custom images up to 2048 MiB",
    ));
    let work = tempfile::tempdir().unwrap();
    let h = Harness::start_with(&panel, backend, work, with_custom);
    let r = body(&panel.wait_for("/targets/26/result", 1).await[0]);
    assert_eq!(r["failure"]["kind"], "custom_image_too_large");
    assert!(panel.requests("/package").await.is_empty());
    assert!(h.backend.calls.created.lock().unwrap().is_empty());
    h.stop().await;
}

#[tokio::test]
async fn old_panels_without_custom_targets_are_unchanged() {
    // An image that is not configured still needs the configured system,
    // even with custom images enabled, when the claim has no custom object.
    let panel = Panel::start().await;
    let mut claim = panel.claim(27, None, None);
    claim["target"]["image"] = format!("ghcr.io/acme/x@sha256:{DIGEST}").into();
    panel.queue(claim).await;
    panel.result(27, 200).await;
    let work = tempfile::tempdir().unwrap();
    let h = Harness::start_with(&panel, FakeBackend::new(passing), work, with_custom);
    let r = body(&panel.wait_for("/targets/27/result", 1).await[0]);
    assert_eq!(r["failure"]["kind"], "image_mismatch");
    h.stop().await;
}
