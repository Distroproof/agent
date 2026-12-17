//! `distroproof-agent oneshot` against a mock panel (wiremock): the panel
//! answers 204 until the VM's target is ready, then the claim; the test
//! runs on the vm backend (real shell steps on this machine, in a temp
//! directory instead of /dp) or the scripted fake backend.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use distroproof_agent::api::Secret;
use distroproof_agent::oneshot::{self, OneshotError, Options};
use distroproof_agent::sandbox::fake::{FakeBackend, FakeExec};
use distroproof_agent::sandbox::vm::VmBackend;

const PACKAGE: &[u8] = b"#!/bin/sh\necho hello from the package\n";
const API: &str = "/api/runner/v2";
const AMI: &str = "ami-0123456789abcdef0";

fn options(server: &MockServer, work: &std::path::Path, max_wait: Duration) -> Options {
    Options {
        api_url: format!("{}{API}", server.uri()),
        token_file: work.join("token"),
        max_wait,
        poll: Duration::from_millis(100),
        work_dir: work.join("state"),
    }
}

/// A claim whose steps are real shell scripts working in `dp`.
fn claim(server: &MockServer, dp: &str) -> Value {
    let api = format!("{}{API}", server.uri());
    serde_json::json!({
        "schema": 1,
        "target": {"id": 41, "distro": "ubuntu-24.04", "image": AMI, "family": "deb", "libc": "glibc",
                   "timeout_minutes": 10},
        "run": {"id": "run-41",
                "package": {"name": "hello.sh", "format": "script", "size": PACKAGE.len(),
                            "sha256": hex::encode(Sha256::digest(PACKAGE)),
                            "url": format!("{api}/targets/41/package")}},
        "plan": {"schema": 1, "package": {"file": "hello.sh"},
                 "steps": [
                    {"id": "facts", "exec": {"script": "echo \"::kernel::$(uname -s)\"; echo \"::path::$PATH\""},
                     "timeout": "helper", "on_timeout": "stop", "on_failure": "continue"},
                    {"id": "install", "exec": {"script": "set -e\nchmod 755 \"./$PKG_FILE\"\necho \"::wd::$PWD\"\n\"./$PKG_FILE\"",
                                               "env": {"PKG_FILE": "hello.sh"}, "workdir": dp},
                     "timeout": "deadline", "guard": true, "on_timeout": "stop", "on_failure": "inspect",
                     "captures": [{"prefix": "::wd::", "var": "workdir"}]},
                    {"id": "command", "exec": {"script": "exec /bin/sh -c \"$1\"", "args": ["ls; exit 4"],
                                               "workdir_var": "workdir"},
                     "timeout": "deadline", "guard": true, "on_timeout": "stop", "on_failure": "inspect"}
                 ],
                 "inspect": {"candidates": {"script": "printf '%s\\n' \"$PWD/hello.sh\"", "workdir": dp},
                             "max_files": 6, "max_bytes": 1000000,
                             "interpreter": {"script": "[ -e \"$1\" ]"}},
                 "cpu_check": {"threshold_percent": 50.0, "gap_seconds": 0}}
    })
}

/// 204 for the first `idle` claims, then `claim` once, then 204.
async fn mount_claims(server: &MockServer, idle: u64, claim: Value) {
    if idle > 0 {
        Mock::given(method("POST"))
            .and(path(format!("{API}/claim")))
            .respond_with(ResponseTemplate::new(204))
            .up_to_n_times(idle)
            .with_priority(1)
            .mount(server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path(format!("{API}/claim")))
        .respond_with(ResponseTemplate::new(200).set_body_json(claim))
        .up_to_n_times(1)
        .with_priority(2)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/claim")))
        .respond_with(ResponseTemplate::new(204))
        .with_priority(10)
        .mount(server)
        .await;
}

async fn mount_package_and_result(server: &MockServer, result_status: u16) {
    Mock::given(method("GET"))
        .and(path(format!("{API}/targets/41/package")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(PACKAGE.to_vec()))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/targets/41/result")))
        .respond_with(
            ResponseTemplate::new(result_status)
                .set_body_json(serde_json::json!({"ok": true, "status": "failed"})),
        )
        .mount(server)
        .await;
}

async fn requests(server: &MockServer, suffix: &str) -> Vec<Request> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.url.path().ends_with(suffix))
        .collect()
}

fn body(r: &Request) -> Value {
    serde_json::from_slice(&r.body).expect("json body")
}

#[tokio::test]
async fn waits_for_the_target_runs_it_on_this_machine_and_reports() {
    let server = MockServer::start().await;
    let work = tempfile::tempdir().unwrap();
    let dp = work.path().join("dp");
    let dp_s = dp.to_string_lossy().into_owned();
    mount_claims(&server, 3, claim(&server, &dp_s)).await;
    mount_package_and_result(&server, 200).await;
    std::fs::write(work.path().join("token"), "vm-token\n").unwrap();

    let opts = options(&server, work.path(), Duration::from_secs(30));
    let token = oneshot::take_token(&opts.token_file).unwrap();
    assert!(!opts.token_file.exists(), "the token file must be gone");
    oneshot::run_with(&opts, token, Arc::new(VmBackend::at(&dp)), None)
        .await
        .expect("reported");

    let claims = requests(&server, "/claim").await;
    assert_eq!(claims.len(), 4, "three 204s, then the claim");
    let c = body(&claims[0]);
    assert!(
        c.get("distros").is_none(),
        "the panel picks the bound target"
    );
    assert_eq!(c["agent"]["backend"], "vm");
    assert_eq!(c["agent"]["capacity"], 1);
    assert_eq!(c["agent"]["custom_images"], false);
    assert!(c["agent"]["platform"]
        .as_str()
        .unwrap()
        .starts_with("linux/"));
    assert_eq!(c["agent"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        claims[0].headers.get("authorization").unwrap(),
        "Bearer vm-token"
    );

    let results = requests(&server, "/targets/41/result").await;
    assert_eq!(results.len(), 1);
    let f = body(&results[0]);
    assert!(f["failure"].is_null(), "{f}");
    assert_eq!(f["agent"]["backend"], "vm");
    assert!(f["agent"]["name"].as_str().unwrap().starts_with("vm"));
    assert!(f["image"]
        .as_str()
        .unwrap()
        .starts_with(&format!("{AMI} (")));
    assert_eq!(f["limits"]["pids"], 0);
    let steps = f["steps"].as_array().unwrap();
    let ids: Vec<&str> = steps.iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["facts", "install", "command"]);
    assert!(steps[0]["output"].as_str().unwrap().contains("::kernel::"));
    assert_eq!(steps[1]["exit_code"], 0);
    assert!(steps[1]["output"]
        .as_str()
        .unwrap()
        .contains("hello from the package"));
    // The command ran in the captured workdir (/dp) and failed.
    assert_eq!(steps[2]["exit_code"], 4);
    assert!(steps[2]["output"].as_str().unwrap().contains("hello.sh"));
    let inspected = f["inspected"].as_array().unwrap();
    assert_eq!(inspected.len(), 1);
    assert_eq!(inspected[0]["kind"], "script");
    assert!(dp.join("hello.sh").exists());
    // Downloads are cleaned up; the journal is empty.
    assert_eq!(
        std::fs::read_dir(work.path().join("state/targets"))
            .unwrap()
            .count(),
        0
    );
    assert_eq!(
        std::fs::read_dir(work.path().join("state/inflight"))
            .unwrap()
            .count(),
        0
    );
}

#[tokio::test]
async fn gives_up_when_no_target_arrives() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/claim")))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let work = tempfile::tempdir().unwrap();
    let opts = options(&server, work.path(), Duration::from_secs(1));
    let started = Instant::now();
    let err = oneshot::run_with(
        &opts,
        Secret::new("t"),
        Arc::new(FakeBackend::new(|_| FakeExec::ok(""))),
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, OneshotError::Failed(ref m) if m.contains("no target arrived")));
    assert_eq!(err.exit_code(), oneshot::EXIT_FAILED);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(requests(&server, "/claim").await.len() >= 3);
}

#[tokio::test]
async fn stops_at_once_when_the_panel_refuses_the_agent() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/claim")))
        .respond_with(ResponseTemplate::new(426).set_body_json(
            serde_json::json!({"error": {"code": "agent_incompatible", "message": "update the agent"}}),
        ))
        .mount(&server)
        .await;
    let work = tempfile::tempdir().unwrap();
    let opts = options(&server, work.path(), Duration::from_secs(30));
    let started = Instant::now();
    let err = oneshot::run_with(
        &opts,
        Secret::new("t"),
        Arc::new(FakeBackend::new(|_| FakeExec::ok(""))),
        None,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("update the agent"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(requests(&server, "/claim").await.len(), 1);
}

#[tokio::test]
async fn retries_claim_errors_and_the_result_upload() {
    let server = MockServer::start().await;
    let work = tempfile::tempdir().unwrap();
    // One 503 on the claim first.
    Mock::given(method("POST"))
        .and(path(format!("{API}/claim")))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    mount_claims(&server, 0, claim(&server, "/")).await;
    Mock::given(method("POST"))
        .and(path(format!("{API}/targets/41/result")))
        .respond_with(ResponseTemplate::new(502))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    mount_package_and_result(&server, 200).await;

    let opts = options(&server, work.path(), Duration::from_secs(60));
    let fake = FakeBackend::new(|_| FakeExec::ok("ok\n"));
    let calls = fake.calls.clone();
    oneshot::run_with(&opts, Secret::new("t"), Arc::new(fake), None)
        .await
        .expect("reported after retries");
    assert_eq!(requests(&server, "/targets/41/result").await.len(), 2);
    // The image check of the docker backend does not apply: the AMI ran.
    assert_eq!(calls.created.lock().unwrap().as_slice(), &[41]);
}

#[tokio::test]
async fn a_result_that_cannot_be_delivered_is_an_error() {
    let server = MockServer::start().await;
    let work = tempfile::tempdir().unwrap();
    mount_claims(&server, 0, claim(&server, "/")).await;
    mount_package_and_result(&server, 400).await;
    let opts = options(&server, work.path(), Duration::from_secs(30));
    let err = oneshot::run_with(
        &opts,
        Secret::new("t"),
        Arc::new(FakeBackend::new(|_| FakeExec::ok(""))),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), oneshot::EXIT_FAILED);
}
