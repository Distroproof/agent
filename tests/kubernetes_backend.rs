//! The kubernetes backend against a real cluster (kind is enough). Ignored
//! by default; run with:
//!
//! ```sh
//! kind create cluster
//! docker build -t ghcr.io/distroproof/agent:dev . && kind load docker-image ghcr.io/distroproof/agent:dev
//! kubectl create namespace distroproof-test
//! DP_STAGE_IMAGE=ghcr.io/distroproof/agent:dev \
//!   cargo test --test kubernetes_backend -- --ignored --test-threads 1
//! ```
//!
//! Uses the current kubeconfig context. DP_TEST_NAMESPACE (default
//! distroproof-test) and DP_TEST_IMAGES (default debian, alpine and fedora)
//! can be set.

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use distroproof_agent::config::Config;
use distroproof_agent::sandbox::kubernetes::KubernetesBackend;
use distroproof_agent::sandbox::{Backend, ExecRequest, SandboxError, SandboxSpec};

fn config() -> Config {
    config_with("")
}

/// The test config with extra lines at the end of [kubernetes].
fn config_with(extra: &str) -> Config {
    let stage =
        std::env::var("DP_STAGE_IMAGE").unwrap_or_else(|_| "ghcr.io/distroproof/agent:dev".into());
    let ns = std::env::var("DP_TEST_NAMESPACE").unwrap_or_else(|_| "distroproof-test".into());
    Config::parse(&format!(
        r#"
api_url = "https://panel.invalid/api/runner/v2"
name = "integration test"
backend = "kubernetes"
[kubernetes]
namespace = "{ns}"
stage_image = "{stage}"
image_pull_policy = "IfNotPresent"
{extra}
[kubernetes.limits]
cpu = "1"
memory = "512Mi"
ephemeral-storage = "2Gi"
[kubernetes.requests]
cpu = "100m"
memory = "128Mi"
[timeouts]
image_pull = 600
container_start = 120
docker_cli = 30
[distros]
x = "debian:12"
"#
    ))
    .expect("test config")
}

fn images() -> Vec<String> {
    std::env::var("DP_TEST_IMAGES")
        .unwrap_or_else(|_| "debian:12,alpine:3.23,fedora:44".into())
        .split(',')
        .map(str::to_string)
        .collect()
}

fn staged() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(dir.path().join("pkg.deb"), b"\x7fELF package bytes").unwrap();
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    let script = dir.path().join("sub/run.sh");
    std::fs::write(&script, b"#!/bin/sh\necho from-script\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

fn t(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

#[tokio::test]
#[ignore = "needs a Kubernetes cluster"]
async fn runs_tests_in_pods() {
    let backend = KubernetesBackend::new(&config()).await.expect("client");
    backend.ready().await.expect("ready (API + RBAC)");
    for (i, image) in images().iter().enumerate() {
        let dir = staged();
        let spec = SandboxSpec {
            target_id: 7_000 + i as u64,
            image: image.clone(),
            max_duration: t(600),
        };
        let sb = backend
            .create(&spec, dir.path())
            .await
            .unwrap_or_else(|e| panic!("{image}: {e}"));
        let info = sb.image().expect("image info");
        assert!(
            info.digest.as_deref().unwrap_or("").contains("@sha256:"),
            "{image}: {info:?}"
        );

        // Root, /dp complete with modes, /tmp sticky.
        let out = sb
            .exec(ExecRequest::script(
                "id -u; read -r l < /dp/pkg.deb; echo \"$l\"; /dp/sub/run.sh; [ -k /tmp ] && echo sticky; [ -w /tmp ] && echo tmp-ok",
                &[],
                t(60),
            ))
            .await
            .unwrap();
        assert!(out.ok(), "{image}: {}", out.output);
        for want in ["0\n", "package bytes", "from-script", "sticky", "tmp-ok"] {
            assert!(
                out.output.contains(want),
                "{image}: {want} missing in {}",
                out.output
            );
        }

        // Env and workdir are arguments, never script text.
        let out = sb
            .exec(
                ExecRequest::script(
                    "pwd; echo \"[$V]\"; echo \"$1\"",
                    &["arg with space"],
                    t(30),
                )
                .env("V", "a b $(echo pwned) ;'\"")
                .workdir("/dp/sub"),
            )
            .await
            .unwrap();
        assert_eq!(
            out.output, "/dp/sub\n[a b $(echo pwned) ;'\"]\narg with space\n",
            "{image}"
        );

        // Exit codes, stderr, missing workdir.
        let out = sb
            .exec(ExecRequest::script(
                "echo out; echo err >&2; exit 7",
                &[],
                t(30),
            ))
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(7), "{image}");
        assert!(
            out.output.contains("out") && out.output.contains("err"),
            "{}",
            out.output
        );
        let out = sb
            .exec(ExecRequest::script("true", &[], t(30)).workdir("/nope"))
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(126), "{image}: {}", out.output);

        // Output is bounded (head and tail kept).
        let out = sb
            .exec(ExecRequest::script(
                "i=0; while [ $i -lt 40000 ]; do echo \"line $i 0123456789012345678901234567890123456789\"; i=$((i+1)); done",
                &[],
                t(120),
            ))
            .await
            .unwrap();
        assert!(out.ok());
        assert!(out.output.len() < 700 * 1024, "{}", out.output.len());
        assert!(out.output.contains("bytes of output omitted"));
        assert!(
            out.output.starts_with("line 0 ")
                && out
                    .output
                    .trim_end()
                    .ends_with("line 39999 0123456789012345678901234567890123456789")
        );

        // File reads.
        assert_eq!(
            sb.read_file("/dp/pkg.deb", 1024).await.unwrap().as_deref(),
            Some(&b"\x7fELF package bytes"[..])
        );
        assert!(sb
            .read_file("/etc/passwd", 64 * 1024)
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            sb.read_file("/dp/pkg.deb", 4).await.unwrap(),
            None,
            "too large"
        );
        assert_eq!(sb.read_file("/nope", 1024).await.unwrap(), None);
        assert_eq!(sb.read_file("/dp", 1024).await.unwrap(), None, "directory");
        sb.exec(ExecRequest::script(
            "ln -s /dp/pkg.deb /tmp/link",
            &[],
            t(30),
        ))
        .await
        .unwrap();
        assert_eq!(
            sb.read_file("/tmp/link", 1024).await.unwrap(),
            None,
            "symlink"
        );

        assert!(!sb.processes().await.is_empty());
        let cpu = sb.cpu_percent().await.unwrap();
        eprintln!("{image}: digest {}, idle cpu {cpu:?}", info.describe());

        // A timeout stops the whole system.
        let out = sb
            .exec(ExecRequest::script("sleep 600", &[], t(3)))
            .await
            .unwrap();
        assert!(out.timed_out && out.exit_code.is_none(), "{image}");
        assert!(
            sb.exec(ExecRequest::script("true", &[], t(20)))
                .await
                .is_err()
                || {
                    // The pod may still be terminating; it must be gone soon.
                    tokio::time::sleep(t(5)).await;
                    sb.exec(ExecRequest::script("true", &[], t(20)))
                        .await
                        .is_err()
                }
        );
        sb.destroy().await;
    }
}

#[tokio::test]
#[ignore = "needs a Kubernetes cluster"]
async fn janitor_and_cleanup_find_leftovers() {
    let backend = KubernetesBackend::new(&config()).await.expect("client");
    backend.janitor().await.unwrap();
    let dir = staged();
    let image = images()[0].clone();
    for id in [8_001u64, 8_002] {
        let spec = SandboxSpec {
            target_id: id,
            image: image.clone(),
            max_duration: t(600),
        };
        // Leak them on purpose (no destroy).
        let sb = backend.create(&spec, dir.path()).await.unwrap();
        std::mem::forget(sb);
    }
    backend.cleanup_target(8_001).await;
    // cleanup_target removed one; the janitor finds the other.
    tokio::time::sleep(t(2)).await;
    assert_eq!(backend.janitor().await.unwrap(), 1);
    tokio::time::sleep(t(2)).await;
    assert_eq!(backend.janitor().await.unwrap(), 0);
}

#[tokio::test]
#[ignore = "needs a Kubernetes cluster"]
async fn a_missing_image_fails_fast() {
    let backend = KubernetesBackend::new(&config()).await.expect("client");
    let dir = staged();
    let spec = SandboxSpec {
        target_id: 9_001,
        image: "registry.invalid/nope:1".into(),
        max_duration: t(600),
    };
    let started = std::time::Instant::now();
    let err = match backend.create(&spec, dir.path()).await {
        Ok(_) => panic!("started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("ErrImagePull") || err.contains("ImagePullBackOff"),
        "{err}"
    );
    assert!(started.elapsed() < t(120));
    assert_eq!(
        backend.janitor().await.unwrap(),
        0,
        "the failed pod was removed"
    );
}

#[tokio::test]
#[ignore = "needs a Kubernetes cluster"]
async fn an_unschedulable_pod_fails_fast_with_the_schedulers_message() {
    // A node selector that no node matches.
    let backend = KubernetesBackend::new(&config_with(
        "schedule_timeout = 5\nnode_selector = { \"distroproof.com/none\" = \"x\" }",
    ))
    .await
    .expect("client");
    let dir = staged();
    let spec = SandboxSpec {
        target_id: 9_002,
        image: images()[0].clone(),
        max_duration: t(600),
    };
    let started = std::time::Instant::now();
    let err = match backend.create(&spec, dir.path()).await {
        Ok(_) => panic!("started"),
        Err(e) => e,
    };
    assert!(matches!(err, SandboxError::Unschedulable { .. }), "{err:?}");
    let text = err.to_string();
    assert!(
        text.contains("could not schedule") && text.contains("nodes are available"),
        "{text}"
    );
    assert!(started.elapsed() < t(30), "{:?}", started.elapsed());
    tokio::time::sleep(t(2)).await;
    assert_eq!(
        backend.janitor().await.unwrap(),
        0,
        "the unschedulable pod was removed"
    );
}

/// A custom image as the panel sends it: pinned by digest, any public
/// registry. The cluster pulls it like any test image.
#[tokio::test]
#[ignore = "needs a Kubernetes cluster"]
async fn runs_a_digest_pinned_custom_image() {
    let image = std::env::var("DP_CUSTOM_IMAGE").unwrap_or_else(|_| {
        "docker.io/library/alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f".into()
    });
    let mut c = config();
    c.custom_images.enabled = true;
    let reference = distroproof_agent::custom_image::check(&c.custom_images, &image)
        .expect("policy accepts the image");
    let backend = KubernetesBackend::new(&c).await.expect("client");
    backend
        .prepare_custom_image(&reference, t(60))
        .await
        .expect("nothing to prepare on kubernetes");
    let dir = staged();
    let spec = SandboxSpec {
        target_id: 9_101,
        image: reference.canonical(),
        max_duration: t(600),
    };
    let sb = backend.create(&spec, dir.path()).await.expect("started");
    let info = sb.image().expect("image info");
    assert!(
        info.digest
            .as_deref()
            .unwrap_or("")
            .ends_with(&reference.digest),
        "{info:?}"
    );
    let out = sb
        .exec(ExecRequest::script(
            "read -r l < /dp/pkg.deb; echo \"$l\"",
            &[],
            t(60),
        ))
        .await
        .unwrap();
    assert!(out.output.contains("package bytes"), "{}", out.output);
    sb.destroy().await;
    backend.release_custom_image(&reference).await;

    // A digest the registry does not have fails fast with the pull error.
    let missing = format!("docker.io/library/alpine@sha256:{}", "0".repeat(64));
    let spec = SandboxSpec {
        target_id: 9_102,
        image: missing,
        max_duration: t(600),
    };
    let err = match backend.create(&spec, dir.path()).await {
        Ok(_) => panic!("started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("ErrImagePull") || err.contains("ImagePullBackOff"),
        "{err}"
    );
}
