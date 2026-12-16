//! Custom images on the docker backend against a real Docker daemon and
//! real registries. Ignored by default; run with:
//!
//! ```sh
//! cargo test --test docker_custom_image -- --ignored --test-threads 1
//! ```

use std::time::Duration;

use distroproof_agent::config::Config;
use distroproof_agent::custom_image::parse;
use distroproof_agent::protocol::FailureKind;
use distroproof_agent::sandbox::docker::{docker, DockerBackend};
use distroproof_agent::sandbox::{Backend, ExecRequest, SandboxSpec};

/// alpine:3.22 (multi-platform index).
const ALPINE: &str =
    "docker.io/library/alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f";

fn config(work: &std::path::Path, extra: &str) -> Config {
    Config::parse(&format!(
        r#"
api_url = "https://panel.invalid/api/runner/v2"
name = "integration test"
work_dir = "{}"
docker_root = "/"
min_free_disk_gb = 1
[custom_images]
enabled = true
{extra}
[distros]
x = "debian:12"
"#,
        work.display()
    ))
    .expect("test config")
}

async fn present(image: &str) -> bool {
    docker(&["image", "inspect", image], Duration::from_secs(30))
        .await
        .map(|o| o.status == 0)
        .unwrap_or(false)
}

#[tokio::test]
#[ignore = "needs Docker and the internet"]
async fn pulls_runs_and_removes_a_custom_image() {
    let work = tempfile::tempdir().unwrap();
    let backend = DockerBackend::new(&config(work.path(), ""));
    backend.ready().await.expect("docker");
    let r = parse(ALPINE).unwrap();
    let image = r.canonical();
    let _ = docker(&["image", "rm", &image], Duration::from_secs(30)).await;

    backend
        .prepare_custom_image(&r, Duration::from_secs(300))
        .await
        .expect("prepared");
    assert!(present(&image).await);
    assert_eq!(backend.custom_records().len(), 1);

    let info = backend.ensure_image(&image).await.unwrap();
    assert!(info.describe().contains("sha256:"), "{info:?}");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("hello"), "hi").unwrap();
    let sandbox = backend
        .create(
            &SandboxSpec {
                target_id: 990_001,
                image: image.clone(),
                max_duration: Duration::from_secs(120),
            },
            dir.path(),
        )
        .await
        .expect("started");
    let out = sandbox
        .exec(ExecRequest::script(
            "cat /dp/hello; . /etc/os-release; echo \" $ID\"",
            &[],
            Duration::from_secs(30),
        ))
        .await
        .unwrap();
    assert_eq!(out.output.trim(), "hi alpine");

    // In use by a container: kept; after the test: removed.
    let second = parse(ALPINE).unwrap();
    backend
        .prepare_custom_image(&second, Duration::from_secs(60))
        .await
        .unwrap();
    backend.release_custom_image(&second).await;
    assert!(present(&image).await, "removed while another test used it");
    sandbox.destroy().await;
    backend.release_custom_image(&r).await;
    assert!(!present(&image).await, "custom image left behind");
    assert!(backend.custom_records().is_empty());
}

#[tokio::test]
#[ignore = "needs Docker and the internet"]
async fn refuses_an_image_over_the_limits() {
    let work = tempfile::tempdir().unwrap();
    // alpine is about 4 MiB compressed, 8 MiB unpacked.
    let backend = DockerBackend::new(&config(work.path(), "max_size_mb = 1"));
    let r = parse(ALPINE).unwrap();
    let _ = docker(&["image", "rm", &r.canonical()], Duration::from_secs(30)).await;
    let e = backend
        .prepare_custom_image(&r, Duration::from_secs(120))
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::CustomImageTooLarge, "{e:?}");
    assert!(e.detail.contains("MiB compressed"), "{}", e.detail);
    assert!(!present(&r.canonical()).await, "pulled although too large");

    let backend = DockerBackend::new(&config(work.path(), "max_size_mb = 5\nmax_unpacked_mb = 5"));
    let e = backend
        .prepare_custom_image(&r, Duration::from_secs(300))
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::CustomImageTooLarge, "{e:?}");
    assert!(e.detail.contains("unpacked"), "{}", e.detail);
    assert!(!present(&r.canonical()).await, "oversized image kept");
    assert!(backend.custom_records().is_empty());
}
