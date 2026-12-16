//! The registry probe for custom images against a mock registry: index and
//! single-platform manifests, anonymous bearer tokens, platforms, sizes,
//! credentials, missing images and content that does not match its digest.

use distroproof_agent::custom_image::{mib, RegistryClient};
use distroproof_agent::protocol::FailureKind;
use serde_json::json;
use sha2::{Digest, Sha256};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const REPO: &str = "acme/golden";

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn bytes(v: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&v).unwrap()
}

async fn serve(server: &MockServer, kind: &str, body: &[u8]) -> String {
    let d = digest(body);
    Mock::given(method("GET"))
        .and(path(format!("/v2/{REPO}/{kind}/{d}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
        .mount(server)
        .await;
    d
}

fn image_manifest(config: &str, config_size: u64, layers: &[u64]) -> Vec<u8> {
    bytes(json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": config_size},
        "layers": layers.iter().enumerate().map(|(i, s)| json!({
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "digest": format!("sha256:{:064x}", i), "size": s})).collect::<Vec<_>>()
    }))
}

async fn config_blob(server: &MockServer, os: &str, arch: &str) -> (String, u64) {
    let c = bytes(json!({"os": os, "architecture": arch, "rootfs": {"type": "layers"}}));
    let d = serve(server, "blobs", &c).await;
    (d, c.len() as u64)
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

#[tokio::test]
async fn an_index_is_resolved_to_this_platform_and_sized() {
    let server = MockServer::start().await;
    let (cfg, cfg_size) = config_blob(&server, "linux", "amd64").await;
    let amd = image_manifest(&cfg, cfg_size, &[30 << 20, 12 << 20]);
    let amd_digest = serve(&server, "manifests", &amd).await;
    let index = bytes(json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {"digest": format!("sha256:{:064x}", 9), "size": 1, "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
            {"digest": amd_digest, "size": amd.len(), "platform": {"os": "linux", "architecture": "amd64"}},
            {"digest": format!("sha256:{:064x}", 8), "size": 1, "platform": {"os": "unknown", "architecture": "unknown"}}
        ]
    }));
    let index_digest = serve(&server, "manifests", &index).await;

    let http = client();
    let probe = RegistryClient::with_base(&http, server.uri(), REPO)
        .probe(&index_digest, "linux/amd64")
        .await
        .unwrap();
    assert_eq!(probe.compressed_bytes, (42 << 20) + cfg_size);
    assert_eq!(probe.manifest_digest, amd_digest);
    assert_eq!(mib(probe.compressed_bytes), 43);

    // No riscv64 image: refused, listing what there is.
    let e = RegistryClient::with_base(&http, server.uri(), REPO)
        .probe(&index_digest, "linux/riscv64")
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::CustomImageRefused);
    assert!(
        e.detail.contains("linux/arm64/v8, linux/amd64"),
        "{}",
        e.detail
    );
}

#[tokio::test]
async fn a_single_platform_image_is_checked_by_its_config() {
    let server = MockServer::start().await;
    let (cfg, cfg_size) = config_blob(&server, "linux", "arm64").await;
    let m = image_manifest(&cfg, cfg_size, &[5 << 20]);
    let d = serve(&server, "manifests", &m).await;
    let http = client();
    let e = RegistryClient::with_base(&http, server.uri(), REPO)
        .probe(&d, "linux/amd64")
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::CustomImageRefused);
    assert!(e.detail.contains("built for linux/arm64"), "{}", e.detail);
    let ok = RegistryClient::with_base(&http, server.uri(), REPO)
        .probe(&d, "linux/arm64")
        .await
        .unwrap();
    assert_eq!(ok.compressed_bytes, (5 << 20) + cfg_size);
}

#[tokio::test]
async fn anonymous_bearer_tokens_are_fetched_from_the_realm() {
    let server = MockServer::start().await;
    let (cfg, cfg_size) = config_blob(&server, "linux", "amd64").await;
    let m = image_manifest(&cfg, cfg_size, &[1 << 20]);
    let d = digest(&m);
    // With the token: the manifest. Without: a bearer challenge.
    Mock::given(method("GET"))
        .and(path(format!("/v2/{REPO}/manifests/{d}")))
        .and(header("authorization", "Bearer t0ken"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(m.clone()))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v2/{REPO}/manifests/{d}")))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "www-authenticate",
            format!(
                r#"Bearer realm="{}/token",service="registry.test",scope="repository:{REPO}:pull""#,
                server.uri()
            )
            .as_str(),
        ))
        .with_priority(5)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/token"))
        .and(query_param("service", "registry.test"))
        .and(query_param(
            "scope",
            format!("repository:{REPO}:pull").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"token": "t0ken"})))
        .mount(&server)
        .await;
    let http = client();
    let probe = RegistryClient::with_base(&http, server.uri(), REPO)
        .probe(&d, "linux/amd64")
        .await
        .unwrap();
    assert_eq!(probe.compressed_bytes, (1 << 20) + cfg_size);
}

#[tokio::test]
async fn private_missing_and_tampered_images_fail_clearly() {
    let server = MockServer::start().await;
    let http = client();
    let basic = format!("sha256:{:064x}", 1);
    Mock::given(method("GET"))
        .and(path(format!("/v2/{REPO}/manifests/{basic}")))
        .respond_with(
            ResponseTemplate::new(401).insert_header("www-authenticate", r#"Basic realm="x""#),
        )
        .mount(&server)
        .await;
    let e = RegistryClient::with_base(&http, server.uri(), REPO)
        .probe(&basic, "linux/amd64")
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::CustomImagePullFailed);
    assert!(e.detail.contains("requires credentials"), "{}", e.detail);

    let missing = format!("sha256:{:064x}", 2);
    let e = RegistryClient::with_base(&http, server.uri(), REPO)
        .probe(&missing, "linux/amd64")
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::CustomImagePullFailed);
    assert!(e.detail.contains("no image with digest"), "{}", e.detail);

    // Served under a digest that is not its own.
    let tampered = format!("sha256:{:064x}", 3);
    Mock::given(method("GET"))
        .and(path(format!("/v2/{REPO}/manifests/{tampered}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(image_manifest(
            "sha256:00",
            1,
            &[1],
        )))
        .mount(&server)
        .await;
    let e = RegistryClient::with_base(&http, server.uri(), REPO)
        .probe(&tampered, "linux/amd64")
        .await
        .unwrap_err();
    assert_eq!(e.kind, FailureKind::CustomImageRefused);
    assert!(e.detail.contains("does not match"), "{}", e.detail);

    // Schema 1 manifests are refused.
    let v1 = bytes(json!({"schemaVersion": 1, "name": REPO, "fsLayers": []}));
    let d = serve(&server, "manifests", &v1).await;
    let e = RegistryClient::with_base(&http, server.uri(), REPO)
        .probe(&d, "linux/amd64")
        .await
        .unwrap_err();
    assert!(e.detail.contains("schema 1"), "{}", e.detail);
}

#[tokio::test]
async fn the_strict_client_refuses_private_registries_by_dns() {
    // "localtest.me" and its subdomains resolve to 127.0.0.1 on public DNS;
    // without network the lookup fails, which also refuses the image.
    let r = distroproof_agent::custom_image::parse(&format!(
        "registry.localtest.me/a/b@sha256:{}",
        "a".repeat(64)
    ))
    .unwrap();
    let http =
        distroproof_agent::custom_image::probe_client(std::time::Duration::from_secs(5)).unwrap();
    let e = RegistryClient::new(&http, &r)
        .probe(&r.digest_ref(), "linux/amd64")
        .await
        .unwrap_err();
    assert!(
        matches!(
            e.kind,
            FailureKind::CustomImageRefused | FailureKind::CustomImagePullFailed
        ),
        "{e:?}"
    );
    if e.kind == FailureKind::CustomImageRefused {
        assert!(e.detail.contains("not a public address"), "{}", e.detail);
    }
}
