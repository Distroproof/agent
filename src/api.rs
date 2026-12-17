//! Typed client for the panel's agent API (`/api/runner/v2`): ping, claim
//! (returns the target, the package and the plan), package download and
//! result (the facts).
//!
//! Incoming DTOs reject wrong types and missing fields and are validated
//! (`Claim::validate`); unknown extra fields are tolerated so the panel can
//! add fields without breaking deployed agents.

use std::fmt;
use std::path::Path;
use std::time::Duration;

use futures_util::StreamExt;
use rand::Rng;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::version;
use distroproof_protocol::{Facts, FailureKind, Plan, PLAN_SCHEMA};

/// A secret that never shows up in Debug/Display output or logs.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Claim {
    pub schema: u32,
    pub target: ClaimTarget,
    pub run: ClaimRun,
    pub plan: Plan,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ClaimTarget {
    pub id: u64,
    pub distro: String,
    pub image: String,
    pub timeout_minutes: u64,
    /// Seconds the target waited in the queue.
    #[serde(default)]
    pub queued_seconds: Option<u64>,
    /// Set for a custom image (bring your own image): `distro` is then
    /// `custom/<slug>` and `image` a digest-pinned reference. Only sent to
    /// agents that claim with `custom_images: true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<CustomTarget>,
}

/// A team's own image registered as a test system.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CustomTarget {
    /// Display name the team gave it.
    pub name: String,
    /// The known system it is based on (decides install steps).
    pub base: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ClaimRun {
    pub id: String,
    pub package: PackageInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PackageInfo {
    pub name: String,
    pub format: String,
    pub size: u64,
    pub sha256: String,
    pub url: String,
}

impl Claim {
    /// Sanity checks beyond the types; a claim failing them is reported as
    /// a failure instead of being tested.
    pub fn validate(&self, api_base: &str) -> Result<(), String> {
        if self.schema != PLAN_SCHEMA {
            return Err(format!("claim schema {}", self.schema));
        }
        let t = &self.target;
        if t.timeout_minutes == 0 || t.timeout_minutes > 120 {
            return Err(format!(
                "timeout_minutes {} is out of range",
                t.timeout_minutes
            ));
        }
        if let Some(c) = &t.custom {
            let slug_ok = t.distro.strip_prefix("custom/").is_some_and(|s| {
                !s.is_empty()
                    && s.len() <= 100
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            });
            if !slug_ok {
                return Err("a custom target's distro must be custom/<slug>".into());
            }
            if c.name.trim().is_empty()
                || c.name.len() > 200
                || c.base.is_empty()
                || c.base.len() > 100
            {
                return Err("a custom target needs a name and a base system".into());
            }
        }
        let p = &self.run.package;
        if p.sha256.len() != 64 || !p.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("package sha256 is not a SHA-256 hex digest".into());
        }
        if p.size == 0 {
            return Err("package size is 0".into());
        }
        if !p
            .url
            .starts_with(&format!("{}/", api_base.trim_end_matches('/')))
        {
            return Err("package URL is not on the runner API".into());
        }
        crate::executor::validate_plan(&self.plan)
    }
}

/// The panel's answer to a result: the verdict it made from the facts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct ResultAck {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub install: Option<String>,
    #[serde(default)]
    pub run: Option<String>,
    #[serde(default)]
    pub exit_code: Option<i64>,
}

/// Status line the agent itself would log for facts the panel never
/// judged (409).
pub const UNKNOWN_STATUS: &str = "unknown";

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("the panel refused the runner token (401)")]
    Unauthorized,
    #[error("runner API not found (404): is RUNNER_TOKEN set in the panel?")]
    NotFound,
    #[error("the target is no longer running (409)")]
    Conflict,
    #[error("the panel does not accept this agent (426): {0}")]
    Incompatible(String),
    #[error("the panel rejected the request ({status}): {body}")]
    Rejected { status: u16, body: String },
    #[error("the panel answered {0}")]
    Server(u16),
    #[error("network error: {0}")]
    Network(String),
    #[error("unexpected response: {0}")]
    Decode(String),
    #[error("gave up after {attempts} attempts in {elapsed:?}: {last}")]
    GaveUp {
        attempts: u32,
        elapsed: Duration,
        last: Box<ApiError>,
    },
}

impl ApiError {
    /// Worth trying again (network, 5xx, 429).
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Network(_) | Self::Server(_))
    }

    fn from_reqwest(e: reqwest::Error) -> Self {
        // reqwest errors carry the URL, never headers, so no token leaks.
        Self::Network(e.without_url().to_string())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DownloadError {
    /// The bytes do not match the claim (size or SHA-256).
    #[error("{0}")]
    Mismatch(String),
    #[error("{0}")]
    Failed(#[from] ApiError),
    #[error("writing the package: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum ReportOutcome {
    Accepted(ResultAck),
    /// 409: already reported or expired. Nothing more to do.
    AlreadyFinished,
}

/// Exponential backoff with full jitter and a cap on total time.
#[derive(Debug, Clone, Copy)]
pub struct Backoff {
    pub base: Duration,
    pub max: Duration,
    pub max_elapsed: Duration,
}

impl Backoff {
    /// Delay before attempt `n` (n >= 1): random in [d/2, d], d = base * 2^(n-1).
    pub fn delay(&self, attempt: u32) -> Duration {
        let exp = self
            .base
            .saturating_mul(2u32.saturating_pow(attempt.saturating_sub(1)))
            .min(self.max);
        let ms = exp.as_millis() as u64;
        Duration::from_millis(ms / 2 + rand::thread_rng().gen_range(0..=ms / 2))
    }

    /// Run `op` until it succeeds, fails permanently, or time runs out.
    pub async fn retry<T, F, Fut>(&self, what: &str, mut op: F) -> Result<T, ApiError>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, ApiError>>,
    {
        let started = tokio::time::Instant::now();
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            match op().await {
                Ok(v) => return Ok(v),
                Err(e) if e.is_transient() => {
                    let delay = self.delay(attempt);
                    if started.elapsed() + delay > self.max_elapsed {
                        return Err(ApiError::GaveUp {
                            attempts: attempt,
                            elapsed: started.elapsed(),
                            last: Box::new(e),
                        });
                    }
                    tracing::warn!(attempt, error = %e, delay_ms = delay.as_millis() as u64, "{what} failed, retrying");
                    tokio::time::sleep(delay).await;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Timeouts and retry settings of the client.
#[derive(Debug, Clone, Copy)]
pub struct ApiTimeouts {
    pub connect: Duration,
    pub request: Duration,
    /// Whole package download, per attempt.
    pub download: Duration,
    pub retry: Backoff,
}

impl Default for ApiTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(15),
            request: Duration::from_secs(60),
            download: Duration::from_secs(600),
            retry: Backoff {
                base: Duration::from_secs(2),
                max: Duration::from_secs(30),
                max_elapsed: Duration::from_secs(300),
            },
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Ping {
    pub ok: bool,
    #[serde(default)]
    pub queued: Option<u64>,
    #[serde(default)]
    pub agent: Option<PingAgent>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PingAgent {
    pub name: String,
    #[serde(default)]
    pub scope: Option<String>,
}

/// What the agent says about itself in each claim (`"agent"`): version,
/// backend, platform and capacity. Optional for the panel; older panels
/// ignore it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentSelf {
    pub version: String,
    /// "docker", "kubernetes" or "vm".
    pub backend: String,
    /// OCI platform of this build, "linux/amd64" or "linux/arm64".
    pub platform: String,
    /// Tests run at the same time (config concurrency).
    pub capacity: usize,
    /// Accepts custom-image targets (`[custom_images] enabled`).
    pub custom_images: bool,
    /// Accepts custom images from internal registries (`[custom_images]
    /// allow_internal_registries`, with custom images enabled). Since
    /// 0.3.1; the panel treats a missing flag as false.
    pub internal_registries: bool,
}

impl AgentSelf {
    pub fn new(
        backend: &str,
        capacity: usize,
        custom_images: bool,
        internal_registries: bool,
    ) -> Self {
        Self {
            version: version::VERSION.to_string(),
            backend: backend.to_string(),
            platform: platform().to_string(),
            capacity,
            custom_images,
            internal_registries: custom_images && internal_registries,
        }
    }
}

/// OCI platform name of the running build.
pub fn platform() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "linux/amd64",
        "aarch64" => "linux/arm64",
        "arm" => "linux/arm",
        "riscv64" => "linux/riscv64",
        "s390x" => "linux/s390x",
        "powerpc64" => "linux/ppc64le",
        _ => "linux/unknown",
    }
}

/// Optional status sent with each claim (shown on the panel's admin page).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ClaimStatus {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentSelf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_free_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    base: String,
    token: Secret,
    timeouts: ApiTimeouts,
}

impl fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiClient")
            .field("base", &self.base)
            .field("token", &self.token)
            .finish()
    }
}

impl ApiClient {
    pub fn new(base: &str, token: Secret, timeouts: ApiTimeouts) -> Result<Self, ApiError> {
        let http = reqwest::Client::builder()
            .user_agent(version::user_agent())
            .connect_timeout(timeouts.connect)
            .read_timeout(timeouts.request)
            .build()
            .map_err(ApiError::from_reqwest)?;
        Ok(Self {
            http,
            base: base.trim_end_matches('/').to_string(),
            token,
            timeouts,
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    async fn status_error(res: reqwest::Response) -> ApiError {
        let status = res.status();
        match status {
            StatusCode::UNAUTHORIZED => ApiError::Unauthorized,
            StatusCode::NOT_FOUND => ApiError::NotFound,
            StatusCode::CONFLICT => ApiError::Conflict,
            StatusCode::UPGRADE_REQUIRED => {
                let body: serde_json::Value = res.json().await.unwrap_or_default();
                ApiError::Incompatible(
                    body["error"]["message"]
                        .as_str()
                        .unwrap_or("update the agent")
                        .chars()
                        .take(500)
                        .collect(),
                )
            }
            s if s.is_server_error() || s == StatusCode::TOO_MANY_REQUESTS => {
                ApiError::Server(s.as_u16())
            }
            s => {
                let body = res.text().await.unwrap_or_default();
                ApiError::Rejected {
                    status: s.as_u16(),
                    body: body.chars().take(500).collect(),
                }
            }
        }
    }

    /// Check the token and compatibility without claiming anything (the
    /// panel records it as this agent's heartbeat).
    pub async fn ping(&self) -> Result<Ping, ApiError> {
        let res = self
            .http
            .get(format!("{}/ping", self.base))
            .query(&[
                ("agent_version", version::long()),
                ("schemas", PLAN_SCHEMA.to_string()),
            ])
            .bearer_auth(self.token.expose())
            .timeout(self.timeouts.request)
            .send()
            .await
            .map_err(ApiError::from_reqwest)?;
        if !res.status().is_success() {
            return Err(Self::status_error(res).await);
        }
        res.json()
            .await
            .map_err(|e| ApiError::Decode(e.to_string()))
    }

    /// Claim one queued target. Ok(None) when there is nothing to do. One
    /// attempt: the claim loop owns the backoff. `distros: None` leaves the
    /// choice to the panel (a vm agent's token is bound to one target).
    pub async fn claim(
        &self,
        distros: Option<&[String]>,
        status: &ClaimStatus,
    ) -> Result<Option<Claim>, ApiError> {
        let mut body = serde_json::json!({
            "agent_version": version::long(),
            "schemas": [PLAN_SCHEMA],
        });
        if let (Some(obj), Some(distros)) = (body.as_object_mut(), distros) {
            obj.insert("distros".into(), serde_json::json!(distros));
        }
        if let (Some(obj), Ok(serde_json::Value::Object(extra))) =
            (body.as_object_mut(), serde_json::to_value(status))
        {
            obj.extend(extra);
        }
        let res = self
            .http
            .post(format!("{}/claim", self.base))
            .bearer_auth(self.token.expose())
            .timeout(self.timeouts.request)
            .json(&body)
            .send()
            .await
            .map_err(ApiError::from_reqwest)?;
        match res.status() {
            StatusCode::NO_CONTENT => Ok(None),
            StatusCode::OK => res
                .json::<Claim>()
                .await
                .map(Some)
                .map_err(|e| ApiError::Decode(e.to_string())),
            _ => Err(Self::status_error(res).await),
        }
    }

    /// Download the package to `dest`, streaming to disk and checking size
    /// and SHA-256 on the way. Network problems are retried.
    pub async fn download(&self, package: &PackageInfo, dest: &Path) -> Result<(), DownloadError> {
        if !package.url.starts_with(&format!("{}/", self.base)) {
            // The token must never go to another host.
            return Err(DownloadError::Mismatch(
                "the package URL is not on the runner API".into(),
            ));
        }
        let started = tokio::time::Instant::now();
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            match self.download_once(package, dest).await {
                Err(DownloadError::Failed(e)) if e.is_transient() => {
                    let delay = self.timeouts.retry.delay(attempt);
                    if started.elapsed() + delay > self.timeouts.retry.max_elapsed {
                        return Err(DownloadError::Failed(ApiError::GaveUp {
                            attempts: attempt,
                            elapsed: started.elapsed(),
                            last: Box::new(e),
                        }));
                    }
                    tracing::warn!(attempt, error = %e, "package download failed, retrying");
                    tokio::time::sleep(delay).await;
                }
                other => return other,
            }
        }
    }

    async fn download_once(&self, package: &PackageInfo, dest: &Path) -> Result<(), DownloadError> {
        let fut = async {
            let res = self
                .http
                .get(&package.url)
                .bearer_auth(self.token.expose())
                .send()
                .await
                .map_err(ApiError::from_reqwest)?;
            if !res.status().is_success() {
                return Err(DownloadError::Failed(Self::status_error(res).await));
            }
            if let Some(len) = res.content_length() {
                if len != package.size {
                    return Err(DownloadError::Mismatch(format!(
                        "the panel sent {len} bytes, the claim announced {}",
                        package.size
                    )));
                }
            }

            let mut file = tokio::fs::File::create(dest).await?;
            let mut hasher = Sha256::new();
            let mut size: u64 = 0;
            let mut stream = res.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(ApiError::from_reqwest)?;
                size += chunk.len() as u64;
                if size > package.size {
                    return Err(DownloadError::Mismatch(format!(
                        "the package is larger than the {} bytes the claim announced",
                        package.size
                    )));
                }
                hasher.update(&chunk);
                file.write_all(&chunk).await?;
            }
            file.sync_all().await?;

            if size != package.size {
                return Err(DownloadError::Mismatch(format!(
                    "the package has {size} bytes, the claim announced {}",
                    package.size
                )));
            }
            let digest = hex::encode(hasher.finalize());
            if !digest.eq_ignore_ascii_case(&package.sha256) {
                return Err(DownloadError::Mismatch(format!(
                    "its SHA-256 is {digest}, the claim announced {}",
                    package.sha256
                )));
            }
            Ok(())
        };
        match tokio::time::timeout(self.timeouts.download, fut).await {
            Ok(r) => r,
            Err(_) => Err(DownloadError::Failed(ApiError::Network(format!(
                "download did not finish within {}s",
                self.timeouts.download.as_secs()
            )))),
        }
    }

    /// Send the facts, retrying network problems, 429 and 5xx with backoff
    /// up to `give_up_after`. 409 means it is already finished. A 422 is
    /// answered once with minimal facts (`FailureKind::Rejected`), so the
    /// target is not left running because of an agent bug.
    pub async fn report(
        &self,
        target: u64,
        facts: &Facts,
        give_up_after: Duration,
    ) -> Result<ReportOutcome, ApiError> {
        let policy = Backoff {
            max_elapsed: give_up_after,
            ..self.timeouts.retry
        };
        let result = policy
            .retry("result upload", || self.report_once(target, facts))
            .await;
        match result {
            Err(ApiError::Rejected { status: 422, body }) => {
                tracing::error!(target, response = %body, "facts refused (422); sending minimal facts");
                let fallback = Facts {
                    duration_seconds: facts.duration_seconds,
                    ..Facts::failed(facts.agent.clone(), FailureKind::Rejected, None)
                };
                policy
                    .retry("fallback result upload", || {
                        self.report_once(target, &fallback)
                    })
                    .await
            }
            other => other,
        }
    }

    async fn report_once(&self, target: u64, facts: &Facts) -> Result<ReportOutcome, ApiError> {
        let res = self
            .http
            .post(format!("{}/targets/{target}/result", self.base))
            .bearer_auth(self.token.expose())
            .timeout(self.timeouts.request.max(Duration::from_secs(120)))
            .json(facts)
            .send()
            .await
            .map_err(ApiError::from_reqwest)?;
        if res.status().is_success() {
            let ack = res.json::<ResultAck>().await.unwrap_or_default();
            return Ok(ReportOutcome::Accepted(ack));
        }
        match Self::status_error(res).await {
            ApiError::Conflict => Ok(ReportOutcome::AlreadyFinished),
            e => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A v2 claim as the panel sends it.
    const CONTRACT_CLAIM: &str = r#"{
        "schema": 1,
        "target": {"id": 12, "distro": "ubuntu-24.04", "image": "ubuntu:24.04",
                   "family": "deb", "libc": "glibc", "timeout_minutes": 30},
        "run": {"id": "01j...",
                "package": {"name": "mytool_2.1.0_amd64.deb", "format": "deb", "size": 123456,
                            "sha256": "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b",
                            "url": "https://app.distroproof.com/api/runner/v2/targets/12/package"}},
        "plan": {"schema": 1, "package": {"file": "mytool_2.1.0_amd64.deb"},
                 "steps": [{"id": "install", "exec": {"script": "true"}, "timeout": "deadline",
                            "on_timeout": "stop", "on_failure": "stop"}]}
    }"#;

    #[test]
    fn parses_and_validates_the_contract_claim() {
        let claim: Claim = serde_json::from_str(CONTRACT_CLAIM).unwrap();
        assert_eq!(claim.target.id, 12);
        assert_eq!(claim.run.package.format, "deb");
        assert_eq!(claim.target.queued_seconds, None);
        assert_eq!(claim.plan.steps.len(), 1);
        claim
            .validate("https://app.distroproof.com/api/runner/v2")
            .unwrap();
        assert!(claim.validate("https://evil.example/api").is_err());
    }

    #[test]
    fn rejects_claims_with_wrong_types_or_missing_fields() {
        let wrong_type = CONTRACT_CLAIM.replace("\"id\": 12", "\"id\": \"12\"");
        assert!(serde_json::from_str::<Claim>(&wrong_type).is_err());
        let missing = CONTRACT_CLAIM.replace("\"timeout_minutes\": 30", "\"other\": 1");
        assert!(serde_json::from_str::<Claim>(&missing).is_err());
        let extra = CONTRACT_CLAIM.replace(
            "\"timeout_minutes\": 30",
            "\"timeout_minutes\": 30, \"new_field\": true",
        );
        assert!(serde_json::from_str::<Claim>(&extra).is_ok());
    }

    #[test]
    fn validation_catches_bad_values() {
        let base = "https://app.distroproof.com/api/runner/v2";
        let mut claim: Claim = serde_json::from_str(CONTRACT_CLAIM).unwrap();
        claim.run.package.sha256 = "abc".into();
        assert!(claim.validate(base).is_err());
        let mut claim: Claim = serde_json::from_str(CONTRACT_CLAIM).unwrap();
        claim.plan.package.file = "../../etc/passwd".into();
        assert!(claim.validate(base).is_err());
        let mut claim: Claim = serde_json::from_str(CONTRACT_CLAIM).unwrap();
        claim.schema = 2;
        assert!(claim.validate(base).is_err());
    }

    #[test]
    fn facts_serialize_with_the_failure_kind() {
        let facts = Facts::failed(
            distroproof_protocol::AgentInfo {
                name: "a".into(),
                version: "1".into(),
                backend: None,
            },
            FailureKind::DownloadMismatch,
            Some("size".into()),
        );
        let v = serde_json::to_value(&facts).unwrap();
        assert_eq!(v["schema"], 1);
        assert_eq!(v["failure"]["kind"], "download_mismatch");
    }

    #[test]
    fn claim_status_carries_the_agent_object() {
        let status = ClaimStatus {
            agent: Some(AgentSelf::new("kubernetes", 2, true, true)),
            capacity: Some(2),
            ..ClaimStatus::default()
        };
        let v = serde_json::to_value(&status).unwrap();
        assert_eq!(v["agent"]["custom_images"], true);
        assert_eq!(v["agent"]["internal_registries"], true);
        let off = serde_json::to_value(AgentSelf::new("docker", 1, false, true)).unwrap();
        assert_eq!(off["internal_registries"], false);
        assert_eq!(v["agent"]["backend"], "kubernetes");
        assert_eq!(v["agent"]["capacity"], 2);
        assert_eq!(v["agent"]["version"], version::VERSION);
        let platform = v["agent"]["platform"].as_str().unwrap();
        assert!(platform.starts_with("linux/"), "{platform}");
        assert_eq!(v["capacity"], 2);
        assert!(v.get("disk_free_bytes").is_none());
        // Without it the body is what older agents sent.
        let v = serde_json::to_value(ClaimStatus::default()).unwrap();
        assert_eq!(v, serde_json::json!({}));
    }

    fn claim_json(target: serde_json::Value) -> Claim {
        serde_json::from_value(serde_json::json!({
            "schema": 1,
            "target": target,
            "run": {"id": "r", "package": {"name": "a", "format": "binary", "size": 1,
                    "sha256": "0".repeat(64), "url": "https://x/api/targets/1/package"}},
            "plan": {"schema": 1, "package": {"file": "a"},
                     "steps": [{"id": "s", "exec": {"script": "true"}, "timeout": "helper",
                                "on_timeout": "stop", "on_failure": "stop"}]}
        }))
        .unwrap()
    }

    #[test]
    fn custom_targets_parse_and_validate() {
        let digest = format!("ghcr.io/acme/img@sha256:{}", "a".repeat(64));
        // Old panels: no custom object.
        let c = claim_json(serde_json::json!({"id": 1, "distro": "ubuntu-24.04",
            "image": "ubuntu:24.04", "timeout_minutes": 30}));
        assert!(c.target.custom.is_none());
        assert!(c.validate("https://x/api").is_ok());
        assert!(serde_json::to_value(&c.target)
            .unwrap()
            .get("custom")
            .is_none());

        let c = claim_json(serde_json::json!({"id": 1, "distro": "custom/golden-rhel9",
            "image": digest, "timeout_minutes": 30, "family": "rpm", "libc": "glibc",
            "custom": {"name": "Golden RHEL 9", "base": "rhel-9", "extra": 1}}));
        assert_eq!(
            c.target.custom,
            Some(CustomTarget {
                name: "Golden RHEL 9".into(),
                base: "rhel-9".into()
            })
        );
        assert!(c.validate("https://x/api").is_ok());

        for (distro, name, base) in [
            ("golden", "n", "b"),
            ("custom/", "n", "b"),
            ("custom/a b", "n", "b"),
            ("custom/x", " ", "b"),
            ("custom/x", "n", ""),
        ] {
            let c = claim_json(
                serde_json::json!({"id": 1, "distro": distro, "image": digest,
                "timeout_minutes": 30, "custom": {"name": name, "base": base}}),
            );
            assert!(
                c.validate("https://x/api").is_err(),
                "{distro} {name} {base}"
            );
        }
    }

    #[test]
    fn secrets_are_redacted() {
        let client = ApiClient::new(
            "https://x",
            Secret::new("supersecret"),
            ApiTimeouts::default(),
        )
        .unwrap();
        let debug = format!("{client:?}");
        assert!(!debug.contains("supersecret"));
        assert!(debug.contains("***"));
    }

    #[test]
    fn backoff_grows_and_is_capped() {
        let b = Backoff {
            base: Duration::from_millis(100),
            max: Duration::from_millis(1000),
            max_elapsed: Duration::from_secs(10),
        };
        for _ in 0..50 {
            let d1 = b.delay(1);
            assert!(d1 >= Duration::from_millis(50) && d1 <= Duration::from_millis(100));
            let d10 = b.delay(10);
            assert!(d10 >= Duration::from_millis(500) && d10 <= Duration::from_millis(1000));
        }
    }
}
