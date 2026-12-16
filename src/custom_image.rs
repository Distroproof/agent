//! Custom images ("bring your own image"): a team registers its own image
//! as a test system. The panel sends it pinned by digest; before anything
//! runs, the agent checks the reference against its policy
//! (`[custom_images]` in the config) and, on the docker backend, asks the
//! registry how large the image is and whether it has this agent's
//! platform, before a full pull.
//!
//! Policy (every backend):
//! - custom images are enabled on this agent;
//! - the reference parses and is pinned by digest (`name@sha256:<64 hex>`);
//!   a tag alone is refused, because the panel resolved it already;
//! - the registry host is a public DNS name: no IP literal, `localhost`,
//!   single-label name, `.local` or `.internal`. With
//!   `allow_internal_registries` (a team's own runner, whose cluster or
//!   host pulls inside the team's network) internal registries are
//!   accepted too: single-label names (`registry:5000`), private suffixes
//!   (`.internal`, `.local`, `.lan`, `.corp`, ...) and private or CGNAT IP
//!   literals. Loopback, link-local (cloud metadata), unspecified and
//!   known metadata host names are refused either way;
//! - the host is not in `blocked_registries` and, when `allowed_registries`
//!   is set, it is in it.
//!
//! On the docker backend the registry probe also resolves every host it
//! talks to and refuses private, loopback and link-local addresses, so a
//! public name cannot point the host at an internal service.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use distroproof_protocol::FailureKind;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::config::CustomImages;

/// Docker Hub's canonical registry name and the host its API is on.
pub const DOCKER_HUB: &str = "docker.io";
const DOCKER_HUB_API: &str = "registry-1.docker.io";

/// Largest manifest or image config the probe reads.
const MAX_DOCUMENT_BYTES: usize = 4 << 20;

/// Why a custom image cannot be used, as facts report it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{detail}")]
pub struct CustomImageError {
    pub kind: FailureKind,
    pub detail: String,
}

impl CustomImageError {
    pub fn refused(detail: impl Into<String>) -> Self {
        Self {
            kind: FailureKind::CustomImageRefused,
            detail: detail.into(),
        }
    }
    pub fn too_large(detail: impl Into<String>) -> Self {
        Self {
            kind: FailureKind::CustomImageTooLarge,
            detail: detail.into(),
        }
    }
    pub fn pull_failed(detail: impl Into<String>) -> Self {
        Self {
            kind: FailureKind::CustomImagePullFailed,
            detail: detail.into(),
        }
    }
}

/// A parsed, digest-pinned image reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// Lower-case registry host, with `:port` when one was given. Docker
    /// Hub (also written index.docker.io or registry-1.docker.io, or left
    /// out) is `docker.io`.
    pub registry: String,
    /// Repository path, e.g. `library/ubuntu` or `acme/golden-rhel9`.
    pub repository: String,
    pub tag: Option<String>,
    /// The 64 lower-case hex digits of the sha256 digest.
    pub digest: String,
    /// The registry is internal (see [`is_internal_registry`]); only
    /// accepted with `allow_internal_registries`.
    pub internal: bool,
}

impl Reference {
    /// `sha256:<hex>`.
    pub fn digest_ref(&self) -> String {
        format!("sha256:{}", self.digest)
    }

    /// The full reference given to the runtime:
    /// `registry/repository[:tag]@sha256:<hex>`.
    pub fn canonical(&self) -> String {
        let tag = self
            .tag
            .as_deref()
            .map(|t| format!(":{t}"))
            .unwrap_or_default();
        format!(
            "{}/{}{tag}@sha256:{}",
            self.registry, self.repository, self.digest
        )
    }

    /// Host name without the port.
    pub fn host(&self) -> &str {
        split_port(&self.registry).0
    }

    /// Where the registry API is (`https://<this>/v2/`).
    pub fn api_host(&self) -> &str {
        if self.registry == DOCKER_HUB {
            DOCKER_HUB_API
        } else {
            &self.registry
        }
    }
}

fn split_port(host: &str) -> (&str, Option<&str>) {
    match host.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, Some(p)),
        _ => (host, None),
    }
}

/// Parse a reference from a public registry. Only digest-pinned
/// references are accepted.
pub fn parse(reference: &str) -> Result<Reference, CustomImageError> {
    parse_with(reference, false)
}

/// Parse a reference; `allow_internal` also accepts internal registries.
pub fn parse_with(reference: &str, allow_internal: bool) -> Result<Reference, CustomImageError> {
    let refuse = |m: &str| Err(CustomImageError::refused(m.to_string()));
    if reference.is_empty() || reference.len() > 512 {
        return refuse("the image reference is empty or longer than 512 characters");
    }
    if !reference.bytes().all(|b| b.is_ascii_graphic()) {
        return refuse("the image reference contains spaces or non-ASCII characters");
    }
    let Some((name, digest)) = reference.split_once('@') else {
        return refuse("the image is not pinned by digest (expected registry/repository@sha256:<64 hex digits>; a tag alone is not accepted)");
    };
    let hex = digest.strip_prefix("sha256:").unwrap_or("");
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return refuse("the image digest must be sha256: followed by 64 lower-case hex digits");
    }

    let (registry, path) = match name.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (first.to_ascii_lowercase(), rest.to_string())
        }
        Some(_) => (DOCKER_HUB.to_string(), name.to_string()),
        None => (DOCKER_HUB.to_string(), format!("library/{name}")),
    };
    let registry = match registry.as_str() {
        "index.docker.io" | "registry-1.docker.io" => DOCKER_HUB.to_string(),
        _ => registry,
    };
    let internal = check_host_with(&registry, allow_internal)?;

    // An optional tag after the last path component (ignored by runtimes
    // when a digest is given, kept for display).
    let (repository, tag) = match path.rsplit_once(':') {
        Some((repo, tag)) if !tag.contains('/') => (repo.to_string(), Some(tag.to_string())),
        _ => (path, None),
    };
    if let Some(t) = &tag {
        let ok = !t.is_empty()
            && t.len() <= 128
            && !t.starts_with(['.', '-'])
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if !ok {
            return refuse("the image tag is not valid");
        }
    }
    let repository = if registry == DOCKER_HUB && !repository.contains('/') {
        format!("library/{repository}")
    } else {
        repository
    };
    let component_ok = |c: &str| {
        !c.is_empty()
            && c.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
            && c.as_bytes()[0].is_ascii_alphanumeric()
            && c.as_bytes()[c.len() - 1].is_ascii_alphanumeric()
    };
    if repository.len() > 255 || !repository.split('/').all(component_ok) {
        return refuse(
            "the repository name is not valid (lower-case letters, digits and . _ - between slashes)",
        );
    }
    Ok(Reference {
        registry,
        repository,
        tag,
        digest: hex.to_string(),
        internal,
    })
}

/// Suffixes of names that only resolve inside a network (RFC 6762, RFC
/// 8375, ICANN's .internal, RFC 2606 .test and common corporate ones).
/// Kept in step with the panel's list.
pub const INTERNAL_SUFFIXES: &[&str] = &[
    ".internal",
    ".local",
    ".lan",
    ".corp",
    ".home",
    ".home.arpa",
    ".intranet",
    ".private",
    ".localdomain",
    ".cluster.local",
    ".svc",
    ".test",
];

/// Cloud metadata services by name: refused even as internal registries.
const METADATA_HOSTS: &[&str] = &[
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
];

/// How a registry host[:port] is classified, without any network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostClass {
    /// A public DNS name.
    Public,
    /// Only reachable inside a network: single-label, a private suffix, a
    /// private or CGNAT IP literal.
    Internal,
    /// Never a registry: the reason.
    Refused(String),
}

/// A private (RFC 1918), CGNAT (100.64/10) or IPv6 unique-local address:
/// an internal registry may be on one. Loopback, link-local (cloud
/// metadata), unspecified, multicast and public addresses are not.
pub fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => internal_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => internal_v4(v4),
            None => (v6.segments()[0] & 0xfe00) == 0xfc00,
        },
    }
}

fn internal_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

fn label_ok(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Classify a registry `host[:port]` (lower-case), by parsing only.
pub fn classify_host(registry: &str) -> HostClass {
    let refused = |m: String| HostClass::Refused(m);
    let (host, port) = if let Some(rest) = registry.strip_prefix('[') {
        // [v6] or [v6]:port
        let Some((h, after)) = rest.split_once(']') else {
            return refused(format!("registry {registry} is not a valid host name"));
        };
        let port = match after {
            "" => None,
            p => match p.strip_prefix(':') {
                Some(p) => Some(p),
                None => return refused(format!("registry {registry} is not a valid host name")),
            },
        };
        let Ok(ip) = h.parse::<Ipv6Addr>() else {
            return refused(format!("registry {registry} is not a valid IP address"));
        };
        (IpAddr::V6(ip).to_string(), port)
    } else {
        let (h, p) = split_port(registry);
        (h.to_string(), p)
    };
    if let Some(p) = port {
        if p.parse::<u16>().map_or(true, |p| p == 0) {
            return refused(format!("registry {registry} has an invalid port"));
        }
    }
    let host = host.as_str();
    if !registry.starts_with('[') && host.contains(':') {
        return refused(format!(
            "registry {registry} is not valid (write IPv6 addresses in brackets)"
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if is_internal_ip(ip) {
            HostClass::Internal
        } else if is_public_ip(ip) {
            refused(format!(
                "registry {registry} is a public IP address; use its host name"
            ))
        } else {
            refused(format!(
                "registry {registry} is a loopback, link-local or reserved address"
            ))
        };
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return refused(format!("registry {registry} is a local address"));
    }
    if METADATA_HOSTS.contains(&host) {
        return refused(format!(
            "registry {registry} is a cloud metadata service, not a registry"
        ));
    }
    if host.len() > 253 || !host.split('.').all(label_ok) {
        return refused(format!("registry {registry} is not a valid host name"));
    }
    if !host.contains('.') || INTERNAL_SUFFIXES.iter().any(|s| host.ends_with(s)) {
        return HostClass::Internal;
    }
    let tld_alpha = host
        .rsplit('.')
        .next()
        .is_some_and(|t| t.bytes().any(|b| b.is_ascii_alphabetic()));
    if !tld_alpha {
        return refused(format!("registry {registry} is not a valid host name"));
    }
    HostClass::Public
}

/// Whether a registry host[:port] is internal (see [`classify_host`]).
pub fn is_internal_registry(registry: &str) -> bool {
    classify_host(registry) == HostClass::Internal
}

/// The registry must be a public DNS name.
pub fn check_host(registry: &str) -> Result<(), CustomImageError> {
    check_host_with(registry, false).map(|_| ())
}

/// The registry must be a public DNS name or, with `allow_internal`, an
/// internal one. Ok(true): internal.
pub fn check_host_with(registry: &str, allow_internal: bool) -> Result<bool, CustomImageError> {
    match classify_host(registry) {
        HostClass::Public => Ok(false),
        HostClass::Internal if allow_internal => Ok(true),
        HostClass::Internal => {
            let (host, _) = split_port(registry);
            let what = if registry.starts_with('[') || host.parse::<IpAddr>().is_ok() {
                "a private IP address".to_string()
            } else if !host.contains('.') {
                "a single-label name".to_string()
            } else {
                let suffix = INTERNAL_SUFFIXES
                    .iter()
                    .filter(|s| host.ends_with(*s))
                    .max_by_key(|s| s.len())
                    .copied()
                    .unwrap_or("");
                format!("a private name ({suffix})")
            };
            Err(CustomImageError::refused(format!(
                "registry {registry} is {what}; this runner pulls from public registries only ([custom_images] allow_internal_registries = false)"
            )))
        }
        HostClass::Refused(m) => Err(CustomImageError::refused(m)),
    }
}

/// A registry pattern from the config: `host`, `host:port` or
/// `*.domain` (any subdomain).
pub fn pattern_valid(p: &str) -> bool {
    let p = p.trim();
    let host = p.strip_prefix("*.").unwrap_or(p);
    !host.is_empty()
        && host.len() <= 260
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

fn canonical_pattern(p: &str) -> String {
    let p = p.trim().to_ascii_lowercase();
    match p.as_str() {
        "index.docker.io" | "registry-1.docker.io" => DOCKER_HUB.into(),
        _ => p,
    }
}

/// Whether `registry` (host[:port]) matches a config pattern.
pub fn matches(pattern: &str, registry: &str) -> bool {
    let pattern = canonical_pattern(pattern);
    let (host, _) = split_port(registry);
    if let Some(domain) = pattern.strip_prefix("*.") {
        return host.ends_with(&format!(".{domain}"));
    }
    if pattern.contains(':') {
        pattern == registry
    } else {
        pattern == host
    }
}

/// The policy checks every backend makes (no network).
pub fn check(policy: &CustomImages, reference: &str) -> Result<Reference, CustomImageError> {
    if !policy.enabled {
        return Err(CustomImageError::refused(
            "custom images are disabled on this runner ([custom_images] enabled = false)",
        ));
    }
    let r = parse_with(reference, policy.allow_internal_registries)?;
    if let Some(p) = policy
        .blocked_registries
        .iter()
        .find(|p| matches(p, &r.registry))
    {
        return Err(CustomImageError::refused(format!(
            "registry {} is blocked on this runner ({p})",
            r.registry
        )));
    }
    if !policy.allowed_registries.is_empty()
        && !policy
            .allowed_registries
            .iter()
            .any(|p| matches(p, &r.registry))
    {
        return Err(CustomImageError::refused(format!(
            "registry {} is not in this runner's allowed registries ({})",
            r.registry,
            policy.allowed_registries.join(", ")
        )));
    }
    Ok(r)
}

/// A public unicast address: not private, loopback, link-local, CGNAT,
/// documentation, benchmarking, multicast or reserved.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return public_v4(v4);
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64
                || s[0] == 0x0100 // discard
                || v6 == Ipv6Addr::from(1u128))
        }
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18/15
        || o[0] >= 240)
}

// ---------------------------------------------------------------- probe --

/// What the registry says about an image, for this agent's platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// Compressed size: image config plus every layer, as pulled.
    pub compressed_bytes: u64,
    /// "linux/amd64" etc.
    pub platform: String,
    /// The platform's own manifest digest (differs from the reference's
    /// digest when that names a multi-platform index).
    pub manifest_digest: String,
}

/// DNS for the probe: refuses names that resolve to non-public addresses.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 443))
                .await?
                .collect();
            if addrs.is_empty() {
                return Err(format!("{host} has no address").into());
            }
            if let Some(bad) = addrs.iter().find(|a| !is_public_ip(a.ip())) {
                return Err(Box::new(PrivateAddress(format!(
                    "{host} resolves to {}, which is not a public address",
                    bad.ip()
                )))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let it: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(it)
        })
    }
}

#[derive(Debug)]
struct PrivateAddress(String);

impl std::fmt::Display for PrivateAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PrivateAddress {}

/// The probe's HTTP client: https only, public addresses only, redirects
/// only to public host names (blob downloads redirect to CDNs).
pub fn probe_client(timeout: Duration) -> Result<reqwest::Client, CustomImageError> {
    let redirects = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        let url = attempt.url();
        let host_ok = url.host_str().is_some_and(|h| {
            let bare = h.trim_start_matches('[').trim_end_matches(']');
            match bare.parse::<IpAddr>() {
                Ok(ip) => is_public_ip(ip),
                Err(_) => h != "localhost" && !h.ends_with(".localhost"),
            }
        });
        if url.scheme() != "https" || !host_ok {
            return attempt.error("redirect to a non-public or non-https address");
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .user_agent(crate::version::user_agent())
        .https_only(true)
        .dns_resolver(Arc::new(PublicOnly))
        .redirect(redirects)
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .build()
        .map_err(|e| CustomImageError::pull_failed(format!("registry client: {e}")))
}

const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

#[derive(Debug, Deserialize)]
struct Document {
    #[serde(default, rename = "mediaType")]
    media_type: Option<String>,
    #[serde(default)]
    manifests: Option<Vec<Descriptor>>,
    #[serde(default)]
    config: Option<Descriptor>,
    #[serde(default)]
    layers: Option<Vec<Descriptor>>,
    #[serde(default, rename = "schemaVersion")]
    schema_version: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct Descriptor {
    #[serde(default)]
    digest: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    platform: Option<Platform>,
}

#[derive(Debug, Deserialize)]
struct Platform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    variant: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ImageConfig {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
}

/// Talks to one repository of one registry, anonymously (bearer token
/// when the registry asks for one).
pub struct RegistryClient<'a> {
    http: &'a reqwest::Client,
    /// `https://host` (tests: the mock server's URL).
    base: String,
    repository: String,
    token: Option<String>,
    /// Refuse token realms on IP literals that are not public (always,
    /// except against a local test server).
    strict: bool,
}

impl<'a> RegistryClient<'a> {
    pub fn new(http: &'a reqwest::Client, r: &Reference) -> Self {
        Self {
            strict: true,
            ..Self::with_base(http, format!("https://{}", r.api_host()), &r.repository)
        }
    }

    /// Against any base URL, without the realm check (tests).
    pub fn with_base(http: &'a reqwest::Client, base: String, repository: &str) -> Self {
        Self {
            http,
            base,
            repository: repository.to_string(),
            token: None,
            strict: false,
        }
    }

    async fn get(&mut self, kind: &str, digest: &str) -> Result<Vec<u8>, CustomImageError> {
        let url = format!("{}/v2/{}/{kind}/{digest}", self.base, self.repository);
        for attempt in 0..2 {
            let mut req = self.http.get(&url).header("Accept", ACCEPT);
            if let Some(t) = &self.token {
                req = req.bearer_auth(t);
            }
            let res = req.send().await.map_err(network)?;
            let status = res.status();
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 && self.token.is_none() {
                let challenge = res
                    .headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                self.token = Some(self.anonymous_token(&challenge).await?);
                continue;
            }
            match status.as_u16() {
                200 => return read_limited(res).await,
                401 | 403 => {
                    return Err(CustomImageError::pull_failed(
                        "the registry requires credentials for this image; this runner pulls public images only",
                    ))
                }
                404 => {
                    return Err(CustomImageError::pull_failed(format!(
                        "the registry has no {} with digest {digest} in {} (deleted, or the repository is private)",
                        if kind == "blobs" { "blob" } else { "image" },
                        self.repository
                    )))
                }
                429 => {
                    return Err(CustomImageError::pull_failed(
                        "the registry is rate-limiting this runner (429); try again later",
                    ))
                }
                s => {
                    return Err(CustomImageError::pull_failed(format!(
                        "the registry answered {s}"
                    )))
                }
            }
        }
        Err(CustomImageError::pull_failed(
            "the registry refused an anonymous token",
        ))
    }

    /// Anonymous bearer token from the challenge's realm.
    async fn anonymous_token(&self, challenge: &str) -> Result<String, CustomImageError> {
        let Some(params) = challenge.strip_prefix("Bearer ") else {
            return Err(CustomImageError::pull_failed(
                "the registry requires credentials for this image; this runner pulls public images only",
            ));
        };
        let params = parse_challenge(params);
        let get = |k: &str| {
            params
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(k))
                .map(|(_, v)| v.clone())
        };
        let realm = get("realm").ok_or_else(|| {
            CustomImageError::pull_failed("the registry's auth challenge has no realm")
        })?;
        if self.strict {
            let url = reqwest::Url::parse(&realm).map_err(|_| {
                CustomImageError::pull_failed("the registry's auth realm is not a URL")
            })?;
            let public = url.host_str().is_some_and(|h| {
                let bare = h.trim_start_matches('[').trim_end_matches(']');
                match bare.parse::<IpAddr>() {
                    Ok(ip) => is_public_ip(ip),
                    Err(_) => h != "localhost" && !h.ends_with(".localhost"),
                }
            });
            if url.scheme() != "https" || !public {
                return Err(CustomImageError::refused(
                    "the registry's auth realm is not a public https address",
                ));
            }
        }
        let mut req = self.http.get(&realm);
        if let Some(service) = get("service") {
            req = req.query(&[("service", service)]);
        }
        // The challenge's scope (ECR Public says just "aws") and the pull
        // scope of the repository, as docker sends them.
        let pull = format!("repository:{}:pull", self.repository);
        if let Some(scope) = get("scope").filter(|s| *s != pull) {
            req = req.query(&[("scope", scope)]);
        }
        let res = req
            .query(&[("scope", pull)])
            .send()
            .await
            .map_err(network)?;
        if !res.status().is_success() {
            return Err(CustomImageError::pull_failed(
                "the registry requires credentials for this image; this runner pulls public images only",
            ));
        }
        let body = read_limited(res).await?;
        #[derive(Deserialize)]
        struct Token {
            #[serde(default)]
            token: Option<String>,
            #[serde(default)]
            access_token: Option<String>,
        }
        let t: Token = serde_json::from_slice(&body)
            .map_err(|e| CustomImageError::pull_failed(format!("registry token: {e}")))?;
        t.token
            .or(t.access_token)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| CustomImageError::pull_failed("the registry sent an empty token"))
    }

    /// Size and platform of the image `digest` for `os/arch`.
    pub async fn probe(&mut self, digest: &str, platform: &str) -> Result<Probe, CustomImageError> {
        let (want_os, want_arch) = platform.split_once('/').unwrap_or(("linux", platform));
        let top = self.get("manifests", digest).await?;
        verify_digest(&top, digest)?;
        let doc = document(&top)?;
        let (manifest_digest, manifest) = if let Some(list) = &doc.manifests {
            let found = list.iter().find(|m| {
                m.platform
                    .as_ref()
                    .is_some_and(|p| p.os == want_os && p.architecture == want_arch)
            });
            let Some(m) = found else {
                let mut have: Vec<String> = list
                    .iter()
                    .filter_map(|m| m.platform.as_ref())
                    .filter(|p| p.os != "unknown")
                    .map(|p| match &p.variant {
                        Some(v) => format!("{}/{}/{v}", p.os, p.architecture),
                        None => format!("{}/{}", p.os, p.architecture),
                    })
                    .collect();
                have.dedup();
                return Err(CustomImageError::refused(format!(
                    "the image has no {platform} variant (it has: {}); this runner tests on {platform}",
                    if have.is_empty() { "none".into() } else { have.join(", ") }
                )));
            };
            let digest = m.digest.clone();
            let bytes = self.get("manifests", &digest).await?;
            verify_digest(&bytes, &digest)?;
            (digest, document(&bytes)?)
        } else {
            (digest.to_string(), doc)
        };
        let (Some(config), Some(layers)) = (&manifest.config, &manifest.layers) else {
            return Err(CustomImageError::refused(
                "the registry's manifest is not an image manifest (unsupported media type or schema 1)",
            ));
        };
        if manifest.manifests.is_none() && digest == manifest_digest {
            // A single-platform image: its config says which platform.
            let bytes = self.get("blobs", &config.digest).await?;
            verify_digest(&bytes, &config.digest)?;
            let c: ImageConfig = serde_json::from_slice(&bytes).map_err(|e| {
                CustomImageError::refused(format!("the image config is not valid JSON: {e}"))
            })?;
            if c.os != want_os || c.architecture != want_arch {
                return Err(CustomImageError::refused(format!(
                    "the image is built for {}/{}; this runner tests on {platform}",
                    c.os, c.architecture
                )));
            }
        }
        let compressed_bytes = layers
            .iter()
            .fold(config.size, |sum, l| sum.saturating_add(l.size));
        Ok(Probe {
            compressed_bytes,
            platform: platform.to_string(),
            manifest_digest,
        })
    }
}

fn network(e: reqwest::Error) -> CustomImageError {
    // Walk the source chain: the resolver's refusal is a policy matter.
    let mut source: Option<&dyn std::error::Error> = Some(&e);
    while let Some(s) = source {
        if let Some(p) = s.downcast_ref::<PrivateAddress>() {
            return CustomImageError::refused(format!(
                "{p}; this runner pulls from public registries only"
            ));
        }
        source = s.source();
    }
    if e.is_timeout() {
        return CustomImageError::pull_failed("the registry did not answer in time");
    }
    CustomImageError::pull_failed(format!("could not reach the registry: {}", e.without_url()))
}

async fn read_limited(mut res: reqwest::Response) -> Result<Vec<u8>, CustomImageError> {
    if res
        .content_length()
        .is_some_and(|l| l > MAX_DOCUMENT_BYTES as u64)
    {
        return Err(CustomImageError::refused(
            "the registry's manifest is too large",
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(network)? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_DOCUMENT_BYTES {
            return Err(CustomImageError::refused(
                "the registry's manifest is too large",
            ));
        }
    }
    Ok(body)
}

fn document(bytes: &[u8]) -> Result<Document, CustomImageError> {
    let d: Document = serde_json::from_slice(bytes).map_err(|e| {
        CustomImageError::refused(format!("the registry's manifest is not valid JSON: {e}"))
    })?;
    if d.schema_version == Some(1)
        || d.media_type
            .as_deref()
            .is_some_and(|m| m.contains("distribution.manifest.v1"))
    {
        return Err(CustomImageError::refused(
            "the image uses the old schema 1 manifest format; push it again with a current tool",
        ));
    }
    Ok(d)
}

fn verify_digest(bytes: &[u8], digest: &str) -> Result<(), CustomImageError> {
    let want = digest.strip_prefix("sha256:").unwrap_or("");
    if hex::encode(Sha256::digest(bytes)) == want {
        Ok(())
    } else {
        Err(CustomImageError::refused(format!(
            "the registry's content does not match digest {digest}"
        )))
    }
}

/// `realm="https://x",service="y",scope="z"` -> pairs.
pub fn parse_challenge(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    while !rest.is_empty() {
        let Some((key, after)) = rest.split_once('=') else {
            break;
        };
        let key = key.trim().trim_start_matches(',').trim().to_string();
        let after = after.trim_start();
        let (value, remaining) = if let Some(q) = after.strip_prefix('"') {
            match q.find('"') {
                Some(end) => (q[..end].to_string(), &q[end + 1..]),
                None => (q.to_string(), ""),
            }
        } else {
            match after.find(',') {
                Some(end) => (after[..end].trim().to_string(), &after[end..]),
                None => (after.trim().to_string(), ""),
            }
        };
        out.push((key, value));
        rest = remaining.trim_start().trim_start_matches(',').trim_start();
    }
    out
}

/// MiB, for messages.
pub fn mib(bytes: u64) -> u64 {
    bytes.div_ceil(1 << 20)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real public registries (network). Run with
    /// `cargo test --lib real_registries -- --ignored`.
    #[tokio::test]
    #[ignore = "needs the internet"]
    async fn real_registries() {
        let http = probe_client(Duration::from_secs(30)).unwrap();
        for (image, platform, ok) in [
            ("docker.io/library/alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f", "linux/amd64", true),
            ("alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f", "linux/arm64", true),
            ("ghcr.io/distroproof/agent@sha256:e04cdfd02cae6d5d2e5da97052abfb42e2a7150e8cf8fd20b21841363c8ce5af", "linux/amd64", true),
            ("public.ecr.aws/docker/library/debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75", "linux/amd64", true),
            ("quay.io/centos/centos@sha256:b33c02027732769fe042ef2c4b9ae7ba3f60bd9c04cc4bc0bae4ab99b25c9da9", "linux/amd64", true),
            ("ghcr.io/distroproof/agent@sha256:e04cdfd02cae6d5d2e5da97052abfb42e2a7150e8cf8fd20b21841363c8ce5af", "linux/riscv64", false),
            ("ghcr.io/distroproof/does-not-exist@sha256:e04cdfd02cae6d5d2e5da97052abfb42e2a7150e8cf8fd20b21841363c8ce5af", "linux/amd64", false),
        ] {
            let r = parse(image).unwrap();
            let res = RegistryClient::new(&http, &r)
                .probe(&r.digest_ref(), platform)
                .await;
            eprintln!("{image} {platform}: {res:?}");
            assert_eq!(res.is_ok(), ok, "{image}: {res:?}");
            if let Ok(p) = res {
                assert!(p.compressed_bytes > 1 << 20, "{p:?}");
            }
        }
    }

    const D: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn policy() -> CustomImages {
        CustomImages {
            enabled: true,
            ..CustomImages::default()
        }
    }

    #[test]
    fn parses_digest_pinned_references() {
        let r = parse(&format!("ghcr.io/acme/golden-rhel9@sha256:{D}")).unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str(), r.tag.as_deref()),
            ("ghcr.io", "acme/golden-rhel9", None)
        );
        assert_eq!(
            r.canonical(),
            format!("ghcr.io/acme/golden-rhel9@sha256:{D}")
        );
        assert_eq!(r.api_host(), "ghcr.io");

        let r = parse(&format!("ubuntu@sha256:{D}")).unwrap();
        assert_eq!(
            r.canonical(),
            format!("docker.io/library/ubuntu@sha256:{D}")
        );
        assert_eq!(r.api_host(), "registry-1.docker.io");
        let r = parse(&format!("index.docker.io/acme/x:1.0@sha256:{D}")).unwrap();
        assert_eq!(r.canonical(), format!("docker.io/acme/x:1.0@sha256:{D}"));
        let r = parse(&format!("docker.io/ubuntu@sha256:{D}")).unwrap();
        assert_eq!(r.repository, "library/ubuntu");

        let r = parse(&format!(
            "123456789012.dkr.ecr.us-east-1.amazonaws.com/team/img@sha256:{D}"
        ))
        .unwrap();
        assert_eq!(r.host(), "123456789012.dkr.ecr.us-east-1.amazonaws.com");
        let r = parse(&format!("Registry.Example.com:5000/a/b@sha256:{D}")).unwrap();
        assert_eq!(r.registry, "registry.example.com:5000");
        assert_eq!(r.host(), "registry.example.com");
    }

    #[test]
    fn tag_only_and_malformed_references_are_refused() {
        for bad in [
            "ghcr.io/acme/img:latest".to_string(),
            "ghcr.io/acme/img".to_string(),
            format!("ghcr.io/acme/img@sha256:{}", &D[..63]),
            format!("ghcr.io/acme/img@sha256:{}", D.to_uppercase()),
            format!("ghcr.io/acme/img@sha512:{D}"),
            format!("ghcr.io/acme/IMG@sha256:{D}"),
            format!("ghcr.io/acme//img@sha256:{D}"),
            format!("ghcr.io/acme/img:@sha256:{D}"),
            format!("ghcr.io/acme/img:-x@sha256:{D}"),
            format!("ghcr.io/acme/img @sha256:{D}"),
            format!("ghcr.io/acme/-img@sha256:{D}"),
            String::new(),
        ] {
            let e = parse(&bad).unwrap_err();
            assert_eq!(e.kind, FailureKind::CustomImageRefused, "{bad}");
        }
        assert!(parse("ghcr.io/acme/img:latest")
            .unwrap_err()
            .detail
            .contains("not pinned by digest"));
    }

    #[test]
    fn private_and_odd_registries_are_refused() {
        for host in [
            "10.0.0.5",
            "10.0.0.5:5000",
            "127.0.0.1",
            "169.254.169.254",
            "8.8.8.8",
            "[::1]:5000",
            "[2001:db8::1]",
            "localhost",
            "localhost:5000",
            "registry.localhost",
            "registry:5000",
            "harbor.corp.local",
            "registry.internal",
            "metadata.google.internal",
            "bad_host.example.com",
            "-x.example.com",
            "example.123",
            "registry.example.com:0",
            "registry.example.com:99999",
        ] {
            let r = parse(&format!("{host}/acme/img@sha256:{D}"));
            assert!(r.is_err(), "{host} accepted: {r:?}");
        }
        assert!(parse(&format!("10.0.0.5/a@sha256:{D}"))
            .unwrap_err()
            .detail
            .contains("IP address"));
    }

    #[test]
    fn classifies_registry_hosts() {
        use HostClass::*;
        for (host, want) in [
            ("ghcr.io", Public),
            ("registry.example.com:5000", Public),
            ("123456789012.dkr.ecr.us-east-1.amazonaws.com", Public),
            ("registry:5000", Internal),
            ("harbor:443", Internal),
            ("harbor.corp.internal", Internal),
            ("harbor.corp.local", Internal),
            ("registry.lan", Internal),
            ("nexus.acme.corp:8443", Internal),
            ("registry.home.arpa", Internal),
            ("registry.test:5000", Internal),
            ("registry.kube-system.svc:5000", Internal),
            ("registry.kube-system.svc.cluster.local:5000", Internal),
            ("10.0.0.5", Internal),
            ("10.0.0.5:5000", Internal),
            ("172.16.3.4:5000", Internal),
            ("192.168.1.10:5000", Internal),
            ("100.64.1.2:5000", Internal),
            ("[fd00::1]:5000", Internal),
            ("[fd12:3456::1]", Internal),
            ("[::ffff:10.0.0.1]:5000", Internal),
        ] {
            assert_eq!(classify_host(host), want, "{host}");
        }
        for host in [
            "127.0.0.1",
            "127.0.0.1:5000",
            "0.0.0.0:5000",
            "169.254.169.254",
            "169.254.169.254:80",
            "8.8.8.8",
            "224.0.0.1",
            "255.255.255.255",
            "[::1]:5000",
            "[::]:5000",
            "[fe80::1]:5000",
            "[2001:db8::1]",
            "[2606:4700::1111]",
            "[::ffff:127.0.0.1]",
            "[::ffff:169.254.169.254]",
            "fd00::1",
            "localhost",
            "localhost:5000",
            "registry.localhost",
            "metadata",
            "metadata.google.internal",
            "instance-data.ec2.internal",
            "bad_host.example.com",
            "-x.example.com",
            "x-:5000",
            "example.123",
            "registry:0",
            "registry:99999",
            "[fd00::1",
        ] {
            assert!(
                matches!(classify_host(host), Refused(_)),
                "{host}: {:?}",
                classify_host(host)
            );
        }
    }

    #[test]
    fn internal_registries_need_the_switch() {
        let refs = [
            format!("registry:5000/team/img@sha256:{D}"),
            format!("harbor.corp.internal/team/img@sha256:{D}"),
            format!("harbor.corp.local:8443/team/img:1.2@sha256:{D}"),
            format!("10.20.30.40:5000/team/img@sha256:{D}"),
            format!("[fd00::5]:5000/team/img@sha256:{D}"),
        ];
        let mut p = policy();
        for r in &refs {
            let e = check(&p, r).unwrap_err();
            assert_eq!(e.kind, FailureKind::CustomImageRefused, "{r}");
            assert!(e.detail.contains("allow_internal_registries"), "{r}: {e}");
        }
        p.allow_internal_registries = true;
        for r in &refs {
            let got = check(&p, r).unwrap_or_else(|e| panic!("{r}: {e}"));
            assert!(got.internal, "{r}");
            assert_eq!(got.canonical(), *r, "{r}");
        }
        // Public registries are not internal, with or without the switch.
        let public = check(&p, &format!("ghcr.io/acme/img@sha256:{D}")).unwrap();
        assert!(!public.internal);

        // Never, even with the switch: loopback, link-local / metadata,
        // unspecified, public IP literals, localhost, metadata names.
        for host in [
            "127.0.0.1:5000",
            "169.254.169.254",
            "0.0.0.0:5000",
            "[::1]:5000",
            "[fe80::1]:5000",
            "8.8.8.8:5000",
            "localhost:5000",
            "metadata.google.internal",
        ] {
            let r = format!("{host}/team/img@sha256:{D}");
            let e = check(&p, &r).unwrap_err();
            assert_eq!(e.kind, FailureKind::CustomImageRefused, "{host}");
            assert!(
                !e.detail.contains("allow_internal_registries"),
                "{host}: {e}"
            );
        }

        // Digest pinning still applies.
        assert!(check(&p, "registry:5000/team/img:latest")
            .unwrap_err()
            .detail
            .contains("not pinned by digest"));
        // Allowed and blocked lists still apply.
        p.blocked_registries = vec!["registry:5000".into()];
        assert!(check(&p, &refs[0]).unwrap_err().detail.contains("blocked"));
        p.blocked_registries = vec![];
        p.allowed_registries = vec!["*.corp.internal".into()];
        assert!(check(&p, &refs[1]).is_ok());
        assert!(check(&p, &refs[0]).unwrap_err().detail.contains("not in"));
        // Disabled custom images: refused before anything else.
        p.enabled = false;
        assert!(check(&p, &refs[1]).unwrap_err().detail.contains("disabled"));
    }

    #[test]
    fn allowed_and_blocked_registries() {
        let r = format!("ghcr.io/acme/img@sha256:{D}");
        let mut p = policy();
        assert!(check(&p, &r).is_ok());
        p.enabled = false;
        assert!(check(&p, &r).unwrap_err().detail.contains("disabled"));

        let mut p = policy();
        p.blocked_registries = vec!["ghcr.io".into()];
        assert!(check(&p, &r).unwrap_err().detail.contains("blocked"));
        p.blocked_registries = vec!["*.amazonaws.com".into()];
        assert!(check(&p, &r).is_ok());
        assert!(check(
            &p,
            &format!("1.dkr.ecr.us-east-1.amazonaws.com/a@sha256:{D}")
        )
        .is_err());

        let mut p = policy();
        p.allowed_registries = vec![
            "*.dkr.ecr.us-east-1.amazonaws.com".into(),
            "Docker.io".into(),
        ];
        assert!(check(&p, &r).unwrap_err().detail.contains("not in"));
        assert!(check(&p, &format!("ubuntu@sha256:{D}")).is_ok());
        assert!(check(&p, &format!("registry-1.docker.io/a/b@sha256:{D}")).is_ok());
        assert!(check(
            &p,
            &format!("1.dkr.ecr.us-east-1.amazonaws.com/a@sha256:{D}")
        )
        .is_ok());
        // The apex of a wildcard is not a subdomain.
        assert!(!matches("*.example.com", "example.com"));
        assert!(matches("registry.example.com", "registry.example.com:5000"));
        assert!(!matches(
            "registry.example.com:5000",
            "registry.example.com"
        ));
        // Blocked wins over allowed.
        p.blocked_registries = vec!["docker.io".into()];
        assert!(check(&p, &format!("ubuntu@sha256:{D}")).is_err());
    }

    #[test]
    fn classifies_addresses() {
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "2001:db8::1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "140.82.112.33",
            "2606:4700::1111",
            "::ffff:1.1.1.1",
        ] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn parses_auth_challenges() {
        let c = parse_challenge(
            r#"realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/ubuntu:pull""#,
        );
        assert_eq!(
            c,
            vec![
                ("realm".into(), "https://auth.docker.io/token".into()),
                ("service".into(), "registry.docker.io".into()),
                ("scope".into(), "repository:library/ubuntu:pull".into()),
            ]
        );
        assert_eq!(parse_challenge("realm=x, service=y").len(), 2);
    }
}
