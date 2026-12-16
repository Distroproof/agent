//! A scripted backend for tests: no containers, every exec is answered by
//! a handler. It also shows the minimum a new backend has to provide.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;

use super::{Backend, ExecOutput, ExecRequest, ImageInfo, Sandbox, SandboxError, SandboxSpec};
use crate::custom_image::{CustomImageError, Reference};

/// What a fake exec returns.
#[derive(Debug, Clone)]
pub struct FakeExec {
    pub exit: i32,
    pub output: String,
    /// How long the "command" runs; longer than the timeout means timed out.
    pub delay: Duration,
}

impl FakeExec {
    pub fn ok(output: &str) -> Self {
        Self {
            exit: 0,
            output: output.into(),
            delay: Duration::ZERO,
        }
    }

    pub fn fail(exit: i32, output: &str) -> Self {
        Self {
            exit,
            output: output.into(),
            delay: Duration::ZERO,
        }
    }

    pub fn slow(delay: Duration) -> Self {
        Self {
            exit: 0,
            output: String::new(),
            delay,
        }
    }
}

pub type Handler = Arc<dyn Fn(&ExecRequest) -> FakeExec + Send + Sync>;

#[derive(Default)]
pub struct Calls {
    pub created: Mutex<Vec<u64>>,
    pub cleaned: Mutex<Vec<u64>>,
    /// Files copied into /dp, by name.
    pub copied: Mutex<Vec<String>>,
    pub execs: Mutex<Vec<ExecRequest>>,
    pub destroyed: AtomicUsize,
    pub killed: AtomicUsize,
    /// "prepare <image>" and "release <image>" for custom images.
    pub custom: Mutex<Vec<String>>,
}

/// What the fake reports for the runtime guard.
#[derive(Debug, Clone, Default)]
pub struct FakeUsage {
    pub disk: Option<u64>,
    pub cpu: Option<f64>,
    /// What blocked_mining answers (the host firewall's view).
    pub blocked: Vec<String>,
}

pub struct FakeBackend {
    pub handler: Handler,
    pub calls: Arc<Calls>,
    pub fail_create: bool,
    pub usage: Arc<Mutex<FakeUsage>>,
    /// Files `read_file` returns, by path.
    pub files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    /// What `prepare_custom_image` answers (None: Ok).
    pub custom_fail: Option<CustomImageError>,
}

/// A minimal 64-bit x86_64 ELF asking for `interp` (for inspection tests).
pub fn elf_with_interp(interp: &str) -> Vec<u8> {
    let mut d = vec![0u8; 64 + 56];
    d[..4].copy_from_slice(b"\x7fELF");
    d[4] = 2;
    d[5] = 1;
    d[18..20].copy_from_slice(&62u16.to_le_bytes());
    d[32..40].copy_from_slice(&64u64.to_le_bytes());
    d[54..56].copy_from_slice(&56u16.to_le_bytes());
    d[56..58].copy_from_slice(&1u16.to_le_bytes());
    let off = d.len() as u64;
    d[64..68].copy_from_slice(&3u32.to_le_bytes());
    d[64 + 8..64 + 16].copy_from_slice(&off.to_le_bytes());
    d[64 + 32..64 + 40].copy_from_slice(&(interp.len() as u64 + 1).to_le_bytes());
    d.extend_from_slice(interp.as_bytes());
    d.push(0);
    d
}

impl FakeBackend {
    pub fn new(handler: impl Fn(&ExecRequest) -> FakeExec + Send + Sync + 'static) -> Self {
        Self {
            handler: Arc::new(handler),
            calls: Arc::new(Calls::default()),
            fail_create: false,
            usage: Arc::new(Mutex::new(FakeUsage::default())),
            files: Arc::new(Mutex::new(HashMap::new())),
            custom_fail: None,
        }
    }

    /// Script text of a request (the `sh -c` argument).
    pub fn script_of(req: &ExecRequest) -> &str {
        req.argv.get(2).map(String::as_str).unwrap_or("")
    }
}

#[async_trait]
impl Backend for FakeBackend {
    fn name(&self) -> &'static str {
        "fake"
    }

    async fn ready(&self) -> Result<(), SandboxError> {
        Ok(())
    }

    async fn ensure_image(&self, image: &str) -> Result<ImageInfo, SandboxError> {
        Ok(ImageInfo {
            reference: image.into(),
            id: "sha256:fake".into(),
            digest: Some(format!("{image}@sha256:{}", "0".repeat(64))),
        })
    }

    async fn has_image(&self, image: &str) -> Result<Option<ImageInfo>, SandboxError> {
        self.ensure_image(image).await.map(Some)
    }

    async fn create(
        &self,
        spec: &SandboxSpec,
        host_dir: &Path,
    ) -> Result<Box<dyn Sandbox>, SandboxError> {
        if self.fail_create {
            return Err(SandboxError::Command {
                command: "fake create".into(),
                detail: "refused".into(),
            });
        }
        if let Ok(mut created) = self.calls.created.lock() {
            created.push(spec.target_id);
        }
        if let (Ok(entries), Ok(mut copied)) =
            (std::fs::read_dir(host_dir), self.calls.copied.lock())
        {
            copied.extend(
                entries
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned()),
            );
        }
        Ok(Box::new(FakeSandbox {
            handler: self.handler.clone(),
            calls: self.calls.clone(),
            usage: self.usage.clone(),
            files: self.files.clone(),
            killed: Arc::new(tokio::sync::Notify::new()),
        }))
    }

    async fn cleanup_target(&self, target_id: u64) {
        if let Ok(mut cleaned) = self.calls.cleaned.lock() {
            cleaned.push(target_id);
        }
    }

    async fn janitor(&self) -> Result<usize, SandboxError> {
        Ok(0)
    }

    async fn maintain(&self, _images: &[String]) -> Result<(), SandboxError> {
        Ok(())
    }

    async fn prepare_custom_image(
        &self,
        image: &Reference,
        _budget: Duration,
    ) -> Result<(), CustomImageError> {
        if let Ok(mut c) = self.calls.custom.lock() {
            c.push(format!("prepare {}", image.canonical()));
        }
        match &self.custom_fail {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    async fn release_custom_image(&self, image: &Reference) {
        if let Ok(mut c) = self.calls.custom.lock() {
            c.push(format!("release {}", image.canonical()));
        }
    }
}

struct FakeSandbox {
    handler: Handler,
    calls: Arc<Calls>,
    usage: Arc<Mutex<FakeUsage>>,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    killed: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl Sandbox for FakeSandbox {
    fn id(&self) -> &str {
        "fake"
    }

    async fn exec(&self, req: ExecRequest) -> Result<ExecOutput, SandboxError> {
        let started = Instant::now();
        let answer = (self.handler)(&req);
        if let Ok(mut execs) = self.calls.execs.lock() {
            execs.push(req.clone());
        }
        let wait = answer.delay.min(req.timeout);
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = self.killed.notified() => {
                return Ok(ExecOutput {
                    exit_code: Some(137),
                    output: answer.output,
                    timed_out: false,
                    duration: started.elapsed(),
                });
            }
        }
        if answer.delay > req.timeout {
            return Ok(ExecOutput {
                exit_code: None,
                output: String::new(),
                timed_out: true,
                duration: started.elapsed(),
            });
        }
        Ok(ExecOutput {
            exit_code: Some(answer.exit),
            output: answer.output,
            timed_out: false,
            duration: started.elapsed(),
        })
    }

    async fn read_file(&self, path: &str, max: u64) -> Result<Option<Vec<u8>>, SandboxError> {
        Ok(self
            .files
            .lock()
            .ok()
            .and_then(|f| f.get(path).cloned())
            .filter(|d| d.len() as u64 <= max))
    }

    async fn disk_usage(&self) -> Result<Option<u64>, SandboxError> {
        Ok(self.usage.lock().ok().and_then(|u| u.disk))
    }

    async fn cpu_percent(&self) -> Result<Option<f64>, SandboxError> {
        Ok(self.usage.lock().ok().and_then(|u| u.cpu))
    }

    async fn blocked_mining(&self) -> Vec<String> {
        self.usage
            .lock()
            .map(|u| u.blocked.clone())
            .unwrap_or_default()
    }

    async fn processes(&self) -> String {
        "PID %CPU ELAPSED COMMAND\n42 99.0 00:30 ./miner".into()
    }

    async fn kill(&self) {
        self.calls.killed.fetch_add(1, Ordering::SeqCst);
        self.killed.notify_waiters();
    }

    async fn destroy(&self) {
        self.calls.destroyed.fetch_add(1, Ordering::SeqCst);
    }
}
