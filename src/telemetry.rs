//! Logs, metrics and the local health endpoint.
//!
//! Logs: tracing, JSON by default (one object per line, spans carry
//! target_id and run_id), text for terminals. The token is never logged:
//! it lives in `api::Secret`, whose Debug output is redacted.
//!
//! Metrics: counters in memory, served as Prometheus text on
//! GET /metrics and a JSON summary on GET /healthz, on a loopback address
//! only. A summary line is also logged periodically.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::version;

pub fn init_logging(format: &str) {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr);
    let journald = std::env::var_os("JOURNAL_STREAM").is_some();
    let result = match (format, journald) {
        ("json", _) => builder
            .json()
            .flatten_event(true)
            .with_current_span(true)
            .with_span_list(false)
            .try_init(),
        // journald adds its own timestamps.
        (_, true) => builder.without_time().with_ansi(false).try_init(),
        _ => builder.try_init(),
    };
    if let Err(e) = result {
        eprintln!("logging already initialised: {e}");
    }
}

/// `oneshot` on a VM: text lines to stdout and to the system console
/// (/dev/console, usually the serial port, so the cloud's console output
/// shows them), when it can be opened. Console writes never block.
pub fn init_console_logging() {
    use std::os::unix::fs::OpenOptionsExt;
    use tracing_subscriber::EnvFilter;
    let console = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open("/dev/console")
        .ok()
        .map(|f| Arc::new(std::sync::Mutex::new(f)));
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let result = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(false)
        .with_writer(move || Tee {
            console: console.clone(),
        })
        .try_init();
    if let Err(e) = result {
        eprintln!("logging already initialised: {e}");
    }
}

struct Tee {
    console: Option<Arc<std::sync::Mutex<std::fs::File>>>,
}

impl std::io::Write for Tee {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stdout().write_all(buf);
        if let Some(c) = &self.console {
            if let Ok(mut f) = c.lock() {
                let _ = f.write_all(buf);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stdout().flush()
    }
}

#[derive(Debug, Default)]
pub struct Metrics {
    pub claims: AtomicU64,
    pub idle_polls: AtomicU64,
    pub claim_errors: AtomicU64,
    pub passed: AtomicU64,
    pub failed: AtomicU64,
    pub errors: AtomicU64,
    pub report_failures: AtomicU64,
    pub panics: AtomicU64,
    pub running: AtomicI64,
    pub duration_seconds_sum: AtomicU64,
    pub queue_wait_seconds_sum: AtomicU64,
    pub queue_wait_count: AtomicU64,
    /// True while backpressure (disk or memory) stops claiming.
    pub throttled: AtomicBool,
    pub started: std::sync::OnceLock<Instant>,
}

impl Metrics {
    pub fn new() -> Arc<Self> {
        let m = Arc::new(Self::default());
        let _ = m.started.set(Instant::now());
        m
    }

    pub fn record_result(&self, status: &str, duration: Option<u64>) {
        let counter = match status {
            "passed" => &self.passed,
            "failed" => &self.failed,
            _ => &self.errors,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        if let Some(d) = duration {
            self.duration_seconds_sum.fetch_add(d, Ordering::Relaxed);
        }
    }

    pub fn record_queue_wait(&self, seconds: u64) {
        self.queue_wait_seconds_sum
            .fetch_add(seconds, Ordering::Relaxed);
        self.queue_wait_count.fetch_add(1, Ordering::Relaxed);
    }

    fn uptime(&self) -> u64 {
        self.started
            .get()
            .map(|s| s.elapsed().as_secs())
            .unwrap_or(0)
    }

    pub fn prometheus(&self) -> String {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let finished = g(&self.passed) + g(&self.failed) + g(&self.errors);
        let mut s = String::new();
        let mut line = |name: &str, kind: &str, help: &str, value: String| {
            s.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {value}\n"
            ));
        };
        line(
            "distroproof_agent_info",
            "gauge",
            "Build information.",
            "1".into(),
        );
        line(
            "distroproof_agent_uptime_seconds",
            "counter",
            "Seconds since start.",
            self.uptime().to_string(),
        );
        line(
            "distroproof_agent_claims_total",
            "counter",
            "Targets claimed.",
            g(&self.claims).to_string(),
        );
        line(
            "distroproof_agent_idle_polls_total",
            "counter",
            "Claims that found nothing to do.",
            g(&self.idle_polls).to_string(),
        );
        line(
            "distroproof_agent_claim_errors_total",
            "counter",
            "Failed claim requests.",
            g(&self.claim_errors).to_string(),
        );
        s.push_str("# HELP distroproof_agent_results_total Results reported, by status.\n# TYPE distroproof_agent_results_total counter\n");
        for (status, v) in [
            ("passed", &self.passed),
            ("failed", &self.failed),
            ("error", &self.errors),
        ] {
            s.push_str(&format!(
                "distroproof_agent_results_total{{status=\"{status}\"}} {}\n",
                g(v)
            ));
        }
        let mut line = |name: &str, kind: &str, help: &str, value: String| {
            s.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {value}\n"
            ));
        };
        line(
            "distroproof_agent_report_failures_total",
            "counter",
            "Results that could not be delivered.",
            g(&self.report_failures).to_string(),
        );
        line(
            "distroproof_agent_panics_total",
            "counter",
            "Target tasks that panicked.",
            g(&self.panics).to_string(),
        );
        line(
            "distroproof_agent_running",
            "gauge",
            "Targets being tested now.",
            self.running.load(Ordering::Relaxed).to_string(),
        );
        line(
            "distroproof_agent_throttled",
            "gauge",
            "1 while low disk or memory stops claims.",
            u8::from(self.throttled.load(Ordering::Relaxed)).to_string(),
        );
        line(
            "distroproof_agent_duration_seconds_sum",
            "counter",
            "Sum of reported target durations.",
            g(&self.duration_seconds_sum).to_string(),
        );
        line(
            "distroproof_agent_duration_seconds_count",
            "counter",
            "Targets with a duration.",
            finished.to_string(),
        );
        line(
            "distroproof_agent_queue_wait_seconds_sum",
            "counter",
            "Sum of seconds targets waited in the panel queue.",
            g(&self.queue_wait_seconds_sum).to_string(),
        );
        line(
            "distroproof_agent_queue_wait_seconds_count",
            "counter",
            "Targets with a known queue wait.",
            g(&self.queue_wait_count).to_string(),
        );
        s.replace(
            "distroproof_agent_info 1",
            &format!(
                "distroproof_agent_info{{version=\"{}\",git_sha=\"{}\"}} 1",
                version::VERSION,
                version::GIT_SHA
            ),
        )
    }

    pub fn summary(&self) -> serde_json::Value {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        serde_json::json!({
            "ok": true,
            "version": version::VERSION,
            "git_sha": version::GIT_SHA,
            "uptime_seconds": self.uptime(),
            "running": self.running.load(Ordering::Relaxed),
            "throttled": self.throttled.load(Ordering::Relaxed),
            "claims": g(&self.claims),
            "passed": g(&self.passed),
            "failed": g(&self.failed),
            "errors": g(&self.errors),
            "claim_errors": g(&self.claim_errors),
            "report_failures": g(&self.report_failures),
            "panics": g(&self.panics),
        })
    }
}

/// Serve /healthz and /metrics until `stop` fires. Minimal HTTP/1.0: the
/// endpoint is for curl and a local scraper on loopback.
pub async fn serve_http(listen: String, metrics: Arc<Metrics>, stop: CancellationToken) {
    let listener = match TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(listen = %listen, error = %e, "metrics endpoint could not start");
            return;
        }
    };
    tracing::info!(listen = %listen, "health and metrics endpoint listening");
    loop {
        let accepted = tokio::select! {
            _ = stop.cancelled() => return,
            a = listener.accept() => a,
        };
        let Ok((mut socket, _)) = accepted else {
            continue;
        };
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n = match tokio::time::timeout(Duration::from_secs(5), socket.read(&mut buf)).await
            {
                Ok(Ok(n)) => n,
                _ => return,
            };
            let request = String::from_utf8_lossy(&buf[..n]);
            let path = request.split_whitespace().nth(1).unwrap_or("/");
            let (status, ctype, body) = match path {
                "/metrics" => ("200 OK", "text/plain; version=0.0.4", metrics.prometheus()),
                "/healthz" | "/" => ("200 OK", "application/json", metrics.summary().to_string()),
                _ => ("404 Not Found", "text/plain", "not found\n".to_string()),
            };
            let response = format!(
                "HTTP/1.0 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        });
    }
}

/// Log a summary every `every` until `stop` fires.
pub async fn summary_loop(every: Duration, metrics: Arc<Metrics>, stop: CancellationToken) {
    if every.is_zero() {
        return;
    }
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(every) => {}
        }
        let s = metrics.summary();
        tracing::info!(summary = %s, "agent summary");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prometheus_output_has_counters_by_status() {
        let m = Metrics::new();
        m.record_result("passed", Some(10));
        m.record_result("error", None);
        let text = m.prometheus();
        assert!(text.contains("distroproof_agent_results_total{status=\"passed\"} 1"));
        assert!(text.contains("distroproof_agent_results_total{status=\"error\"} 1"));
        assert!(text.contains("distroproof_agent_duration_seconds_sum 10"));
        assert!(text.contains("git_sha=\""));
    }

    #[tokio::test]
    async fn serves_health_on_loopback() {
        let m = Metrics::new();
        let stop = CancellationToken::new();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        drop(listener);
        let task = tokio::spawn(serve_http(addr.clone(), m.clone(), stop.clone()));
        let mut body = String::new();
        for _ in 0..50 {
            if let Ok(mut s) = tokio::net::TcpStream::connect(&addr).await {
                s.write_all(b"GET /healthz HTTP/1.0\r\n\r\n").await.unwrap();
                s.read_to_string(&mut body).await.unwrap();
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(body.starts_with("HTTP/1.0 200 OK"), "{body}");
        assert!(body.contains("\"ok\":true"));
        stop.cancel();
        let _ = task.await;
    }
}
