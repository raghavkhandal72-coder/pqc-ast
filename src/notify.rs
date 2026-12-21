//! Opt-in alerting: terminal bell + webhook on critical findings / errors.
//!
//! Everything here is strictly opt-in (`--bell`, `--notify-webhook URL`)
//! and never writes to stdout, so JSON/SARIF/CBOM output stays clean for
//! pipes and CI. The bell goes to stderr; the webhook is a small JSON
//! POST. `http://` webhooks use a plain std TCP socket (no new
//! dependency); `https://` webhooks shell out to `curl` when available
//! (honest limit: without curl we warn on stderr instead of silently
//! pretending the alert was sent). Alert failures never change the
//! scan's exit code — the findings decide that.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::rules::Severity;
use crate::scanner::ScanResult;

/// What triggered the alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alert {
    /// Scan finished with at least one critical-severity finding.
    CriticalFindings { critical: usize, total: usize },
    /// The scan itself failed (exit code 2 path).
    ScanError { message: String },
}

impl Alert {
    pub fn from_result(result: &ScanResult) -> Option<Self> {
        let critical = result
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count();
        (critical > 0).then_some(Alert::CriticalFindings {
            critical,
            total: result.summary.total,
        })
    }

    pub fn headline(&self) -> String {
        match self {
            Alert::CriticalFindings { critical, total } => format!(
                "pqc-ast: {critical} critical finding(s) out of {total} — quantum-vulnerable crypto needs migration"
            ),
            Alert::ScanError { message } => format!("pqc-ast: scan error — {message}"),
        }
    }

    /// JSON payload for the webhook. Deliberately contains counts and
    /// the headline only — never source snippets or file contents.
    pub fn payload_json(&self, root: &str) -> String {
        let (event, critical, total) = match self {
            Alert::CriticalFindings { critical, total } => ("critical_findings", *critical, *total),
            Alert::ScanError { .. } => ("scan_error", 0, 0),
        };
        serde_json::json!({
            "tool": "pqc-ast",
            "version": env!("CARGO_PKG_VERSION"),
            "event": event,
            "root": root,
            "critical_findings": critical,
            "total_findings": total,
            "message": self.headline(),
        })
        .to_string()
    }
}

/// Ring the terminal bell (stderr, so stdout reports stay parseable)
/// and print the headline next to it.
pub fn ring_bell(alert: &Alert) {
    // BEL x3: audible on most terminals; harmless escape in logs.
    eprint!("\x07\x07\x07");
    eprintln!("🔔 {}", alert.headline());
}

/// POST the alert JSON to `url`. Returns Err with a human reason on
/// failure; callers warn on stderr and keep the scan exit code.
pub fn send_webhook(url: &str, alert: &Alert, root: &str) -> Result<(), String> {
    let payload = alert.payload_json(root);
    if let Some(rest) = url.strip_prefix("http://") {
        post_http(rest, &payload)
    } else if url.starts_with("https://") {
        post_https_via_curl(url, &payload)
    } else {
        Err(format!(
            "unsupported webhook URL {url:?} (expected http:// or https://)"
        ))
    }
}

fn post_http(rest: &str, payload: &str) -> Result<(), String> {
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if host_port.is_empty() {
        return Err("webhook URL has no host".to_string());
    }
    let mut stream = TcpStream::connect(host_port)
        .map_err(|e| format!("webhook connect to {host_port} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("webhook write failed: {e}"))?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    let status: u16 = response
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("webhook returned HTTP {status}"))
    }
}

fn post_https_via_curl(url: &str, payload: &str) -> Result<(), String> {
    let mut child = Command::new("curl")
        .args([
            "-fsS",
            "-m",
            "5",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            format!("https webhook needs `curl` on PATH (not found: {e}); use an http:// relay or install curl")
        })?;
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("curl webhook failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "curl webhook failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Fire whichever alerts the user opted into. Never fails the scan.
pub fn dispatch(bell: bool, webhook: Option<&str>, alert: &Alert, root: &str) {
    if bell {
        ring_bell(alert);
    }
    if let Some(url) = webhook {
        match send_webhook(url, alert, root) {
            Ok(()) => eprintln!("pqc-ast: alert sent to webhook"),
            Err(e) => eprintln!("pqc-ast: WARNING alert webhook not delivered: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn payload_has_counts_not_snippets() {
        let alert = Alert::CriticalFindings {
            critical: 2,
            total: 9,
        };
        let json = alert.payload_json("src");
        assert!(json.contains("\"critical_findings\":2"));
        assert!(json.contains("\"event\":\"critical_findings\""));
        assert!(!json.contains("snippet"));
    }

    #[test]
    fn http_webhook_posts_json() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = String::new();
            let _ = sock.read_to_string(&mut buf);
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            buf
        });
        let alert = Alert::CriticalFindings {
            critical: 1,
            total: 3,
        };
        send_webhook(&format!("http://{addr}/hook"), &alert, ".").unwrap();
        let received = server.join().unwrap();
        assert!(received.starts_with("POST /hook HTTP/1.1"));
        assert!(received.contains("critical_findings"));
    }

    #[test]
    fn bad_scheme_is_clear_error() {
        let alert = Alert::ScanError {
            message: "boom".into(),
        };
        let err = send_webhook("ftp://example.com", &alert, ".").unwrap_err();
        assert!(err.contains("unsupported webhook URL"));
    }
}
