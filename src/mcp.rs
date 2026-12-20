//! MCP server mode (`--mcp`): stdio JSON-RPC, protocol 2024-11-05.
//! Tools: `pqc_scan` {path, format?, fail_on?}. Logs go to stderr only;
//! stdout carries JSON-RPC frames exclusively.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::report;
use crate::scanner::{self, ScanOptions};

pub fn serve() -> anyhow::Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if let Some(resp) = handle(&req) {
            // Client went away mid-stream: exit quietly, not an error.
            if writeln!(stdout, "{resp}").is_err() || stdout.flush().is_err() {
                return Ok(());
            }
        }
    }
    Ok(())
}

fn result(id: &Value, value: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": value})
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

pub fn handle(req: &Value) -> Option<Value> {
    let method = req.get("method")?.as_str()?;
    let id = req.get("id").cloned();
    // Notifications (no id) get no response.
    let id = id?;
    Some(match method {
        "initialize" => result(
            &id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "pqc-ast", "version": env!("CARGO_PKG_VERSION")}
            }),
        ),
        "ping" => result(&id, json!({})),
        "tools/list" => result(
            &id,
            json!({"tools": [{
                "name": "pqc_scan",
                "description": "Scan a file/directory for quantum-vulnerable and weak cryptography; returns findings JSON (or text/sarif/cbom/markdown).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "File or directory to scan"},
                        "format": {"type": "string", "enum": ["json", "text", "sarif", "cbom", "markdown"], "default": "json"},
                        "fail_on": {"type": "string", "enum": ["vulnerable", "weak", "never"], "default": "never"}
                    },
                    "required": ["path"]
                }
            }]}),
        ),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(json!({}));
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if name != "pqc_scan" {
                return Some(error(&id, -32602, &format!("unknown tool: {name}")));
            }
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let Some(path) = args.get("path").and_then(Value::as_str) else {
                return Some(error(&id, -32602, "pqc_scan requires 'path'"));
            };
            let format = args.get("format").and_then(Value::as_str).unwrap_or("json");
            match scanner::scan(&PathBuf::from(path), ScanOptions::default()) {
                Ok(scan) => {
                    let text = match format {
                        "text" => report::render_text(&scan),
                        "sarif" => report::render_sarif(&scan),
                        "cbom" => report::render_cbom(&scan),
                        "markdown" => report::render_markdown(&scan),
                        _ => report::render_json(&scan),
                    };
                    let fail_on = args
                        .get("fail_on")
                        .and_then(Value::as_str)
                        .unwrap_or("never");
                    let is_error = match fail_on {
                        "vulnerable" => scan.summary.quantum_vulnerable > 0,
                        "weak" => scan.summary.quantum_vulnerable > 0 || scan.summary.weak > 0,
                        _ => false,
                    };
                    result(
                        &id,
                        json!({
                            "content": [{"type": "text", "text": text}],
                            "isError": is_error
                        }),
                    )
                }
                Err(e) => result(
                    &id,
                    json!({
                        "content": [{"type": "text", "text": format!("scan failed: {e:#}")}],
                        "isError": true
                    }),
                ),
            }
        }
        _ => error(&id, -32601, &format!("method not found: {method}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_and_list() {
        let r = handle(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})).unwrap();
        assert_eq!(r["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(r["result"]["serverInfo"]["name"], "pqc-ast");
        let r = handle(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).unwrap();
        assert_eq!(r["result"]["tools"][0]["name"], "pqc_scan");
        assert!(handle(&json!({"jsonrpc":"2.0","method":"notifications/initialized"})).is_none());
        let r = handle(&json!({"jsonrpc":"2.0","id":3,"method":"ping"})).unwrap();
        assert!(r["result"].is_object());
    }
}
