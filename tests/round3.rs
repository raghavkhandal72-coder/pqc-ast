//! Round-3 integration tests: C/C++, constant propagation, non-code
//! surfaces, hybrid combiner, buffer predictor, binary scan, MCP.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
        .args(args)
        .output()
        .expect("run pqc-ast")
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqc-ast-r3-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn scan_json(dir: &Path) -> Value {
    let out = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "never",
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("JSON")
}

fn algorithms(v: &Value) -> Vec<String> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["algorithm"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn c_and_cpp_openssl_detected() {
    let dir = temp_dir("ccpp");
    fs::write(
        dir.join("legacy.c"),
        "#include <openssl/rsa.h>\nvoid f(void){ RSA_generate_key(1024, 65537, 0, 0); MD5_Init(0); DES_cbc_encrypt(0,0,0,0,0,0); }\n",
    )
    .unwrap();
    fs::write(
        dir.join("modern.cpp"),
        "auto k = EVP_PKEY_RSA; auto s = SHA1_Init;\n",
    )
    .unwrap();
    let v = scan_json(&dir);
    let algos = algorithms(&v);
    for want in ["RSA", "MD5", "DES", "SHA-1"] {
        assert!(algos.iter().any(|a| a == want), "{want} in {algos:?}");
    }
    let langs: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["language"].as_str().unwrap())
        .collect();
    assert!(langs.contains(&"c") && langs.contains(&"cpp"), "{langs:?}");
}

#[test]
fn constant_propagation_numeric_and_string() {
    let dir = temp_dir("consts");
    fs::write(
        dir.join("a.py"),
        "KEY_SIZE = 1024\nALGO = \"RSA\"\ndef f():\n    return generate(ALGO, KEY_SIZE)\n",
    )
    .unwrap();
    fs::write(
        dir.join("b.py"),
        "def g():\n    return generate(UNKNOWN_ALGO, OTHER)\n",
    )
    .unwrap();
    let v = scan_json(&dir);
    let rsa: Vec<&Value> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["algorithm"] == "RSA" && f["file"] == "a.py")
        .collect();
    assert!(!rsa.is_empty(), "{v}");
    // Use-site line resolves KEY_SIZE=1024 -> RSA-1024 parameter.
    assert!(rsa.iter().any(|f| f["parameter"] == "RSA-1024"), "{rsa:?}");
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["file"] != "b.py"),
        "unbound identifiers must not false-positive: {v}"
    );
}

#[test]
fn surfaces_pem_config_lockfile_sql() {
    let dir = temp_dir("surfaces");
    // Real RSA cert generated shape: synthetic DER with rsaEncryption OID.
    let der: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    fs::write(
        dir.join("cert.pem"),
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            b64(&der)
        ),
    )
    .unwrap();
    fs::write(
        dir.join("nginx.conf"),
        "ssl_protocols TLSv1.1 TLSv1.2;\nssl_ciphers RC4-SHA;\n",
    )
    .unwrap();
    fs::write(dir.join("Cargo.lock"), "name = \"rust-crypto\"\n").unwrap();
    fs::write(
        dir.join("schema.sql"),
        "CREATE TABLE t (public_key VARCHAR(512));\n",
    )
    .unwrap();
    let v = scan_json(&dir);
    let algos = algorithms(&v);
    for want in [
        "RSA",
        "Legacy TLS",
        "RC4",
        "Legacy crypto package",
        "PQC buffer overflow risk",
    ] {
        assert!(algos.iter().any(|a| a == want), "{want} in {algos:?}");
    }
}

fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut acc = 0u32;
        for (i, b) in chunk.iter().enumerate() {
            acc |= (*b as u32) << (16 - 8 * i);
        }
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                T[((acc >> (18 - 6 * i)) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

#[test]
fn hybrid_and_buffer_findings() {
    let dir = temp_dir("hybrid");
    fs::write(
        dir.join("good.rs"),
        "fn f() { let x25519_secret = dh(); let mlkem_secret = kem(); let k = hkdf(x25519_secret, mlkem_secret); }\n",
    )
    .unwrap();
    fs::write(
        dir.join("bad.rs"),
        "fn g() { let a = x25519_dh(); let b = ml_kem_encap(); use_separately(a, b); let sig: [u8; 256] = [0; 256]; }\n",
    )
    .unwrap();
    let v = scan_json(&dir);
    let ids: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"PQC205"), "{ids:?}");
    assert!(ids.contains(&"PQC113"), "{ids:?}");
    assert!(ids.contains(&"PQC112"), "{ids:?}");
}

#[test]
fn binary_scan_and_diff() {
    let dir = temp_dir("binary");
    fs::write(dir.join("clean.py"), "x = 1\n").unwrap();
    let blob = dir.join("app.bin");
    let mut bytes = b"\x7fELF\0\0RSA_public_encrypt\0MD5_Init\0".to_vec();
    bytes.extend_from_slice(&[
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76,
    ]);
    fs::write(&blob, bytes).unwrap();
    let out = run(&[
        "scan",
        dir.to_str().unwrap(),
        "--binary",
        blob.to_str().unwrap(),
        "--fail-on",
        "never",
    ]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Source vs binary diff"), "{text}");
    assert!(text.contains("in binary, not in source: RSA"), "{text}");
    assert!(text.contains("in binary, not in source: MD5"), "{text}");
}

#[test]
fn mcp_handshake_and_tool_call() {
    let dir = temp_dir("mcp");
    fs::write(dir.join("a.py"), "import hashlib\nh = hashlib.md5(b'x')\n").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pqc-ast"))
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    let call = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"pqc_scan","arguments":{{"path":{}}}}}}}"#,
        serde_json::to_string(dir.to_str().unwrap()).unwrap()
    );
    let requests = format!(
        "{}\n{}\n{}\n{call}\n{}\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#
    );
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(requests.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect("json-rpc frame"))
        .collect();
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert_eq!(lines[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(lines[1]["result"]["tools"][0]["name"], "pqc_scan");
    let text = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
    let report: Value = serde_json::from_str(text).unwrap();
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["algorithm"] == "MD5"),
        "{report}"
    );
    assert!(lines[3]["result"].is_object());
}
