//! Regression tests: glued-name classification, local-server
//! token auth (proxy/UI/OTel), MCP notification misalignment,
//! crafted-capsule load limits.

use matd::effects::EffectClass;
use matd::mcp::classify_tool;
use matd::proxy::classify_http_target;
use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};

#[test]
fn glued_dangerous_names_classify_dangerous() {
    for target in [
        "https://api.example.com/chargecard",
        "https://api.example.com/deleteuser",
        "https://api.example.com/paynow",
        "https://api.example.com/sendemail",
        "https://api.example.com/getchargecard",
        "https://api.example.com/updateaccount",
    ] {
        assert_eq!(
            classify_http_target("GET", target, false),
            EffectClass::Dangerous,
            "{target}"
        );
    }
    // Innocent words containing a verb stay read-only.
    for target in [
        "https://api.example.com/payload",
        "https://api.example.com/paycheck",
        "https://api.example.com/postcard",
        "https://api.example.com/address",
        "https://api.example.com/settings",
        "https://api.example.com/users",
    ] {
        assert_eq!(
            classify_http_target("GET", target, false),
            EffectClass::ReadOnly,
            "{target}"
        );
    }
    assert_eq!(classify_tool("chargecard"), EffectClass::Dangerous);
    assert_eq!(classify_tool("getchargecard"), EffectClass::Dangerous);
    assert_eq!(classify_tool("readfile"), EffectClass::Dangerous);
    assert_eq!(classify_tool("read_file"), EffectClass::ReadOnly);
}

fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for_port(port: u16) {
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("port {port} never accepted");
}

fn raw_http(port: u16, request: &str) -> String {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(15)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn ui_and_otel_require_token() {
    let bin = env!("CARGO_BIN_EXE_matd");
    let ui_port = free_port();
    let _ui = Server(
        Command::new(bin)
            .args(["ui", "--port", &ui_port.to_string()])
            .env("MATD_UI_TOKEN", "sekret-0123456789abc")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for_port(ui_port);
    let denied = raw_http(
        ui_port,
        &format!("GET /api/session HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\n\r\n"),
    );
    assert!(denied.starts_with("HTTP/1.1 401"), "{denied}");
    let wrong = raw_http(
        ui_port,
        &format!("GET /api/session?token=nope HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\n\r\n"),
    );
    assert!(wrong.starts_with("HTTP/1.1 401"), "{wrong}");
    let ok = raw_http(
        ui_port,
        &format!("GET /api/session?token=sekret-0123456789abc HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\n\r\n"),
    );
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert!(ok
        .to_lowercase()
        .contains("set-cookie: matd_token=sekret-0123456789abc"));
    let cookie = raw_http(
        ui_port,
        &format!(
            "GET /api/session HTTP/1.1\r\nHost: 127.0.0.1:{ui_port}\r\nCookie: matd_token=sekret-0123456789abc\r\n\r\n"
        ),
    );
    assert!(cookie.starts_with("HTTP/1.1 200"), "{cookie}");

    let otel_port = free_port();
    let dir = std::env::temp_dir().join(format!("matd-audit3-otel-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let capsule = dir.join("otel.matd");
    let _ = std::fs::remove_file(&capsule);
    let _otel = Server(
        Command::new(bin)
            .args([
                "otel",
                "--port",
                &otel_port.to_string(),
                "--capsule",
                capsule.to_str().unwrap(),
            ])
            .env("MATD_OTEL_TOKEN", "sekret-0123456789abc")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for_port(otel_port);
    let body = r#"{"resourceSpans":[]}"#;
    let denied = raw_http(
        otel_port,
        &format!(
            "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1:{otel_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(denied.starts_with("HTTP/1.1 401"), "{denied}");
    assert!(!capsule.exists(), "unauthenticated spans must not save");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proxy_requires_token() {
    let bin = env!("CARGO_BIN_EXE_matd");
    let dir = std::env::temp_dir().join(format!("matd-audit3-proxy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let capsule = dir.join("session.matd");
    let proxy_port = free_port();
    let mut proxy = Command::new(bin)
        .args([
            "proxy",
            "--mode",
            "record",
            "--capsule",
            capsule.to_str().unwrap(),
            "--port",
            &proxy_port.to_string(),
        ])
        .env("MATD_PROXY_TOKEN", "sekret-0123456789abc")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_port(proxy_port);
    // Absolute-form without token: refused, not forwarded.
    let denied = raw_http(
        proxy_port,
        "GET http://127.0.0.1:9/charge HTTP/1.1\r\nHost: 127.0.0.1:9\r\nConnection: close\r\n\r\n",
    );
    assert!(denied.contains("407"), "{denied}");
    // Origin-form (website-style) without token: refused.
    let denied = raw_http(
        proxy_port,
        "GET /charge HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
    );
    assert!(denied.contains("407"), "{denied}");
    // CONNECT without token: refused.
    let denied = raw_http(
        proxy_port,
        "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
    );
    assert!(denied.contains("407"), "{denied}");
    // SDK base-URL path token: authenticated and rewritten to
    // the real upstream (record mode would dial api.openai.com;
    // a wrong token is refused before any dial).
    let denied = raw_http(
        proxy_port,
        "POST /t/wrong/openai/v1/chat HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert!(denied.contains("407"), "{denied}");
    let _ = proxy.kill();
    let _ = proxy.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_server_notifications_do_not_misalign() {
    // Fake MCP server (python) that emits a progress
    // notification before every response and a server request
    // once. The relay must deliver notifications to the agent
    // and still pair each response with its request.
    let bin = env!("CARGO_BIN_EXE_matd");
    let dir = std::env::temp_dir().join(format!("matd-audit3-mcp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let server = dir.join("server.py");
    std::fs::write(
        &server,
        r#"
import sys, json
for line in sys.stdin:
    msg = json.loads(line)
    if "method" not in msg:
        continue
    if msg.get("id") is None:
        continue
    print(json.dumps({"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}), flush=True)
    print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"echo":msg["method"]}}), flush=True)
"#,
    )
    .unwrap();
    let capsule = dir.join("session.matd");
    let mut child = Command::new(bin)
        .args([
            "mcp-relay",
            "--mode",
            "record",
            "--capsule",
            capsule.to_str().unwrap(),
            "--",
            "python3",
            server.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
        )
        .unwrap();
        // Agent answering a server-initiated request: no reply
        // expected, and it must not wedge the relay.
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":99,"result":{{"ok":true}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"ping","params":{{}}}}"#
        )
        .unwrap();
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let messages: Vec<serde_json::Value> = stdout
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let responses: Vec<_> = messages
        .iter()
        .filter(|m| m.get("result").is_some())
        .collect();
    assert_eq!(responses.len(), 3, "stdout: {stdout}");
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["echo"], "initialize");
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["result"]["echo"], "tools/list");
    assert_eq!(responses[2]["id"], 3);
    assert_eq!(responses[2]["result"]["echo"], "ping");
    let notifications = messages
        .iter()
        .filter(|m| m["method"] == "notifications/progress")
        .count();
    assert_eq!(notifications, 3, "stdout: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn crafted_capsule_counts_refused_before_load() {
    // Header declaring absurd counts is refused even though
    // the body is tiny garbage.
    let dir = std::env::temp_dir().join(format!("matd-audit3-capsule-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("evil.matd");
    let header = serde_json::json!({
        "version": 1,
        "sha256": "00".repeat(32),
        "events": 50_000_000usize,
        "recordings": 0,
        "redactions": 0
    })
    .to_string();
    let mut raw = b"MATD1\n".to_vec();
    raw.extend_from_slice(&(header.len() as u32).to_le_bytes());
    raw.extend_from_slice(header.as_bytes());
    raw.extend_from_slice(b"not-zstd");
    std::fs::write(&path, raw).unwrap();
    let err = matd::storage::load_capsule(&path).unwrap_err();
    assert!(
        err.to_string().contains("too many"),
        "unexpected error: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shield_unicode_stringified_and_deep_amounts() {
    use matd::shield::{preview, RedLine, ShieldDecision};
    let lines = RedLine::defaults();
    // Unicode amount string must not panic.
    let verdict = preview(
        &serde_json::json!({"tool": "pay", "amount": "éab"}),
        &[],
        &lines,
        3,
    );
    let _ = verdict.decision;
    // Stringified JSON arguments (OpenAI function-call shape).
    let verdict = preview(
        &serde_json::json!({"tool": "transfer", "arguments": "{\"amount\":500000}"}),
        &[],
        &lines,
        3,
    );
    assert_eq!(verdict.decision, ShieldDecision::Freeze);
    // Deeply nested amount fails closed.
    let mut deep = serde_json::json!({"amount": 500000});
    for _ in 0..80 {
        deep = serde_json::json!({"nested": deep});
    }
    let verdict = preview(
        &serde_json::json!({"tool": "transfer", "body": deep}),
        &[],
        &lines,
        3,
    );
    assert_eq!(verdict.decision, ShieldDecision::Freeze);
}

#[test]
fn corrupt_pins_fail_closed_and_omitted_subset_matches() {
    let bin = env!("CARGO_BIN_EXE_matd");
    let dir = std::env::temp_dir().join(format!("matd-audit3-pins-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".matd")).unwrap();
    let capsule = dir.join("session.matd");
    let status = Command::new(bin)
        .args(["demo-capsule", capsule.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::write(dir.join(".matd/pins.json"), "garbage").unwrap();
    let output = Command::new(bin)
        .args(["assert", capsule.to_str().unwrap()])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(!output.status.success(), "corrupt pins must not pass");
    // Hand-written pin omitting payload_subset = any payload.
    let pins: matd::pins::PinSet =
        serde_json::from_str(r#"{"pins":[{"agent":"Planner AI","kind":"mcp:tools/call"}]}"#)
            .unwrap();
    assert!(pins.pins[0].payload_subset.is_object());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn snapshot_keeps_plain_wal_files_and_skips_secret_paths() {
    use matd::snapshot::CasStore;
    let dir = std::env::temp_dir().join(format!("matd-audit3-snap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".docker")).unwrap();
    std::fs::create_dir_all(dir.join("secrets")).unwrap();
    std::fs::write(dir.join("notes-wal"), "important").unwrap();
    std::fs::write(dir.join("data-shm"), "also important").unwrap();
    std::fs::write(dir.join(".docker/config.json"), "{\"auths\":{}}").unwrap();
    std::fs::write(dir.join("secrets/token.txt"), "hunter2").unwrap();
    let store = CasStore::open(&dir).unwrap();
    let (id, _) = store.capture("test").unwrap();
    std::fs::write(dir.join("notes-wal"), "changed").unwrap();
    store.restore(id).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("notes-wal")).unwrap(),
        "important"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("data-shm")).unwrap(),
        "also important"
    );
    // Secret-path files were never captured; restore leaves
    // the live copies alone instead of deleting them.
    assert!(dir.join(".docker/config.json").exists());
    assert!(dir.join("secrets/token.txt").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
