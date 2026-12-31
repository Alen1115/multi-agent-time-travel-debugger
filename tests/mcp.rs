use matd::effects::{EffectClass, GatewayMode};
use matd::mcp::{classify_tool, McpRelay};
use matd::storage::Session;
use serde_json::{json, Value};
use std::cell::Cell;
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn tool_classification_defaults_to_dangerous() {
    assert_eq!(classify_tool("read_file"), EffectClass::ReadOnly);
    assert_eq!(classify_tool("charge_card"), EffectClass::Dangerous);
    assert_eq!(classify_tool("delete_everything"), EffectClass::Dangerous);
    assert_eq!(classify_tool("mystery_tool"), EffectClass::Dangerous);
}

#[test]
fn relay_records_then_replays_without_forwarding() {
    let forwarded = Cell::new(0);
    let mut forward = |msg: &Value| -> Option<Value> {
        forwarded.set(forwarded.get() + 1);
        Some(json!({
            "jsonrpc": "2.0",
            "id": msg.get("id").cloned().unwrap_or(Value::Null),
            "result": {"content": [{"type": "text", "text": "charged ok"}]}
        }))
    };
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "charge_card", "arguments": {"amount": 2000}}
    });

    let mut relay = McpRelay::new(Session::default(), GatewayMode::Record, "A");
    let response = relay.handle(&call, &mut forward).unwrap();
    assert_eq!(response["result"]["content"][0]["text"], "charged ok");
    assert_eq!(forwarded.get(), 1);

    // Replay from the recorded session: the real server is never hit.
    let mut replay = McpRelay::new(relay.session, GatewayMode::Replay, "A");
    let response = replay.handle(&call, &mut forward).unwrap();
    assert_eq!(response["result"]["content"][0]["text"], "charged ok");
    assert_eq!(forwarded.get(), 1, "replay must not forward dangerous call");

    // A changed amount stops at a breakpoint error instead.
    let changed = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "charge_card", "arguments": {"amount": 9999}}
    });
    let response = replay.handle(&changed, &mut forward).unwrap();
    assert_eq!(response["error"]["code"], -32001);
    assert_eq!(forwarded.get(), 1);
}

#[test]
fn stdio_relay_between_real_processes() {
    let bin = env!("CARGO_BIN_EXE_matd");
    let dir = std::env::temp_dir().join(format!("matd-mcp-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let capsule = dir.join("session.matd");
    let counter = dir.join("counter.txt");
    let _ = std::fs::remove_file(&counter);

    let script = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"charge_card\",\"arguments\":{\"amount\":2000}}}\n"
    );

    // Record: real fake server executes the charge once.
    let mut child = Command::new(bin)
        .args([
            "mcp-relay",
            "--mode",
            "record",
            "--capsule",
            capsule.to_str().unwrap(),
            "--agent",
            "A",
            "--",
            bin,
            "fake-mcp-server",
        ])
        .env("MATD_FAKE_COUNTER", &counter)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("charged ok"), "record output: {stdout}");
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().lines().count(),
        1
    );
    assert!(capsule.exists());

    // Replay: same script, answer from tape, counter must not grow.
    let mut child = Command::new(bin)
        .args([
            "mcp-relay",
            "--mode",
            "replay",
            "--capsule",
            capsule.to_str().unwrap(),
            "--agent",
            "A",
            "--",
            bin,
            "fake-mcp-server",
        ])
        .env("MATD_FAKE_COUNTER", &counter)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("charged ok"), "replay output: {stdout}");
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().lines().count(),
        1,
        "replay must not execute the real charge again"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
