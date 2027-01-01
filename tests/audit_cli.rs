//! Regression tests for the CLI/UI/OTel + helper-module audit:
//! silent mode fallthrough to live record, TxSandbox escape via
//! COMMIT/multi-statement, OTel parent linking, UI host/path
//! checks, and related helper-module flaws.

use serde_json::json;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

fn temp_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "matd-audit-cli-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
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
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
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

fn spawn_server(args: &[&str]) -> Server {
    Server(
        Command::new(env!("CARGO_BIN_EXE_matd"))
            .args(args)
            .env("MATD_UI_TOKEN", "test-token-0123456789")
            .env("MATD_OTEL_TOKEN", "test-token-0123456789")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

#[test]
fn tx_sandbox_blocks_commit_and_hidden_writes_are_recorded() {
    use matd::txsandbox::{TxSandbox, BLOCKED_STATEMENT};
    let mut sandbox = TxSandbox::new();
    assert_eq!(sandbox.begin(), vec!["BEGIN"]);
    assert_eq!(sandbox.begin(), Vec::<String>::new(), "begin is idempotent");
    // Transaction control from the agent must never be forwarded.
    for sql in [
        "COMMIT",
        "commit;",
        "/*x*/ ROLLBACK",
        "-- note\nEND",
        "SAVEPOINT s1",
        "RELEASE s1",
        "BEGIN",
    ] {
        assert_eq!(sandbox.record_write(sql), BLOCKED_STATEMENT, "{sql}");
    }
    // Multi-statement tails are never forwarded unclassified.
    assert_eq!(
        sandbox.record_write("SELECT 1; DROP TABLE t"),
        BLOCKED_STATEMENT
    );
    assert_eq!(
        sandbox.record_write("INSERT INTO t VALUES (1); COMMIT"),
        BLOCKED_STATEMENT
    );
    // A semicolon inside a literal is one statement.
    assert_eq!(
        sandbox.record_write("INSERT INTO t VALUES ('a; COMMIT')"),
        "INSERT INTO t VALUES ('a; COMMIT')"
    );
    // Writes behind comments / WITH are recorded for replay.
    sandbox.record_write("/* lead */ UPDATE t SET v = 2");
    sandbox.record_write("WITH x AS (SELECT 1) DELETE FROM t");
    sandbox.record_write("SELECT * INTO backup FROM t");
    sandbox.record_write("SELECT * FROM t");
    assert_eq!(sandbox.recorded().len(), 4);
    // Rewind truncates the abandoned future.
    let plan = sandbox.rewind_to(1);
    assert_eq!(plan.len(), 3);
    assert_eq!(sandbox.recorded().len(), 1);
    sandbox.record_write("INSERT INTO t VALUES (9)");
    assert_eq!(
        sandbox.rewind_to(2),
        vec![
            "ROLLBACK",
            "BEGIN",
            "INSERT INTO t VALUES ('a; COMMIT')",
            "INSERT INTO t VALUES (9)"
        ],
        "abandoned statements must not replay"
    );
    assert_eq!(sandbox.discard(), vec!["ROLLBACK"]);
    assert!(!sandbox.is_begun());
    assert!(sandbox.recorded().is_empty());
}

#[test]
fn otel_parents_survive_order_and_trace_collisions() {
    let mut session = matd::storage::Session::default();
    let payload = json!({
        "resourceSpans": [{
            "resource": {"attributes": [
                {"key": "service.name", "value": {"stringValue": "svc"}}
            ]},
            "scopeSpans": [{"spans": [
                // Child before parent, same spanId reused in trace B.
                {"name": "child", "traceId": "t1", "spanId": "bb", "parentSpanId": "aa",
                 "attributes": [{"key": "gen_ai.usage.total_tokens",
                                 "value": {"intValue": "1200"}}]},
                {"name": "parent", "traceId": "t1", "spanId": "aa", "parentSpanId": "",
                 "attributes": []},
                {"name": "other-trace", "traceId": "t2", "spanId": "aa", "attributes": []},
                {"name": "other-child", "traceId": "t2", "spanId": "cc",
                 "parentSpanId": "aa", "attributes": []}
            ]}]
        }]
    });
    assert_eq!(matd::otel::ingest_otlp(&mut session, &payload), 4);
    let events = session.dag.events();
    let by_kind = |kind: &str| events.iter().find(|e| e.kind == kind).unwrap();
    let parent = by_kind("otel:parent");
    let child = by_kind("otel:child");
    assert_eq!(child.parents, vec![parent.id]);
    assert!(parent.parents.is_empty(), "empty parentSpanId is a root");
    assert_eq!(child.payload["gen_ai.usage.total_tokens"], json!(1200));
    let child_id = child.id;
    let other = by_kind("otel:other-trace");
    let other_child = by_kind("otel:other-child");
    assert_eq!(
        other_child.parents,
        vec![other.id],
        "span ids are only unique within a trace"
    );

    // Parent in an earlier batch still links.
    let later = json!({"resourceSpans": [{"scopeSpans": [{"spans": [
        {"name": "grandchild", "traceId": "t1", "spanId": "dd",
         "parentSpanId": "bb", "attributes": []}
    ]}]}]});
    assert_eq!(matd::otel::ingest_otlp(&mut session, &later), 1);
    let grandchild = session.dag.events().last().unwrap();
    assert_eq!(grandchild.parents, vec![child_id]);

    // Empty export must not claim coverage.
    let mut empty = matd::storage::Session::default();
    assert_eq!(matd::otel::ingest_otlp(&mut empty, &json!({})), 0);
    assert_ne!(
        empty.coverage.status("otel"),
        matd::coverage::ChannelStatus::Intercepted
    );
    // Chunked decoding is byte-exact for non-ASCII payloads.
    let body = "5\r\ncaf\u{e9}\r\n0\r\n\r\n";
    assert_eq!(matd::otel::decode_chunked(body).unwrap(), "caf\u{e9}");
}

#[test]
fn identity_handles_content_blocks_and_word_boundaries() {
    let blocks = json!({"messages": [
        {"role": "developer", "content": [
            {"type": "text", "text": "You are a reviewer of code."}
        ]}
    ]});
    let name = matd::identity::infer_agent(None, &blocks, "fallback");
    assert!(name.contains("reviewer"), "{name}");
    let anthropic = json!({"system": [
        {"type": "text", "text": "You are a planner agent."}
    ]});
    assert!(matd::identity::infer_agent(None, &anthropic, "fallback").contains("planner"));
    let protester = json!({"messages": [
        {"role": "system", "content": "You are a protester coordinator."}
    ]});
    assert!(
        !matd::identity::infer_agent(None, &protester, "fallback").contains("(tester)"),
        "protester is not a tester"
    );
    // Bidi override in a header name is stripped.
    let spoof = matd::identity::infer_agent(Some("Coder\u{202e}evil"), &json!({}), "fallback");
    assert!(!spoof.contains('\u{202e}'), "{spoof:?}");
}

#[test]
fn patch_multiline_and_uppercase_extension() {
    let dir = temp_dir("patch");
    std::fs::write(
        dir.join("AGENTS.PY"),
        "prompt = \"You are a senior engineer who writes code\"\n",
    )
    .unwrap();
    let origin =
        matd::patch::find_origin(&dir, "You are a senior engineer who writes code").unwrap();
    assert_eq!(origin.file, "AGENTS.PY");
    let patch = matd::patch::make_patch(&origin, "old one\n--- forged\nold two", "new");
    assert!(patch.contains("@@ -1,3 +1,1 @@"), "{patch}");
    assert!(
        patch.contains("\n---- forged\n"),
        "old lines are -prefixed: {patch}"
    );
    assert!(!patch.contains("\n--- forged\n"), "{patch}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fingerprint_drift_and_untrusted_json() {
    use matd::fingerprint::Fingerprint;
    let mut recorded = Fingerprint::default();
    recorded.observe_payload(&json!({
        "tools": [{"name": "search", "inputSchema": {"properties": {"query": {}}}}]
    }));
    // Schema-less re-mention must not erase recorded params.
    recorded.observe_payload(&json!({"tools": [{"name": "search"}]}));
    assert_eq!(recorded.tools["search"], vec!["query"]);
    // Empty current = not observed yet, not "tool deleted".
    assert!(recorded.drift_against(&Fingerprint::default()).is_empty());
    // Crafted capsule fingerprint: escapes stripped, bad hash dropped.
    let evil = br#"{"git_commit":"abc\u001b[31m","tools":{"x\u001b[2J":["p"]}}"#;
    let parsed = Fingerprint::from_json(evil).unwrap();
    assert!(parsed.git_commit.is_none());
    assert!(parsed.tools.keys().all(|k| !k.contains('\u{1b}')));
}

#[test]
fn ring_scheduler_taint_vclock_update_helpers() {
    let ring = matd::ring::RingBuffer::new(2);
    for i in 0..5 {
        ring.push(i);
    }
    assert_eq!(ring.dropped(), 3, "recording loss must be observable");
    assert_eq!(
        ring.pop_timeout(std::time::Duration::from_millis(10)),
        Some(3)
    );

    let scheduler = matd::scheduler::ReplayScheduler::from_order(vec![0, 0, 1]);
    assert_eq!(scheduler.order(), &[0, 1], "duplicate ids deadlock");
    assert!(scheduler.wait_turn_timeout(0, std::time::Duration::MAX));

    let mut session = matd::storage::Session::default();
    session
        .dag
        .record("a", "http:replay", &[], json!({"method": "POST"}));
    session
        .dag
        .record("a", "http:breakpoint", &[], json!({"method": "POST"}));
    session.dag.record(
        "a",
        "http:record",
        &[],
        json!({"method": "POST", "class": "read-only"}),
    );
    session
        .dag
        .record("a", "http:record", &[], json!({"method": "post"}));
    assert_eq!(
        matd::taint::tainted_steps(&session),
        vec![3],
        "only the real write taints"
    );
    assert_eq!(matd::taint::warnings_for_replay(&session).len(), 1);

    let mut zero = matd::vclock::DeterministicRng::new(0);
    let mut one = matd::vclock::DeterministicRng::new(1);
    assert_ne!(zero.next_u64(), one.next_u64());
    assert!(matd::vclock::FrozenEnvironment::from_json(
        br#"{"epoch_seconds":999999999999,"seed":1}"#
    )
    .is_none());

    assert!(!matd::update::checksum_matches(b"hello", "abcd"));
    assert!(matd::update::is_newer("99999999999999999999.0.0", "0.1.2"));
    assert!(!matd::update::valid_tag("v9999999999.0.0"));
}

#[test]
fn cli_mode_typos_never_fall_through_to_live_record() {
    let bin = env!("CARGO_BIN_EXE_matd");
    for args in [
        vec!["proxy", "--mode", "Replay", "--capsule", "x.matd"],
        vec!["proxy", "--mode", "replay"], // replay without a tape
        vec!["proxy", "--port", "notaport"],
        vec![
            "mcp-relay",
            "--mode",
            "replays",
            "--",
            bin,
            "fake-mcp-server",
        ],
        vec![
            "mcp-relay",
            "--mode",
            "replay",
            "--",
            bin,
            "fake-mcp-server",
        ],
        vec!["ui", "--port", "abc"],
        vec!["ui", "--capsule"],
        vec!["otel", "--port", "0"],
        vec!["run", "--bogus", "--", bin, "demo"],
    ] {
        let output = Command::new(bin).args(&args).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // `--capsule --replay` used to swallow --replay as the
    // capsule filename and run the command LIVE in record mode.
    let dir = temp_dir("run-swallow");
    let marker = dir.join("should-not-exist.matd");
    let output = Command::new(bin)
        .args([
            "run",
            "--capsule",
            "--replay",
            "--",
            bin,
            "demo-capsule",
            marker.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!marker.exists(), "command must not have run");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ui_server_host_path_and_method_checks() {
    let port = free_port();
    let _server = spawn_server(&["ui", "--port", &port.to_string()]);
    wait_for_port(port);
    let ok = raw_http(
        port,
        &format!(
            "GET /api/session?token=test-token-0123456789 HTTP/1.1\r\nHost: [::1]:{port}\r\n\r\n"
        ),
    );
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let evil = raw_http(
        port,
        "GET /api/session HTTP/1.1\r\nHost: evil.example\r\n\r\n",
    );
    assert!(evil.starts_with("HTTP/1.1 403"), "{evil}");
    let duplicate = raw_http(
        port,
        &format!(
            "GET /api/session HTTP/1.1\r\nHost: evil.example\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        ),
    );
    assert!(duplicate.starts_with("HTTP/1.1 403"), "{duplicate}");
    let traversal = raw_http(
        port,
        &format!(
            "GET /%2e%2e%2fCargo.toml?token=test-token-0123456789 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        ),
    );
    assert!(
        traversal.starts_with("HTTP/1.1 400") || traversal.starts_with("HTTP/1.1 404"),
        "{traversal}"
    );
    assert!(!traversal.contains("[package]"), "{traversal}");
    let post = raw_http(
        port,
        &format!("POST /api/session?token=test-token-0123456789 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert!(post.starts_with("HTTP/1.1 405"), "{post}");
}

#[test]
fn otel_receiver_framing_and_honest_status() {
    let dir = temp_dir("otel");
    let capsule = dir.join("otel.matd");
    let port = free_port();
    let _server = spawn_server(&[
        "otel",
        "--port",
        &port.to_string(),
        "--capsule",
        capsule.to_str().unwrap(),
    ]);
    wait_for_port(port);
    let payload = json!({"resourceSpans": [{"scopeSpans": [{"spans": [
        {"name": "chat", "traceId": "t", "spanId": "a", "attributes": []}
    ]}]}]})
    .to_string();
    // No space after the colon is legal HTTP and must be accepted.
    let ok = raw_http(
        port,
        &format!(
            "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer test-token-0123456789\r\nContent-Type:application/json\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        ),
    );
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert!(capsule.exists());
    let invalid = raw_http(
        port,
        &format!(
            "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer test-token-0123456789\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\n{{oops"
        ),
    );
    assert!(
        invalid.starts_with("HTTP/1.1 400"),
        "invalid JSON must not be acked: {invalid}"
    );
    let form = raw_http(
        port,
        &format!(
            "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        ),
    );
    assert!(form.starts_with("HTTP/1.1 403"), "{form}");
    // Chunked transfer encoding.
    let chunked = raw_http(
        port,
        &format!(
            "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer test-token-0123456789\r\nContent-Type: application/json; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            payload.len(),
            payload
        ),
    );
    assert!(chunked.starts_with("HTTP/1.1 200"), "{chunked}");
    let _ = std::fs::remove_dir_all(&dir);
}
