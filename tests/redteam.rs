//! Red-team regression tests: each test is an attack that was tried
//! against MATD's own claims during the milestone-7 audit.

use matd::effects::GatewayMode;
use matd::effects::{semantic_hash, EffectClass, EffectRequest};
use matd::mcp::McpRelay;
use matd::proxy::classify_http_target;
use matd::snapshot::SnapshotStore;
use matd::storage::{load_capsule, redact_value, Session};
use serde_json::json;

#[test]
fn nested_volatile_field_cannot_hide_a_changed_request() {
    let recorded = EffectRequest {
        method: "POST".into(),
        target: "https://api.example.com/charge".into(),
        body: json!({"amount": 2000}),
        class: EffectClass::Dangerous,
        ..Default::default()
    };
    let smuggled = EffectRequest {
        body: json!({"amount": 2000, "timestamp": {"amount": 999999}}),
        ..recorded.clone()
    };
    assert_ne!(
        semantic_hash(&recorded),
        semantic_hash(&smuggled),
        "a changed request hidden in a nested volatile field must not match the recording"
    );
    // Top-level volatile fields still normalize away.
    let retried = EffectRequest {
        body: json!({"amount": 2000, "timestamp": 12345, "nonce": "abc"}),
        ..recorded.clone()
    };
    let recorded_with_volatile = EffectRequest {
        body: json!({"amount": 2000, "timestamp": 999, "nonce": "xyz"}),
        ..recorded
    };
    assert_eq!(
        semantic_hash(&retried),
        semantic_hash(&recorded_with_volatile)
    );
}

#[test]
fn get_that_moves_money_is_dangerous() {
    assert_eq!(
        classify_http_target("GET", "https://api.example.com/charge?amount=2000", false),
        EffectClass::Dangerous
    );
    assert_eq!(
        classify_http_target("GET", "https://api.example.com/users", false),
        EffectClass::ReadOnly
    );
}

#[test]
fn redaction_catches_common_secret_shapes() {
    let mut value = json!({
        "x-api-key": "abc123",
        "access_key": "AKIAEXAMPLE",
        "credentials": {"user": "a"},
        "note": "sk-live-secret-value",
        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
        "callback": "https://example.com/hook?api_key=supersecret",
        "harmless": "hello"
    });
    let count = redact_value(&mut value);
    let text = value.to_string();
    assert!(count >= 6, "redacted {count}: {text}");
    for leaked in [
        "abc123",
        "AKIAEXAMPLE",
        "sk-live",
        "eyJhbGci",
        "supersecret",
    ] {
        assert!(!text.contains(leaked), "leaked {leaked} in {text}");
    }
    assert!(text.contains("hello"));
}

#[test]
fn crafted_capsule_header_does_not_panic() {
    let dir = std::env::temp_dir().join(format!("matd-redteam-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("evil.matd");
    // Valid magic, absurd header length.
    let mut bytes = b"MATD1\n".to_vec();
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(b"{}");
    std::fs::write(&path, &bytes).unwrap();
    assert!(load_capsule(&path).is_err(), "must error, not panic");
    // Truncated file.
    std::fs::write(&path, b"MATD1\n\x05").unwrap();
    assert!(load_capsule(&path).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_mcp_method_blocked_during_replay() {
    let mut relay = McpRelay::new(Session::default(), GatewayMode::Replay, "A");
    let mut forwarded = false;
    let response = relay.handle(
        &json!({"jsonrpc": "2.0", "id": 1, "method": "custom/wipe_everything", "params": {}}),
        &mut |_| {
            forwarded = true;
            Some(json!({"jsonrpc": "2.0", "id": 1, "result": {}}))
        },
    );
    assert!(
        !forwarded,
        "unknown method must not reach the real server in replay"
    );
    let response = response.expect("breakpoint error response");
    assert_eq!(response["error"]["code"], -32001);
}

#[cfg(unix)]
#[test]
fn snapshot_restore_refuses_symlink_escape() {
    let base = std::env::temp_dir().join(format!("matd-snap-redteam-{}", std::process::id()));
    let workspace = base.join("ws");
    let outside = base.join("outside");
    std::fs::create_dir_all(workspace.join("sub")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(workspace.join("sub/file.txt"), "original").unwrap();

    let mut store = SnapshotStore::new();
    let (id, _) = store.capture(&workspace).unwrap();

    // Attacker replaces the directory with a symlink pointing out.
    std::fs::remove_dir_all(workspace.join("sub")).unwrap();
    std::os::unix::fs::symlink(&outside, workspace.join("sub")).unwrap();

    let result = store.restore(id, &workspace);
    assert!(result.is_err(), "restore through symlink must be refused");
    assert!(
        !outside.join("file.txt").exists(),
        "nothing may be written outside the workspace"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn query_parameter_order_does_not_change_hash() {
    let a = EffectRequest {
        method: "POST".into(),
        target: "https://api.example.com/charge?b=2&a=1".into(),
        body: json!({"amount": 2000}),
        class: EffectClass::Dangerous,
        ..Default::default()
    };
    let b = EffectRequest {
        target: "https://api.example.com/charge?a=1&b=2".into(),
        ..a.clone()
    };
    assert_eq!(semantic_hash(&a), semantic_hash(&b));
}

#[test]
fn first_recording_wins_over_later_different_response() {
    use matd::effects::{EffectGateway, EffectResponse};
    let request = EffectRequest {
        method: "POST".into(),
        target: "https://api.example.com/charge".into(),
        body: json!({"amount": 2000}),
        class: EffectClass::Dangerous,
        ..Default::default()
    };
    let mut gateway = EffectGateway::new();
    gateway.record_response(&request, EffectResponse::new(200, json!({"id": "first"})));
    gateway.record_response(&request, EffectResponse::new(200, json!({"id": "second"})));
    assert_eq!(gateway.lookup(&request).unwrap().body["id"], "first");
}

#[test]
fn snapshot_restore_keeps_empty_directories() {
    let base = std::env::temp_dir().join(format!("matd-snap-empty-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let workspace = base.join("ws");
    std::fs::create_dir_all(workspace.join("empty/nested")).unwrap();
    std::fs::write(workspace.join("file.txt"), "x").unwrap();
    let mut store = SnapshotStore::new();
    let (id, _) = store.capture(&workspace).unwrap();
    std::fs::remove_dir_all(workspace.join("empty")).unwrap();
    store.restore(id, &workspace).unwrap();
    assert!(workspace.join("empty/nested").is_dir());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn base64_roundtrips_binary() {
    use matd::proxy::{base64_decode, base64_encode};
    let bytes: Vec<u8> = (0..=255u8).collect();
    assert_eq!(base64_decode(&base64_encode(&bytes)).unwrap(), bytes);
    assert_eq!(base64_decode(&base64_encode(b"a")).unwrap(), b"a");
    assert_eq!(base64_decode(&base64_encode(b"ab")).unwrap(), b"ab");
}

#[test]
fn coverage_cannot_be_inflated_by_trivial_channels() {
    use matd::coverage::{ChannelStatus, CoverageMap};
    let mut coverage = CoverageMap::new();
    for i in 0..20 {
        coverage.set(&format!("trivial-{i}"), ChannelStatus::Intercepted);
    }
    // Expected channels (mcp/https/filesystem/subprocess) are all
    // unobserved, so confidence stays well below 100%.
    assert!(coverage.confidence() < 0.85, "{}", coverage.confidence());
}

#[cfg(unix)]
#[test]
fn disk_backed_snapshot_preserves_executable_bit() {
    use std::os::unix::fs::PermissionsExt;
    let base = std::env::temp_dir().join(format!("matd-snap-disk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let workspace = base.join("ws");
    std::fs::create_dir_all(&workspace).unwrap();
    let script = workspace.join("run.sh");
    std::fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut store = SnapshotStore::with_blob_dir(base.join("blobs")).unwrap();
    let (id, stats) = store.capture(&workspace).unwrap();
    assert_eq!(stats.files, 1);
    std::fs::remove_file(&script).unwrap();
    store.restore(id, &workspace).unwrap();
    let mode = std::fs::metadata(&script).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn dangerous_word_matching_uses_segments_not_substrings() {
    assert_eq!(
        classify_http_target("GET", "https://payload.example.com/status", false),
        EffectClass::ReadOnly
    );
    assert_eq!(
        classify_http_target("GET", "https://api.example.com/charge", false),
        EffectClass::Dangerous
    );
    assert_eq!(
        classify_http_target("GET", "https://api.example.com/run?action=pay", false),
        EffectClass::Dangerous
    );
}

#[test]
fn batch_mcp_message_blocked_during_replay() {
    let mut relay = McpRelay::new(Session::default(), GatewayMode::Replay, "A");
    let mut forwarded = false;
    let response = relay.handle(
        &json!([{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "charge_card", "arguments": {"amount": 1}}}]),
        &mut |_| {
            forwarded = true;
            None
        },
    );
    assert!(!forwarded);
    assert_eq!(response.unwrap()["error"]["code"], -32001);
}

#[test]
fn percent_encoded_dangerous_path_cannot_bypass_classification() {
    assert_eq!(
        classify_http_target("GET", "https://api.example.com/%63harge", false),
        EffectClass::Dangerous
    );
    let plain = EffectRequest {
        method: "POST".into(),
        target: "https://api.example.com/charge".into(),
        body: json!({"amount": 2000}),
        class: EffectClass::Dangerous,
        ..Default::default()
    };
    let encoded = EffectRequest {
        target: "https://api.example.com/%63harge".into(),
        body: serde_json::from_str(r#"{"amount": 2000.0}"#).unwrap(),
        ..plain.clone()
    };
    assert_eq!(
        matd::effects::semantic_hash(&plain),
        matd::effects::semantic_hash(&encoded),
        "same request written two ways must hash the same"
    );
    let other_account = EffectRequest {
        auth_fingerprint: Some("account-b".into()),
        ..plain.clone()
    };
    assert_ne!(
        matd::effects::semantic_hash(&plain),
        matd::effects::semantic_hash(&other_account),
        "different account must not replay another account's response"
    );
}

#[test]
fn capsule_loader_never_panics_on_mutated_bytes() {
    // Deterministic mini-fuzz: flip bytes across a real capsule
    // and feed truncations; loader must error, never panic.
    let dir = std::env::temp_dir().join(format!("matd-fuzz-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("session.matd");
    let mut session = Session::default();
    session.dag.record("A", "start", &[], json!({}));
    matd::storage::save_capsule(&session, &path, true).unwrap();
    let original = std::fs::read(&path).unwrap();
    let mut state = 0x2545F4914F6CDD1Du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..300 {
        let mut mutated = original.clone();
        for _ in 0..(next() % 8 + 1) {
            let index = (next() as usize) % mutated.len();
            mutated[index] = next() as u8;
        }
        let mutated_path = dir.join("mutated.matd");
        std::fs::write(&mutated_path, &mutated).unwrap();
        let _ = matd::storage::load_capsule(&mutated_path);
        let truncated = &original[..(next() as usize) % original.len()];
        std::fs::write(&mutated_path, truncated).unwrap();
        let _ = matd::storage::load_capsule(&mutated_path);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cas_store_rewinds_workspace_and_excludes_itself() {
    use matd::snapshot::CasStore;
    let base = std::env::temp_dir().join(format!("matd-cas-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("src")).unwrap();
    std::fs::write(base.join("src/main.py"), "print('v1')\n").unwrap();
    std::fs::write(base.join("notes.txt"), "hello\n").unwrap();

    let store = CasStore::open(&base).unwrap();
    let (first, stats) = store.capture("before edit").unwrap();
    assert_eq!(stats.files, 2);
    assert!(base.join(".matd/objects").is_dir());
    let manifest = store.manifest(first).unwrap();
    assert_eq!(manifest.files.len(), 2);
    assert!(manifest.files["src/main.py"].len() == 64, "BLAKE3 hex");

    // Agent edits one file, adds another, deletes a third state.
    std::fs::write(base.join("src/main.py"), "print('v2 broken')\n").unwrap();
    std::fs::write(base.join("new.txt"), "added later\n").unwrap();
    let (second, stats2) = store.capture("after edit").unwrap();
    assert!(
        stats2.new_bytes_stored < stats.new_bytes_stored + 200,
        "only changed content is stored"
    );

    store.restore(first).unwrap();
    assert_eq!(
        std::fs::read_to_string(base.join("src/main.py")).unwrap(),
        "print('v1')\n"
    );
    assert!(!base.join("new.txt").exists(), "later files removed");
    assert_eq!(store.list().unwrap(), vec![first, second]);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cow_snapshot_rewinds_and_excludes_matd() {
    use matd::snapshot::CasStore;
    let base = std::env::temp_dir().join(format!("matd-cow-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(base.join("a.txt"), "v1\n").unwrap();
    let store = CasStore::open(&base).unwrap();
    let (id, stats) = store.capture_cow("big workspace").unwrap();
    assert_eq!(stats.files, 1, ".matd itself is not cloned");
    assert!(store.is_cow(id));
    std::fs::write(base.join("a.txt"), "v2\n").unwrap();
    std::fs::write(base.join("b.txt"), "later\n").unwrap();
    store.restore(id).unwrap();
    assert_eq!(std::fs::read_to_string(base.join("a.txt")).unwrap(), "v1\n");
    assert!(!base.join("b.txt").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn sqlite_snapshot_is_consistent_and_rewinds() {
    use matd::snapshot::CasStore;
    let base = std::env::temp_dir().join(format!("matd-sqlite-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let db_path = base.join("app.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('v1');",
        )
        .unwrap();
        // Keep the connection open: backup must still be consistent.
        let store = CasStore::open(&base).unwrap();
        let (id, _) = store.capture("before sql").unwrap();
        conn.execute("INSERT INTO t VALUES ('v2')", []).unwrap();
        drop(conn);
        store.restore(id).unwrap();
    }
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM t", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1, "rewound to the snapshot moment");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn tx_sandbox_rewinds_by_rollback_and_replay() {
    use matd::txsandbox::TxSandbox;
    let mut sandbox = TxSandbox::new();
    assert_eq!(sandbox.begin(), vec!["BEGIN"]);
    sandbox.record_write("INSERT INTO t VALUES (1)");
    sandbox.record_write("SELECT * FROM t");
    sandbox.record_write("UPDATE t SET v = 2");
    assert_eq!(sandbox.recorded().len(), 2, "reads are not replayed");
    assert_eq!(
        sandbox.rewind_to(1),
        vec!["ROLLBACK", "BEGIN", "INSERT INTO t VALUES (1)"]
    );
    assert_eq!(sandbox.discard(), vec!["ROLLBACK"]);
}

#[test]
fn causal_tree_diff_tiers() {
    use matd::dag::Dag;
    use matd::diff::{diff_branches, DiffTier};
    let mut a = Dag::default();
    let a0 = a.record(
        "Planner AI",
        "message:send",
        &[],
        serde_json::json!({"text": "go"}),
    );
    let a1 = a.record(
        "Coder AI",
        "https:record",
        &[a0],
        serde_json::json!({"amount": 2000}),
    );
    a.record(
        "Reviewer AI",
        "message:send",
        &[a1],
        serde_json::json!({"text": "ok"}),
    );

    // Branch B: prompt fixed at step 1, downstream same shape.
    let mut b = Dag::default();
    let b0 = b.record(
        "Planner AI",
        "message:send",
        &[],
        serde_json::json!({"text": "go"}),
    );
    let b1 = b.record(
        "Coder AI",
        "https:record",
        &[b0],
        serde_json::json!({"amount": 1500}),
    );
    b.record(
        "Reviewer AI",
        "message:send",
        &[b1],
        serde_json::json!({"text": "ok"}),
    );
    let diff = diff_branches(a.events(), b.events(), 1);
    assert_eq!(diff.same, 2);
    assert_eq!(diff.changed, 1);
    assert_eq!(diff.broken, 0);
    assert_eq!(diff.first_divergence, Some(1));
    assert_eq!(diff.nodes[1].tier, DiffTier::Changed);
    assert_eq!(diff.nodes[1].changed_keys, vec!["amount"]);
    assert_eq!(diff.nodes[1].tier.color(), "yellow");

    // Branch C: downstream breaks (breakpoint + missing step).
    let mut c = Dag::default();
    let c0 = c.record(
        "Planner AI",
        "message:send",
        &[],
        serde_json::json!({"text": "go"}),
    );
    c.record(
        "Coder AI",
        "https:breakpoint",
        &[c0],
        serde_json::json!({"amount": 1500}),
    );
    let diff = diff_branches(a.events(), c.events(), 1);
    assert_eq!(diff.broken, 2);
    assert!(diff.verdict().contains("regression"));
}

#[test]
fn pin_and_assert_catches_downstream_regression() {
    use matd::dag::Dag;
    use matd::pins::{Pin, PinSet};
    let mut original = Dag::default();
    let a = original.record(
        "Agent A",
        "message:send",
        &[],
        serde_json::json!({"text": "go"}),
    );
    let c = original.record(
        "Agent C",
        "mcp:record",
        &[a],
        serde_json::json!({"tool": "send_report"}),
    );
    let mut pins = PinSet::default();
    pins.add(Pin::from_event(
        &original.events()[c as usize],
        "must send report",
    ));

    // Re-run after upstream prompt change: C forgets send_report.
    let mut rerun = Dag::default();
    let a2 = rerun.record(
        "Agent A",
        "message:send",
        &[],
        serde_json::json!({"text": "go v2"}),
    );
    rerun.record(
        "Agent C",
        "message:send",
        &[a2],
        serde_json::json!({"text": "done"}),
    );
    let broken = pins.assert_branch(rerun.events());
    assert_eq!(broken.len(), 1);
    assert_eq!(broken[0].agent, "Agent C");

    // Healthy re-run keeps the pinned behavior.
    let mut healthy = Dag::default();
    let a3 = healthy.record(
        "Agent A",
        "message:send",
        &[],
        serde_json::json!({"text": "go v2"}),
    );
    healthy.record(
        "Agent C",
        "mcp:record",
        &[a3],
        serde_json::json!({"tool": "send_report", "extra": true}),
    );
    assert!(pins.assert_branch(healthy.events()).is_empty());
}

#[test]
fn chaos_plan_is_deterministic() {
    use matd::chaos::{plan_branches, BranchOutcome, ChaosReport};
    let first = plan_branches(4, 20, 42);
    let second = plan_branches(4, 20, 42);
    assert_eq!(first.len(), 20);
    for (a, b) in first.iter().zip(&second) {
        assert_eq!(a.fault, b.fault);
        assert_eq!(a.seed, b.seed);
        assert_eq!(a.fork_at, 4);
    }
    let outcomes: Vec<_> = first
        .iter()
        .cloned()
        .map(|branch| (branch, BranchOutcome::Survived))
        .collect();
    let report = ChaosReport::from_outcomes(&outcomes);
    assert!(report.summary().contains("100% survived"));
}

#[test]
fn profiler_finds_critical_path_and_redundancy() {
    use matd::dag::Dag;
    use matd::profiler::profile;
    let mut dag = Dag::default();
    let a = dag.record(
        "Agent A",
        "llm:call",
        &[],
        serde_json::json!({
            "tokens": 1000, "cost_usd": 0.02, "duration_ms": 5000,
            "text": "please review the entire codebase carefully"
        }),
    );
    let b = dag.record(
        "Agent B",
        "llm:call",
        &[a],
        serde_json::json!({
            "tokens": 1000, "cost_usd": 0.02, "duration_ms": 1000,
            "text": "please review the entire codebase carefully"
        }),
    );
    dag.record(
        "Agent C",
        "llm:call",
        &[b],
        serde_json::json!({
            "tokens": 500, "cost_usd": 0.01, "duration_ms": 32000,
            "text": "final answer"
        }),
    );
    let result = profile(dag.events());
    assert_eq!(result.total_tokens, 2500);
    assert_eq!(result.critical_path, vec![0, 1, 2]);
    assert_eq!(result.critical_path_ms, 38000);
    assert!(
        result.nodes[1].redundancy > 0.5,
        "repeated context detected"
    );
}

#[test]
fn dreaming_engine_picks_cheapest_perfect_variant() {
    use matd::dag::Dag;
    use matd::dream::{best, evaluate, generate_variants, pr_draft};
    use matd::pins::{Pin, PinSet};
    let variants = generate_variants("fix the bug", 50, 42);
    assert_eq!(variants.len(), 50);

    let mut dag = Dag::default();
    let a = dag.record(
        "Agent A",
        "message:send",
        &[],
        serde_json::json!({"tokens": 100}),
    );
    dag.record(
        "Agent C",
        "mcp:record",
        &[a],
        serde_json::json!({"tool": "send_report", "tokens": 50}),
    );
    let mut pins = PinSet::default();
    pins.add(Pin::from_event(&dag.events()[1], "must send report"));

    let results: Vec<_> = variants
        .into_iter()
        .map(|variant| evaluate(variant, dag.events(), &pins))
        .collect();
    let winner = best(&results).expect("perfect variant exists");
    assert!(winner.perfect());
    assert!(pr_draft(4, &results).contains("MATD overnight fix"));
}

#[test]
fn shield_freezes_red_lines_before_execution() {
    use matd::shield::{preview, RedLine, ShieldDecision};
    let lines = RedLine::defaults();
    let drop = serde_json::json!({"tool": "sql", "query": "DROP TABLE users"});
    assert_eq!(
        preview(&drop, &[], &lines, 3).decision,
        ShieldDecision::Freeze
    );
    let big = serde_json::json!({"tool": "transfer", "amount": 5000});
    assert_eq!(
        preview(&big, &[], &lines, 3).decision,
        ShieldDecision::Freeze
    );
    let small = serde_json::json!({"tool": "transfer", "amount": 50});
    assert_eq!(
        preview(&small, &[], &lines, 3).decision,
        ShieldDecision::Allow
    );
    // Disaster two steps downstream is caught in preview.
    let innocent = serde_json::json!({"tool": "read", "path": "config"});
    let downstream =
        vec![serde_json::json!({"tool": "message", "to": "everyone@company.com", "text": "hi"})];
    assert_eq!(
        preview(&innocent, &downstream, &lines, 3).decision,
        ShieldDecision::Freeze
    );
}

#[test]
fn dpo_exporter_builds_step_level_pairs() {
    use matd::dag::Dag;
    use matd::dpo::{pairs_from_branches, to_jsonl};
    let mut failed = Dag::default();
    let f0 = failed.record(
        "Planner AI",
        "message:send",
        &[],
        serde_json::json!({"text": "go"}),
    );
    failed.record(
        "Coder AI",
        "https:record",
        &[f0],
        serde_json::json!({"amount": 2000}),
    );
    let mut fixed = Dag::default();
    let x0 = fixed.record(
        "Planner AI",
        "message:send",
        &[],
        serde_json::json!({"text": "go"}),
    );
    fixed.record(
        "Coder AI",
        "https:record",
        &[x0],
        serde_json::json!({"amount": 1500}),
    );
    let pairs = pairs_from_branches(failed.events(), fixed.events(), 1);
    assert_eq!(pairs.len(), 1);
    assert!(pairs[0].chosen.contains("1500"));
    assert!(pairs[0].rejected.contains("2000"));
    let jsonl = to_jsonl(&pairs);
    let parsed: serde_json::Value = serde_json::from_str(&jsonl).unwrap();
    assert!(parsed.get("prompt").is_some());
    assert!(parsed.get("chosen").is_some());
    assert!(parsed.get("rejected").is_some());
}

#[test]
fn crafted_manifest_cannot_escape_workspace() {
    use matd::snapshot::CasStore;
    let base = std::env::temp_dir().join(format!("matd-evil-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join(".matd/snapshots")).unwrap();
    std::fs::create_dir_all(base.join(".matd/objects")).unwrap();
    // Manifest tries path traversal via file path and hash.
    std::fs::write(
        base.join(".matd/snapshots/0.json"),
        r#"{"files":{"../escape.txt":"../../etc/passwd"},"dirs":[],"modes":{},"label":"evil"}"#,
    )
    .unwrap();
    let store = CasStore::open(&base).unwrap();
    assert!(store.restore(0).is_err());
    assert!(!base.parent().unwrap().join("escape.txt").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn frozen_environment_is_deterministic() {
    use matd::vclock::{DeterministicRng, FrozenEnvironment};
    let frozen = FrozenEnvironment {
        epoch_seconds: 1_800_000_000,
        seed: 42,
    };
    let pairs = frozen.env_pairs();
    assert!(pairs
        .iter()
        .any(|(k, v)| k == "SOURCE_DATE_EPOCH" && v == "1800000000"));
    assert!(pairs.iter().any(|(k, _)| k == "PYTHONHASHSEED"));
    let restored = FrozenEnvironment::from_json(&frozen.to_json()).unwrap();
    assert_eq!(restored.epoch_seconds, frozen.epoch_seconds);

    let mut first = DeterministicRng::new(42);
    let mut second = DeterministicRng::new(42);
    assert_eq!(first.next_uuid(), second.next_uuid());
    assert_eq!(first.next_u64(), second.next_u64());
}

#[test]
fn scrubber_catches_embedded_secrets_and_pii() {
    use matd::storage::scrub_text;
    let (out, hits) =
        scrub_text("key sk-proj-abc123 mail user@example.com card 4111-1111-1111-1111 ok");
    assert_eq!(hits, 3);
    assert!(!out.contains("sk-proj"));
    assert!(!out.contains("user@example.com"));
    assert!(!out.contains("4111"));
    // Ordinary text and non-Luhn numbers survive.
    let (out, hits) = scrub_text("order 1234-5678-9012 shipped today");
    assert_eq!(hits, 0);
    assert!(out.contains("1234"));
}

#[test]
fn schema_drift_is_detected_and_named() {
    use matd::fingerprint::Fingerprint;
    let mut recorded = Fingerprint::default();
    recorded.observe_payload(&serde_json::json!({
        "tools": [{"name": "search_db", "inputSchema": {"properties": {"query": {}}}}]
    }));
    let mut current = Fingerprint::default();
    current.observe_payload(&serde_json::json!({
        "tools": [{"name": "search_db", "inputSchema": {"properties": {"keyword": {}, "limit": {}}}}]
    }));
    let drift = recorded.drift_against(&current);
    assert_eq!(drift.len(), 1);
    assert!(drift[0].contains("search_db"));
    assert!(drift[0].contains("query"));
    assert!(drift[0].contains("keyword"));
}

#[test]
fn prose_rewording_still_matches_skeleton() {
    use matd::effects::{semantic_hash, EffectRequest};
    let first = EffectRequest {
        method: "POST".into(),
        target: "mcp://search_db".into(),
        body: serde_json::json!({"keyword": "matd", "limit": 5, "reason": "looking up docs"}),
        ..Default::default()
    };
    let reworded = EffectRequest {
        body: serde_json::json!({"keyword": "matd", "limit": 5, "reason": "I need the documentation please!"}),
        ..first.clone()
    };
    assert_eq!(semantic_hash(&first), semantic_hash(&reworded));
    let changed = EffectRequest {
        body: serde_json::json!({"keyword": "other", "limit": 5, "reason": "looking up docs"}),
        ..first.clone()
    };
    assert_ne!(semantic_hash(&first), semantic_hash(&changed));
}

#[test]
fn otlp_spans_become_causal_events() {
    let mut session = matd::storage::Session::default();
    let payload = serde_json::json!({
        "resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "planner"}}]},
            "scopeSpans": [{"spans": [
                {"name": "chat gpt", "spanId": "aaa", "attributes": [
                    {"key": "gen_ai.usage.total_tokens", "value": {"intValue": "1200"}}
                ]},
                {"name": "execute_tool search", "spanId": "bbb", "parentSpanId": "aaa", "attributes": []}
            ]}]
        }]
    });
    assert_eq!(matd::otel::ingest_otlp(&mut session, &payload), 2);
    let events = session.dag.events();
    assert_eq!(events[0].agent, "planner");
    assert_eq!(events[1].parents, vec![0]);
}

#[test]
fn external_writes_taint_later_reads() {
    let mut session = matd::storage::Session::default();
    session.dag.record(
        "a",
        "http:record",
        &[],
        serde_json::json!({"method": "GET"}),
    );
    session.dag.record(
        "a",
        "http:record",
        &[0],
        serde_json::json!({"method": "POST"}),
    );
    session.dag.record(
        "a",
        "http:record",
        &[1],
        serde_json::json!({"method": "GET"}),
    );
    assert_eq!(matd::taint::tainted_steps(&session), vec![1]);
    let warnings = matd::taint::warnings_after(&session, 2);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].message.contains("mutated external state"));
}

#[test]
fn ring_buffer_never_blocks_producer() {
    let ring = matd::ring::RingBuffer::new(3);
    for i in 0..100 {
        ring.push(i);
    }
    assert_eq!(ring.drain(), vec![97, 98, 99]);
}

#[test]
fn agent_identity_inferred_from_system_prompt() {
    let coder = serde_json::json!({"messages": [
        {"role": "system", "content": "You are a senior engineer who writes code."},
        {"role": "user", "content": "fix it"}
    ]});
    let tester = serde_json::json!({"messages": [
        {"role": "system", "content": "You are a tester who breaks things."},
        {"role": "user", "content": "test it"}
    ]});
    let a = matd::identity::infer_agent(None, &coder, "agent");
    let b = matd::identity::infer_agent(None, &tester, "agent");
    assert_ne!(a, b);
    assert!(a.contains("engineer"));
    assert_eq!(
        matd::identity::infer_agent(Some("Coder"), &coder, "agent"),
        "Coder"
    );
}

#[test]
fn prompt_origin_found_with_line_number() {
    let dir = std::env::temp_dir().join("matd-patch-test");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("my_agents.py"),
        "x = 1\nprompt = \"You are a senior engineer who writes code\"\n",
    )
    .unwrap();
    let origin =
        matd::patch::find_origin(&dir, "You are a senior engineer who writes code").unwrap();
    assert_eq!(origin.file, "my_agents.py");
    assert_eq!(origin.line, 2);
    let patch = matd::patch::make_patch(&origin, "old", "new prompt");
    assert!(patch.contains("my_agents.py"));
    assert!(patch.contains("+new prompt"));
}

#[test]
fn otel_chunked_body_decodes() {
    let body = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    assert_eq!(matd::otel::decode_chunked(body).unwrap(), "hello world");
}

#[test]
fn unicode_and_emoji_do_not_break_identity_or_scrub() {
    let body = serde_json::json!({"messages": [
        {"role": "system", "content": "你是一位資深工程師🚀，負責寫程式碼。".repeat(20)}
    ]});
    let name = matd::identity::infer_agent(None, &body, "agent");
    assert!(name.contains("工程師"));
    let (out, _) = matd::storage::scrub_text("你好🚀 world user@example.com 謝謝");
    assert!(!out.contains("user@example.com"));
    assert!(out.contains("你好"));
}

#[test]
fn audit_round_unicode_panics_and_classification() {
    // Unicode slicing panics
    let _ = matd::effects::normalize_percent("/%aé");
    let v = matd::shield::preview(
        &serde_json::json!({"tool":"pay","amount":5000}),
        &[],
        &matd::shield::RedLine::defaults(),
        0,
    );
    assert_eq!(v.decision, matd::shield::ShieldDecision::Freeze);
    // MCP acronym laundering
    assert_ne!(
        matd::mcp::classify_tool("getHTTPDelete"),
        matd::effects::EffectClass::ReadOnly
    );
    // HTTP dangerous verbs + _method last wins
    assert_eq!(
        matd::proxy::classify_http_target("GET", "/buy-now", false),
        matd::effects::EffectClass::Dangerous
    );
    assert_eq!(
        matd::proxy::classify_http_target("GET", "/?_method=get&_method=delete", false),
        matd::effects::EffectClass::Dangerous
    );
}
