use matd::coverage::{ChannelStatus, CoverageMap};
use matd::dag::{Dag, SharedStore};
use matd::effects::{
    semantic_hash, BreakpointDecision, EffectClass, EffectGateway, EffectOutcome, EffectRequest,
    EffectResponse, GatewayMode,
};
use matd::snapshot::SnapshotStore;
use serde_json::json;
use std::cell::Cell;
use std::fs;

#[test]
fn race_condition_replays_identically() {
    // A writes, B reads after syncing with A. Replay the schedule
    // 100 times: B must see A's version every single time.
    let mut dag = Dag::new();
    let mut store = SharedStore::new();
    let seed = dag.record("system", "seed", &[], json!({}));
    store.write("f", dag.get(seed).unwrap(), json!("old"));
    let a = dag.record("A", "write", &[seed], json!({}));
    store.write("f", dag.get(a).unwrap(), json!("new"));
    let b = dag.record("B", "read", &[a], json!({}));

    let first_order = dag.deterministic_order();
    for _ in 0..100 {
        assert_eq!(dag.deterministic_order(), first_order);
        let (_, seen) = store.read_as_of("f", &dag.get(b).unwrap().clock).unwrap();
        assert_eq!(seen, &json!("new"));
    }
}

#[test]
fn concurrent_reader_deterministically_sees_old_version() {
    // B never synced with A's write, so B is concurrent with it and
    // must read the old version — not whichever the wall clock picks.
    let mut dag = Dag::new();
    let mut store = SharedStore::new();
    let seed = dag.record("system", "seed", &[], json!({}));
    store.write("f", dag.get(seed).unwrap(), json!("old"));
    let a = dag.record("A", "write", &[seed], json!({}));
    store.write("f", dag.get(a).unwrap(), json!("new"));
    let b = dag.record("B", "read", &[seed], json!({}));

    let (_, seen) = store.read_as_of("f", &dag.get(b).unwrap().clock).unwrap();
    assert_eq!(seen, &json!("old"));
}

#[test]
fn fork_point_is_exact_ancestor_set() {
    let mut dag = Dag::new();
    let root = dag.record("A", "start", &[], json!({}));
    let left = dag.record("A", "left", &[root], json!({}));
    let right = dag.record("B", "right", &[root], json!({}));
    let join = dag.record("A", "join", &[left, right], json!({}));

    let ancestors = dag.ancestors(left);
    assert!(ancestors.contains(&root));
    assert!(ancestors.contains(&left));
    assert!(!ancestors.contains(&right));
    assert!(!ancestors.contains(&join));
}

fn charge(amount: u64, timestamp: u64) -> EffectRequest {
    EffectRequest {
        method: "POST".into(),
        target: "https://api.stripe.com/v1/charges".into(),
        body: json!({"amount": amount, "currency": "usd", "timestamp": timestamp}),
        class: EffectClass::Dangerous,
        ..Default::default()
    }
}

#[test]
fn dangerous_effect_never_executes_twice() {
    let live_calls = Cell::new(0);
    let live = |_: &EffectRequest| {
        live_calls.set(live_calls.get() + 1);
        EffectResponse {
            status: 200,
            body: json!({"paid": true}),
            ..Default::default()
        }
    };
    let mut gateway = EffectGateway::new();
    let first = gateway.execute(GatewayMode::Record, &charge(2000, 1), live);
    assert!(matches!(first, EffectOutcome::Live(_)));

    // Replay with a fresh timestamp: same meaning, served from tape.
    let second = gateway.execute(GatewayMode::Replay, &charge(2000, 2), live);
    assert!(matches!(second, EffectOutcome::Replayed(_)));
    assert_eq!(live_calls.get(), 1, "real charge must happen once");
}

#[test]
fn changed_amount_hits_breakpoint_not_old_recording() {
    let live_calls = Cell::new(0);
    let live = |_: &EffectRequest| {
        live_calls.set(live_calls.get() + 1);
        EffectResponse {
            status: 200,
            body: json!({"paid": true}),
            ..Default::default()
        }
    };
    let mut gateway = EffectGateway::new();
    gateway.execute(GatewayMode::Record, &charge(2000, 1), live);

    // Developer changed the prompt; agent now wants a different
    // amount. This must stop, not replay the old charge response.
    let outcome = gateway.execute(GatewayMode::Replay, &charge(5000, 2), live);
    assert!(matches!(outcome, EffectOutcome::Breakpoint { .. }));
    assert_eq!(live_calls.get(), 1, "nothing executed at breakpoint");

    let mocked = gateway.resolve_breakpoint(
        &charge(5000, 2),
        BreakpointDecision::Mock(EffectResponse {
            status: 200,
            body: json!({"paid": false, "mock": true}),
            ..Default::default()
        }),
        live,
    );
    assert!(matches!(mocked, EffectOutcome::Replayed(_)));
    assert_eq!(live_calls.get(), 1);
}

#[test]
fn semantic_hash_ignores_volatile_fields_only() {
    assert_eq!(
        semantic_hash(&charge(2000, 1)),
        semantic_hash(&charge(2000, 999))
    );
    assert_ne!(
        semantic_hash(&charge(2000, 1)),
        semantic_hash(&charge(2001, 1))
    );
}

#[test]
fn snapshot_is_incremental_and_restores_exactly() {
    let dir = std::env::temp_dir().join(format!("matd-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join("big.bin"), vec![7u8; 100_000]).unwrap();
    fs::write(dir.join("sub/note.txt"), "hello").unwrap();

    let mut store = SnapshotStore::new();
    let (first, stats1) = store.capture(&dir).unwrap();
    assert_eq!(stats1.files, 2);
    assert!(stats1.new_bytes_stored >= 100_000);

    // One small edit: second snapshot stores almost nothing new.
    fs::write(dir.join("sub/note.txt"), "hello world").unwrap();
    fs::write(dir.join("extra.txt"), "new file").unwrap();
    let (_second, stats2) = store.capture(&dir).unwrap();
    assert!(
        stats2.new_bytes_stored < 1_000,
        "incremental snapshot stored {} bytes",
        stats2.new_bytes_stored
    );

    // Restore the first snapshot: exact earlier state, extra file gone.
    store.restore(first, &dir).unwrap();
    assert_eq!(
        fs::read_to_string(dir.join("sub/note.txt")).unwrap(),
        "hello"
    );
    assert!(!dir.join("extra.txt").exists());
    assert_eq!(fs::read(dir.join("big.bin")).unwrap().len(), 100_000);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn coverage_map_counts_unknown_against_confidence() {
    let mut coverage = CoverageMap::new();
    coverage.set("mcp", ChannelStatus::Intercepted);
    coverage.set("https", ChannelStatus::Mocked);
    coverage.set("subprocess", ChannelStatus::Bypassed);
    // filesystem is an expected channel and absent: counts unknown.
    assert!((coverage.confidence() - 2.0 / 4.0).abs() < f64::EPSILON);
    assert_eq!(coverage.status("never-seen"), ChannelStatus::Unknown);
    assert_eq!(coverage.gaps().len(), 1);
}

#[test]
fn deterministic_order_scales_and_stays_causal() {
    let mut dag = Dag::new();
    let mut last_by_agent: std::collections::BTreeMap<String, u64> = Default::default();
    for i in 0..20_000usize {
        let agent = format!("agent-{}", i % 8);
        let parents: Vec<u64> = last_by_agent.get(&agent).into_iter().copied().collect();
        let id = dag.record(&agent, "step", &parents, json!({"i": i}));
        last_by_agent.insert(agent, id);
    }
    let order = dag.deterministic_order();
    assert_eq!(order.len(), 20_000);
    assert_eq!(order, dag.deterministic_order(), "order must be stable");
    let position: std::collections::BTreeMap<u64, usize> = order
        .iter()
        .enumerate()
        .map(|(pos, id)| (*id, pos))
        .collect();
    for event in dag.events() {
        for parent in &event.parents {
            assert!(position[parent] < position[&event.id]);
        }
    }
}
