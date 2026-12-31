use matd::coverage::ChannelStatus;
use matd::effects::{EffectClass, EffectOutcome, EffectRequest, EffectResponse, GatewayMode};
use matd::storage::{load_capsule, save_capsule, Session};
use serde_json::json;
use std::fs;

fn sample_session() -> Session {
    let mut session = Session::default();
    let root = session.dag.record(
        "A",
        "call_api",
        &[],
        json!({"url": "https://example.com", "api_key": "sk-live-SECRET123"}),
    );
    let _child = session.dag.record(
        "B",
        "read_result",
        &[root],
        json!({"authorization": "Bearer abc123"}),
    );
    let charge = EffectRequest {
        method: "POST".into(),
        target: "https://api.stripe.com/v1/charges".into(),
        body: json!({"amount": 2000}),
        class: EffectClass::Dangerous,
        ..Default::default()
    };
    session
        .gateway
        .execute(GatewayMode::Record, &charge, |_| EffectResponse {
            status: 200,
            body: json!({"paid": true, "token": "tok_SECRET"}),
            ..Default::default()
        });
    session.coverage.set("mcp", ChannelStatus::Intercepted);
    session.coverage.set("subprocess", ChannelStatus::Bypassed);
    session
}

fn capsule_path(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("matd-capsule-{tag}-{}.matd", std::process::id()))
}

#[test]
fn capsule_roundtrip_preserves_history_and_replay() {
    let path = capsule_path("roundtrip");
    let session = sample_session();
    let report = save_capsule(&session, &path, true).unwrap();
    assert!(report.capsule_bytes > 0);
    assert_eq!(report.redactions, 3);

    // Single file: no SQLite sidecars next to the capsule.
    assert!(!path.with_extension("matd-wal").exists());

    let loaded = load_capsule(&path).unwrap();
    assert_eq!(loaded.dag.len(), 2);
    assert_eq!(
        loaded.dag.deterministic_order(),
        session.dag.deterministic_order()
    );
    assert_eq!(loaded.coverage.status("mcp"), ChannelStatus::Intercepted);
    assert_eq!(
        loaded.coverage.status("subprocess"),
        ChannelStatus::Bypassed
    );

    // The recorded charge still replays from the loaded capsule
    // without touching the real world.
    let mut gateway = loaded.gateway;
    let charge = EffectRequest {
        method: "POST".into(),
        target: "https://api.stripe.com/v1/charges".into(),
        body: json!({"amount": 2000}),
        class: EffectClass::Dangerous,
        ..Default::default()
    };
    let outcome = gateway.execute(GatewayMode::Replay, &charge, |_| {
        panic!("live execution must not happen during replay")
    });
    assert!(matches!(outcome, EffectOutcome::Replayed(_)));

    let _ = fs::remove_file(&path);
}

#[test]
fn secrets_are_redacted_before_leaving_the_machine() {
    let path = capsule_path("redact");
    let session = sample_session();
    save_capsule(&session, &path, true).unwrap();
    let loaded = load_capsule(&path).unwrap();
    let payloads = serde_json::to_string(
        &loaded
            .dag
            .events()
            .iter()
            .map(|event| &event.payload)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(!payloads.contains("SECRET123"));
    assert!(!payloads.contains("abc123"));
    assert!(payloads.contains("[REDACTED]"));
    let _ = fs::remove_file(&path);
}

#[test]
fn tampered_capsule_is_rejected() {
    let path = capsule_path("tamper");
    let session = sample_session();
    save_capsule(&session, &path, true).unwrap();

    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    fs::write(&path, &bytes).unwrap();

    assert!(load_capsule(&path).is_err());
    let _ = fs::remove_file(&path);
}
