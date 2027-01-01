//! Regression tests for the core-module audit round:
//! storage / proxy / mcp / effects / snapshot / cow / dag / clock.
use matd::dag::{Dag, Event};
use matd::effects::{semantic_hash, EffectClass, EffectRequest, EffectResponse, GatewayMode};
use matd::mcp::{classify_tool, McpRelay};
use matd::proxy::{base64_decode, base64_encode, classify_http_target, load_or_create_ca};
use matd::snapshot::{is_secret_file, CasStore, SnapshotStore};
use matd::storage::{
    load_capsule, redact_value, save_capsule, scan_attachment_for_secrets, scrub_text, Session,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn temp_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "matd-audit-core-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn request(target: &str, body: Value) -> EffectRequest {
    EffectRequest {
        method: "POST".to_string(),
        target: target.to_string(),
        body,
        class: EffectClass::Dangerous,
        auth_fingerprint: None,
    }
}

// ---- effects ----------------------------------------------------

#[test]
fn semantic_hash_large_integers_do_not_collide_through_f64() {
    // 2^53 and 2^53+1 are the same f64; as amounts/ids they
    // are different requests and must not share a recording.
    let a = request(
        "https://api.example/charge",
        json!({"amount": 9007199254740992u64}),
    );
    let b = request(
        "https://api.example/charge",
        json!({"amount": 9007199254740993u64}),
    );
    assert_ne!(semantic_hash(&a), semantic_hash(&b));
    // But 2000 and 2000.0 really are the same amount.
    let c = request("https://api.example/charge", json!({"amount": 2000}));
    let d = request("https://api.example/charge", json!({"amount": 2000.0}));
    assert_eq!(semantic_hash(&c), semantic_hash(&d));
}

#[test]
fn semantic_hash_normalizes_scheme_host_port_and_fragment() {
    let a = request(
        "HTTPS://API.Example.COM:443/charge?b=2&a=1#receipt",
        json!({}),
    );
    let b = request("https://api.example.com/charge?a=1&b=2", json!({}));
    assert_eq!(semantic_hash(&a), semantic_hash(&b));
    // Path case is significant and must stay distinct.
    let c = request("https://api.example.com/Charge?a=1&b=2", json!({}));
    assert_ne!(semantic_hash(&b), semantic_hash(&c));
}

// ---- proxy / mcp classification ---------------------------------

#[test]
fn http_camel_case_and_action_verbs_are_dangerous_on_get() {
    for target in [
        "https://api.example/chargeCard",
        "https://api.example/payNow",
        "https://api.example/deleteUser?id=1",
        "https://api.example/admin/purge",
        "https://api.example/run?cmd=id",
        "https://api.example/cache/flush",
        "https://api.example/URLCharge",
    ] {
        assert_eq!(
            classify_http_target("GET", target, false),
            EffectClass::Dangerous,
            "{target}"
        );
    }
    assert_eq!(
        classify_http_target("GET", "https://payload.example.com/status", false),
        EffectClass::ReadOnly
    );
}

#[test]
fn mcp_read_verb_does_not_launder_later_action() {
    for tool in [
        "search_and_exfiltrate",
        "read_and_forward",
        "list_and_purge",
        "get_and_modify",
        "check_and_terminate",
    ] {
        assert_eq!(classify_tool(tool), EffectClass::Dangerous, "{tool}");
    }
    assert_eq!(classify_tool("read_email"), EffectClass::ReadOnly);
    assert_eq!(classify_tool("getUser"), EffectClass::ReadOnly);
}

#[test]
fn base64_decode_is_strict() {
    assert_eq!(base64_decode(&base64_encode(b"hello")).unwrap(), b"hello");
    assert_eq!(base64_decode("").unwrap(), Vec::<u8>::new());
    for invalid in ["A", "abc=def", "====", "AB==", "aGVsbG8", "aGVs bG8="] {
        assert_eq!(base64_decode(invalid), None, "{invalid:?}");
    }
}

// ---- mcp relay ---------------------------------------------------

#[test]
fn mcp_error_response_is_taped_and_replayed_as_error() {
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "charge_card", "arguments": {"amount": 2000}}
    });
    let mut forward = |_: &Value| -> Option<Value> {
        Some(json!({
            "jsonrpc": "2.0", "id": 1,
            "error": {"code": -32602, "message": "card declined"}
        }))
    };
    let mut relay = McpRelay::new(Session::default(), GatewayMode::Record, "A");
    let response = relay.handle(&call, &mut forward).unwrap();
    assert_eq!(response["error"]["message"], "card declined");

    let mut replay = McpRelay::new(relay.session, GatewayMode::Replay, "A");
    let mut must_not_forward = |_: &Value| -> Option<Value> {
        panic!("replay must not forward");
    };
    let response = replay.handle(&call, &mut must_not_forward).unwrap();
    assert_eq!(response["error"]["code"], -32602);
    assert_eq!(response["error"]["message"], "card declined");
    assert!(response.get("result").is_none());
}

#[test]
fn mcp_notification_tools_call_gets_no_reply() {
    let notification = json!({
        "jsonrpc": "2.0", "method": "tools/call",
        "params": {"name": "charge_card", "arguments": {"amount": 2000}}
    });
    let mut forward = |_: &Value| -> Option<Value> { None };
    let mut relay = McpRelay::new(Session::default(), GatewayMode::Record, "A");
    assert!(relay.handle(&notification, &mut forward).is_none());

    let mut replay = McpRelay::new(relay.session, GatewayMode::Replay, "A");
    let mut must_not_forward = |_: &Value| -> Option<Value> {
        panic!("replay must not forward");
    };
    // Recorded notification: blocked from re-executing, no reply.
    assert!(replay
        .handle(&notification, &mut must_not_forward)
        .is_none());
    // Changed notification: breakpoint, still no reply.
    let changed = json!({
        "jsonrpc": "2.0", "method": "tools/call",
        "params": {"name": "charge_card", "arguments": {"amount": 9999}}
    });
    assert!(replay.handle(&changed, &mut must_not_forward).is_none());
}

// ---- storage redaction ------------------------------------------

#[test]
fn scrub_text_catches_embedded_known_secret_shapes() {
    let gitlab = format!("glpat-{}", "A1b2C3d4E5f6G7h8I9j0");
    let github_pat = format!("github_pat_{}", "A".repeat(40));
    let aws_temp = format!("ASIA{}", "1234567890ABCDEF");
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart";
    for secret in [&gitlab, &github_pat, &aws_temp, jwt] {
        let (out, hits) = scrub_text(&format!("leaked {secret} in log"));
        assert!(hits >= 1, "{secret} not scrubbed: {out}");
        assert!(!out.contains(secret), "{out}");
    }
    // Bearer token that is short/dotted, and key=value forms.
    let (out, _) = scrub_text("Authorization: Bearer abc.def-123 end");
    assert!(!out.contains("abc.def-123"), "{out}");
    let (out, _) = scrub_text("GET /cb?secret=hunter2value&ok=1 HTTP");
    assert!(!out.contains("hunter2value"), "{out}");
    // Ordinary prose survives.
    let (out, hits) = scrub_text("the task-force shipped the payload today");
    assert_eq!(hits, 0, "{out}");
}

#[test]
fn redact_value_pem_and_auth_segment() {
    let mut value = json!({
        "note": "key:\n-----BEGIN PRIVATE KEY-----\nMIIBshort\n-----END PRIVATE KEY-----",
        "auth": "plain-secret-value",
        "author": "Ada Lovelace"
    });
    redact_value(&mut value);
    assert_eq!(value["note"], "[REDACTED]");
    assert_eq!(value["auth"], "[REDACTED]");
    assert_eq!(value["author"], "Ada Lovelace");
}

#[test]
fn capsule_redacts_binary_body_and_api_key_header() {
    let dir = temp_dir("body64");
    let secret = format!("ghp_{}", "B".repeat(36));
    let mut binary = vec![0xff, 0x00];
    binary.extend_from_slice(secret.as_bytes());
    let mut headers = BTreeMap::new();
    headers.insert("x-api-key".to_string(), "live-key-value".to_string());
    headers.insert(
        "content-type".to_string(),
        "application/octet-stream".to_string(),
    );
    let mut session = Session::default();
    session.gateway.record_response(
        &request("https://api.example/data", json!({})),
        EffectResponse {
            status: 200,
            body: json!({}),
            headers,
            body_base64: Some(base64_encode(&binary)),
        },
    );
    let path = dir.join("s.matd");
    save_capsule(&session, &path, true).unwrap();
    let loaded = load_capsule(&path).unwrap();
    let response = loaded.gateway.recordings().values().next().unwrap();
    assert_eq!(response.headers["x-api-key"], "[REDACTED]");
    let decoded = base64_decode(response.body_base64.as_deref().unwrap()).unwrap();
    assert!(
        !String::from_utf8_lossy(&decoded).contains(&secret),
        "binary body secret survived capsule redaction"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn archive_and_deeply_nested_zstd_attachments_fail_closed() {
    // gzip magic: contents cannot be scanned, must not pass as clean.
    assert!(scan_attachment_for_secrets(&[0x1f, 0x8b, 0x08, 0x00, 1, 2, 3]).is_some());
    assert!(scan_attachment_for_secrets(b"PK\x03\x04rest").is_some());
    // Secret wrapped in many zstd layers.
    let mut layer = format!("token ghp_{}\n", "C".repeat(36)).into_bytes();
    for _ in 0..6 {
        layer = zstd::encode_all(&layer[..], 3).unwrap();
    }
    assert!(scan_attachment_for_secrets(&layer).is_some());
    // Clean plain binary still passes.
    assert_eq!(scan_attachment_for_secrets(&[0xff, 0x00, 0xfe]), None);
}

// ---- snapshot ----------------------------------------------------

#[test]
fn secret_file_list_covers_common_credential_files() {
    for name in [
        ".envrc",
        ".netrc",
        ".git-credentials",
        "id_ecdsa",
        "id_dsa.pub",
        "key.ppk",
        "app.keystore",
        "service-account-prod.json",
        "kubeconfig",
        "prod.tfstate",
    ] {
        assert!(is_secret_file(name), "{name}");
    }
    assert!(!is_secret_file("main.rs"));
    assert!(!is_secret_file("monkey.json"));
}

#[test]
fn cas_corrupt_object_restore_leaves_workspace_untouched() {
    let ws = temp_dir("cas-corrupt");
    fs::write(ws.join("code.txt"), "v1").unwrap();
    let store = CasStore::open(&ws).unwrap();
    let (id, _) = store.capture("t").unwrap();
    for entry in fs::read_dir(ws.join(".matd/objects")).unwrap() {
        fs::write(entry.unwrap().path(), b"not zstd at all").unwrap();
    }
    fs::write(ws.join("precious.txt"), "keep me").unwrap();
    assert!(store.restore(id).is_err());
    assert_eq!(
        fs::read_to_string(ws.join("precious.txt")).unwrap(),
        "keep me"
    );
    assert_eq!(fs::read_to_string(ws.join("code.txt")).unwrap(), "v1");
    let _ = fs::remove_dir_all(&ws);
}

#[cfg(unix)]
#[test]
fn cas_symlink_manifest_restore_deletes_nothing_first() {
    let ws = temp_dir("cas-symlink");
    let outside = temp_dir("cas-symlink-out");
    fs::write(ws.join("code.txt"), "v1").unwrap();
    let store = CasStore::open(&ws).unwrap();
    let (id, _) = store.capture("t").unwrap();
    std::os::unix::fs::symlink(&outside, ws.join("a")).unwrap();
    let mut manifest = store.manifest(id).unwrap();
    let hash = manifest.files["code.txt"].clone();
    manifest.files.insert("a/evil.txt".to_string(), hash);
    fs::write(
        ws.join(".matd/snapshots/9.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(ws.join("precious.txt"), "keep me").unwrap();
    assert!(store.restore(9).is_err());
    assert_eq!(
        fs::read_to_string(ws.join("precious.txt")).unwrap(),
        "keep me"
    );
    assert!(!outside.join("evil.txt").exists());
    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&outside);
}

#[cfg(unix)]
#[test]
fn cas_restore_never_restores_setuid_bits() {
    use std::os::unix::fs::PermissionsExt;
    let ws = temp_dir("cas-setuid");
    fs::write(ws.join("script.sh"), "#!/bin/sh\n").unwrap();
    let store = CasStore::open(&ws).unwrap();
    let (id, _) = store.capture("t").unwrap();
    let mut manifest = store.manifest(id).unwrap();
    manifest.modes.insert("script.sh".to_string(), 0o4755);
    fs::write(
        ws.join(format!(".matd/snapshots/{id}.json")),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    store.restore(id).unwrap();
    let mode = fs::metadata(ws.join("script.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7000, 0, "setuid/setgid/sticky restored: {mode:o}");
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn cas_capture_cow_clears_stale_slot() {
    let ws = temp_dir("cow-stale");
    fs::write(ws.join("code.txt"), "v1").unwrap();
    let store = CasStore::open(&ws).unwrap();
    // Leftover from an interrupted capture of id 0.
    fs::create_dir_all(ws.join(".matd/cow/0")).unwrap();
    fs::write(ws.join(".matd/cow/0/stale.txt"), "ghost").unwrap();
    let (id, _) = store.capture_cow("t").unwrap();
    assert!(!ws.join(format!(".matd/cow/{id}/stale.txt")).exists());
    fs::write(ws.join("extra.txt"), "x").unwrap();
    store.restore(id).unwrap();
    assert!(!ws.join("stale.txt").exists(), "stale file resurrected");
    assert_eq!(fs::read_to_string(ws.join("code.txt")).unwrap(), "v1");
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn snapshot_store_corrupt_blob_restore_leaves_workspace_untouched() {
    let ws = temp_dir("snap-corrupt");
    let blobs = temp_dir("snap-blobs");
    fs::write(ws.join("code.txt"), "v1").unwrap();
    let mut store = SnapshotStore::with_blob_dir(blobs.clone()).unwrap();
    let (id, _) = store.capture(&ws).unwrap();
    for entry in fs::read_dir(&blobs).unwrap() {
        fs::write(entry.unwrap().path(), b"tampered").unwrap();
    }
    fs::write(ws.join("precious.txt"), "keep me").unwrap();
    assert!(store.restore(id, &ws).is_err());
    assert_eq!(
        fs::read_to_string(ws.join("precious.txt")).unwrap(),
        "keep me"
    );
    assert_eq!(fs::read_to_string(ws.join("code.txt")).unwrap(), "v1");
    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&blobs);
}

// ---- cow ---------------------------------------------------------

#[test]
fn clone_onto_itself_never_deletes_source() {
    let dir = temp_dir("cow-self");
    let file = dir.join("a.txt");
    fs::write(&file, "precious").unwrap();
    assert!(matd::cow::clone_file(&file, &file).is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "precious");
    assert!(matd::cow::clone_tree(&dir, &dir).is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "precious");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn clone_tree_into_own_subdir_does_not_recurse() {
    let ws = temp_dir("cow-subdir");
    fs::create_dir_all(ws.join("sub")).unwrap();
    fs::write(ws.join("a.txt"), "a").unwrap();
    fs::write(ws.join("sub/b.txt"), "b").unwrap();
    let stats = matd::cow::clone_tree(&ws, &ws.join("clone")).unwrap();
    assert_eq!(stats.files, 2);
    assert_eq!(fs::read_to_string(ws.join("clone/a.txt")).unwrap(), "a");
    assert_eq!(fs::read_to_string(ws.join("clone/sub/b.txt")).unwrap(), "b");
    assert!(!ws.join("clone/clone").exists());
    let _ = fs::remove_dir_all(&ws);
}

// ---- dag ---------------------------------------------------------

fn event(id: u64, parents: Vec<u64>) -> Event {
    Event {
        id,
        agent: "A".to_string(),
        kind: "k".to_string(),
        parents,
        clock: Default::default(),
        payload: json!({}),
    }
}

#[test]
fn dag_crafted_graph_never_loses_events() {
    // Missing parent, self-parent, duplicate id.
    let dag = Dag::from_events(vec![
        event(0, vec![99]),
        event(1, vec![1, 0, 0]),
        event(1, vec![]),
    ]);
    let order = dag.deterministic_order();
    assert_eq!(order.len(), 2);
    assert!(order.contains(&0) && order.contains(&1));
    assert!(dag.ancestors(42).is_empty());
    assert_eq!(dag.ancestors(0), [0].into_iter().collect());

    // A cycle (only possible in a crafted/deserialized graph)
    // still yields every event exactly once, deterministically.
    let dag = Dag::from_events(vec![event(0, vec![1]), event(1, vec![0])]);
    let order = dag.deterministic_order();
    assert_eq!(order.len(), 2);
    assert_eq!(order, dag.deterministic_order());
}

#[test]
fn dag_record_dedupes_parents() {
    let mut dag = Dag::new();
    let root = dag.record("A", "root", &[], json!({}));
    let child = dag.record("A", "child", &[root, root], json!({}));
    assert_eq!(dag.get(child).unwrap().parents, vec![root]);
}

// ---- proxy CA ----------------------------------------------------

#[test]
fn ca_half_pair_is_never_overwritten() {
    let dir = temp_dir("ca-half");
    let cert = dir.join("ca.pem");
    let key = dir.join("ca-key.pem");
    fs::write(&cert, "existing cert").unwrap();
    assert!(load_or_create_ca(&cert, &key).is_err());
    assert_eq!(fs::read_to_string(&cert).unwrap(), "existing cert");
    assert!(!key.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn ca_existing_key_permissions_are_tightened() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("ca-mode");
    let cert = dir.join("ca.pem");
    let key = dir.join("ca-key.pem");
    load_or_create_ca(&cert, &key).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    load_or_create_ca(&cert, &key).unwrap();
    let mode = fs::metadata(&key).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn redact_value_scrubs_secret_map_keys() {
    let mut value = json!({"user@example.com": {"plan": "pro"}, "ok": 1});
    redact_value(&mut value);
    let text = value.to_string();
    assert!(!text.contains("user@example.com"), "{text}");
    assert_eq!(value["ok"], 1);
}

#[test]
fn scrub_text_key_assignment_needs_boundary() {
    let (out, _) = scrub_text("GET /x?key=plainsecret123&ok=1 HTTP");
    assert!(!out.contains("plainsecret123"), "{out}");
    let (out, hits) = scrub_text("monkey=banana stays");
    assert_eq!(hits, 0, "{out}");
    assert!(out.contains("monkey=banana"), "{out}");
}

#[test]
fn http_method_override_query_is_dangerous() {
    assert_eq!(
        classify_http_target("GET", "https://api.example/users/1?_method=delete", false),
        EffectClass::Dangerous
    );
    assert_eq!(
        classify_http_target("GET", "https://api.example/users/1?_method=get", false),
        EffectClass::ReadOnly
    );
}

#[test]
fn resolve_breakpoint_allow_live_is_not_fuzzy_afterwards() {
    use matd::effects::{BreakpointDecision, EffectGateway, EffectOutcome};
    let mut gateway = EffectGateway::new();
    let first = request(
        "https://api.example/charge",
        json!({"amount": 5, "reason": "first wording"}),
    );
    gateway.execute(GatewayMode::Record, &first, |_| {
        EffectResponse::new(200, json!({"ok": true}))
    });
    let reworded = request(
        "https://api.example/charge",
        json!({"amount": 5, "reason": "second wording"}),
    );
    // Human allows the reworded call live; it becomes the tape.
    gateway.resolve_breakpoint(&reworded, BreakpointDecision::AllowLive, |_| {
        EffectResponse::new(200, json!({"ok": true}))
    });
    let outcome = gateway.execute(GatewayMode::Replay, &reworded, |_| {
        panic!("replay must not execute")
    });
    assert!(
        matches!(outcome, EffectOutcome::Replayed(_)),
        "exact replay after AllowLive misreported as fuzzy: {outcome:?}"
    );
}

#[test]
fn cas_conflicting_manifest_paths_delete_nothing() {
    let ws = temp_dir("cas-conflict");
    fs::write(ws.join("code.txt"), "v1").unwrap();
    let store = CasStore::open(&ws).unwrap();
    let (id, _) = store.capture("t").unwrap();
    let mut manifest = store.manifest(id).unwrap();
    let hash = manifest.files["code.txt"].clone();
    // "a" as a file and "a/b" as a file cannot both restore.
    manifest.files.insert("a".to_string(), hash.clone());
    manifest.files.insert("a/b".to_string(), hash);
    fs::write(
        ws.join(".matd/snapshots/9.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(ws.join("precious.txt"), "keep me").unwrap();
    assert!(store.restore(9).is_err());
    assert_eq!(
        fs::read_to_string(ws.join("precious.txt")).unwrap(),
        "keep me"
    );
    let _ = fs::remove_dir_all(&ws);
}
