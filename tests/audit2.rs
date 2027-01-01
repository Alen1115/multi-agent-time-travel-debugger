//! Regression tests for the 2027-01-01 second audit round.
use matd::effects::EffectClass;
use matd::mcp::classify_tool;
use matd::proxy::classify_http_target;
use matd::shield::{preview, RedLine, ShieldDecision};
use matd::snapshot::{is_secret_file, CasStore};
use matd::storage::scrub_text;
use serde_json::json;
use std::fs;
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "matd-audit2-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn spaced_card_number_is_scrubbed() {
    let (out, hits) = scrub_text("card 4111 1111 1111 1111 ok");
    assert!(hits >= 1, "{out}");
    assert!(!out.contains("4111"), "{out}");
    let (out, _) = scrub_text("order 1234 5678 9012 stays");
    assert!(out.contains("1234"), "{out}");
}

#[test]
fn secret_files_never_enter_snapshot() {
    assert!(is_secret_file(".env"));
    assert!(is_secret_file(".env.local"));
    assert!(is_secret_file("server.pem"));
    assert!(is_secret_file("id_rsa"));
    assert!(!is_secret_file("main.rs"));

    let ws = temp_dir("secret");
    fs::write(ws.join(".env"), "API_KEY=super-secret").unwrap();
    fs::write(ws.join("code.txt"), "hello").unwrap();
    let store = CasStore::open(&ws).unwrap();
    let (id, _) = store.capture("t").unwrap();
    let manifest = store.manifest(id).unwrap();
    assert!(!manifest.files.contains_key(".env"));
    assert!(manifest.files.contains_key("code.txt"));
    // The secret must not be in any stored object either.
    for entry in fs::read_dir(ws.join(".matd/objects")).unwrap() {
        let bytes = fs::read(entry.unwrap().path()).unwrap();
        let plain = zstd::decode_all(&bytes[..]).unwrap_or_default();
        assert!(!String::from_utf8_lossy(&plain).contains("super-secret"));
    }
    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn bad_manifest_does_not_delete_workspace_first() {
    let ws = temp_dir("badmanifest");
    fs::write(ws.join("keep.txt"), "precious").unwrap();
    let store = CasStore::open(&ws).unwrap();
    // Crafted manifest: valid-looking file list, missing object.
    let manifest = json!({
        "files": {"other.txt": "a".repeat(64)},
        "dirs": [], "modes": {}, "label": "crafted"
    });
    fs::write(
        ws.join(".matd/snapshots/0.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    assert!(store.restore(0).is_err());
    assert_eq!(fs::read_to_string(ws.join("keep.txt")).unwrap(), "precious");
    let _ = fs::remove_dir_all(&ws);
}

#[cfg(unix)]
#[test]
fn restore_refuses_symlinked_parent() {
    let ws = temp_dir("symlinkparent");
    let outside = temp_dir("outside");
    fs::write(ws.join("code.txt"), "v1").unwrap();
    let store = CasStore::open(&ws).unwrap();
    let (id, _) = store.capture("t").unwrap();
    // Plant a/file where a is a symlink outside; manifest has
    // no a/, so instead craft manifest pointing through it.
    std::os::unix::fs::symlink(&outside, ws.join("a")).unwrap();
    let mut manifest = store.manifest(id).unwrap();
    let hash = manifest.files["code.txt"].clone();
    manifest.files.insert("a/evil.txt".to_string(), hash);
    fs::write(
        ws.join(".matd/snapshots/9.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    assert!(store.restore(9).is_err());
    assert!(!outside.join("evil.txt").exists());
    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn mcp_classify_is_segment_based() {
    assert_eq!(classify_tool("already_done"), EffectClass::Dangerous);
    assert_eq!(classify_tool("checkout_cart"), EffectClass::Dangerous);
    assert_eq!(classify_tool("read_file"), EffectClass::ReadOnly);
    assert_eq!(classify_tool("getUser"), EffectClass::ReadOnly);
    assert_eq!(classify_tool("search_and_send"), EffectClass::Dangerous);
    assert_eq!(classify_tool("run_shell"), EffectClass::Dangerous);
    assert_eq!(classify_tool("frobnicate"), EffectClass::Dangerous);
}

#[test]
fn http_checkout_is_dangerous_even_on_get() {
    assert_eq!(
        classify_http_target("GET", "https://x.example/checkout?amount=5", false),
        EffectClass::Dangerous
    );
    assert_eq!(
        classify_http_target("GET", "https://x.example/status", false),
        EffectClass::ReadOnly
    );
}

#[test]
fn shield_catches_obfuscated_sql_and_string_amounts() {
    let lines = RedLine::defaults();
    for action in [
        json!({"sql": "drop/**/table users"}),
        json!({"sql": "DELETE  FROM users"}),
        json!({"tool": "transfer", "amount": "$2,000.00"}),
        json!({"tool": "charge", "amount_cents": 200000}),
    ] {
        assert_eq!(
            preview(&action, &[], &lines, 3).decision,
            ShieldDecision::Freeze,
            "{action}"
        );
    }
    assert_eq!(
        preview(&json!({"tool": "charge", "amount": 5}), &[], &lines, 3).decision,
        ShieldDecision::Allow
    );
}

#[test]
fn exporter_pin_newline_cannot_inject_code() {
    let mut pins = matd::pins::PinSet::default();
    pins.add(matd::pins::Pin {
        agent: "A\nimport os; os.system('id') #".to_string(),
        kind: "k".to_string(),
        payload_subset: json!({}),
        note: String::new(),
    });
    let session = matd::storage::Session::default();
    let code = matd::exporter::export_pytest(&session, &pins, "x.matd");
    for line in code.lines() {
        assert!(
            !line.starts_with("import os;"),
            "injected line in generated test:\n{code}"
        );
    }
}

#[test]
fn scheduler_abandon_releases_waiters() {
    let scheduler = matd::scheduler::ReplayScheduler::from_order(vec![0, 1]);
    assert_eq!(scheduler.abandon_current(), Some(0));
    // Waiter for abandoned event must not hang.
    assert!(!scheduler.wait_turn_timeout(0, std::time::Duration::from_millis(50)));
    assert!(scheduler.wait_turn_timeout(1, std::time::Duration::from_millis(50)));
}

#[test]
fn anthropic_system_prompt_identity() {
    let body = json!({"system": "You are a planner agent", "messages": []});
    let name = matd::identity::infer_agent(None, &body, "fallback");
    assert!(name.contains("planner"), "{name}");
    let body = json!({"system": "You are a planner agent"});
    let name = matd::identity::infer_agent(None, &body, "fallback");
    assert!(name.contains("planner"), "{name}");
}
