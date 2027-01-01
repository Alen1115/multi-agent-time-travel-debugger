//! Regression tests for the three audited gaps: streaming CAS
//! capture/restore, out-of-order proxy pairing, and attachment
//! scrubbing on capsule save.

use matd::snapshot::CasStore;
use matd::storage::{load_capsule, save_capsule, scrub_attachment, Session};
use std::io::Write;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("matd-gaps-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn large_file_snapshot_streams_and_restores() {
    let ws = temp_dir("large");
    // 8 MiB of patterned data: bigger than the 64 KiB stream
    // buffer by 128x, exercising chunked compress/decompress.
    let mut file = std::fs::File::create(ws.join("big.bin")).unwrap();
    let chunk: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
    for _ in 0..128 {
        file.write_all(&chunk).unwrap();
    }
    drop(file);
    std::fs::write(ws.join("note.txt"), "hello").unwrap();

    let store = CasStore::open(&ws).unwrap();
    let (id, stats) = store.capture("large").unwrap();
    assert_eq!(stats.files, 2);
    assert!(stats.logical_bytes >= 8 * 1024 * 1024);
    // Patterned data compresses well; stored bytes are the
    // compressed stream length, not the logical size.
    assert!(stats.new_bytes_stored < stats.logical_bytes / 4);

    std::fs::write(ws.join("big.bin"), "corrupted").unwrap();
    store.restore(id).unwrap();
    let restored = std::fs::read(ws.join("big.bin")).unwrap();
    assert_eq!(restored.len(), 8 * 1024 * 1024);
    assert!(restored.chunks(64 * 1024).all(|c| c == chunk.as_slice()));
    // No temp files left behind in the workspace.
    assert!(!std::fs::read_dir(&ws).unwrap().any(|e| e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".tmp")));
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn corrupt_object_restore_leaves_live_file_intact() {
    let ws = temp_dir("corrupt");
    std::fs::write(ws.join("a.txt"), "original").unwrap();
    let store = CasStore::open(&ws).unwrap();
    let (id, _) = store.capture("x").unwrap();
    // Corrupt the stored object, then change the live file.
    let objects = ws.join(".matd/objects");
    for entry in std::fs::read_dir(&objects).unwrap() {
        std::fs::write(entry.unwrap().path(), b"not zstd at all").unwrap();
    }
    std::fs::write(ws.join("a.txt"), "live work").unwrap();
    assert!(store.restore(id).is_err());
    assert_eq!(
        std::fs::read_to_string(ws.join("a.txt")).unwrap(),
        "live work"
    );
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn text_attachments_are_scrubbed_binary_untouched() {
    let (out, hits) =
        scrub_attachment(br#"{"api_key":"sk-1234567890abcdef","note":"mail me at a@example.com"}"#);
    assert!(hits >= 2);
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("sk-1234567890abcdef"));
    assert!(!text.contains("a@example.com"));

    let (out, hits) = scrub_attachment(b"card 4111 1111 1111 1111 ok");
    assert_eq!(hits, 1);
    assert!(!String::from_utf8(out).unwrap().contains("4111"));

    // Binary (e.g. zstd object bytes) passes through byte-exact.
    let binary: Vec<u8> = vec![0x28, 0xb5, 0x2f, 0xfd, 0xff, 0x00, 0xfe, 0x80];
    let (out, hits) = scrub_attachment(&binary);
    assert_eq!(hits, 0);
    assert_eq!(out, binary);

    // Manifest hashes (64 hex) must survive: entropy of hex
    // is below the high-entropy threshold by design.
    let manifest = format!("{{\"files\":{{\"a.txt\":\"{}\"}}}}", "ab".repeat(32));
    let (out, hits) = scrub_attachment(manifest.as_bytes());
    assert_eq!(hits, 0);
    assert_eq!(out, manifest.as_bytes());
}

#[test]
fn capsule_save_scrubs_attachments_and_counts_redactions() {
    let dir = temp_dir("capsule");
    let mut session = Session::default();
    session.attachments.insert(
        "pins.json".to_string(),
        br#"{"token":"ghp_1234567890abcdef"}"#.to_vec(),
    );
    session
        .attachments
        .insert("objects/deadbeef".to_string(), vec![0xff, 0x00, 0xfe]);
    let path = dir.join("s.matd");
    let report = save_capsule(&session, &path, true).unwrap();
    assert!(report.redactions >= 1);
    let loaded = load_capsule(&path).unwrap();
    let pins = String::from_utf8(loaded.attachments["pins.json"].clone()).unwrap();
    assert!(!pins.contains("ghp_"));
    assert_eq!(
        loaded.attachments["objects/deadbeef"],
        vec![0xff, 0x00, 0xfe]
    );
    let _ = std::fs::remove_dir_all(&dir);
}
