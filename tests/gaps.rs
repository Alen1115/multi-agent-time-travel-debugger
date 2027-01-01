//! Regression tests for the three audited gaps: streaming CAS
//! capture/restore, out-of-order proxy pairing, and attachment
//! scrubbing on capsule save.

use matd::snapshot::CasStore;
use matd::storage::{
    load_capsule, save_capsule, save_capsule_with_options, scan_attachment_for_secrets,
    scan_binary_for_secrets, scrub_attachment, SaveOptions, Session,
};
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

#[test]
fn binary_secret_patterns_are_detected() {
    // Each sample is embedded in non-UTF8 binary bytes, the
    // case text scrubbing cannot rewrite.
    let cases: &[&[u8]] = &[
        b"key sk-1234567890abcdef1234 end",
        b"key sk-proj-1234567890abcdef end",
        b"tok ghp_1234567890abcdef1234 end",
        b"tok github_pat_1234567890abcdefghij end",
        b"aws AKIAIOSFODNN7EXAMPLE end",
        b"slack xoxb-1234567890abcdef end",
        b"google AIza1234567890abcdefghijklmnopqrstu end",
        b"-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
        b"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart end",
        b"mail someone@example.com end",
        b"card 4111 1111 1111 1111 end",
        b"card 4111111111111111 end",
    ];
    for case in cases {
        let mut binary = vec![0xff, 0x00, 0xfe];
        binary.extend_from_slice(case);
        binary.extend_from_slice(&[0x80, 0x81]);
        assert!(
            scan_binary_for_secrets(&binary).is_some(),
            "missed pattern in {:?}",
            String::from_utf8_lossy(case)
        );
    }
    // Ordinary words / numbers must not trip the scanner.
    assert_eq!(scan_binary_for_secrets(b"task-force planning"), None);
    assert_eq!(
        scan_binary_for_secrets(b"order 1234567890123 shipped"),
        None
    );
    assert_eq!(scan_binary_for_secrets(&[0xff, 0x00, 0xfe, 0x80]), None);
}

#[test]
fn save_refuses_binary_attachment_with_secret() {
    let dir = temp_dir("binsecret");
    let mut session = Session::default();
    let mut binary = vec![0xff, 0x00];
    binary.extend_from_slice(b"embedded sk-1234567890abcdef1234 inside");
    session.attachments.insert("blob.bin".to_string(), binary);
    let path = dir.join("s.matd");
    let err = save_capsule(&session, &path, true).unwrap_err();
    let message = err.to_string();
    assert!(message.contains("blob.bin"), "{message}");
    assert!(message.contains("API key"), "{message}");
    // The error must never echo the secret value.
    assert!(!message.contains("sk-1234567890abcdef1234"), "{message}");
    assert!(!path.exists(), "refused save must not create a capsule");

    // Explicit owner override saves it byte-exact.
    let report = save_capsule_with_options(
        &session,
        &path,
        SaveOptions {
            redact: true,
            allow_binary_secrets: true,
        },
    )
    .unwrap();
    assert!(report.capsule_bytes > 0);
    let loaded = load_capsule(&path).unwrap();
    assert!(loaded.attachments["blob.bin"]
        .windows(3)
        .any(|w| w == b"sk-"));

    // redact=false (local-only capsule) also bypasses the scan.
    let local = dir.join("local.matd");
    save_capsule(&session, &local, false).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zstd_cas_object_is_decompressed_and_scanned() {
    let dir = temp_dir("cas-secret");
    // A CAS object is zstd-compressed file content; the secret
    // is invisible in the compressed bytes.
    let secret_content = b"config\napi token ghp_1234567890abcdef1234\nmore text\n".to_vec();
    let object = zstd::encode_all(&secret_content[..], 3).unwrap();
    // Note: zstd may store small inputs as literals, so a raw
    // scan can sometimes see the pattern too; the decompressed
    // scan is the guarantee either way.
    assert!(scan_attachment_for_secrets(&object).is_some_and(|kind| kind.contains("GitHub")));

    let mut session = Session::default();
    session
        .attachments
        .insert(".matd/objects/0123456789abcdef".to_string(), object);
    let path = dir.join("bug.matd");
    let err = save_capsule(&session, &path, true).unwrap_err();
    assert!(err.to_string().contains(".matd/objects/"), "{err}");
    assert!(!path.exists());

    // A clean CAS object saves and round-trips byte-exact:
    // scanning never rewrites the object.
    let clean_content = b"hello world, no secrets here\n".repeat(100);
    let clean_object = zstd::encode_all(&clean_content[..], 3).unwrap();
    let mut session = Session::default();
    session.attachments.insert(
        ".matd/objects/fedcba9876543210".to_string(),
        clean_object.clone(),
    );
    save_capsule(&session, &path, true).unwrap();
    let loaded = load_capsule(&path).unwrap();
    assert_eq!(
        loaded.attachments[".matd/objects/fedcba9876543210"],
        clean_object
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn secret_straddling_decompress_chunk_boundary_is_caught() {
    // Place the secret so it crosses the 64 KiB streaming
    // chunk boundary; the overlap tail must still catch it.
    let mut content = vec![b'a'; 64 * 1024 - 5];
    content.extend_from_slice(b" sk-1234567890abcdef1234 ");
    content.extend_from_slice(&vec![b'b'; 4096]);
    let object = zstd::encode_all(&content[..], 3).unwrap();
    assert!(scan_attachment_for_secrets(&object).is_some());
}

#[test]
fn bundle_cli_refuses_binary_secret_without_override() {
    let dir = temp_dir("bundle-cli");
    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join(".matd/objects")).unwrap();
    let secret_content = b"token ghp_1234567890abcdef1234\n".to_vec();
    let object = zstd::encode_all(&secret_content[..], 3).unwrap();
    std::fs::write(ws.join(".matd/objects/aaaa"), &object).unwrap();
    let capsule = dir.join("session.matd");
    save_capsule(&Session::default(), &capsule, true).unwrap();
    let out = dir.join("bug.matd");
    let bin = env!("CARGO_BIN_EXE_matd");

    let refused = std::process::Command::new(bin)
        .args(["bundle"])
        .arg(&capsule)
        .args(["--out"])
        .arg(&out)
        .arg(&ws)
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("refusing to save"), "{stderr}");
    assert!(!stderr.contains("ghp_1234567890abcdef1234"), "{stderr}");
    assert!(!out.exists());

    let allowed = std::process::Command::new(bin)
        .args(["bundle"])
        .arg(&capsule)
        .args(["--out"])
        .arg(&out)
        .arg(&ws)
        .args(["--allow-binary-secrets"])
        .output()
        .unwrap();
    assert!(
        allowed.status.success(),
        "{}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert!(out.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn text_pem_attachment_and_nested_zstd_are_refused() {
    let dir = temp_dir("pem-nested");
    // A PEM block is valid UTF-8, but text scrubbing cannot
    // safely rewrite it; the post-scrub scan must refuse.
    let mut session = Session::default();
    session.attachments.insert(
        "key.pem".to_string(),
        b"-----BEGIN PRIVATE KEY-----\nMIIBshort\n-----END PRIVATE KEY-----\n".to_vec(),
    );
    let path = dir.join("s.matd");
    let err = save_capsule(&session, &path, true).unwrap_err();
    assert!(err.to_string().contains("PEM private key"), "{err}");
    assert!(!path.exists());

    // CAS object wrapping another zstd file that contains a
    // secret: the inner stream is scanned too.
    let inner = zstd::encode_all(&b"token ghp_1234567890abcdef1234\n"[..], 3).unwrap();
    let outer = zstd::encode_all(&inner[..], 3).unwrap();
    assert!(scan_attachment_for_secrets(&outer).is_some_and(|kind| kind.contains("GitHub")));
    let _ = std::fs::remove_dir_all(&dir);
}
