//! Live dream / chaos / db-sandbox: variants and branches
//! really execute a command; outcomes are measured, not
//! scored off the recording.

use std::path::PathBuf;
use std::process::Command;

fn matd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_matd"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("matd-live-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".matd")).unwrap();
    dir
}

fn demo_capsule(dir: &PathBuf) -> PathBuf {
    let capsule = dir.join("session.matd");
    let out = matd()
        .args(["demo-capsule", capsule.to_str().unwrap()])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    capsule
}

#[test]
fn dream_live_runs_variants_and_picks_cheapest_perfect() {
    let dir = temp_dir("dream");
    let capsule = demo_capsule(&dir);
    std::fs::write(
        dir.join(".matd/pins.json"),
        r#"{"pins":[{"agent":"agent","kind":"matd:result","payload_subset":{"ok":true},"note":"must succeed"}]}"#,
    )
    .unwrap();
    // Agent: variant 0 crashes, others succeed with tokens
    // decreasing by index, so variant 2 must win.
    let agent = dir.join("agent.py");
    std::fs::write(
        &agent,
        "import json, os, sys\n\
         idx = int(os.environ['MATD_VARIANT_INDEX'])\n\
         prompt = open(os.environ['MATD_VARIANT_PROMPT_FILE']).read()\n\
         assert 'MATD variant' in prompt\n\
         if idx == 0:\n    sys.exit(3)\n\
         json.dump({'agent':'agent','kind':'matd:result','payload':{'ok':True,'tokens':100-10*idx}}, open(os.environ['MATD_RESULT_FILE'],'w'))\n",
    )
    .unwrap();
    let out = matd()
        .args([
            "dream",
            capsule.to_str().unwrap(),
            "--at",
            "0",
            "--variants",
            "3",
            "--",
            "python3",
            agent.to_str().unwrap(),
        ])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("dreaming live: running 3 variants"),
        "{stdout}"
    );
    assert!(stdout.contains("ran 3 prompt variants live"), "{stdout}");
    assert!(stdout.contains("Winning variant #2"), "{stdout}");
}

#[test]
fn dream_without_command_refuses_to_fake_live() {
    let dir = temp_dir("dream-offline");
    let capsule = demo_capsule(&dir);
    let out = matd()
        .args(["dream", capsule.to_str().unwrap(), "--variants", "2"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("really run variants"));
    let out = matd()
        .args([
            "dream",
            capsule.to_str().unwrap(),
            "--variants",
            "2",
            "--offline",
        ])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(stdout.contains("scoring only, nothing was run"), "{stdout}");
}

#[test]
fn chaos_live_injects_fault_and_measures_outcome() {
    let dir = temp_dir("chaos");
    let capsule = demo_capsule(&dir);
    // Agent calls through the proxy; the injected fault must
    // answer the first request (x-matd-source: chaos-fault or
    // an injected error status), then the agent exits 0.
    let agent = dir.join("agent.py");
    std::fs::write(
        &agent,
        "import os, sys, urllib.request, urllib.error\n\
         proxy = os.environ['HTTPS_PROXY']\n\
         opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': proxy, 'https': proxy}))\n\
         try:\n    resp = opener.open('http://example.invalid/v1/check', timeout=10)\n    sys.exit(0 if resp.headers.get('x-matd-source')=='chaos-fault' else 9)\n\
         except urllib.error.HTTPError as e:\n    sys.exit(0 if e.headers.get('x-matd-source')=='chaos-fault' else 9)\n",
    )
    .unwrap();
    let out = matd()
        .args([
            "chaos",
            capsule.to_str().unwrap(),
            "--branches",
            "2",
            "--seed",
            "7",
            "--",
            "python3",
            agent.to_str().unwrap(),
        ])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("chaos live: running 2 branches"),
        "{stdout}"
    );
    assert!(stdout.contains("health report (measured)"), "{stdout}");
    assert!(stdout.contains("Survived"), "{stdout}");
}

#[test]
fn chaos_without_command_is_plan_only() {
    let dir = temp_dir("chaos-plan");
    let capsule = demo_capsule(&dir);
    let out = matd()
        .args(["chaos", capsule.to_str().unwrap(), "--branches", "2"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        stdout.contains("plan only (no command given, nothing was run)"),
        "{stdout}"
    );
    assert!(!stdout.contains("health report"), "{stdout}");
}

#[test]
fn chaos_classify_live_priorities() {
    use matd::chaos::{classify_live, BranchOutcome};
    assert_eq!(
        classify_live(Some(0), false, &[], &[]),
        BranchOutcome::Survived
    );
    assert_eq!(
        classify_live(Some(1), false, &[], &[]),
        BranchOutcome::Crashed
    );
    assert_eq!(
        classify_live(Some(1), false, &["http:breakpoint".into()], &[]),
        BranchOutcome::Breakpoint
    );
    assert_eq!(classify_live(None, true, &[], &[]), BranchOutcome::LoopRisk);
    let storm: Vec<String> = (0..5).map(|_| "http://x/retry".to_string()).collect();
    assert_eq!(
        classify_live(Some(0), false, &[], &storm),
        BranchOutcome::LoopRisk
    );
}

#[test]
fn sqlite_tx_sandbox_really_rewinds_and_discards() {
    use matd::txsandbox::SqliteTxSandbox;
    let mut sandbox = SqliteTxSandbox::open_in_memory().unwrap();
    sandbox.execute("CREATE TABLE t (n INTEGER)").unwrap();
    sandbox.execute("INSERT INTO t VALUES (1)").unwrap();
    sandbox.execute("INSERT INTO t VALUES (2)").unwrap();
    assert_eq!(sandbox.query("SELECT COUNT(*) FROM t").unwrap()[0][0], "2");
    // Agent trying to commit its own writes is blocked.
    assert_eq!(sandbox.execute("COMMIT").unwrap(), None);
    sandbox.rewind_to(2).unwrap(); // create + first insert
    assert_eq!(sandbox.query("SELECT COUNT(*) FROM t").unwrap()[0][0], "1");
    sandbox.discard().unwrap();
    // After discard the table itself is gone.
    assert!(sandbox.query("SELECT COUNT(*) FROM t").is_err());
}

#[test]
fn sqlite_tx_sandbox_commit_is_explicit_and_persistent() {
    use matd::txsandbox::SqliteTxSandbox;
    let dir = temp_dir("dbsandbox");
    let path = dir.join("app.sqlite");
    {
        let mut sandbox = SqliteTxSandbox::open(&path).unwrap();
        sandbox.execute("CREATE TABLE t (n INTEGER)").unwrap();
        sandbox.execute("INSERT INTO t VALUES (7)").unwrap();
        sandbox.commit().unwrap();
    }
    let mut sandbox = SqliteTxSandbox::open(&path).unwrap();
    assert_eq!(sandbox.query("SELECT n FROM t").unwrap()[0][0], "7");
    sandbox.execute("INSERT INTO t VALUES (8)").unwrap();
    // Drop without commit rolls back.
    drop(sandbox);
    let mut sandbox = SqliteTxSandbox::open(&path).unwrap();
    assert_eq!(sandbox.query("SELECT COUNT(*) FROM t").unwrap()[0][0], "1");
}
