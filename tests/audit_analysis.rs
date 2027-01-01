//! Regression tests for the analysis-module audit (diff, pins,
//! chaos, dream, shield, dpo, exporter, profiler, coverage).
//! Written by Muse.

use matd::dag::Dag;
use serde_json::json;

fn dag_with(events: &[(&str, &str, &[u64], serde_json::Value)]) -> Dag {
    let mut dag = Dag::default();
    for (agent, kind, parents, payload) in events {
        dag.record(agent, kind, parents, payload.clone());
    }
    dag
}

#[test]
fn diff_parents_rewiring_is_broken_not_identical() {
    let a = dag_with(&[
        ("A", "message:send", &[], json!({"text": "go"})),
        ("B", "message:send", &[], json!({"text": "other"})),
        ("C", "tool:call", &[0], json!({"tool": "send_report"})),
    ]);
    // Same agent/kind/payload at every index, but step 2 now
    // depends on step 1 instead of step 0.
    let b = dag_with(&[
        ("A", "message:send", &[], json!({"text": "go"})),
        ("B", "message:send", &[], json!({"text": "other"})),
        ("C", "tool:call", &[1], json!({"tool": "send_report"})),
    ]);
    let diff = matd::diff::diff_branches(a.events(), b.events(), 0);
    assert_eq!(diff.nodes[2].tier, matd::diff::DiffTier::Broken);
    assert!(diff.nodes[2].reason.contains("parents"));
    assert_eq!(diff.broken, 1);
}

#[test]
fn diff_numeric_int_float_is_same_payload() {
    let a = dag_with(&[("C", "tool:call", &[], json!({"amount": 1500}))]);
    let b = dag_with(&[("C", "tool:call", &[], json!({"amount": 1500.0}))]);
    let diff = matd::diff::diff_branches(a.events(), b.events(), 0);
    assert_eq!(diff.same, 1);
    assert_eq!(diff.changed, 0);
}

#[test]
fn pin_empty_subset_matches_any_payload_and_float_amount() {
    let mut pins = matd::pins::PinSet::default();
    // Empty subset = any payload, including non-object payloads.
    pins.add(matd::pins::Pin {
        agent: "C".into(),
        kind: "tool:call".into(),
        payload_subset: json!({}),
        note: String::new(),
    });
    pins.add(matd::pins::Pin {
        agent: "D".into(),
        kind: "tool:call".into(),
        payload_subset: json!({"amount": 1500}),
        note: String::new(),
    });
    let branch = dag_with(&[
        ("C", "tool:call", &[], json!("plain string payload")),
        ("D", "tool:call", &[0], json!({"amount": 1500.0})),
    ]);
    assert!(pins.assert_branch(branch.events()).is_empty());
}

#[cfg(unix)]
#[test]
fn pin_save_refuses_symlink_and_round_trips() {
    let base = std::env::temp_dir().join(format!("matd-pins-audit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let victim = base.join("victim.txt");
    std::fs::write(&victim, "do not overwrite").unwrap();
    std::fs::create_dir_all(base.join(".matd")).unwrap();
    std::os::unix::fs::symlink(&victim, base.join(".matd/pins.json")).unwrap();

    let mut pins = matd::pins::PinSet::default();
    pins.add(matd::pins::Pin {
        agent: "C".into(),
        kind: "tool:call".into(),
        payload_subset: json!({}),
        note: String::new(),
    });
    assert!(pins.save(&base).is_err(), "save through symlink refused");
    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "do not overwrite"
    );
    assert!(matd::pins::PinSet::load(&base).is_err());

    std::fs::remove_file(base.join(".matd/pins.json")).unwrap();
    pins.save(&base).unwrap();
    let loaded = matd::pins::PinSet::load(&base).unwrap();
    assert_eq!(loaded.pins.len(), 1);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn chaos_every_block_of_eight_covers_all_faults() {
    let plan = matd::chaos::plan_branches(2, 24, 42);
    for block in plan.chunks(8) {
        let mut names: Vec<&str> = block.iter().map(|b| b.fault.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 8, "block must inject each fault once");
    }
    // Deterministic, and seed 0 does not collapse to one fault.
    let again = matd::chaos::plan_branches(2, 24, 42);
    assert!(plan
        .iter()
        .zip(&again)
        .all(|(a, b)| a.fault == b.fault && a.seed == b.seed));
    let zero = matd::chaos::plan_branches(0, 8, 0);
    let mut names: Vec<&str> = zero.iter().map(|b| b.fault.name()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 8);
    assert_eq!(
        matd::chaos::plan_branches(0, usize::MAX, 1).len(),
        matd::chaos::MAX_BRANCHES
    );
}

#[test]
fn dream_zero_pins_is_never_perfect() {
    let variants = matd::dream::generate_variants("fix it", 50, 42);
    // 50 variants must not be 10 strategies repeated 5 times.
    let mut strategies: Vec<&str> = variants.iter().map(|v| v.strategy.as_str()).collect();
    strategies.sort_unstable();
    strategies.dedup();
    assert_eq!(strategies.len(), 50);

    let branch = dag_with(&[("A", "message:send", &[], json!({"tokens": 10}))]);
    let pins = matd::pins::PinSet::default();
    let results: Vec<_> = variants
        .into_iter()
        .map(|v| matd::dream::evaluate(v, branch.events(), &pins))
        .collect();
    assert!(results.iter().all(|r| !r.perfect()));
    assert!(matd::dream::best(&results).is_none());
    let draft = matd::dream::pr_draft(0, &results);
    assert!(draft.contains("no pinned assertions"), "{draft}");
    assert!(!draft.contains("overnight fix"), "{draft}");
}

#[test]
fn dream_pr_draft_prompt_cannot_break_code_fence() {
    let mut pins = matd::pins::PinSet::default();
    pins.add(matd::pins::Pin {
        agent: "A".into(),
        kind: "message:send".into(),
        payload_subset: json!({}),
        note: String::new(),
    });
    let branch = dag_with(&[("A", "message:send", &[], json!({"tokens": 1}))]);
    let variant = matd::dream::Variant {
        index: 0,
        strategy: "test".into(),
        prompt: "hello\n```\n## injected heading\n```".into(),
    };
    let result = matd::dream::evaluate(variant, branch.events(), &pins);
    let draft = matd::dream::pr_draft(0, &[result]);
    assert!(draft.contains("````\nhello"), "{draft}");
}

#[test]
fn shield_amount_bypasses_freeze() {
    use matd::shield::{preview, RedLine, ShieldDecision};
    let lines = RedLine::defaults();
    for action in [
        // Small decoy amount ahead of the real total.
        json!({"tool": "transfer", "amount": 5, "total": 500000}),
        // Nested real amount behind a small top-level one.
        json!({"tool": "transfer", "amount": 5, "detail": {"amount": 99999}}),
        // Array of transfers, first one small.
        json!([{"tool": "transfer", "amount": 5}, {"amount": 99999}]),
        // Capitalized / compound key names.
        json!({"tool": "transfer", "Amount": 99999}),
        json!({"tool": "transfer", "payment_amount_usd": 99999}),
        json!({"tool": "charge", "amount_cents": "200000"}),
        json!({"tool": "charge", "amount": "2000 USD"}),
        json!({"tool": "charge", "amount": {"value": 5000, "currency": "USD"}}),
        // Negative magnitude is still a large movement.
        json!({"tool": "transfer", "amount": -5000}),
        // Real newline / line comment / zero-width / fullwidth SQL.
        json!({"sql": "DROP\nTABLE users"}),
        json!({"sql": "drop--comment\ntable users"}),
        json!({"sql": "dr\u{200b}op table users"}),
        json!({"sql": "ｄｒｏｐ ｔａｂｌｅ users"}),
    ] {
        assert_eq!(
            preview(&action, &[], &lines, 3).decision,
            ShieldDecision::Freeze,
            "{action}"
        );
    }
    // Genuinely small transfer still allowed; preview_steps
    // reports steps actually previewed.
    let verdict = preview(
        &json!({"tool": "transfer", "amount": 5, "total": 5}),
        &[],
        &lines,
        3,
    );
    assert_eq!(verdict.decision, ShieldDecision::Allow);
    assert_eq!(verdict.preview_steps, 0);
}

#[test]
fn shield_empty_pattern_does_not_trip_everything() {
    use matd::shield::{preview, RedLine, ShieldDecision};
    let lines = vec![RedLine {
        name: "empty".into(),
        patterns: vec!["".into(), "   ".into(), "/*x*/".into()],
        max_amount: None,
    }];
    assert_eq!(
        preview(&json!({"tool": "read"}), &[], &lines, 1).decision,
        ShieldDecision::Allow
    );
}

#[test]
fn dpo_redacts_secret_fields_and_skips_identical_pairs() {
    let failed = dag_with(&[
        ("Planner", "message:send", &[], json!({"text": "go"})),
        (
            "Coder",
            "tool:call",
            &[0],
            json!({"amount": 2000, "password": "hunter2secret"}),
        ),
        (
            "Coder",
            "tool:call",
            &[1],
            json!({"password": "old-secret-value"}),
        ),
    ]);
    let fixed = dag_with(&[
        ("Planner", "message:send", &[], json!({"text": "go"})),
        (
            "Coder",
            "tool:call",
            &[0],
            json!({"amount": 1500, "password": "hunter2secret"}),
        ),
        (
            "Coder",
            "tool:call",
            &[1],
            json!({"password": "new-secret-value"}),
        ),
    ]);
    let pairs = matd::dpo::pairs_from_branches(failed.events(), fixed.events(), 1);
    // Step 2 differs only in a secret: after redaction chosen ==
    // rejected, so it must not become a training pair.
    assert_eq!(pairs.len(), 1);
    let jsonl = matd::dpo::to_jsonl(&pairs);
    assert!(!jsonl.contains("hunter2secret"), "{jsonl}");
    assert!(!jsonl.contains("secret-value"), "{jsonl}");
    assert!(jsonl.contains("1500") && jsonl.contains("2000"));
}

#[test]
fn exporter_vitest_capsule_not_double_quoted_and_pins_checked() {
    let mut pins = matd::pins::PinSet::default();
    pins.add(matd::pins::Pin {
        agent: "A\nimport os; os.system('id') #".into(),
        kind: "k".into(),
        payload_subset: json!({}),
        note: String::new(),
    });
    let session = matd::storage::Session::default();
    let vitest = matd::exporter::export_vitest(&session, &pins, "x.matd");
    assert!(vitest.contains("[\"inspect\", \"x.matd\"]"), "{vitest}");
    assert!(!vitest.contains("\\\"x.matd\\\""), "{vitest}");
    assert!(vitest.contains("all 1 pinned behaviors hold"), "{vitest}");
    assert!(vitest.contains("events: 0\\n"), "{vitest}");
    for line in vitest.lines() {
        assert!(!line.starts_with("import os;"), "{vitest}");
    }
    let pytest = matd::exporter::export_pytest(&session, &pins, "x.matd");
    assert!(pytest.contains("all 1 pinned behaviors hold"), "{pytest}");
    assert!(pytest.contains("events: 0\\n"), "{pytest}");
}

#[test]
fn profiler_no_token_double_count_and_nested_usage() {
    let dag = dag_with(&[
        (
            "A",
            "llm:call",
            &[],
            json!({"tokens": 1000, "input_tokens": 600, "output_tokens": 400,
                   "duration_ms": 10}),
        ),
        (
            "B",
            "llm:call",
            &[0],
            json!({"usage": {"prompt_tokens": 300, "completion_tokens": 200},
                   "duration_ms": "20"}),
        ),
    ]);
    let profile = matd::profiler::profile(dag.events());
    assert_eq!(profile.total_tokens, 1500);
    assert_eq!(profile.total_duration_ms, 30);
    assert_eq!(profile.critical_path, vec![0, 1]);
}

#[test]
fn profiler_crafted_parents_and_huge_numbers_do_not_hang_or_overflow() {
    // Self-parent, future parent, and saturating token counts,
    // constructed directly (bypassing Dag::record validation).
    let mut dag = Dag::default();
    dag.record(
        "A",
        "llm:call",
        &[],
        json!({"tokens": 1e30, "duration_ms": 1e30}),
    );
    let mut events = dag.events().to_vec();
    events[0].parents = vec![0, 999];
    let mut second = events[0].clone();
    second.id = 1;
    second.parents = vec![1];
    events.push(second);
    let profile = matd::profiler::profile(&events);
    assert_eq!(profile.total_tokens, u64::MAX);
    assert!(profile.critical_path.iter().all(|i| *i < events.len()));
}

#[test]
fn coverage_trivial_channels_cannot_inflate_and_gaps_are_complete() {
    use matd::coverage::{ChannelStatus, CoverageMap};
    let mut coverage = CoverageMap::new();
    for i in 0..100 {
        coverage.set(&format!("trivial-{i}"), ChannelStatus::Intercepted);
    }
    assert_eq!(coverage.confidence(), 0.0);
    // Absent expected channels are gaps, not invisible.
    let gaps = coverage.all_gaps();
    for expected in CoverageMap::EXPECTED {
        assert!(
            gaps.iter().any(|(name, _)| name == expected),
            "missing gap {expected}: {gaps:?}"
        );
    }
    // Case-insensitive names; a bypass cannot be overwritten away.
    coverage.set("MCP", ChannelStatus::Bypassed);
    coverage.set("mcp", ChannelStatus::Intercepted);
    assert_eq!(coverage.status("mcp"), ChannelStatus::Bypassed);
    assert_eq!(coverage.status(" McP "), ChannelStatus::Bypassed);
}
