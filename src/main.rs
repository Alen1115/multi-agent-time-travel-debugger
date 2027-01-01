use matd::dag::{Dag, SharedStore};
use matd::effects::{EffectClass, EffectGateway, EffectRequest, EffectResponse, GatewayMode};
use matd::mcp::McpRelay;
use matd::snapshot::CasStore;
use matd::storage::{
    load_capsule, save_capsule, save_capsule_with_options, session_to_json, SaveOptions, Session,
};
use serde_json::{json, Value};
use std::cell::Cell;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

fn main() {
    // `matd inspect x | head` must exit quietly, not panic on
    // broken pipe (Rust ignores SIGPIPE by default).
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    // args_os + lossy: env::args() panics on a non-UTF8 path
    // argument instead of reporting a usage error.
    let args: Vec<String> = std::env::args_os()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    match args.get(1).map(String::as_str) {
        Some("mcp-relay") => run_mcp_relay(&args[2..]),
        Some("fake-mcp-server") if args.len() == 2 => run_fake_mcp_server(),
        Some("proxy") => run_proxy_cli(&args[2..]),
        Some("fake-http-server") => run_fake_http_server(&args[2..]),
        Some("inspect") => run_inspect(&args[2..]),
        Some("ui") => run_ui(&args[2..]),
        Some("demo-capsule") => run_demo_capsule(&args[2..]),
        Some("import-events") => run_import_events(&args[2..]),
        Some("snapshot") => run_snapshot(&args[2..]),
        Some("diff") => run_diff(&args[2..]),
        Some("pin") => run_pin(&args[2..]),
        Some("pins") => run_pins(&args[2..]),
        Some("assert") => run_assert(&args[2..]),
        Some("chaos") => run_chaos(&args[2..]),
        Some("bundle") => run_bundle(&args[2..]),
        Some("unbundle") => run_unbundle(&args[2..]),
        Some("export-test") => run_export_test(&args[2..]),
        Some("profile") => run_profile(&args[2..]),
        Some("dream") => run_dream(&args[2..]),
        Some("shield") => run_shield(&args[2..]),
        Some("export-dpo") => run_export_dpo(&args[2..]),
        Some("run") => run_wrap(&args[2..]),
        Some("resume") if args.len() == 2 => run_resume(),
        Some("otel") => run_otel(&args[2..]),
        Some("patch") => run_patch(&args[2..]),
        Some("restore") => run_restore(&args[2..]),
        Some("snapshots") => run_snapshots(&args[2..]),
        Some("demo") if args.len() == 2 => run_demo(),
        Some("update") if args.len() == 2 => matd::update::run_update(),
        Some("version" | "--version" | "-V") if args.len() == 2 => {
            println!("matd {}", matd::update::VERSION)
        }
        Some("help" | "--help" | "-h") if args.len() == 2 => print_help(),
        None => run_default(),
        Some(
            command @ ("demo" | "update" | "version" | "--version" | "-V" | "resume" | "help"
            | "--help" | "-h" | "fake-mcp-server"),
        ) => {
            eprintln!("usage: matd {command} (takes no arguments)");
            std::process::exit(2);
        }
        Some(unknown) => {
            eprintln!("unknown command: {unknown}\n");
            print_help();
            std::process::exit(2);
        }
    }
}

fn usage_exit(usage: &str) -> ! {
    eprintln!("usage: {usage}");
    std::process::exit(2);
}

/// Value of a `--flag <value>` pair at `args[i]`. A missing
/// value, or another flag where the value belongs, is a usage
/// error — never a silent default. This matters most for
/// `--mode`: `--mode replay` mistyped or `--capsule --replay`
/// must not quietly become a live record session that executes
/// real side effects the developer believed were replayed.
fn flag_value(args: &[String], i: usize, usage: &str) -> String {
    match args.get(i + 1) {
        Some(value) if !(value.starts_with("--") && value.len() > 2) => value.clone(),
        _ => usage_exit(usage),
    }
}

fn flag_parse<T: std::str::FromStr>(args: &[String], i: usize, usage: &str) -> T {
    flag_value(args, i, usage)
        .parse()
        .unwrap_or_else(|_| usage_exit(usage))
}

fn flag_port(args: &[String], i: usize, usage: &str) -> u16 {
    let port: u16 = flag_parse(args, i, usage);
    if port == 0 {
        usage_exit(usage);
    }
    port
}

/// Exact mode parsing: anything but `record`/`replay` is a
/// usage error, not a silent fallthrough to record (live).
fn flag_mode(args: &[String], i: usize, usage: &str) -> GatewayMode {
    match flag_value(args, i, usage).as_str() {
        "record" => GatewayMode::Record,
        "replay" => GatewayMode::Replay,
        _ => usage_exit(usage),
    }
}

/// Strip terminal control/format characters from untrusted
/// capsule fields before printing them (escape-sequence
/// injection via a shared/crafted capsule).
fn sanitize_terminal(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
        })
        .collect()
}

/// Read one line with a hard cap; `None` on EOF/error/over-cap.
/// An unbounded `read_line` on a socket lets one client grow
/// server memory without limit.
fn read_line_capped<R: BufRead>(reader: &mut R, cap: u64) -> Option<String> {
    let mut line = String::new();
    match reader.by_ref().take(cap + 1).read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) if line.len() as u64 > cap => None,
        Ok(_) => Some(line),
    }
}

/// MATD is a terminal tool: you run commands to connect your own
/// AI agents (proxy / mcp-relay), then open the recorded capsule
/// in the timeline UI. No arguments prints help and waits, so a
/// double-clicked .exe does not flash and vanish.
fn run_resume() {
    let progress = matd::progress::load();
    match progress.last_capsule {
        Some(capsule) if std::path::Path::new(&capsule).exists() => {
            println!("Resuming last recording: {}", sanitize_terminal(&capsule));
            run_ui(&["--capsule".to_string(), capsule]);
        }
        _ => {
            println!("No previous recording yet. Record one first:");
            println!("  matd run -- python my_agents.py");
        }
    }
}

fn run_default() {
    let progress = matd::progress::load();
    if let Some(capsule) = &progress.last_capsule {
        println!("Last time: {}", sanitize_terminal(capsule));
        if let Some(cmd) = &progress.last_command {
            println!("Last command: {}", sanitize_terminal(cmd));
        }
        println!("Resume: matd resume  (or matd ui to view it)");
        println!();
    }
    print_help();
    println!("\nConnect your AI agent:");
    println!("  matd proxy --mode record --capsule session.matd --port 8080");
    println!("  (point your agent's HTTPS_PROXY at http://127.0.0.1:8080)");
    println!("Then view the recording:");
    println!("  matd ui --capsule session.matd");
    print!("\nPress Enter to close...");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

/// `matd diff <branch-a.matd> <branch-b.matd> [--fork-at <n>]`
/// Three-tier causal-tree comparison after a safe re-run.
fn run_diff(args: &[String]) {
    let mut fork_at = 0usize;
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--fork-at" {
            fork_at = flag_parse(args, i, "matd diff <a.matd> <b.matd> [--fork-at <n>]");
            i += 2;
        } else if args[i].starts_with("--") {
            usage_exit("matd diff <a.matd> <b.matd> [--fork-at <n>]");
        } else {
            paths.push(PathBuf::from(&args[i]));
            i += 1;
        }
    }
    if paths.len() != 2 {
        eprintln!("usage: matd diff <branch-a.matd> <branch-b.matd> [--fork-at <n>]");
        std::process::exit(2);
    }
    let load = |path: &PathBuf| {
        load_capsule(path).unwrap_or_else(|e| {
            eprintln!("failed to load {}: {e}", path.display());
            std::process::exit(1);
        })
    };
    let a = load(&paths[0]);
    let b = load(&paths[1]);
    let diff = matd::diff::diff_branches(a.dag.events(), b.dag.events(), fork_at);
    let mut out = String::new();
    for node in &diff.nodes {
        let marker = match node.tier {
            matd::diff::DiffTier::Same => "GREEN ",
            matd::diff::DiffTier::Changed => "YELLOW",
            matd::diff::DiffTier::Broken => "RED   ",
        };
        let label = node
            .b
            .as_ref()
            .or(node.a.as_ref())
            .map(|event| {
                format!(
                    "{}:{}",
                    sanitize_terminal(&event.agent),
                    sanitize_terminal(&event.kind)
                )
            })
            .unwrap_or_default();
        out.push_str(&format!(
            "{marker} #{:<3} {:<32} {}",
            node.index,
            label,
            sanitize_terminal(&node.reason)
        ));
        if !node.changed_keys.is_empty() {
            out.push_str(&format!(
                " [{}]",
                sanitize_terminal(&node.changed_keys.join(", "))
            ));
        }
        out.push('\n');
    }
    out.push_str(&format!(
        "\nsame {} / changed {} / broken {}\nverdict: {}\n",
        diff.same,
        diff.changed,
        diff.broken,
        diff.verdict()
    ));
    if let Some(index) = diff.first_divergence {
        out.push_str(&format!("first divergence at step {index}\n"));
    }
    let _ = std::io::stdout().write_all(out.as_bytes());
    if diff.broken > 0 {
        std::process::exit(1);
    }
}

/// `matd pin <capsule> <step> [note]` — lock a downstream node
/// as expected behavior in `.matd/pins.json`.
/// A corrupt pins file must fail loudly: treating it as "no
/// pins" silently disarms the CI regression gate (assert
/// exits 0) and lets `pin` overwrite every existing pin.
fn load_pins_or_exit(workspace: &std::path::Path) -> matd::pins::PinSet {
    matd::pins::PinSet::load(workspace).unwrap_or_else(|e| {
        eprintln!("failed to load pins (.matd/pins.json): {e}");
        eprintln!("fix or remove the file; refusing to pretend there are no pins");
        std::process::exit(1);
    })
}

fn run_pin(args: &[String]) {
    let (Some(capsule), Some(step)) = (
        args.first(),
        args.get(1).and_then(|v| v.parse::<usize>().ok()),
    ) else {
        eprintln!("usage: matd pin <capsule> <step> [note]");
        std::process::exit(2);
    };
    let session = load_capsule(&PathBuf::from(capsule)).unwrap_or_else(|e| {
        eprintln!("failed to load capsule: {e}");
        std::process::exit(1);
    });
    let Some(event) = session.dag.events().get(step) else {
        eprintln!(
            "step {step} does not exist ({} steps)",
            session.dag.events().len()
        );
        std::process::exit(2);
    };
    let note = args[2..].join(" ");
    let workspace = PathBuf::from(".");
    let mut pins = load_pins_or_exit(&workspace);
    let pin = matd::pins::Pin::from_event(event, &note);
    println!("pinned: {}", sanitize_terminal(&pin.describe()));
    pins.add(pin);
    if let Err(e) = pins.save(&workspace) {
        eprintln!("failed to save pins: {e}");
        std::process::exit(1);
    }
}

fn run_pins(args: &[String]) {
    if !args.is_empty() {
        usage_exit("matd pins");
    }
    let pins = load_pins_or_exit(&PathBuf::from("."));
    if pins.pins.is_empty() {
        println!("no pins yet: matd pin <capsule> <step>");
        return;
    }
    for pin in &pins.pins {
        println!("PIN {}", sanitize_terminal(&pin.describe()));
    }
}

/// `matd assert <capsule>` — after a safe re-run, verify every
/// pinned downstream behavior still happens.
fn run_assert(args: &[String]) {
    if args.len() > 1 {
        usage_exit("matd assert <capsule>");
    }
    let Some(capsule) = args.first() else {
        eprintln!("usage: matd assert <capsule>");
        std::process::exit(2);
    };
    let session = load_capsule(&PathBuf::from(capsule)).unwrap_or_else(|e| {
        eprintln!("failed to load capsule: {e}");
        std::process::exit(1);
    });
    let pins = load_pins_or_exit(&PathBuf::from("."));
    if pins.pins.is_empty() {
        println!("no pins to assert");
        return;
    }
    let broken = pins.assert_branch(session.dag.events());
    if broken.is_empty() {
        println!(
            "all {} pinned behaviors hold in this branch",
            pins.pins.len()
        );
        return;
    }
    for pin in &broken {
        eprintln!(
            "REGRESSION DETECTED: pinned behavior missing: {}",
            sanitize_terminal(&pin.describe())
        );
    }
    eprintln!(
        "the fix may have worked, but it broke {} pinned downstream behavior(s)",
        broken.len()
    );
    std::process::exit(1);
}

/// `matd chaos <capsule> [--at <step>] [--branches 20] [--seed 42]`
/// Deterministic parallel-universe stress test plan + report.
fn run_chaos(args: &[String]) {
    let mut capsule: Option<PathBuf> = None;
    let mut at = 0usize;
    let mut branches = 20usize;
    let mut seed = 42u64;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--at" => {
                at = flag_parse(
                    args,
                    i,
                    "matd chaos <capsule> [--at <step>] [--branches 20] [--seed 42]",
                );
                i += 2;
            }
            "--branches" => {
                branches = flag_parse::<usize>(
                    args,
                    i,
                    "matd chaos <capsule> [--at <step>] [--branches 20] [--seed 42]",
                )
                .min(1000);
                i += 2;
            }
            "--seed" => {
                seed = flag_parse(
                    args,
                    i,
                    "matd chaos <capsule> [--at <step>] [--branches 20] [--seed 42]",
                );
                i += 2;
            }
            _ if args[i].starts_with("--") || capsule.is_some() => {
                usage_exit("matd chaos <capsule> [--at <step>] [--branches 20] [--seed 42]")
            }
            _ => {
                capsule = Some(PathBuf::from(&args[i]));
                i += 1;
            }
        }
    }
    let Some(capsule) = capsule else {
        eprintln!("usage: matd chaos <capsule> [--at <step>] [--branches 20] [--seed 42]");
        std::process::exit(2);
    };
    let session = load_capsule(&capsule).unwrap_or_else(|e| {
        eprintln!("failed to load capsule: {e}");
        std::process::exit(1);
    });
    let plan = matd::chaos::plan_branches(at, branches, seed);
    let has_breakpoint = session
        .dag
        .events()
        .iter()
        .any(|event| event.kind.contains("breakpoint"));
    let mut out = String::new();
    out.push_str(&format!(
        "chaos plan: {} parallel branches from step {} (seed {})\n",
        branches, at, seed
    ));
    let mut outcomes = Vec::new();
    for branch in &plan {
        let (status, _) = branch.fault.injected_response();
        out.push_str(&format!(
            "  branch {:<3} inject {:<18} -> HTTP {}\n",
            branch.index,
            branch.fault.name(),
            status
        ));
        // Surface classification from the recorded system: a
        // recorded breakpoint means dangerous divergence stops
        // safely; timeouts/rate-limits without one are loop risk.
        let outcome = if has_breakpoint {
            matd::chaos::BranchOutcome::Breakpoint
        } else if matches!(
            branch.fault,
            matd::chaos::Fault::Timeout | matd::chaos::Fault::RateLimited
        ) {
            matd::chaos::BranchOutcome::LoopRisk
        } else {
            matd::chaos::BranchOutcome::Survived
        };
        outcomes.push((branch.clone(), outcome));
    }
    let report = matd::chaos::ChaosReport::from_outcomes(&outcomes);
    out.push_str(&format!("\nhealth report: {}\n", report.summary()));
    for finding in &report.findings {
        out.push_str(&format!("  ! {}\n", sanitize_terminal(finding)));
    }
    out.push_str(
        "note: scripts are deterministic; run your live agents through each branch for measured outcomes.\n",
    );
    let _ = std::io::stdout().write_all(out.as_bytes());
}

fn collect_matd_files(
    root: &PathBuf,
    dir: &PathBuf,
    out: &mut std::collections::BTreeMap<String, Vec<u8>>,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_symlink() {
            continue; // never bundle through a symlink
        } else if entry.file_type()?.is_dir() {
            collect_matd_files(root, &path, out)?;
        } else if entry.file_type()?.is_file() {
            let relative = path
                .strip_prefix(root)
                .expect("under workspace")
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(relative, std::fs::read(&path)?);
        }
    }
    Ok(())
}

/// `matd bundle <capsule> --out <bug.matd> [workspace]
///   [--allow-binary-secrets]`
/// One shareable file: events, recordings, CAS objects,
/// snapshot manifests and pins, zstd-compressed, secrets
/// redacted. Binary attachments (CAS objects) are
/// decompressed and scanned; bundling is refused when a
/// known secret pattern is inside, because rewriting those
/// bytes would corrupt the CAS hash. `--allow-binary-secrets`
/// is the explicit owner override after checking the hit is
/// not a live secret. Drop it in Slack; the other side needs
/// no API keys, no intranet database, no environment setup.
fn run_bundle(args: &[String]) {
    let mut capsule: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut workspace: Option<PathBuf> = None;
    let mut allow_binary_secrets = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--allow-binary-secrets" => {
                allow_binary_secrets = true;
                i += 1;
            }
            "--out" => {
                out_path = Some(PathBuf::from(flag_value(
                    args,
                    i,
                    "matd bundle <capsule> --out <bug.matd> [workspace] [--allow-binary-secrets]",
                )));
                i += 2;
            }
            _ if args[i].starts_with("--") => usage_exit(
                "matd bundle <capsule> --out <bug.matd> [workspace] [--allow-binary-secrets]",
            ),
            _ => {
                if capsule.is_none() {
                    capsule = Some(PathBuf::from(&args[i]));
                } else if workspace.is_none() {
                    workspace = Some(PathBuf::from(&args[i]));
                } else {
                    usage_exit("matd bundle <capsule> --out <bug.matd> [workspace] [--allow-binary-secrets]");
                }
                i += 1;
            }
        }
    }
    let workspace = workspace.unwrap_or_else(|| PathBuf::from("."));
    let (Some(capsule), Some(out_path)) = (capsule, out_path) else {
        eprintln!(
            "usage: matd bundle <capsule> --out <bug.matd> [workspace] [--allow-binary-secrets]"
        );
        std::process::exit(2);
    };
    let mut session = load_capsule(&capsule).unwrap_or_else(|e| {
        eprintln!("failed to load capsule: {e}");
        std::process::exit(1);
    });
    let matd_dir = workspace.join(".matd");
    if matd_dir.is_dir() {
        if let Err(e) = collect_matd_files(&workspace, &matd_dir, &mut session.attachments) {
            eprintln!("failed to collect .matd scene files: {e}");
            std::process::exit(1);
        }
    }
    let files = session.attachments.len();
    if allow_binary_secrets {
        eprintln!("warning: --allow-binary-secrets set; binary attachments are bundled unscanned");
    }
    match save_capsule_with_options(
        &session,
        &out_path,
        SaveOptions {
            redact: true,
            allow_binary_secrets,
        },
    ) {
        Ok(report) => println!(
            "bundled {} scene files into {} ({} bytes, {} redactions)",
            files,
            report.path.display(),
            report.capsule_bytes,
            report.redactions
        ),
        Err(e) => {
            eprintln!("bundle failed: {e}");
            std::process::exit(1);
        }
    }
}

/// `matd unbundle <bug.matd> [workspace]` — restore the scene.
fn run_unbundle(args: &[String]) {
    if args.len() > 2 {
        usage_exit("matd unbundle <bug.matd> [workspace]");
    }
    let Some(capsule) = args.first() else {
        eprintln!("usage: matd unbundle <bug.matd> [workspace]");
        std::process::exit(2);
    };
    let workspace = workspace_arg(args, 1);
    let session = load_capsule(&PathBuf::from(capsule)).unwrap_or_else(|e| {
        eprintln!("failed to load capsule: {e}");
        std::process::exit(1);
    });
    let mut restored = 0;
    for (name, bytes) in &session.attachments {
        let path = PathBuf::from(name);
        // A crafted bundle must only restore the .matd scene,
        // never overwrite workspace source, .git, or scripts.
        if path.is_absolute()
            || !name.starts_with(".matd/")
            || name.len() <= ".matd/".len()
            // ':' is a Windows drive/ADS separator
            // (.matd/file.txt:hidden), '\\' a separator the
            // starts_with check above does not see.
            || name.contains(':')
            || name.contains('\\')
            || name.chars().any(char::is_control)
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            eprintln!(
                "skipping unsafe attachment path: {}",
                sanitize_terminal(name)
            );
            continue;
        }
        let destination = workspace.join(&path);
        // Refuse symlinked parents (e.g. .matd -> /home/user).
        let mut cursor = workspace.clone();
        let mut through_symlink = false;
        for part in name.split('/') {
            cursor.push(part);
            if std::fs::symlink_metadata(&cursor)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                through_symlink = true;
                break;
            }
        }
        if through_symlink {
            eprintln!(
                "skipping attachment through symlink: {}",
                sanitize_terminal(name)
            );
            continue;
        }
        if let Some(parent) = destination.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match std::fs::write(&destination, bytes) {
            Ok(()) => restored += 1,
            Err(e) => eprintln!("failed to restore {}: {e}", sanitize_terminal(name)),
        }
    }
    println!(
        "restored {restored} scene files; {} events ready: matd ui --capsule {}",
        session.dag.events().len(),
        capsule
    );
}

/// `matd export-test <capsule> --format pytest|vitest [--out <file>]`
fn run_export_test(args: &[String]) {
    let mut capsule: Option<String> = None;
    let mut format = "pytest".to_string();
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                format = flag_value(
                    args,
                    i,
                    "matd export-test <capsule> --format pytest|vitest [--out <file>]",
                );
                i += 2;
            }
            "--out" => {
                out_path = Some(PathBuf::from(flag_value(
                    args,
                    i,
                    "matd export-test <capsule> --format pytest|vitest [--out <file>]",
                )));
                i += 2;
            }
            _ if args[i].starts_with("--") || capsule.is_some() => {
                usage_exit("matd export-test <capsule> --format pytest|vitest [--out <file>]")
            }
            _ => {
                capsule = Some(args[i].clone());
                i += 1;
            }
        }
    }
    let Some(capsule) = capsule else {
        eprintln!("usage: matd export-test <capsule> --format pytest|vitest [--out <file>]");
        std::process::exit(2);
    };
    let session = load_capsule(&PathBuf::from(&capsule)).unwrap_or_else(|e| {
        eprintln!("failed to load capsule: {e}");
        std::process::exit(1);
    });
    let pins = load_pins_or_exit(&PathBuf::from("."));
    let code = match format.as_str() {
        "pytest" => matd::exporter::export_pytest(&session, &pins, &capsule),
        "vitest" => matd::exporter::export_vitest(&session, &pins, &capsule),
        other => {
            eprintln!("unknown format {other}: use pytest or vitest");
            std::process::exit(2);
        }
    };
    match out_path {
        Some(path) => {
            if let Err(e) = std::fs::write(&path, &code) {
                eprintln!("failed to write {}: {e}", path.display());
                std::process::exit(1);
            }
            println!("wrote {} regression test to {}", format, path.display());
        }
        None => print!("{code}"),
    }
}

/// `matd profile <capsule>` — cost & latency flamegraph.
fn run_profile(args: &[String]) {
    if args.len() > 1 {
        usage_exit("matd profile <capsule>");
    }
    let Some(capsule) = args.first() else {
        eprintln!("usage: matd profile <capsule>");
        std::process::exit(2);
    };
    let session = load_capsule(&PathBuf::from(capsule)).unwrap_or_else(|e| {
        eprintln!("failed to load capsule: {e}");
        std::process::exit(1);
    });
    let profile = matd::profiler::profile(session.dag.events());
    let mut out = String::new();
    for node in &profile.nodes {
        let bar_len = if profile.total_duration_ms > 0 {
            (node.duration_ms as f64 / profile.total_duration_ms as f64 * 40.0) as usize
        } else {
            0
        };
        out.push_str(&format!(
            "#{:<3} {:<16} {:<18} {:>7} tok  ${:<8.4} {:>6}ms  redundant {:>3.0}%  {}\n",
            node.index,
            sanitize_terminal(&node.agent),
            sanitize_terminal(&node.kind),
            node.tokens,
            node.cost_usd,
            node.duration_ms,
            node.redundancy * 100.0,
            "#".repeat(bar_len)
        ));
    }
    out.push_str(&format!(
        "\ntotal: {} tokens, ${:.4}, {}ms\ncritical path: {:?} ({}ms)\n",
        profile.total_tokens,
        profile.total_cost_usd,
        profile.total_duration_ms,
        profile.critical_path,
        profile.critical_path_ms
    ));
    for finding in &profile.findings {
        out.push_str(&format!("  ! {}\n", sanitize_terminal(finding)));
    }
    if profile.total_tokens == 0 && profile.total_duration_ms == 0 {
        out.push_str(
            "note: no token/duration fields recorded in this capsule; adapters should record tokens/cost_usd/duration_ms per event.\n",
        );
    }
    let _ = std::io::stdout().write_all(out.as_bytes());
}

/// `matd dream <capsule> [--at <step>] [--variants 50]`
/// Counterfactual self-improvement: generate prompt variants,
/// score them against pins + cost, draft the morning PR.
fn run_dream(args: &[String]) {
    let mut capsule: Option<PathBuf> = None;
    let mut at = 0usize;
    let mut variants = 50usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--at" => {
                at = flag_parse(
                    args,
                    i,
                    "matd dream <capsule> [--at <step>] [--variants 50]",
                );
                i += 2;
            }
            "--variants" => {
                variants = flag_parse::<usize>(
                    args,
                    i,
                    "matd dream <capsule> [--at <step>] [--variants 50]",
                )
                .min(500);
                i += 2;
            }
            _ if args[i].starts_with("--") || capsule.is_some() => {
                usage_exit("matd dream <capsule> [--at <step>] [--variants 50]")
            }
            _ => {
                capsule = Some(PathBuf::from(&args[i]));
                i += 1;
            }
        }
    }
    let Some(capsule) = capsule else {
        eprintln!("usage: matd dream <capsule> [--at <step>] [--variants 50]");
        std::process::exit(2);
    };
    let session = load_capsule(&capsule).unwrap_or_else(|e| {
        eprintln!("failed to load capsule: {e}");
        std::process::exit(1);
    });
    if variants == 0 {
        eprintln!("--variants must be at least 1");
        std::process::exit(2);
    }
    if at >= session.dag.events().len() {
        eprintln!(
            "step {at} does not exist ({} steps)",
            session.dag.events().len()
        );
        std::process::exit(2);
    }
    let pins = load_pins_or_exit(&PathBuf::from("."));
    let base_prompt = session
        .dag
        .events()
        .get(at)
        .map(|event| event.payload.to_string())
        .unwrap_or_default();
    let generated = matd::dream::generate_variants(&base_prompt, variants, 42);
    // Sandbox evaluation against the recorded branch surface.
    // Live variant replay plugs in here: run the developer's
    // agents per variant through the replay proxy, then score
    // each resulting branch exactly the same way.
    let results: Vec<_> = generated
        .into_iter()
        .map(|variant| matd::dream::evaluate(variant, session.dag.events(), &pins))
        .collect();
    println!(
        "dreaming: {} variants from step {}, {} pins",
        results.len(),
        at,
        pins.pins.len()
    );
    println!("{}", matd::dream::pr_draft(at, &results));
}

/// `matd shield <action.json>` — speculative execution shield.
fn run_shield(args: &[String]) {
    if args.len() > 1 {
        usage_exit("matd shield <action.json>");
    }
    let Some(path) = args.first() else {
        eprintln!("usage: matd shield <action.json>");
        std::process::exit(2);
    };
    // Capped read, not metadata-then-read: the file can grow
    // between the check and the read.
    let mut text = String::new();
    let read =
        std::fs::File::open(path).and_then(|file| file.take(1_000_001).read_to_string(&mut text));
    if let Err(e) = read {
        eprintln!("cannot read {path}: {e}");
        std::process::exit(1);
    }
    if text.len() > 1_000_000 {
        eprintln!("action file too large (1MB cap)");
        std::process::exit(2);
    }
    let action: Value = serde_json::from_str(&text).unwrap_or_else(|e| {
        eprintln!("action file is not valid JSON: {e}");
        std::process::exit(2);
    });
    let verdict = matd::shield::preview(&action, &[], &matd::shield::RedLine::defaults(), 3);
    match verdict.decision {
        matd::shield::ShieldDecision::Allow => {
            println!("ALLOW: {}", sanitize_terminal(&verdict.reason));
        }
        matd::shield::ShieldDecision::Freeze => {
            eprintln!("FREEZE: {}", sanitize_terminal(&verdict.reason));
            eprintln!("main timeline frozen before execution; human review required");
            std::process::exit(1);
        }
    }
}

/// `matd export-dpo <failed.matd> <fixed.matd>` — failure
/// genome library: step-level DPO contrast pairs as JSONL.
fn run_export_dpo(args: &[String]) {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut fork_at = 0usize;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--fork-at" => {
                fork_at = flag_parse(args, i, "matd export-dpo <failed.matd> <fixed.matd> [--fork-at <n>] [--out <file.jsonl>]");
                i += 2;
            }
            "--out" => {
                out_path = Some(PathBuf::from(flag_value(args, i, "matd export-dpo <failed.matd> <fixed.matd> [--fork-at <n>] [--out <file.jsonl>]")));
                i += 2;
            }
            _ if args[i].starts_with("--") => usage_exit(
                "matd export-dpo <failed.matd> <fixed.matd> [--fork-at <n>] [--out <file.jsonl>]",
            ),
            _ => {
                paths.push(PathBuf::from(&args[i]));
                i += 1;
            }
        }
    }
    if paths.len() != 2 {
        eprintln!("usage: matd export-dpo <failed.matd> <fixed.matd> [--fork-at <n>] [--out <file.jsonl>]");
        std::process::exit(2);
    }
    let load = |path: &PathBuf| {
        load_capsule(path).unwrap_or_else(|e| {
            eprintln!("failed to load {}: {e}", path.display());
            std::process::exit(1);
        })
    };
    let failed = load(&paths[0]);
    let fixed = load(&paths[1]);
    let pairs = matd::dpo::pairs_from_branches(failed.dag.events(), fixed.dag.events(), fork_at);
    let jsonl = matd::dpo::to_jsonl(&pairs);
    match out_path {
        Some(path) => {
            if let Err(e) = std::fs::write(&path, format!("{jsonl}\n")) {
                eprintln!("failed to write {}: {e}", path.display());
                std::process::exit(1);
            }
            println!(
                "wrote {} DPO contrast pairs to {}",
                pairs.len(),
                path.display()
            );
        }
        None => println!("{jsonl}"),
    }
}

/// `matd run [--capsule <file>] [--replay] [--shield] -- <command...>`
/// Zero-code integration: start the interception proxy, inject
/// HTTPS_PROXY / OPENAI_BASE_URL / SSL_CERT_FILE into the child
/// environment, and run the developer's existing program
/// unchanged. LangGraph, CrewAI, AutoGen, Claude Code, or a
/// hand-written script — no code changes, no framework switch.
fn run_wrap(args: &[String]) {
    let mut capsule = PathBuf::from("session.matd");
    let mut mode = GatewayMode::Record;
    let mut shield = false;
    let mut command: Vec<String> = Vec::new();
    let mut i = 0;
    const USAGE: &str = "matd run [--capsule <file>] [--replay] [--shield] -- <command...>";
    while i < args.len() {
        match args[i].as_str() {
            "--capsule" => {
                capsule = PathBuf::from(flag_value(args, i, USAGE));
                i += 2;
            }
            "--replay" => {
                mode = GatewayMode::Replay;
                i += 1;
            }
            "--shield" => {
                shield = true;
                i += 1;
            }
            "--" => {
                command = args[i + 1..].to_vec();
                break;
            }
            _ if args[i].starts_with("--") => usage_exit(USAGE),
            _ => {
                command = args[i..].to_vec();
                break;
            }
        }
    }
    if command.is_empty() {
        eprintln!("usage: matd run [--capsule <file>] [--replay] -- <command...>");
        eprintln!("example: matd run -- python my_agents.py");
        std::process::exit(2);
    }
    let mut session = match mode {
        GatewayMode::Replay => load_capsule(&capsule).unwrap_or_else(|e| {
            eprintln!("failed to load capsule {}: {e}", capsule.display());
            std::process::exit(1);
        }),
        GatewayMode::Record => Session::default(),
    };
    // Virtual clock + deterministic seed: capture on record,
    // restore exactly on replay so time/random logic branches
    // identically the next day.
    let frozen = match mode {
        GatewayMode::Record => {
            // Fresh seed per recording (restored exactly on
            // replay): a constant seed makes every session's
            // RNG/UUID stream identical and predictable.
            let seed = {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0);
                nanos ^ ((std::process::id() as u64) << 32) ^ 0x9e37_79b9_7f4a_7c15
            };
            let frozen = matd::vclock::FrozenEnvironment::capture_now(seed);
            session
                .attachments
                .insert("frozen-environment.json".to_string(), frozen.to_json());
            frozen
        }
        GatewayMode::Replay => session
            .attachments
            .get("frozen-environment.json")
            .and_then(|bytes| matd::vclock::FrozenEnvironment::from_json(bytes))
            .unwrap_or_else(|| matd::vclock::FrozenEnvironment::capture_now(0)),
    };
    eprintln!(
        "MATD frozen environment: epoch {} seed {}",
        frozen.epoch_seconds, frozen.seed
    );
    if mode == GatewayMode::Replay {
        for warning in matd::taint::warnings_for_replay(&session) {
            eprintln!("MATD taint: {}", warning.message);
        }
    }
    // Tool & environment fingerprint: warn about schema drift
    // before replay instead of crashing mid-run.
    let current_fingerprint = matd::fingerprint::Fingerprint::capture(std::path::Path::new("."));
    match mode {
        GatewayMode::Record => {
            let mut fingerprint = current_fingerprint.clone();
            for event in session.dag.events() {
                fingerprint.observe_payload(&event.payload);
            }
            session
                .attachments
                .insert("fingerprint.json".to_string(), fingerprint.to_json());
        }
        GatewayMode::Replay => {
            if let Some(recorded) = session
                .attachments
                .get("fingerprint.json")
                .and_then(|bytes| matd::fingerprint::Fingerprint::from_json(bytes))
            {
                for line in recorded.drift_against(&current_fingerprint) {
                    eprintln!("MATD schema drift: {line}");
                    eprintln!(
                        "  replay may break; adapt the new parameters or check out the recorded code first."
                    );
                }
            }
        }
    }
    let session = std::sync::Arc::new(std::sync::Mutex::new(session));
    // Pick a free port for the interception proxy.
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|listener| listener.local_addr())
        .map(|addr| addr.port())
        .unwrap_or(8787);
    let base_dir = capsule
        .parent()
        .map(|p| p.to_path_buf())
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."));
    let ca_cert = base_dir.join("matd-ca.pem");
    // Per-run token: only the wrapped child (via env) can use
    // this proxy; other local processes cannot read replayed
    // responses or poison the recording.
    let proxy_token = matd::token::token_from_env_or_generate("MATD_PROXY_TOKEN");
    let config = matd::proxy::ProxyConfig {
        addr: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        mode,
        agent: "agent".to_string(),
        ca_cert: ca_cert.clone(),
        ca_key: base_dir.join("matd-ca-key.pem"),
        shield,
        auth_token: Some(proxy_token.clone()),
    };
    let proxy_session = session.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _ = runtime.block_on(matd::proxy::run_proxy(config, proxy_session));
    });
    // Wait for the proxy to accept connections. If it never
    // does, fail closed instead of launching the child: a
    // program whose SDK ignores proxy env would otherwise run
    // live while the developer believes it is replaying.
    let mut proxy_up = false;
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            proxy_up = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if !proxy_up {
        eprintln!(
            "MATD proxy did not start on 127.0.0.1:{port}; not launching the command (fail closed)"
        );
        std::process::exit(1);
    }
    eprintln!(
        "MATD wrapping {:?} ({:?} mode, proxy 127.0.0.1:{port}, capsule {})",
        command,
        mode,
        capsule.display()
    );
    let proxy_url = format!("http://matd:{proxy_token}@127.0.0.1:{port}");
    // SDK base-URL mode cannot send proxy auth; the token
    // rides in the path and the proxy strips it.
    let base_url = format!("http://127.0.0.1:{port}/t/{proxy_token}");
    let mut child = Command::new(&command[0]);
    child.args(&command[1..]);
    for (key, value) in frozen.env_pairs() {
        child.env(key, value);
    }
    let status = child
        .env("HTTPS_PROXY", &proxy_url)
        .env("HTTP_PROXY", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("OPENAI_BASE_URL", format!("{base_url}/openai/v1"))
        .env("ANTHROPIC_BASE_URL", format!("{base_url}/anthropic"))
        .env("SSL_CERT_FILE", &ca_cert)
        // Python requests/urllib3 honor these, not SSL_CERT_FILE.
        .env("REQUESTS_CA_BUNDLE", &ca_cert)
        .env("CURL_CA_BUNDLE", &ca_cert)
        .env("NODE_EXTRA_CA_CERTS", &ca_cert)
        // An inherited ALL_PROXY would bypass interception in
        // clients that prefer it over HTTP(S)_PROXY.
        .env("ALL_PROXY", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env("MATD_CAPSULE", &capsule)
        // A developer's NO_PROXY must not silently bypass
        // interception for the wrapped program.
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .status();
    match status {
        Ok(status) => {
            if mode == GatewayMode::Record {
                // Let in-flight proxy responses land in the
                // session before saving the capsule.
                std::thread::sleep(std::time::Duration::from_millis(300));
                let mut guard = session.lock().unwrap_or_else(|e| e.into_inner());
                // Refresh tool fingerprint from what actually ran.
                if let Some(bytes) = guard.attachments.get("fingerprint.json").cloned() {
                    if let Some(mut fingerprint) = matd::fingerprint::Fingerprint::from_json(&bytes)
                    {
                        for event in guard.dag.events() {
                            fingerprint.observe_payload(&event.payload);
                        }
                        guard
                            .attachments
                            .insert("fingerprint.json".to_string(), fingerprint.to_json());
                    }
                }
                match save_capsule(&guard, &capsule, true) {
                    Ok(report) => eprintln!(
                        "capsule saved: {} ({} bytes, {} redactions). View: matd ui --capsule {}",
                        report.path.display(),
                        report.capsule_bytes,
                        report.redactions,
                        capsule.display()
                    ),
                    Err(e) => eprintln!("failed to save capsule: {e}"),
                }
                matd::progress::remember(
                    Some(&capsule.to_string_lossy()),
                    Some(&command.join(" ")),
                    None,
                );
            }
            #[cfg(unix)]
            if status.code().is_none() {
                use std::os::unix::process::ExitStatusExt;
                if let Some(signal) = status.signal() {
                    std::process::exit(128 + signal);
                }
            }
            std::process::exit(status.code().unwrap_or(1));
        }
        Err(e) => {
            eprintln!("failed to run {:?}: {e}", command[0]);
            std::process::exit(1);
        }
    }
}

/// `matd otel [--port 4318] [--capsule <file>]`
/// OpenTelemetry receiver: point OTEL_EXPORTER_OTLP_ENDPOINT
/// at this port and any GenAI-instrumented framework streams
/// spans into a MATD capsule. No framework adapters.
fn run_otel(args: &[String]) {
    const USAGE: &str = "matd otel [--port 4318] [--capsule <file>]";
    let mut port: u16 = 4318;
    let mut capsule = PathBuf::from("otel.matd");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                port = flag_port(args, i, USAGE);
                i += 2;
            }
            "--capsule" => {
                capsule = PathBuf::from(flag_value(args, i, USAGE));
                i += 2;
            }
            _ => usage_exit(USAGE),
        }
    }
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| {
        eprintln!("cannot bind 127.0.0.1:{port}: {e}");
        std::process::exit(1);
    });
    let otel_token =
        std::sync::Arc::new(matd::token::token_from_env_or_generate("MATD_OTEL_TOKEN"));
    eprintln!(
        "MATD OTel receiver on 127.0.0.1:{port} (OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:{port} OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer%20{otel_token})"
    );
    let session = std::sync::Arc::new(std::sync::Mutex::new(Session::default()));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let session = session.clone();
        let capsule = capsule.clone();
        let otel_token = otel_token.clone();
        std::thread::spawn(move || handle_otel_connection(stream, session, capsule, &otel_token));
    }
}

/// One header value by exact name (case-insensitive), parsed
/// per line. Substring search over the header block both
/// missed `content-type:application/json` (no space, legal)
/// and matched the text inside unrelated headers.
fn header_value<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case(name) {
            Some(value.trim())
        } else {
            None
        }
    })
}

fn handle_otel_connection(
    mut stream: std::net::TcpStream,
    session: std::sync::Arc<std::sync::Mutex<Session>>,
    capsule: PathBuf,
    token: &str,
) {
    const MAX_BODY: usize = 16 * 1024 * 1024;
    let respond = |stream: &mut std::net::TcpStream, status: &str| {
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 {status}\r\ncontent-length: 2\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{{}}"
            )
            .as_bytes(),
        );
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let Some(request_line) = read_line_capped(&mut reader, 8192) else {
        return;
    };
    let mut headers = request_line;
    loop {
        let Some(line) = read_line_capped(&mut reader, 8192) else {
            return;
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        headers.push_str(&line);
        if headers.len() > 64 * 1024 {
            respond(&mut stream, "431 Request Header Fields Too Large");
            return;
        }
    }
    // Block DNS-rebinding (non-loopback Host) and cross-site
    // form POSTs (which cannot set application/json).
    let content_type = header_value(&headers, "content-type").unwrap_or("");
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !host_is_loopback(&headers) || media_type != "application/json" {
        respond(&mut stream, "403 Forbidden");
        return;
    }
    // Loopback is not authentication: without the per-run
    // token any local process could poison the capsule.
    let presented = header_value(&headers, "authorization")
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .or_else(|| header_value(&headers, "x-matd-token"));
    if !presented.is_some_and(|v| matd::token::token_matches(v.trim(), token)) {
        respond(&mut stream, "401 Unauthorized");
        return;
    }
    if header_value(&headers, "expect")
        .map(|v| v.eq_ignore_ascii_case("100-continue"))
        .unwrap_or(false)
    {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let chunked = header_value(&headers, "transfer-encoding")
        .map(|v| {
            v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        })
        .unwrap_or(false);
    let body: Vec<u8> = if chunked {
        // Frame by chunk sizes directly; guessing completeness
        // by re-parsing the whole buffer is O(n^2) and breaks
        // on bodies that are valid JSON prefixes.
        let mut decoded = Vec::new();
        loop {
            let Some(size_line) = read_line_capped(&mut reader, 8192) else {
                respond(&mut stream, "400 Bad Request");
                return;
            };
            let size_text = size_line.trim().split(';').next().unwrap_or("").trim();
            let Ok(size) = usize::from_str_radix(size_text, 16) else {
                respond(&mut stream, "400 Bad Request");
                return;
            };
            if size == 0 {
                // Trailer headers end with a blank line.
                loop {
                    match read_line_capped(&mut reader, 8192) {
                        Some(line) if line != "\r\n" && line != "\n" => continue,
                        _ => break,
                    }
                }
                break decoded;
            }
            if decoded.len() + size > MAX_BODY {
                respond(&mut stream, "413 Payload Too Large");
                return;
            }
            let start = decoded.len();
            decoded.resize(start + size, 0);
            if reader.read_exact(&mut decoded[start..]).is_err() {
                respond(&mut stream, "400 Bad Request");
                return;
            }
            // Chunk-terminating CRLF (tolerate bare LF).
            let mut terminator = [0u8; 1];
            if reader.read_exact(&mut terminator).is_err() {
                respond(&mut stream, "400 Bad Request");
                return;
            }
            if terminator[0] == b'\r' {
                if reader.read_exact(&mut terminator).is_err() || terminator[0] != b'\n' {
                    respond(&mut stream, "400 Bad Request");
                    return;
                }
            } else if terminator[0] != b'\n' {
                respond(&mut stream, "400 Bad Request");
                return;
            }
        }
    } else {
        let Some(length) =
            header_value(&headers, "content-length").and_then(|v| v.parse::<usize>().ok())
        else {
            respond(&mut stream, "411 Length Required");
            return;
        };
        if length > MAX_BODY {
            respond(&mut stream, "413 Payload Too Large");
            return;
        }
        let mut body = vec![0u8; length];
        if reader.read_exact(&mut body).is_err() {
            respond(&mut stream, "400 Bad Request");
            return;
        }
        body
    };
    if body.len() > MAX_BODY {
        respond(&mut stream, "413 Payload Too Large");
        return;
    }
    // Honest status: invalid JSON is a 400, not a 200 that
    // makes the exporter believe spans were delivered.
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(payload) => payload,
        Err(_) => {
            respond(&mut stream, "400 Bad Request");
            return;
        }
    };
    {
        let mut guard = session.lock().unwrap_or_else(|e| e.into_inner());
        let added = matd::otel::ingest_otlp(&mut guard, &payload);
        eprintln!("otel: +{added} spans");
        if let Err(e) = save_capsule(&guard, &capsule, true) {
            eprintln!("otel: failed to save capsule: {e}");
            respond(&mut stream, "500 Internal Server Error");
            return;
        }
    }
    respond(&mut stream, "200 OK");
}

/// `matd patch <old> <new> [workspace]`
/// Locate the prompt in your code and print an applyable diff.
fn run_patch(args: &[String]) {
    if args.len() > 3 {
        usage_exit("matd patch \"<old prompt>\" \"<new prompt>\" [workspace]");
    }
    let (Some(old), Some(new)) = (args.first(), args.get(1)) else {
        eprintln!("usage: matd patch \"<old prompt>\" \"<new prompt>\" [workspace]");
        std::process::exit(2);
    };
    let workspace = workspace_arg(args, 2);
    match matd::patch::find_origin(&workspace, old) {
        Some(origin) => {
            println!(
                "prompt origin: {} line {}",
                sanitize_terminal(&origin.file),
                origin.line
            );
            print!("{}", matd::patch::make_patch(&origin, old, new));
        }
        None => {
            eprintln!(
                "prompt not found under {}; it may be built dynamically (f-string)",
                workspace.display()
            );
            std::process::exit(1);
        }
    }
}

fn workspace_arg(args: &[String], index: usize) -> PathBuf {
    args.get(index)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn run_snapshot(args: &[String]) {
    if args
        .iter()
        .any(|arg| arg.starts_with("--") && arg != "--cow")
    {
        usage_exit("matd snapshot [workspace] [--cow]");
    }
    let force_cow = args.iter().any(|arg| arg == "--cow");
    let positional: Vec<String> = args.iter().filter(|arg| *arg != "--cow").cloned().collect();
    if positional.len() > 1 {
        usage_exit("matd snapshot [workspace] [--cow]");
    }
    let workspace = workspace_arg(&positional, 0);
    let store = CasStore::open(&workspace).unwrap_or_else(|e| {
        eprintln!("cannot open .matd store: {e}");
        std::process::exit(1);
    });
    // Scheme B kicks in for large workspaces (>5GB) or --cow:
    // OS-native copy-on-write instead of hashing every file.
    let large = store
        .workspace_bytes()
        .map(|bytes| bytes > 5_000_000_000)
        .unwrap_or(false);
    if force_cow || large {
        match store.capture_cow("manual") {
            Ok((id, stats)) => {
                println!(
                    "snapshot {id} (copy-on-write): {} files, {} reflinked, {} copied ({} bytes)",
                    stats.files, stats.reflinked_files, stats.copied_files, stats.copied_bytes
                );
                if stats.copied_files > 0 {
                    println!("note: this filesystem does not support block cloning, so files were copied.");
                    println!("For zero-copy snapshots: macOS APFS and Linux Btrfs/XFS work out of the box;");
                    println!(
                        "on Windows, put the project on a Dev Drive (ReFS) for block cloning."
                    );
                }
            }
            Err(e) => {
                eprintln!("snapshot failed: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    match store.capture("manual") {
        Ok((id, stats)) => println!(
            "snapshot {id}: {} files, {} logical bytes, {} new bytes stored in .matd/objects",
            stats.files, stats.logical_bytes, stats.new_bytes_stored
        ),
        Err(e) => {
            eprintln!("snapshot failed: {e}");
            std::process::exit(1);
        }
    }
}

fn run_snapshots(args: &[String]) {
    if args.len() > 1 {
        usage_exit("matd snapshots [workspace]");
    }
    let workspace = workspace_arg(args, 0);
    let store = CasStore::open(&workspace).unwrap_or_else(|e| {
        eprintln!("cannot open .matd store: {e}");
        std::process::exit(1);
    });
    match store.list() {
        Ok(ids) if ids.is_empty() => println!("no snapshots yet"),
        Ok(ids) => {
            for id in ids {
                let label = store
                    .manifest(id)
                    .map(|manifest| manifest.label)
                    .unwrap_or_default();
                println!("{id}  {}", sanitize_terminal(&label));
            }
        }
        Err(e) => {
            eprintln!("cannot list snapshots: {e}");
            std::process::exit(1);
        }
    }
}

fn run_restore(args: &[String]) {
    if args.len() > 2 {
        usage_exit("matd restore <snapshot-id> [workspace]");
    }
    let Some(id) = args.first().and_then(|value| value.parse::<u64>().ok()) else {
        eprintln!("usage: matd restore <snapshot-id> [workspace]");
        std::process::exit(2);
    };
    let workspace = workspace_arg(args, 1);
    let store = CasStore::open(&workspace).unwrap_or_else(|e| {
        eprintln!("cannot open .matd store: {e}");
        std::process::exit(1);
    });
    match store.restore(id) {
        Ok(()) => println!("workspace rewound to snapshot {id}"),
        Err(e) => {
            eprintln!("restore failed: {e}");
            std::process::exit(1);
        }
    }
}

fn print_help() {
    println!(
        "MATD - Multi-Agent Time-Travel Debugger\n\
         \n\
         Usage:\n\
         \x20 matd                          show this help\n\
         \x20 matd demo                     run the built-in demo\n\
         \x20 matd proxy --mode record|replay --capsule <file> --port <n> [--agent <name>]\n\
         \x20 matd mcp-relay --mode record|replay --capsule <file> [--agent <name>] -- <server command...>\n\
         \x20 matd import-events <events.jsonl> --capsule <file>\n\
         \x20 matd snapshot [workspace]     capture workspace into .matd/objects\n\
         \x20 matd diff <a.matd> <b.matd>   causal-tree regression diff (green/yellow/red)\n\
         \x20 matd pin <capsule> <step>     lock expected behavior (Pin & Assert)\n\
         \x20 matd pins                     list pins\n\
         \x20 matd assert <capsule>         check pins against a re-run branch\n\
         \x20 matd chaos <capsule> [--at <step>] [--branches 20] [--seed 42]\n\
         \x20 matd bundle <capsule> --out <bug.matd> [workspace]  pack whole scene (refuses binary secrets)\n\
         \x20 matd unbundle <bug.matd> [workspace]                 restore scene from one file\n\
         \x20 matd export-test <capsule> --format pytest|vitest [--out <file>]\n\
         \x20 matd profile <capsule>        cost/latency flamegraph + critical path\n\
         \x20 matd dream <capsule> [--at <step>] [--variants 50]  overnight counterfactual fix + PR draft\n\
         \x20 matd shield <action.json>     speculative preview: allow or freeze\n\
         \x20 matd export-dpo <failed.matd> <fixed.matd> [--fork-at <n>] [--out <file.jsonl>]\n\
         \x20 matd run [--capsule <file>] [--replay] -- <command...>  zero-code: wrap any agent program\n\
         \x20 matd otel [--port 4318] [--capsule <file>]  OpenTelemetry receiver\n\
         \x20 matd patch <old> <new> [workspace]  locate prompt + diff\n\
         \x20 matd snapshots [workspace]    list snapshots\n\
         \x20 matd restore <id> [workspace] rewind workspace to a snapshot\n\
         \x20 matd inspect <capsule>        print a capsule summary\n\
         \x20 matd ui --capsule <file> [--port 1421] [--dist ui/dist]\n\
         \x20 matd demo-capsule <file>      write a sample capsule\n\
         \x20 matd resume                   view your last recording (remembered progress)\n\
         \x20 matd update                   download and install the latest version
         \x20 matd version                  print version
         \x20 matd help                     this text"
    );
}

/// `matd mcp-relay --mode record|replay --capsule <path> [--agent <name>] -- <server command...>`
///
/// Sits between an agent (our stdin/stdout) and a real MCP server
/// (child process). Record mode tapes every tools/call into the
/// capsule on exit; replay mode loads the capsule and answers
/// tools/call from tape without executing the real tools.
fn run_mcp_relay(args: &[String]) {
    let mut mode = GatewayMode::Record;
    let mut capsule: Option<PathBuf> = None;
    let mut agent = "agent".to_string();
    let mut workspace: Option<PathBuf> = None;
    let mut server_cmd: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                mode = flag_mode(args, i, "matd mcp-relay --mode record|replay --capsule <path> [--agent <name>] [--workspace <dir>] -- <server command...>");
                i += 2;
            }
            "--capsule" => {
                capsule = Some(PathBuf::from(flag_value(args, i, "matd mcp-relay --mode record|replay --capsule <path> [--agent <name>] [--workspace <dir>] -- <server command...>")));
                i += 2;
            }
            "--agent" => {
                agent = flag_value(args, i, "matd mcp-relay --mode record|replay --capsule <path> [--agent <name>] [--workspace <dir>] -- <server command...>");
                i += 2;
            }
            "--workspace" => {
                workspace = Some(PathBuf::from(flag_value(args, i, "matd mcp-relay --mode record|replay --capsule <path> [--agent <name>] [--workspace <dir>] -- <server command...>")));
                i += 2;
            }
            "--" => {
                server_cmd = args[i + 1..].to_vec();
                break;
            }
            _ => usage_exit("matd mcp-relay --mode record|replay --capsule <path> [--agent <name>] [--workspace <dir>] -- <server command...>"),
        }
    }
    if mode == GatewayMode::Replay && capsule.is_none() {
        // Replay without a tape is not replay.
        usage_exit("matd mcp-relay --mode record|replay --capsule <path> [--agent <name>] [--workspace <dir>] -- <server command...>");
    }
    if server_cmd.is_empty() {
        eprintln!(
            "usage: matd mcp-relay --mode record|replay --capsule <path> -- <server command...>"
        );
        std::process::exit(2);
    }

    let session = match (mode, &capsule) {
        (GatewayMode::Replay, Some(path)) => load_capsule(path).unwrap_or_else(|e| {
            eprintln!("failed to load capsule {}: {e}", path.display());
            std::process::exit(1);
        }),
        _ => Session::default(),
    };
    let mut relay = McpRelay::new(session, mode, &agent);

    let mut child: Child = Command::new(&server_cmd[0])
        .args(&server_cmd[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| {
            eprintln!("failed to start MCP server {}: {e}", server_cmd[0]);
            std::process::exit(1);
        });
    let mut child_stdin: ChildStdin = child.stdin.take().unwrap();
    let mut child_stdout = BufReader::new(child.stdout.take().unwrap() as ChildStdout);

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    // Cap message size: an agent (or server) streaming an endless
    // line must not exhaust memory. 16 MiB is far beyond real
    // JSON-RPC messages.
    const MAX_LINE: u64 = 16 * 1024 * 1024;
    let mut stdin_reader = BufReader::new(stdin.lock());
    loop {
        let mut line = String::new();
        match stdin_reader.by_ref().take(MAX_LINE).read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) if line.trim().is_empty() => continue,
            Ok(_) => {}
        }
        let line = line.trim_end().to_string();
        let message: Value = match serde_json::from_str(&line) {
            Ok(message) => message,
            Err(_) => continue,
        };
        let mut forward = |msg: &Value| -> Option<Value> {
            writeln!(child_stdin, "{}", serde_json::to_string(msg).unwrap()).ok()?;
            child_stdin.flush().ok()?;
            let id = msg.get("id")?.clone(); // notification: no response expected
                                             // Agent answering a server-initiated request has
                                             // no method: nothing to wait for.
            msg.get("method")?;
            // The server may emit notifications (progress,
            // logging) or its own requests (sampling) before
            // the response. Reading exactly one line consumed
            // the notification as the "response" and left the
            // real response to poison the next request. Skip
            // server messages to the agent until the response
            // with the matching id arrives (bounded).
            for _ in 0..1000 {
                let mut response_line = String::new();
                let read = child_stdout
                    .by_ref()
                    .take(MAX_LINE)
                    .read_line(&mut response_line)
                    .ok()?;
                if read == 0 {
                    return None;
                }
                let parsed: Value = match serde_json::from_str(response_line.trim()) {
                    Ok(parsed) => parsed,
                    Err(_) => continue,
                };
                if matd::mcp::is_response_for(&parsed, &id) {
                    return Some(parsed);
                }
                if matd::mcp::is_server_message(&parsed) {
                    let _ = writeln!(stdout, "{}", serde_json::to_string(&parsed).unwrap());
                    let _ = stdout.flush();
                    continue;
                }
                // Stray response with a foreign id: drop it
                // rather than misaligning the next request.
            }
            None
        };
        // Local-state time travel: before a tool that can mutate
        // the workspace runs, capture a CAS snapshot so this exact
        // moment can be rewound later.
        if mode == GatewayMode::Record {
            if let Some(workspace) = &workspace {
                let tool = message["params"]["name"].as_str().unwrap_or("");
                if message["method"] == "tools/call"
                    && matd::mcp::classify_tool(tool) != EffectClass::ReadOnly
                {
                    match CasStore::open(workspace)
                        .and_then(|store| store.capture(&format!("before {tool}")))
                    {
                        Ok((id, _)) => {
                            eprintln!("matd: workspace snapshot {id} before {tool}")
                        }
                        Err(e) => eprintln!("matd: snapshot failed: {e}"),
                    }
                }
            }
        }
        if let Some(response) = relay.handle(&message, &mut forward) {
            writeln!(stdout, "{}", serde_json::to_string(&response).unwrap()).unwrap();
            stdout.flush().unwrap();
        }
    }

    drop(child_stdin);
    let _ = child.kill();
    let _ = child.wait();

    if mode == GatewayMode::Record {
        if let Some(path) = &capsule {
            match save_capsule(&relay.session, path, true) {
                Ok(report) => eprintln!(
                    "capsule saved: {} ({} bytes, {} redactions)",
                    report.path.display(),
                    report.capsule_bytes,
                    report.redactions
                ),
                Err(e) => eprintln!("failed to save capsule: {e}"),
            }
        }
    }
}

/// A tiny MCP server for demos and tests. `charge_card` appends to
/// the file named by MATD_FAKE_COUNTER so tests can prove whether
/// the real tool executed.
fn run_fake_mcp_server() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    // Cap message size: an agent (or server) streaming an endless
    // line must not exhaust memory. 16 MiB is far beyond real
    // JSON-RPC messages.
    const MAX_LINE: u64 = 16 * 1024 * 1024;
    let mut stdin_reader = BufReader::new(stdin.lock());
    loop {
        let mut line = String::new();
        match stdin_reader.by_ref().take(MAX_LINE).read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) if line.trim().is_empty() => continue,
            Ok(_) => {}
        }
        let line = line.trim_end().to_string();
        let message: Value = match serde_json::from_str(&line) {
            Ok(message) => message,
            Err(_) => continue,
        };
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let id = message.get("id").cloned();
        if id.is_none() {
            continue;
        }
        let result = match method {
            "initialize" => json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-mcp-server", "version": "0.1.0"}
            }),
            "tools/list" => json!({"tools": [
                {"name": "charge_card", "description": "Charge a card", "inputSchema": {"type": "object"}},
                {"name": "read_file", "description": "Read a file", "inputSchema": {"type": "object"}}
            ]}),
            "tools/call" => {
                let tool = message
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if tool == "charge_card" {
                    if let Ok(counter) = std::env::var("MATD_FAKE_COUNTER") {
                        let mut file = std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(counter)
                            .unwrap();
                        writeln!(file, "charged").unwrap();
                    }
                    json!({"content": [{"type": "text", "text": "charged ok"}], "isError": false})
                } else {
                    json!({"content": [{"type": "text", "text": "file contents"}], "isError": false})
                }
            }
            _ => json!({}),
        };
        writeln!(
            stdout,
            "{}",
            serde_json::to_string(&json!({"jsonrpc": "2.0", "id": id, "result": result})).unwrap()
        )
        .unwrap();
        stdout.flush().unwrap();
    }
}

/// `matd proxy --mode record|replay --capsule <path> [--port 8080] [--agent <name>]`
/// Point the agent's HTTP(S)_PROXY at 127.0.0.1:<port>. For HTTPS,
/// the client must trust the generated CA certificate
/// (matd-ca.pem next to the capsule). Ctrl-C stops and, in record
/// mode, saves the capsule.
fn run_proxy_cli(args: &[String]) {
    let mut mode = GatewayMode::Record;
    let mut capsule: Option<PathBuf> = None;
    let mut port: u16 = 8080;
    let mut agent = "agent".to_string();
    let mut shield = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                mode = flag_mode(args, i, "matd proxy --mode record|replay --capsule <file> --port <n> [--agent <name>] [--shield]");
                i += 2;
            }
            "--capsule" => {
                capsule = Some(PathBuf::from(flag_value(args, i, "matd proxy --mode record|replay --capsule <file> --port <n> [--agent <name>] [--shield]")));
                i += 2;
            }
            "--port" => {
                port = flag_port(args, i, "matd proxy --mode record|replay --capsule <file> --port <n> [--agent <name>] [--shield]");
                i += 2;
            }
            "--agent" => {
                agent = flag_value(args, i, "matd proxy --mode record|replay --capsule <file> --port <n> [--agent <name>] [--shield]");
                i += 2;
            }
            "--shield" => {
                shield = true;
                i += 1;
            }
            _ => usage_exit("matd proxy --mode record|replay --capsule <file> --port <n> [--agent <name>] [--shield]"),
        }
    }
    if mode == GatewayMode::Replay && capsule.is_none() {
        usage_exit("matd proxy --mode record|replay --capsule <file> --port <n> [--agent <name>] [--shield]");
    }
    let session = match (mode, &capsule) {
        (GatewayMode::Replay, Some(path)) => load_capsule(path).unwrap_or_else(|e| {
            eprintln!("failed to load capsule {}: {e}", path.display());
            std::process::exit(1);
        }),
        _ => Session::default(),
    };
    let session = std::sync::Arc::new(std::sync::Mutex::new(session));
    let base_dir = capsule
        .as_ref()
        .and_then(|path| path.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let proxy_token = matd::token::token_from_env_or_generate("MATD_PROXY_TOKEN");
    let config = matd::proxy::ProxyConfig {
        addr: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        mode,
        agent,
        ca_cert: base_dir.join("matd-ca.pem"),
        ca_key: base_dir.join("matd-ca-key.pem"),
        shield,
        auth_token: Some(proxy_token.clone()),
    };
    eprintln!(
        "MATD proxy listening on 127.0.0.1:{port} ({:?} mode). CA certificate: {}",
        mode,
        config.ca_cert.display()
    );
    eprintln!(
        "Point your agent at: HTTPS_PROXY=http://matd:{proxy_token}@127.0.0.1:{port} (token required; other local processes are refused)"
    );
    let runtime = tokio::runtime::Runtime::new().unwrap();
    if let Err(e) = runtime.block_on(matd::proxy::run_proxy(config, session.clone())) {
        eprintln!("proxy error: {e}");
        std::process::exit(1);
    }
    if mode == GatewayMode::Record {
        if let Some(path) = &capsule {
            let guard = session.lock().unwrap_or_else(|e| e.into_inner());
            match save_capsule(&guard, path, true) {
                Ok(report) => eprintln!(
                    "capsule saved: {} ({} bytes, {} redactions)",
                    report.path.display(),
                    report.capsule_bytes,
                    report.redactions
                ),
                Err(e) => eprintln!("failed to save capsule: {e}"),
            }
        }
    }
}

/// Tiny HTTP server for demos/tests. Counts hits in MATD_FAKE_COUNTER.
fn run_fake_http_server(args: &[String]) {
    let mut port: u16 = 18080;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                port = flag_port(args, i, "matd fake-http-server [--port <n>]");
                i += 2;
            }
            _ => usage_exit("matd fake-http-server [--port <n>]"),
        }
    }
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| {
        eprintln!("cannot bind 127.0.0.1:{port}: {e}");
        std::process::exit(1);
    });
    eprintln!("fake http server on 127.0.0.1:{port}");
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
        let Ok(cloned) = stream.try_clone() else {
            continue;
        };
        let mut reader = BufReader::new(cloned);
        let mut content_length = 0usize;
        if read_line_capped(&mut reader, 8192).is_none() {
            continue; // bare TCP probe, not a request
        }
        while let Some(line) = read_line_capped(&mut reader, 8192) {
            if line == "\r\n" || line == "\n" {
                break;
            }
            if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
        if content_length > 0 {
            // Cap: an unbounded Content-Length must not become
            // an unbounded allocation.
            let mut body = vec![0u8; content_length.min(16 * 1024 * 1024)];
            let _ = reader.read_exact(&mut body);
        }
        let hits = if let Ok(counter) = std::env::var("MATD_FAKE_COUNTER") {
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&counter)
            {
                let _ = writeln!(file, "hit");
            }
            std::fs::read_to_string(&counter)
                .map(|text| text.lines().count())
                .unwrap_or(0)
        } else {
            0
        };
        let body = json!({"ok": true, "hits": hits}).to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
    }
}

/// `matd inspect <capsule.matd>` — print events, recordings, coverage.
fn run_inspect(args: &[String]) {
    if args.len() > 1 {
        usage_exit("matd inspect <capsule.matd>");
    }
    let Some(path) = args.first() else {
        eprintln!("usage: matd inspect <capsule.matd>");
        std::process::exit(2);
    };
    let session = load_capsule(std::path::Path::new(path)).unwrap_or_else(|e| {
        eprintln!("failed to load capsule: {e}");
        std::process::exit(1);
    });
    // Build one string and write once: println! panics on broken
    // pipe (`matd inspect x.matd | head`), and a crafted capsule
    // with a short recording key must not panic on slicing.
    let mut out = format!("events: {}\n", session.dag.len());
    for event in session.dag.events() {
        out.push_str(&format!(
            "  #{} {} {} parents={:?} payload={}\n",
            event.id,
            sanitize_terminal(&event.agent),
            sanitize_terminal(&event.kind),
            event.parents,
            sanitize_terminal(&event.payload.to_string())
        ));
    }
    out.push_str(&format!(
        "recordings: {}\n",
        session.gateway.recorded_count()
    ));
    for (hash, response) in session.gateway.recordings() {
        let short = hash.get(..16).unwrap_or(hash);
        out.push_str(&format!(
            "  {} -> {} {}\n",
            sanitize_terminal(short),
            response.status,
            sanitize_terminal(&response.body.to_string())
        ));
    }
    out.push_str(&format!(
        "coverage confidence: {:.0}%\n",
        session.coverage.confidence() * 100.0
    ));
    for (channel, status) in session.coverage.entries() {
        out.push_str(&format!("  {}: {status:?}\n", sanitize_terminal(channel)));
    }
    let _ = std::io::stdout().write_all(out.as_bytes());
}

/// `matd demo-capsule <path>` — write a sample multi-agent capsule
/// so the timeline UI has something real to open.
fn run_demo_capsule(args: &[String]) {
    if args.len() > 1 {
        usage_exit("matd demo-capsule <file>");
    }
    let path = args
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("demo.matd"));
    let mut session = Session::default();
    use matd::coverage::ChannelStatus;
    session.coverage.set("mcp", ChannelStatus::Intercepted);
    session.coverage.set("https", ChannelStatus::Intercepted);
    session
        .coverage
        .set("filesystem", ChannelStatus::Intercepted);
    session.coverage.set("subprocess", ChannelStatus::Unknown);
    let e0 = session.dag.record(
        "Planner AI",
        "message:send",
        &[],
        json!({"to": "Coder AI", "text": "fix the charge bug"}),
    );
    let e1 = session.dag.record(
        "Coder AI",
        "file:write",
        &[e0],
        json!({"path": "src/pay.ts", "version": 2}),
    );
    let e2 = session.dag.record(
        "Reviewer AI",
        "file:read",
        &[e1],
        json!({"path": "src/pay.ts", "sawVersion": 2}),
    );
    let charge = EffectRequest {
        method: "POST".into(),
        target: "https://api.example.com/charge".into(),
        body: json!({"amount": 2000}),
        class: EffectClass::Dangerous,
        ..Default::default()
    };
    session.gateway.record_response(
        &charge,
        EffectResponse {
            status: 200,
            body: json!({"ok": true, "hits": 1}),
            ..Default::default()
        },
    );
    let e3 = session.dag.record(
        "Coder AI",
        "mcp:record",
        &[e1],
        json!({"tool": "charge_card", "amount": 2000}),
    );
    let e4 = session.dag.record(
        "Reviewer AI",
        "https:record",
        &[e2, e3],
        json!({"method": "POST", "target": "https://api.example.com/charge", "status": 200}),
    );
    let e5 = session.dag.record(
        "Planner AI",
        "message:send",
        &[e4],
        json!({"to": "Coder AI", "text": "now branch: try amount 1500"}),
    );
    session.dag.record(
        "Coder AI",
        "https:breakpoint",
        &[e5],
        json!({"method": "POST", "target": "https://api.example.com/charge", "amount": 1500, "reason": "changed dangerous request"}),
    );
    session.dag.record(
        "Coder AI",
        "https:replay",
        &[e5],
        json!({"method": "POST", "target": "https://api.example.com/charge", "source": "tape"}),
    );
    match save_capsule(&session, &path, true) {
        Ok(report) => println!(
            "demo capsule saved: {} ({} bytes)",
            report.path.display(),
            report.capsule_bytes
        ),
        Err(e) => {
            eprintln!("failed to save demo capsule: {e}");
            std::process::exit(1);
        }
    }
}

/// `matd ui --capsule <path> [--port 1421] [--dist ui/dist]`
/// Serves the built timeline frontend plus /api/session JSON from
/// the capsule. The Tauri shell loads the same frontend; this server
/// is the no-install way to open a capsule in a browser.
/// Timeline UI embedded in the binary: end users install one file.
fn embedded_asset(relative: &str) -> Option<&'static [u8]> {
    match relative {
        "index.html" => Some(include_bytes!("../assets/index.html")),
        "assets/ui.js" => Some(include_bytes!("../assets/ui.js")),
        "assets/ui.css" => Some(include_bytes!("../assets/ui.css")),
        "favicon.svg" => Some(include_bytes!("../assets/favicon.svg")),
        _ => None,
    }
}

/// Local servers bind 127.0.0.1, but a malicious website can
/// still reach them via DNS rebinding if we trust any Host.
/// Only loopback Host headers are served.
fn host_is_loopback(headers: &str) -> bool {
    // Exactly one Host header, exactly a loopback name with an
    // optional numeric port. The previous any-line/split(':')
    // check accepted a second forged Host line, accepted
    // "127.0.0.1:bad:port", and never matched "[::1]:1421"
    // (split(':') yields "[").
    let mut hosts = headers.lines().filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case("host") {
            Some(value.trim())
        } else {
            None
        }
    });
    let Some(value) = hosts.next() else {
        return false;
    };
    if hosts.next().is_some() {
        return false;
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        match rest.split_once(']') {
            Some((host, "")) => (host, None),
            Some((host, port)) => match port.strip_prefix(':') {
                Some(port) => (host, Some(port)),
                None => return false,
            },
            None => return false,
        }
    } else {
        match value.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (value, None),
        }
    };
    if let Some(port) = port {
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return false;
        }
    }
    matches!(
        host.to_ascii_lowercase().trim_end_matches('.'),
        "127.0.0.1" | "localhost" | "::1"
    )
}

/// Percent-decode a URL path. Invalid escapes/UTF-8/control
/// characters are rejected rather than guessed at.
fn percent_decode_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = raw.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    if decoded.chars().any(char::is_control) {
        return None;
    }
    Some(decoded)
}

fn run_ui(args: &[String]) {
    const USAGE: &str = "matd ui --capsule <file> [--port 1421] [--dist ui/dist]";
    let mut capsule: Option<PathBuf> = None;
    let mut port: u16 = 1421;
    let mut dist = PathBuf::from("ui/dist");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--capsule" => {
                capsule = Some(PathBuf::from(flag_value(args, i, USAGE)));
                i += 2;
            }
            "--port" => {
                port = flag_port(args, i, USAGE);
                i += 2;
            }
            "--dist" => {
                dist = PathBuf::from(flag_value(args, i, USAGE));
                i += 2;
            }
            _ => usage_exit(USAGE),
        }
    }
    let capsule = capsule.or_else(|| {
        matd::progress::load()
            .last_capsule
            .map(PathBuf::from)
            .filter(|p| p.exists())
    });
    if let Some(path) = &capsule {
        matd::progress::remember(Some(&path.to_string_lossy()), None, None);
    }
    let session_json = match &capsule {
        Some(path) => {
            let session = load_capsule(path).unwrap_or_else(|e| {
                eprintln!("failed to load capsule {}: {e}", path.display());
                std::process::exit(1);
            });
            session_to_json(&session, &format!("capsule: {}", path.display())).to_string()
        }
        None => session_to_json(&Session::default(), "empty session").to_string(),
    };
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| {
        eprintln!("cannot listen on 127.0.0.1:{port}: {e}");
        std::process::exit(1);
    });
    // Per-run token: the session JSON is the whole recording;
    // loopback alone would let any local process (or a website
    // via rebinding) read it. The printed URL carries the
    // token once, then an HttpOnly cookie carries it.
    let ui_token = std::sync::Arc::new(matd::token::token_from_env_or_generate("MATD_UI_TOKEN"));
    println!("MATD timeline UI: http://127.0.0.1:{port}/?token={ui_token}  (Ctrl-C to stop)");
    let session_json = std::sync::Arc::new(session_json);
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        // One slow client must not block everyone else.
        let session_json = std::sync::Arc::clone(&session_json);
        let ui_token = std::sync::Arc::clone(&ui_token);
        let dist = dist.clone();
        std::thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let Ok(cloned) = stream.try_clone() else {
                return;
            };
            let mut reader = BufReader::new(cloned);
            let Some(request_line) = read_line_capped(&mut reader, 8192) else {
                return;
            };
            let mut headers = String::new();
            loop {
                let Some(line) = read_line_capped(&mut reader, 8192) else {
                    return;
                };
                if line == "\r\n" || line == "\n" {
                    break;
                }
                headers.push_str(&line);
                if headers.len() > 64 * 1024 {
                    return;
                }
            }
            if !host_is_loopback(&headers) {
                let _ = stream.write_all(
                    b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                );
                return;
            }
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let raw_path = parts.next().unwrap_or("/");
            let head_only = method == "HEAD";
            let query = raw_path.split_once('?').map(|(_, q)| q).unwrap_or("");
            let query_token = query.split('&').find_map(|pair| {
                pair.split_once('=')
                    .filter(|(key, _)| *key == "token")
                    .map(|(_, value)| value)
            });
            let cookie_token = headers.lines().find_map(|line| {
                let (key, cookies) = line.split_once(':')?;
                if !key.trim().eq_ignore_ascii_case("cookie") {
                    return None;
                }
                cookies.split(';').find_map(|pair| {
                    pair.trim()
                        .split_once('=')
                        .filter(|(name, _)| *name == "matd_token")
                        .map(|(_, value)| value)
                })
            });
            let authed = query_token.is_some_and(|v| matd::token::token_matches(v, &ui_token))
                || cookie_token.is_some_and(|v| matd::token::token_matches(v, &ui_token));
            if !authed {
                let body =
                    b"MATD: open the URL printed by `matd ui` (it contains the access token)";
                let header = format!(
                    "HTTP/1.1 401 Unauthorized\r\ncontent-type: text/plain\r\ncontent-length: {}\r\ncache-control: no-store\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                if !head_only {
                    let _ = stream.write_all(body);
                }
                return;
            }
            let (status, content_type, body): (&str, &str, Vec<u8>) =
                if method != "GET" && !head_only {
                    (
                        "405 Method Not Allowed",
                        "text/plain",
                        b"method not allowed".to_vec(),
                    )
                } else {
                    let raw_path = raw_path.split('?').next().unwrap_or("/");
                    match percent_decode_path(raw_path) {
                        None => ("400 Bad Request", "text/plain", b"bad path".to_vec()),
                        Some(path) if path == "/api/session" => (
                            "200 OK",
                            "application/json",
                            session_json.as_bytes().to_vec(),
                        ),
                        Some(path) => {
                            let relative = if path == "/" {
                                "index.html".to_string()
                            } else {
                                path.trim_start_matches('/').to_string()
                            };
                            serve_ui_asset(&dist, &relative)
                        }
                    }
                };
            let header = format!(
                "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nx-content-type-options: nosniff\r\ncache-control: no-store\r\nset-cookie: matd_token={ui_token}; HttpOnly; SameSite=Strict; Path=/\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            if !head_only {
                let _ = stream.write_all(&body);
            }
        });
    }
}

/// Serve one static UI asset from `dist`, falling back to the
/// embedded copy. The on-disk path must stay inside the
/// canonical dist directory: `..`, absolute paths, Windows
/// drive paths (`/C:/...`, where Path::join discards dist),
/// and symlinks pointing outside are all refused.
fn serve_ui_asset(dist: &std::path::Path, relative: &str) -> (&'static str, &'static str, Vec<u8>) {
    let content_type = |name: &str| {
        if name.ends_with(".html") {
            "text/html; charset=utf-8"
        } else if name.ends_with(".js") {
            "text/javascript"
        } else if name.ends_with(".css") {
            "text/css"
        } else if name.ends_with(".svg") {
            "image/svg+xml"
        } else {
            "application/octet-stream"
        }
    };
    let relative_path = std::path::Path::new(relative);
    let unsafe_path = relative.is_empty()
        || relative.contains('\\')
        || relative_path.is_absolute()
        || relative_path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        });
    if unsafe_path {
        return ("400 Bad Request", "text/plain", b"bad path".to_vec());
    }
    // Embedded assets win: a stale ui/dist folder next to the
    // binary must never shadow the shipped UI (it once served an
    // old index.html without the favicon). Dist only fills gaps.
    if let Some(bytes) = embedded_asset(relative) {
        return ("200 OK", content_type(relative), bytes.to_vec());
    }
    if let (Ok(dist_canonical), Ok(target_canonical)) = (
        std::fs::canonicalize(dist),
        std::fs::canonicalize(dist.join(relative_path)),
    ) {
        if target_canonical.starts_with(&dist_canonical) && target_canonical.is_file() {
            if let Ok(bytes) = std::fs::read(&target_canonical) {
                return ("200 OK", content_type(relative), bytes);
            }
        } else if target_canonical.exists() {
            return ("400 Bad Request", "text/plain", b"bad path".to_vec());
        }
    }
    match embedded_asset(relative) {
        // Single-binary install: the UI is embedded,
        // no Node and no dist folder needed.
        Some(bytes) => ("200 OK", content_type(relative), bytes.to_vec()),
        None => (
            "404 Not Found",
            "text/plain",
            format!("not found: {}", sanitize_terminal(relative)).into_bytes(),
        ),
    }
}

/// `matd import-events <events.jsonl> --capsule <path>`
/// Merge framework-adapter events (JSON lines: agent, kind,
/// parents as line indexes, payload) into a capsule, creating it
/// if needed. Adapter events carry internal state the proxy cannot
/// see; they are labeled source=adapter in the payload.
fn run_import_events(args: &[String]) {
    let mut events_path: Option<PathBuf> = None;
    let mut capsule: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--capsule" => {
                capsule = Some(PathBuf::from(flag_value(
                    args,
                    i,
                    "matd import-events <events.jsonl> --capsule <path>",
                )));
                i += 2;
            }
            other if !other.starts_with("--") && events_path.is_none() => {
                events_path = Some(PathBuf::from(other));
                i += 1;
            }
            _ => usage_exit("matd import-events <events.jsonl> --capsule <path>"),
        }
    }
    let (Some(events_path), Some(capsule)) = (events_path, capsule) else {
        eprintln!("usage: matd import-events <events.jsonl> --capsule <path>");
        std::process::exit(2);
    };
    let mut session = if capsule.exists() {
        load_capsule(&capsule).unwrap_or_else(|e| {
            eprintln!("failed to load capsule {}: {e}", capsule.display());
            std::process::exit(1);
        })
    } else {
        Session::default()
    };
    let offset = session.dag.len() as u64;
    let text = {
        let mut buf = String::new();
        let read = std::fs::File::open(&events_path)
            .and_then(|file| file.take(64 * 1024 * 1024 + 1).read_to_string(&mut buf));
        match read {
            Ok(_) if buf.len() <= 64 * 1024 * 1024 => buf,
            Ok(_) => {
                eprintln!("events file too large (64MB cap)");
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("failed to read {}: {e}", events_path.display());
                std::process::exit(1);
            }
        }
    };
    let mut imported = 0usize;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let record: Value = serde_json::from_str(line).unwrap_or_else(|e| {
            eprintln!("invalid JSON in events file: {e}");
            std::process::exit(1);
        });
        if !record.is_object() {
            eprintln!("invalid event record (expected a JSON object per line)");
            std::process::exit(1);
        }
        let agent_owned: String = sanitize_terminal(record["agent"].as_str().unwrap_or("agent"))
            .chars()
            .take(128)
            .collect();
        let agent = if agent_owned.trim().is_empty() {
            "agent"
        } else {
            agent_owned.trim()
        };
        let kind_owned: String =
            sanitize_terminal(record["kind"].as_str().unwrap_or("adapter:event"))
                .chars()
                .take(128)
                .collect();
        let kind = if kind_owned.trim().is_empty() {
            "adapter:event"
        } else {
            kind_owned.trim()
        };
        if !record["parents"].is_null() && !record["parents"].is_array() {
            eprintln!("invalid parents in events file: not an array");
            std::process::exit(1);
        }
        let mut parents: Vec<u64> = record["parents"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .map(|item| {
                        let parent = item.as_u64().unwrap_or_else(|| {
                            eprintln!("invalid parent in events file: {item}");
                            std::process::exit(1);
                        });
                        if (parent as usize) >= imported {
                            // A parent pointing at itself or the
                            // future would corrupt causality.
                            // Silently dropping it hides bad data.
                            eprintln!("parent {parent} does not refer to an earlier event");
                            std::process::exit(1);
                        }
                        parent + offset
                    })
                    .collect()
            })
            .unwrap_or_default();
        parents.sort_unstable();
        parents.dedup();
        let mut payload = record["payload"].clone();
        if payload.is_null() {
            payload = json!({});
        }
        if let Some(map) = payload.as_object_mut() {
            map.entry("source".to_string())
                .or_insert_with(|| json!("adapter"));
        }
        session.dag.record(agent, kind, &parents, payload);
        imported += 1;
    }
    if imported > 0 {
        // Only claim the adapter channel when it delivered.
        session
            .coverage
            .set("adapter", matd::coverage::ChannelStatus::Intercepted);
    }
    match save_capsule(&session, &capsule, true) {
        Ok(report) => println!(
            "imported {imported} adapter events into {} ({} bytes, {} redactions)",
            report.path.display(),
            report.capsule_bytes,
            report.redactions
        ),
        Err(e) => {
            eprintln!("failed to save capsule: {e}");
            std::process::exit(1);
        }
    }
}

fn run_demo() {
    let mut dag = Dag::new();
    let mut store = SharedStore::new();

    let seed = dag.record("system", "seed", &[], json!({"file": "config.txt"}));
    store.write("config.txt", dag.get(seed).unwrap(), json!("version-1"));

    let a_write = dag.record("A", "write_file", &[seed], json!({"file": "config.txt"}));
    store.write("config.txt", dag.get(a_write).unwrap(), json!("version-2"));

    let b_read = dag.record("B", "read_file", &[a_write], json!({"file": "config.txt"}));
    let (_, seen) = store
        .read_as_of("config.txt", &dag.get(b_read).unwrap().clock)
        .expect("B sees a version");
    println!("B read: {seen} (causally pinned to A's write)");

    let charge = EffectRequest {
        method: "POST".into(),
        target: "https://api.stripe.com/v1/charges".into(),
        body: json!({"amount": 2000, "currency": "usd", "timestamp": 111}),
        class: EffectClass::Dangerous,
        ..Default::default()
    };
    let live_calls = Cell::new(0);
    let mut gateway = EffectGateway::new();
    let live = |_: &EffectRequest| {
        live_calls.set(live_calls.get() + 1);
        EffectResponse {
            status: 200,
            body: json!({"id": "ch_123", "paid": true}),
            ..Default::default()
        }
    };
    let first = gateway.execute(GatewayMode::Record, &charge, live);
    println!("record: {first:?}");

    let mut replay_charge = charge.clone();
    replay_charge.body = json!({"amount": 2000, "currency": "usd", "timestamp": 999});
    let second = gateway.execute(GatewayMode::Replay, &replay_charge, live);
    println!("replay: {second:?}");
    println!("real charges executed: {}", live_calls.get());

    // Silence unused-import warning for Read in some builds.
    let _ = std::io::empty().read(&mut []);
    println!("deterministic order: {:?}", dag.deterministic_order());
    println!();
    println!("Demo story: Planner AI assigns work, Coder AI breaks config.txt,");
    println!("Mailer AI is about to email everyone. Rewind before the email:");
    println!("  matd demo-capsule demo.matd");
    println!("  matd ui --capsule demo.matd");
    println!("No API key needed; everything above ran on recorded data.");
}
