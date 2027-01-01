use matd::dag::{Dag, SharedStore};
use matd::effects::{EffectClass, EffectGateway, EffectRequest, EffectResponse, GatewayMode};
use matd::mcp::McpRelay;
use matd::snapshot::CasStore;
use matd::storage::{
    load_capsule, save_capsule, save_capsule_with_options, session_to_json, SaveOptions, Session,
};
use serde_json::{json, Value};

mod cli_fakes;
mod cli_servers;
use cli_fakes::{run_fake_http_server, run_fake_mcp_server};
use cli_servers::{run_otel, run_ui};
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
        Some("db-sandbox") => run_db_sandbox(&args[2..]),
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

/// Claim the single allowed `--mode` occurrence. A second
/// `--mode` must be a usage error, never last-wins:
/// `--mode replay ... --mode record` quietly turning a replay
/// into a live recording is exactly the accident flag_mode
/// exists to prevent. Returns false on a duplicate.
fn take_mode(seen: &mut bool) -> bool {
    if *seen {
        false
    } else {
        *seen = true;
        true
    }
}

/// One db-sandbox meta-command, parsed strictly: `.rewind`
/// needs exactly one numeric step, the no-argument commands
/// reject trailing garbage (`.commit junk` must not commit),
/// and anything else is an error the caller prints instead of
/// guessing (garbage used to rewind to step 0 silently).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MetaCommand {
    Quit,
    Recorded,
    Commit,
    Discard,
    Rewind(usize),
}

fn parse_meta_command(meta: &str) -> Result<MetaCommand, String> {
    let mut parts = meta.split_whitespace();
    let command = match parts.next() {
        Some("quit") => MetaCommand::Quit,
        Some("recorded") => MetaCommand::Recorded,
        Some("commit") => MetaCommand::Commit,
        Some("discard") => MetaCommand::Discard,
        Some("rewind") => {
            let step = parts
                .next()
                .ok_or_else(|| ".rewind needs a step: .rewind <step>".to_string())?
                .parse::<usize>()
                .map_err(|_| ".rewind step must be a non-negative number".to_string())?;
            MetaCommand::Rewind(step)
        }
        _ => {
            return Err(
                "unknown meta-command; .rewind <step>/.recorded/.commit/.discard/.quit".to_string(),
            )
        }
    };
    if parts.next().is_some() {
        return Err(format!(
            "unexpected extra argument; usage: .{}",
            match command {
                MetaCommand::Rewind(_) => "rewind <step>",
                MetaCommand::Quit => "quit",
                MetaCommand::Recorded => "recorded",
                MetaCommand::Commit => "commit",
                MetaCommand::Discard => "discard",
            }
        ));
    }
    Ok(command)
}

/// Validate a `.rewind` step against what is actually
/// recorded: rewinding past the end used to print success
/// while doing nothing.
fn check_rewind_step(step: usize, recorded: usize) -> Result<usize, String> {
    if step > recorded {
        Err(format!(
            ".rewind {step} is past the end ({recorded} recorded)"
        ))
    } else {
        Ok(step)
    }
}

/// Strip terminal control/format characters from untrusted
/// capsule fields before printing them (escape-sequence
/// injection via a shared/crafted capsule).
fn sanitize_terminal(text: &str) -> String {
    matd::util::strip_unsafe_display(text)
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

/// Outcome of one wrapped live run (matd run / dream variant /
/// chaos branch): the session the proxy recorded into, plus
/// how the child ended.
struct WrapOutcome {
    exit_code: Option<i32>,
    signal: Option<i32>,
    timed_out: bool,
    session: std::sync::Arc<std::sync::Mutex<Session>>,
    stdout_tail: String,
}

/// Run `command` behind the interception proxy with the same
/// environment injection as `matd run`. Used by run_wrap
/// (inherit output, no timeout) and by live dream/chaos
/// (captured output, per-run timeout, fault injection).
/// Fails closed if the proxy never comes up: launching the
/// child anyway could execute live side effects the developer
/// believed were replayed.
#[allow(clippy::too_many_arguments)]
fn execute_wrapped(
    command: &[String],
    session: Session,
    mode: GatewayMode,
    shield: bool,
    fault: Option<matd::chaos::Fault>,
    capsule: &std::path::Path,
    frozen: &matd::vclock::FrozenEnvironment,
    extra_env: &[(String, String)],
    timeout: Option<std::time::Duration>,
    capture: bool,
) -> Result<WrapOutcome, String> {
    let session = std::sync::Arc::new(std::sync::Mutex::new(session));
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
    let proxy_token = matd::token::generate_token();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let config = matd::proxy::ProxyConfig {
        addr: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        mode,
        agent: "agent".to_string(),
        ca_cert: ca_cert.clone(),
        ca_key: base_dir.join("matd-ca-key.pem"),
        shield,
        auth_token: Some(proxy_token.clone()),
        fault,
        shutdown: Some(shutdown_rx),
    };
    let proxy_session = session.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _ = runtime.block_on(matd::proxy::run_proxy(config, proxy_session));
    });
    let mut proxy_up = false;
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            proxy_up = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if !proxy_up {
        let _ = shutdown_tx.send(());
        return Err(format!(
            "MATD proxy did not start on 127.0.0.1:{port}; not launching the command (fail closed)"
        ));
    }
    let proxy_url = format!("http://matd:{proxy_token}@127.0.0.1:{port}");
    let base_url = format!("http://127.0.0.1:{port}/t/{proxy_token}");
    let mut child = Command::new(&command[0]);
    child.args(&command[1..]);
    for (key, value) in frozen.env_pairs() {
        child.env(key, value);
    }
    for (key, value) in extra_env {
        child.env(key, value);
    }
    child
        .env("HTTPS_PROXY", &proxy_url)
        .env("HTTP_PROXY", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("OPENAI_BASE_URL", format!("{base_url}/openai/v1"))
        .env("ANTHROPIC_BASE_URL", format!("{base_url}/anthropic"))
        .env("SSL_CERT_FILE", &ca_cert)
        .env("REQUESTS_CA_BUNDLE", &ca_cert)
        .env("CURL_CA_BUNDLE", &ca_cert)
        .env("NODE_EXTRA_CA_CERTS", &ca_cert)
        .env("ALL_PROXY", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env("MATD_CAPSULE", capsule)
        .env("NO_PROXY", "")
        .env("no_proxy", "");
    if capture {
        child
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }
    let mut child = child
        .spawn()
        .map_err(|e| format!("failed to run {:?}: {e}", command[0]))?;
    // Drain captured output on threads so a chatty agent
    // cannot deadlock on a full pipe; keep only the tail.
    // Channel, not join(): a grandchild inheriting the pipe
    // must not hang scoring after the child itself exited.
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            let mut tail: Vec<u8> = Vec::new();
            if let Some(mut pipe) = pipe {
                let mut buf = [0u8; 8192];
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            tail.extend_from_slice(&buf[..n]);
                            if tail.len() > 65_536 {
                                let cut = tail.len() - 65_536;
                                tail.drain(..cut);
                            }
                        }
                    }
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&tail).into_owned());
        });
        rx
    };
    let stdout_thread = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let stderr_thread = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let started = std::time::Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if let Some(limit) = timeout {
                    if started.elapsed() > limit {
                        timed_out = true;
                        let _ = child.kill();
                        break child.wait().map_err(|e| e.to_string())?;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    // Let in-flight proxy responses land before scoring.
    std::thread::sleep(std::time::Duration::from_millis(300));
    let _ = shutdown_tx.send(());
    let grace = std::time::Duration::from_secs(2);
    let stdout_tail = stdout_thread.recv_timeout(grace).unwrap_or_default();
    let _ = stderr_thread.recv_timeout(grace);
    #[cfg(unix)]
    let signal = {
        use std::os::unix::process::ExitStatusExt;
        status.signal()
    };
    #[cfg(not(unix))]
    let signal = None;
    Ok(WrapOutcome {
        exit_code: status.code(),
        signal,
        timed_out,
        session,
        stdout_tail,
    })
}

/// Frozen environment recorded in the capsule, or a fresh one
/// seeded deterministically for dream/chaos branches.
fn frozen_for(session: &Session, seed: u64) -> matd::vclock::FrozenEnvironment {
    session
        .attachments
        .get("frozen-environment.json")
        .and_then(|bytes| matd::vclock::FrozenEnvironment::from_json(bytes))
        .unwrap_or_else(|| matd::vclock::FrozenEnvironment::capture_now(seed))
}

/// Optional agent result file (MATD_RESULT_FILE): JSON object
/// {agent, kind, payload} or {tokens, cost_usd, ...}. Lets a
/// live run report its outcome/cost for pin scoring even when
/// it made no intercepted HTTP calls.
///
/// Trust boundary: the file is written by the agent under
/// test, so it is self-reported, never verified. It therefore
/// cannot impersonate another agent or event kind — the event
/// is always agent `agent`, kind `matd:result`, with the
/// claimed identity preserved inside the payload and a
/// `matd_self_reported` marker scoring and the PR draft use.
/// It can satisfy only pins that explicitly target
/// `matd:result`. Token/cost numbers are clamped.
fn result_event(path: &std::path::Path) -> Option<matd::dag::Event> {
    // Refuse symlinks/non-files: the child was handed a private
    // regular file; a swapped-in link must not make MATD read
    // some other file as the result.
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return None;
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(1_000_001)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() > 1_000_000 || text.trim().is_empty() {
        return None;
    }
    let value: Value = serde_json::from_str(&text).ok()?;
    let claimed_agent = matd::util::clean_label(
        value
            .get("agent")
            .and_then(Value::as_str)
            .unwrap_or("agent"),
        "agent",
    );
    let claimed_kind = matd::util::clean_label(
        value
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("matd:result"),
        "matd:result",
    );
    let payload = value
        .get("payload")
        .cloned()
        .unwrap_or_else(|| value.clone());
    let mut payload = match payload {
        Value::Object(map) => Value::Object(map),
        other => json!({"value": other}),
    };
    clamp_result_numbers(&mut payload);
    if let Value::Object(map) = &mut payload {
        map.insert("matd_self_reported".to_string(), json!(true));
        map.insert("matd_claimed_agent".to_string(), json!(claimed_agent));
        map.insert("matd_claimed_kind".to_string(), json!(claimed_kind));
    }
    let mut dag = matd::dag::Dag::new();
    dag.record("agent", "matd:result", &[], payload);
    dag.events().first().cloned()
}

/// Clamp self-reported token/cost/duration numbers (top level
/// and nested `usage`) to sane ceilings; negative or
/// non-finite values are removed rather than scored.
fn clamp_result_numbers(payload: &mut Value) {
    const TOKEN_KEYS: &[&str] = &[
        "tokens",
        "total_tokens",
        "input_tokens",
        "output_tokens",
        "prompt_tokens",
        "completion_tokens",
    ];
    fn clamp_scope(scope: &mut serde_json::Map<String, Value>) {
        for key in TOKEN_KEYS {
            if let Some(value) = scope.get_mut(*key) {
                let parsed = value
                    .as_f64()
                    .or_else(|| value.as_str().and_then(|s| s.trim().parse::<f64>().ok()));
                match parsed {
                    Some(n) if n.is_finite() && n >= 0.0 => {
                        *value = json!((n as u64).min(10_000_000));
                    }
                    _ => {
                        scope.remove(*key);
                    }
                }
            }
        }
        for (key, cap) in [("cost_usd", 10_000.0), ("cost", 10_000.0)] {
            if let Some(value) = scope.get_mut(key) {
                let parsed = value
                    .as_f64()
                    .or_else(|| value.as_str().and_then(|s| s.trim().parse::<f64>().ok()));
                match parsed {
                    Some(n) if n.is_finite() && n >= 0.0 => {
                        *value = json!(n.min(cap));
                    }
                    _ => {
                        scope.remove(key);
                    }
                }
            }
        }
    }
    if let Value::Object(map) = payload {
        clamp_scope(map);
        if let Some(Value::Object(usage)) = map.get_mut("usage") {
            clamp_scope(usage);
        }
    }
}

/// Create a private temp file for one dream/chaos run and
/// return its path. The name carries a random token and the
/// file is created with `create_new` (0600 on Unix): a
/// predictable name in a shared temp dir would let another
/// local user pre-plant a symlink and have the prompt write
/// (or the agent's result write) land in an arbitrary file,
/// or read the prompt/result.
fn create_temp_run_file(
    tag: &str,
    index: usize,
    contents: Option<&str>,
) -> Result<PathBuf, String> {
    for _ in 0..16 {
        let token = matd::token::generate_token();
        let path = std::env::temp_dir().join(format!(
            "matd-{tag}-{}-{index}-{}.tmp",
            std::process::id(),
            &token[..16.min(token.len())]
        ));
        match create_private_file(&path, contents) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot create temp file {}: {e}", path.display())),
        }
    }
    Err("cannot create a unique temp file".to_string())
}

/// Create `path` exclusively (never following a symlink, never
/// truncating an existing file), 0600 on Unix, with optional
/// initial contents.
fn create_private_file(path: &std::path::Path, contents: Option<&str>) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if let Some(contents) = contents {
        file.write_all(contents.as_bytes())?;
    }
    Ok(())
}

/// `matd chaos <capsule> [--at <step>] [--branches 20]
///   [--seed 42] [--timeout 120] [-- <command...>]`
/// With a command, every branch really runs the agent through
/// the replay proxy with its fault injected into the first
/// intercepted request, and outcomes are measured. Without a
/// command, only the deterministic plan is printed.
fn run_chaos(args: &[String]) {
    const USAGE: &str =
        "matd chaos <capsule> [--at <step>] [--branches 20] [--seed 42] [--timeout 120] [-- <command...>]";
    let mut capsule: Option<PathBuf> = None;
    let mut at = 0usize;
    let mut branches = 20usize;
    let mut seed = 42u64;
    let mut timeout_secs = 120u64;
    let mut command: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--at" => {
                at = flag_parse(args, i, USAGE);
                i += 2;
            }
            "--branches" => {
                branches = flag_parse::<usize>(args, i, USAGE).min(1000);
                i += 2;
            }
            "--seed" => {
                seed = flag_parse(args, i, USAGE);
                i += 2;
            }
            "--timeout" => {
                timeout_secs = flag_parse::<u64>(args, i, USAGE).clamp(1, 3600);
                i += 2;
            }
            "--" => {
                command = args[i + 1..].to_vec();
                break;
            }
            _ if args[i].starts_with("--") || capsule.is_some() => usage_exit(USAGE),
            _ => {
                capsule = Some(PathBuf::from(&args[i]));
                i += 1;
            }
        }
    }
    let Some(capsule) = capsule else {
        eprintln!("usage: {USAGE}");
        std::process::exit(2);
    };
    if branches == 0 {
        eprintln!("--branches must be at least 1");
        std::process::exit(2);
    }
    let session = load_capsule(&capsule).unwrap_or_else(|e| {
        eprintln!("failed to load capsule: {e}");
        std::process::exit(1);
    });
    let plan = matd::chaos::plan_branches(at, branches, seed);
    let mut out = String::new();
    if command.is_empty() {
        out.push_str(&format!(
            "chaos plan only (no command given, nothing was run): {} branches from step {} (seed {})
",
            branches, at, seed
        ));
        for branch in &plan {
            let (status, _) = branch.fault.injected_response();
            out.push_str(&format!(
                "  branch {:<3} inject {:<18} -> HTTP {}
",
                branch.index,
                branch.fault.name(),
                status
            ));
        }
        out.push_str(
            "run it for measured outcomes: matd chaos <capsule> -- <your agent command>
",
        );
        let _ = std::io::stdout().write_all(out.as_bytes());
        return;
    }
    out.push_str(&format!(
        "chaos live: running {} branches from step {} (seed {}), fault injected into each run's first intercepted request
",
        branches, at, seed
    ));
    let baseline = session.dag.events().len();
    let mut outcomes = Vec::new();
    for branch in &plan {
        let result_file = match create_temp_run_file("chaos-result", branch.index, None) {
            Ok(path) => path,
            Err(e) => {
                eprintln!("branch {}: {e}", branch.index);
                outcomes.push((branch.clone(), matd::chaos::BranchOutcome::Crashed));
                continue;
            }
        };
        let extra_env = vec![
            ("MATD_CHAOS".to_string(), "1".to_string()),
            (
                "MATD_CHAOS_FAULT".to_string(),
                branch.fault.name().to_string(),
            ),
            ("MATD_CHAOS_BRANCH".to_string(), branch.index.to_string()),
            ("MATD_CHAOS_SEED".to_string(), branch.seed.to_string()),
            (
                "MATD_RESULT_FILE".to_string(),
                result_file.to_string_lossy().into_owned(),
            ),
        ];
        let outcome = execute_wrapped(
            &command,
            session.clone(),
            GatewayMode::Replay,
            false,
            Some(branch.fault),
            &capsule,
            &frozen_for(&session, branch.seed),
            &extra_env,
            Some(std::time::Duration::from_secs(timeout_secs)),
            true,
        );
        let (exit_code, timed_out, kinds, targets) = match outcome {
            Ok(run) => {
                let guard = run.session.lock().unwrap_or_else(|e| e.into_inner());
                let new_events = &guard.dag.events()[baseline.min(guard.dag.events().len())..];
                let kinds: Vec<String> = new_events.iter().map(|e| e.kind.clone()).collect();
                let targets: Vec<String> = new_events
                    .iter()
                    .filter_map(|e| {
                        e.payload
                            .get("target")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .collect();
                (run.exit_code, run.timed_out, kinds, targets)
            }
            Err(e) => {
                eprintln!("branch {} failed to launch: {e}", branch.index);
                (None, false, Vec::new(), Vec::new())
            }
        };
        let _ = std::fs::remove_file(&result_file);
        let measured = matd::chaos::classify_live(exit_code, timed_out, &kinds, &targets);
        out.push_str(&format!(
            "  branch {:<3} inject {:<18} -> {:?} (exit {}, {} events)
",
            branch.index,
            branch.fault.name(),
            measured,
            exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "killed".into()),
            kinds.len()
        ));
        outcomes.push((branch.clone(), measured));
    }
    let report = matd::chaos::ChaosReport::from_outcomes(&outcomes);
    out.push_str(&format!(
        "
health report (measured): {}
",
        report.summary()
    ));
    for finding in &report.findings {
        out.push_str(&format!(
            "  ! {}
",
            sanitize_terminal(finding)
        ));
    }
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

/// `matd dream <capsule> [--at <step>] [--variants 50]
///   [--timeout 120] [--offline] [-- <command...>]`
/// Counterfactual self-improvement. With a command, each
/// variant is really run through the replay proxy (recorded
/// effects answer from tape; a changed dangerous request
/// breakpoints instead of executing), the events that run
/// produced are scored against pins + cost, and the cheapest
/// perfect variant becomes the PR draft. The command reads
/// the variant prompt from $MATD_VARIANT_PROMPT_FILE (also
/// $MATD_VARIANT_PROMPT when small), $MATD_VARIANT_INDEX and
/// $MATD_VARIANT_STRATEGY, and may write $MATD_RESULT_FILE
/// JSON ({agent, kind, payload, tokens, cost_usd}) to report
/// its outcome. Variants run sequentially so they cannot
/// race each other in the workspace. `--offline` keeps the
/// old recorded-branch scoring, labeled as not live.
/// Variant generation uses the owner's plugged-in
/// meta-optimizer when configured (MATD_OPTIMIZER_URL +
/// MATD_OPTIMIZER_MODEL [+ MATD_OPTIMIZER_API_KEY], or
/// MATD_OPTIMIZER_COMMAND; --optimizer-* flags override the
/// environment), else deterministic fixed strategies; the
/// printed note says which source produced the variants.
fn run_dream(args: &[String]) {
    const USAGE: &str = "matd dream <capsule> [--at <step>] [--variants 50] [--timeout 120] [--offline] [--optimizer-url <url> --optimizer-model <model> | --optimizer-command \"<cmd>\"] [-- <command...>]";
    let mut capsule: Option<PathBuf> = None;
    let mut at = 0usize;
    let mut variants = 50usize;
    let mut timeout_secs = 120u64;
    let mut offline = false;
    let mut optimizer = matd::optimizer::OptimizerConfig::from_env();
    let mut command: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--at" => {
                at = flag_parse(args, i, USAGE);
                i += 2;
            }
            "--variants" => {
                variants = flag_parse::<usize>(args, i, USAGE).min(500);
                i += 2;
            }
            "--timeout" => {
                timeout_secs = flag_parse::<u64>(args, i, USAGE).clamp(1, 3600);
                i += 2;
            }
            "--offline" => {
                offline = true;
                i += 1;
            }
            "--optimizer-url" => {
                optimizer.url = Some(flag_value(args, i, USAGE));
                i += 2;
            }
            "--optimizer-model" => {
                optimizer.model = Some(flag_value(args, i, USAGE));
                i += 2;
            }
            "--optimizer-command" => {
                let text = flag_value(args, i, USAGE);
                optimizer.command = Some(matd::util::split_command(&text).unwrap_or_else(|e| {
                    eprintln!("--optimizer-command: {e}");
                    std::process::exit(2);
                }));
                i += 2;
            }
            "--" => {
                command = args[i + 1..].to_vec();
                break;
            }
            _ if args[i].starts_with("--") || capsule.is_some() => usage_exit(USAGE),
            _ => {
                capsule = Some(PathBuf::from(&args[i]));
                i += 1;
            }
        }
    }
    let Some(capsule) = capsule else {
        eprintln!("usage: {USAGE}");
        std::process::exit(2);
    };
    if variants == 0 {
        eprintln!("--variants must be at least 1");
        std::process::exit(2);
    }
    if offline && !command.is_empty() {
        eprintln!("--offline and a live command contradict each other; pick one");
        std::process::exit(2);
    }
    if !offline && command.is_empty() {
        eprintln!(
            "dream needs your agent command to really run variants:
  matd dream {} --at {at} --variants {variants} -- <your agent command>
(or --offline to only score against the recording, no live run)",
            capsule.display()
        );
        std::process::exit(2);
    }
    let session = load_capsule(&capsule).unwrap_or_else(|e| {
        eprintln!("failed to load capsule: {e}");
        std::process::exit(1);
    });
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
    if base_prompt.len() > matd::dream::MAX_BASE_PROMPT_BYTES {
        eprintln!(
            "note: recorded base prompt is {} bytes; variants use the first {} bytes",
            base_prompt.len(),
            matd::dream::MAX_BASE_PROMPT_BYTES
        );
    }
    let (generated, generation_note) =
        matd::optimizer::generate_variants_pluggable(&base_prompt, variants, 42, &optimizer);
    println!("{}", sanitize_terminal(&generation_note));
    if offline {
        let results: Vec<_> = generated
            .into_iter()
            .map(|variant| matd::dream::evaluate(variant, session.dag.events(), &pins))
            .collect();
        println!(
            "dreaming offline (scoring only, nothing was run): {} variants from step {}, {} pins",
            results.len(),
            at,
            pins.pins.len()
        );
        println!("{}", matd::dream::pr_draft(at, &results));
        return;
    }
    println!(
        "dreaming live: running {} variants from step {} through the replay proxy, {} pins",
        generated.len(),
        at,
        pins.pins.len()
    );
    let baseline = session.dag.events().len();
    let mut results = Vec::new();
    for variant in generated {
        let prompt_file =
            match create_temp_run_file("dream-prompt", variant.index, Some(&variant.prompt)) {
                Ok(path) => path,
                Err(e) => {
                    eprintln!("variant {}: {e}", variant.index);
                    results.push(matd::dream::evaluate_live(variant, &[], &pins, None, false));
                    continue;
                }
            };
        let result_file = match create_temp_run_file("dream-result", variant.index, None) {
            Ok(path) => path,
            Err(e) => {
                eprintln!("variant {}: {e}", variant.index);
                let _ = std::fs::remove_file(&prompt_file);
                results.push(matd::dream::evaluate_live(variant, &[], &pins, None, false));
                continue;
            }
        };
        let mut extra_env = vec![
            ("MATD_DREAM".to_string(), "1".to_string()),
            ("MATD_VARIANT_INDEX".to_string(), variant.index.to_string()),
            (
                "MATD_VARIANT_STRATEGY".to_string(),
                variant.strategy.clone(),
            ),
            (
                "MATD_VARIANT_PROMPT_FILE".to_string(),
                prompt_file.to_string_lossy().into_owned(),
            ),
            (
                "MATD_RESULT_FILE".to_string(),
                result_file.to_string_lossy().into_owned(),
            ),
        ];
        // Env values have OS size limits; the file is the
        // reliable channel, the env copy is a convenience.
        if variant.prompt.len() < 32_768 {
            extra_env.push(("MATD_VARIANT_PROMPT".to_string(), variant.prompt.clone()));
        }
        let outcome = execute_wrapped(
            &command,
            session.clone(),
            GatewayMode::Replay,
            false,
            None,
            &capsule,
            &frozen_for(&session, 42 + variant.index as u64),
            &extra_env,
            Some(std::time::Duration::from_secs(timeout_secs)),
            true,
        );
        let result = match outcome {
            Ok(run) => {
                let mut branch: Vec<matd::dag::Event> = {
                    let guard = run.session.lock().unwrap_or_else(|e| e.into_inner());
                    guard.dag.events()[baseline.min(guard.dag.events().len())..].to_vec()
                };
                if let Some(event) = result_event(&result_file) {
                    branch.push(event);
                }
                let scored = matd::dream::evaluate_live(
                    variant,
                    &branch,
                    &pins,
                    run.exit_code,
                    run.timed_out,
                );
                if run.exit_code != Some(0) && !run.stdout_tail.trim().is_empty() {
                    eprintln!(
                        "variant {} output tail: {}",
                        scored.variant.index,
                        sanitize_terminal(run.stdout_tail.trim())
                    );
                }
                scored
            }
            Err(e) => {
                eprintln!("variant {} failed to launch: {e}", variant.index);
                matd::dream::evaluate_live(variant, &[], &pins, None, false)
            }
        };
        println!(
            "  variant {:<3} pins {}/{} tokens {} exit {} {}{}",
            result.variant.index,
            result.pins_passed,
            result.pins_total,
            result.tokens,
            result
                .exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "killed".into()),
            if result.timed_out { "(timeout)" } else { "" },
            if result.self_reported_decisive {
                " (pins pass only via self-reported result)"
            } else if result.self_reported {
                " (includes self-reported result)"
            } else {
                ""
            }
        );
        let _ = std::fs::remove_file(&prompt_file);
        let _ = std::fs::remove_file(&result_file);
        results.push(result);
    }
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
    // Either a bare action, or {"action": ..., "downstream":
    // [...]} to preview the recorded next steps too.
    let (action, downstream) = match action.get("action") {
        Some(inner) => (
            inner.clone(),
            action
                .get("downstream")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        ),
        None => (action, Vec::new()),
    };
    let verdict =
        matd::shield::preview(&action, &downstream, &matd::shield::RedLine::defaults(), 3);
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
    let outcome = execute_wrapped(
        &command,
        session,
        mode,
        shield,
        None,
        &capsule,
        &frozen,
        &[],
        None,
        false,
    );
    match outcome {
        Ok(run) => {
            if mode == GatewayMode::Record {
                let mut guard = run.session.lock().unwrap_or_else(|e| e.into_inner());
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
            if let Some(signal) = run.signal {
                std::process::exit(128 + signal);
            }
            std::process::exit(run.exit_code.unwrap_or(1));
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

/// `matd db-sandbox <db.sqlite | postgres://... | redis://...>`
/// Real transaction sandbox over a live connection (SQLite
/// file, Postgres wire protocol, Redis RESP). Reads commands
/// from stdin; writes stay uncommitted/queued. Meta-commands:
/// `.rewind <step>`, `.recorded`, `.commit`, `.discard`,
/// `.quit`. EOF discards: nothing becomes permanent without
/// an explicit `.commit`. Passwords may come from PGPASSWORD /
/// REDISCLI_AUTH instead of the URL.
fn run_db_sandbox(args: &[String]) {
    const USAGE: &str = "matd db-sandbox <db.sqlite|postgres://user@host/db|redis://host:6379/0>";
    if args.len() != 1 {
        usage_exit(USAGE);
    }
    let target = &args[0];
    if target.starts_with("postgres://") || target.starts_with("postgresql://") {
        run_pg_sandbox(target);
    } else if target.starts_with("redis://") || target.starts_with("rediss://") {
        run_redis_sandbox(target);
    } else if target.contains("://") {
        eprintln!(
            "unsupported db-sandbox target scheme; use a SQLite file, postgres:// or redis:// URL"
        );
        std::process::exit(2);
    } else {
        run_sqlite_sandbox(target);
    }
}

fn run_sqlite_sandbox(path: &str) {
    let mut sandbox = matd::txsandbox::SqliteTxSandbox::open(std::path::Path::new(path))
        .unwrap_or_else(|e| {
            eprintln!("cannot open {path}: {e}");
            std::process::exit(1);
        });
    eprintln!(
        "MATD db-sandbox {path}: writes are uncommitted. .rewind <step> / .recorded / .commit / .discard / .quit"
    );
    let stdin = std::io::stdin();
    let mut stdin = stdin.lock();
    // Capped line read: one endless stdin line must not grow
    // memory without bound (statements are capped at 1 MiB in
    // the sandbox classifier anyway).
    while let Some(line) = read_line_capped(&mut stdin, 4 * 1024 * 1024) {
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }
        if let Some(meta) = line.strip_prefix('.') {
            match parse_meta_command(meta) {
                Ok(MetaCommand::Quit) => break,
                Ok(MetaCommand::Recorded) => {
                    for (index, statement) in sandbox.recorded().iter().enumerate() {
                        println!("{index}: {}", sanitize_terminal(statement));
                    }
                }
                Ok(MetaCommand::Rewind(step)) => {
                    match check_rewind_step(step, sandbox.recorded().len())
                        .and_then(|step| sandbox.rewind_to(step).map(|()| step))
                    {
                        Ok(step) => println!("rewound to {step} recorded writes"),
                        Err(e) => eprintln!("error: {e}"),
                    }
                }
                Ok(MetaCommand::Commit) => match sandbox.commit() {
                    Ok(()) => println!("committed (writes are permanent; fresh sandbox open)"),
                    Err(e) => eprintln!("commit failed: {e}"),
                },
                Ok(MetaCommand::Discard) => match sandbox.discard() {
                    Ok(()) => println!("discarded (database untouched; fresh sandbox open)"),
                    Err(e) => eprintln!("discard failed: {e}"),
                },
                Err(e) => eprintln!("error: {e}"),
            }
            continue;
        }
        let head = line
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        if matches!(head.as_str(), "SELECT" | "PRAGMA" | "EXPLAIN") {
            match sandbox.query(&line) {
                Ok(rows) => {
                    for row in rows {
                        println!("{}", sanitize_terminal(&row.join(" | ")));
                    }
                }
                Err(e) => eprintln!("error: {e}"),
            }
        } else {
            match sandbox.execute(&line) {
                Ok(Some(changed)) => println!("ok ({changed} rows changed, uncommitted)"),
                Ok(None) => {
                    eprintln!(
                        "blocked: that statement never reaches the database (transaction control, multi-statement, or an effect that escapes the sandbox)"
                    )
                }
                Err(e) => eprintln!("error: {e}"),
            }
        }
    }
    // EOF without .commit: Drop rolls back.
}

fn run_pg_sandbox(url: &str) {
    let config = matd::pgwire::parse_pg_url(url).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2);
    });
    let mut sandbox = matd::pgwire::PgTxSandbox::connect(&config).unwrap_or_else(|e| {
        eprintln!("cannot connect to Postgres: {e}");
        std::process::exit(1);
    });
    eprintln!(
        "MATD db-sandbox postgres://{}@{}/{}: writes are uncommitted. .rewind <step> / .recorded / .commit / .discard / .quit",
        config.user, config.host, config.database
    );
    let stdin = std::io::stdin();
    let mut stdin = stdin.lock();
    // Capped line read: one endless stdin line must not grow
    // memory without bound (statements are capped at 1 MiB in
    // the sandbox classifier anyway).
    while let Some(line) = read_line_capped(&mut stdin, 4 * 1024 * 1024) {
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }
        if let Some(meta) = line.strip_prefix('.') {
            match parse_meta_command(meta) {
                Ok(MetaCommand::Quit) => break,
                Ok(MetaCommand::Recorded) => {
                    for (index, statement) in sandbox.recorded().iter().enumerate() {
                        println!("{index}: {}", sanitize_terminal(statement));
                    }
                }
                Ok(MetaCommand::Rewind(step)) => {
                    match check_rewind_step(step, sandbox.recorded().len())
                        .and_then(|step| sandbox.rewind_to(step).map(|()| step))
                    {
                        Ok(step) => println!("rewound to {step} recorded writes"),
                        Err(e) => eprintln!("error: {e}"),
                    }
                }
                Ok(MetaCommand::Commit) => match sandbox.commit() {
                    Ok(()) => println!("committed (writes are permanent; fresh sandbox open)"),
                    Err(e) => eprintln!("commit failed: {e}"),
                },
                Ok(MetaCommand::Discard) => match sandbox.discard() {
                    Ok(()) => println!("discarded (database untouched; fresh sandbox open)"),
                    Err(e) => eprintln!("discard failed: {e}"),
                },
                Err(e) => eprintln!("error: {e}"),
            }
            continue;
        }
        let head = line
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        if matches!(
            head.as_str(),
            "SELECT" | "EXPLAIN" | "SHOW" | "TABLE" | "VALUES"
        ) {
            match sandbox.query(&line) {
                Ok(rows) => {
                    for row in rows {
                        println!("{}", sanitize_terminal(&row.join(" | ")));
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    if sandbox.tx_aborted() {
                        eprintln!("transaction aborted; .rewind to recover");
                    }
                }
            }
        } else {
            match sandbox.execute(&line) {
                Ok(Some(changed)) => println!("ok ({changed} rows changed, uncommitted)"),
                Ok(None) => {
                    eprintln!(
                        "blocked: that statement never reaches the database (transaction control, multi-statement, or an effect that escapes the sandbox)"
                    )
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    if sandbox.tx_aborted() {
                        eprintln!("transaction aborted; .rewind to recover");
                    }
                }
            }
        }
    }
    // EOF without .commit: Drop rolls back.
}

fn run_redis_sandbox(url: &str) {
    let config = matd::rediswire::parse_redis_url(url).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2);
    });
    let mut sandbox = matd::rediswire::RedisTxSandbox::connect(&config).unwrap_or_else(|e| {
        eprintln!("cannot connect to Redis: {e}");
        std::process::exit(1);
    });
    eprintln!(
        "MATD db-sandbox redis://{}:{}/{}: commands queue in MULTI, nothing executes until .commit (EXEC). \
         Queued reads cannot see queued writes. .rewind <step> / .recorded / .commit / .discard / .quit",
        config.host, config.port, config.database
    );
    let stdin = std::io::stdin();
    let mut stdin = stdin.lock();
    // Capped line read: one endless stdin line must not grow
    // memory without bound (statements are capped at 1 MiB in
    // the sandbox classifier anyway).
    while let Some(line) = read_line_capped(&mut stdin, 4 * 1024 * 1024) {
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }
        if let Some(meta) = line.strip_prefix('.') {
            match parse_meta_command(meta) {
                Ok(MetaCommand::Quit) => break,
                Ok(MetaCommand::Recorded) => {
                    for (index, command) in sandbox.recorded().iter().enumerate() {
                        println!("{index}: {}", sanitize_terminal(&command.join(" ")));
                    }
                }
                Ok(MetaCommand::Rewind(step)) => {
                    match check_rewind_step(step, sandbox.recorded().len())
                        .and_then(|step| sandbox.rewind_to(step).map(|()| step))
                    {
                        Ok(step) => println!("rewound to {step} recorded commands (re-queued)"),
                        Err(e) => eprintln!("error: {e}"),
                    }
                }
                Ok(MetaCommand::Commit) => match sandbox.commit() {
                    Ok(replies) => {
                        for reply in replies {
                            println!("{}", sanitize_terminal(&reply.render()));
                        }
                        println!("committed (EXEC applied; fresh MULTI open)");
                    }
                    Err(e) => eprintln!("commit failed: {e}"),
                },
                Ok(MetaCommand::Discard) => match sandbox.discard() {
                    Ok(()) => println!("discarded (nothing executed; fresh MULTI open)"),
                    Err(e) => eprintln!("discard failed: {e}"),
                },
                Err(e) => eprintln!("error: {e}"),
            }
            continue;
        }
        let command = match matd::util::split_command(&line) {
            Ok(command) => command,
            Err(e) => {
                eprintln!("error: {e}");
                continue;
            }
        };
        match sandbox.execute(&command) {
            Ok(Some(reply)) => println!(
                "{} (queued, not executed)",
                sanitize_terminal(&reply.render())
            ),
            Ok(None) => {
                eprintln!("blocked: transaction/admin/script commands never reach Redis")
            }
            Err(e) => eprintln!("error: {e} (transaction is dirty; .discard or .rewind)"),
        }
    }
    // EOF without .commit: Drop DISCARDs.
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
         \x20 matd chaos <capsule> [--branches 20] [-- <command...>]  live fault branches (plan only without command)\n\
         \x20 matd bundle <capsule> --out <bug.matd> [workspace]  pack whole scene (refuses binary secrets)\n\
         \x20 matd unbundle <bug.matd> [workspace]                 restore scene from one file\n\
         \x20 matd export-test <capsule> --format pytest|vitest [--out <file>]\n\
         \x20 matd profile <capsule>        cost/latency flamegraph + critical path\n\
         \x20 matd dream <capsule> [--variants 50] -- <command...>  run variants live + PR draft (--offline scores only; optimizer via MATD_OPTIMIZER_*)\n\
         \x20 matd shield <action.json>     speculative preview: allow or freeze\n\
         \x20 matd export-dpo <failed.matd> <fixed.matd> [--fork-at <n>] [--out <file.jsonl>]\n\
         \x20 matd run [--capsule <file>] [--replay] -- <command...>  zero-code: wrap any agent program\n\
         \x20 matd otel [--port 4318] [--capsule <file>]  OpenTelemetry receiver\n\
         \x20 matd patch <old> <new> [workspace]  locate prompt + diff\n\
         \x20 matd db-sandbox <db.sqlite|postgres://...|redis://...>  DB sandbox: uncommitted writes, .rewind/.commit/.discard\n\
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
    let mut mode_seen = false;
    let mut capsule: Option<PathBuf> = None;
    let mut agent = "agent".to_string();
    let mut workspace: Option<PathBuf> = None;
    let mut server_cmd: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                if !take_mode(&mut mode_seen) {
                    usage_exit("matd mcp-relay --mode record|replay --capsule <path> [--agent <name>] [--workspace <dir>] -- <server command...>");
                }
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

fn run_proxy_cli(args: &[String]) {
    let mut mode = GatewayMode::Record;
    let mut mode_seen = false;
    let mut capsule: Option<PathBuf> = None;
    let mut port: u16 = 8080;
    let mut agent = "agent".to_string();
    let mut shield = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                if !take_mode(&mut mode_seen) {
                    usage_exit("matd proxy --mode record|replay --capsule <file> --port <n> [--agent <name>] [--shield]");
                }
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
        fault: None,
        shutdown: None,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewind_garbage_is_an_error_not_step_zero() {
        assert_eq!(parse_meta_command("rewind 2"), Ok(MetaCommand::Rewind(2)));
        assert_eq!(parse_meta_command("rewind 0"), Ok(MetaCommand::Rewind(0)));
        for meta in [
            "rewind",
            "rewind abc",
            "rewind -1",
            "rewind 1.5",
            "rewind 1 2",
            "commit junk",
            "discard now",
            "quit please",
            "recorded x",
            "bogus",
            "",
        ] {
            assert!(parse_meta_command(meta).is_err(), "{meta:?}");
        }
        assert_eq!(check_rewind_step(2, 3), Ok(2));
        assert!(check_rewind_step(4, 3).is_err());
    }

    #[test]
    fn duplicate_mode_is_rejected() {
        let mut seen = false;
        assert!(take_mode(&mut seen));
        assert!(!take_mode(&mut seen));
        assert!(!take_mode(&mut seen));
    }

    #[test]
    fn temp_run_files_are_private_and_unique() {
        let first = create_temp_run_file("test-prompt", 0, Some("secret prompt")).unwrap();
        let second = create_temp_run_file("test-prompt", 0, Some("secret prompt")).unwrap();
        assert_ne!(first, second);
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "secret prompt");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&first).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // create_new refuses to follow/truncate an existing path,
        // symlink included.
        assert!(create_private_file(&first, Some("overwrite")).is_err());
        #[cfg(unix)]
        {
            let link = first.with_extension("link");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&first, &link).unwrap();
            assert!(create_private_file(&link, Some("overwrite")).is_err());
            assert_eq!(std::fs::read_to_string(&first).unwrap(), "secret prompt");
            let _ = std::fs::remove_file(&link);
        }
        let _ = std::fs::remove_file(&first);
        let _ = std::fs::remove_file(&second);
    }

    #[test]
    fn result_file_cannot_impersonate_or_inflate() {
        let path = create_temp_run_file("test-result", 0, None).unwrap();
        std::fs::write(
            &path,
            r#"{"agent":"ceo","kind":"message:send","payload":{"ok":true,"tokens":99999999999,"cost_usd":1e9}}"#,
        )
        .unwrap();
        let event = result_event(&path).unwrap();
        assert_eq!(event.agent, "agent");
        assert_eq!(event.kind, "matd:result");
        assert_eq!(event.payload["matd_self_reported"], json!(true));
        assert_eq!(event.payload["matd_claimed_agent"], json!("ceo"));
        assert_eq!(event.payload["matd_claimed_kind"], json!("message:send"));
        assert_eq!(event.payload["tokens"], json!(10_000_000));
        assert_eq!(event.payload["cost_usd"], json!(10_000.0));
        let _ = std::fs::remove_file(&path);
        // Empty result file is no result, not a passing event.
        let empty = create_temp_run_file("test-result", 1, None).unwrap();
        assert!(result_event(&empty).is_none());
        let _ = std::fs::remove_file(&empty);
    }
}
