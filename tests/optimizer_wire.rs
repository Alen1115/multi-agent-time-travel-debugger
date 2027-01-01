//! Meta-optimizer plug-in + Postgres/Redis wire sandboxes.
//! The database tests run against in-process mock servers
//! speaking the real wire protocols (no Postgres/Redis is
//! available in CI); SCRAM math is cross-checked against
//! Python hashlib, MD5 against the RFC 1321 vectors.

use matd::optimizer::{
    generate_variants_pluggable, parse_endpoint, parse_variant_list, OptimizerConfig,
};
use matd::pgwire::{md5_hex, parse_pg_url, scram_proof, PgConfig, PgTxSandbox, SslMode};
use matd::rediswire::{parse_redis_url, RedisConfig, RedisReply, RedisTxSandbox};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

// ---------- crypto / parsing primitives ----------

#[test]
fn md5_rfc1321_vectors() {
    assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        md5_hex(b"The quick brown fox jumps over the lazy dog"),
        "9e107d9d372bb6826bd81d3542a419d6"
    );
    assert_eq!(
        md5_hex(&vec![b'a'; 1_000_000]),
        "7707d6ae4e027c70eea2a935c2296f21"
    );
}

#[test]
fn scram_proof_cross_checked() {
    // RFC 7677 section 3 example exchange.
    let salt = matd::util::base64_decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
    let (proof, server_signature) = scram_proof(
        "pencil",
        &salt,
        4096,
        "n=user,r=fyko+d2lbbFgONRv9qkxdawL",
        "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
        "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j",
    );
    // Expected values cross-checked against Python hashlib
    // (pbkdf2_hmac + hmac) for this exact exchange.
    assert_eq!(proof, "khPunbEN1bS6ZR10eQcjEAYZW+T9aSBx7y/UMYTjXdk=");
    assert_eq!(
        server_signature,
        "PUZ0/urxX86eGWh/paDV5XxNJSa1/ISFj3iCA2BxaT0="
    );
}

#[test]
fn base64_and_command_split() {
    for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
        let encoded = matd::util::base64_encode(data);
        assert_eq!(matd::util::base64_decode(&encoded).unwrap(), data);
    }
    assert!(matd::util::base64_decode("!!!==").is_err());
    assert_eq!(
        matd::util::split_command("python \"my opt.py\" --fast").unwrap(),
        vec!["python", "my opt.py", "--fast"]
    );
    assert!(matd::util::split_command("python 'oops").is_err());
    assert_eq!(matd::util::percent_decode("p%40ss%2Fword"), "p@ss/word");
}

#[test]
fn optimizer_output_parsing_and_endpoint_rules() {
    let parsed =
        parse_variant_list("```json\n[{\"prompt\":\"a\",\"strategy\":\"s\"},\"b\"]\n```").unwrap();
    assert_eq!(parsed.len(), 2);
    let parsed = parse_variant_list("{\"variants\":[\"x\"]}").unwrap();
    assert_eq!(parsed[0].0, "x");
    assert!(parse_variant_list("no json here").is_err());

    assert!(parse_endpoint("https://api.example.com/v1/chat/completions").is_ok());
    assert!(parse_endpoint("http://localhost:11434/v1/chat/completions").is_ok());
    assert!(parse_endpoint("http://127.0.0.1:11434/v1").is_ok());
    // Plain http to a remote host would leak the API key.
    assert!(parse_endpoint("http://api.example.com/v1").is_err());
    assert!(parse_endpoint("https://user:secret@api.example.com/v1").is_err());
    let endpoint = parse_endpoint("https://api.example.com:8443/v1?x=1").unwrap();
    assert_eq!(endpoint.port, 8443);
    assert_eq!(endpoint.path, "/v1?x=1");
}

#[test]
fn pg_and_redis_url_parsing() {
    let pg =
        parse_pg_url("postgres://alice:p%40ss@db.example.com:5433/shop?sslmode=require").unwrap();
    assert_eq!(pg.user, "alice");
    assert_eq!(pg.password.as_deref(), Some("p@ss"));
    assert_eq!(pg.port, 5433);
    assert_eq!(pg.database, "shop");
    assert_eq!(pg.ssl_mode, SslMode::Require);
    let pg = parse_pg_url("postgresql://localhost/mydb").unwrap();
    assert_eq!(pg.port, 5432);
    assert!(parse_pg_url("postgres://localhost/db?sslmode=bogus").is_err());

    let redis = parse_redis_url("rediss://user:pass@cache.example.com:6380/2").unwrap();
    assert!(redis.tls);
    assert_eq!(redis.user.as_deref(), Some("user"));
    assert_eq!(redis.database, 2);
    let redis = parse_redis_url("redis://onlypassword@localhost").unwrap();
    assert_eq!(redis.password.as_deref(), Some("onlypassword"));
    assert_eq!(redis.port, 6379);
}

// ---------- optimizer plug-in ----------

fn config_with(command: Vec<String>) -> OptimizerConfig {
    OptimizerConfig {
        command: Some(command),
        timeout_secs: 10,
        ..Default::default()
    }
}

#[test]
fn optimizer_command_variants_and_fallback() {
    // No optimizer configured: fixed strategies, honestly noted.
    let (variants, note) = generate_variants_pluggable("base", 3, 42, &OptimizerConfig::default());
    assert_eq!(variants.len(), 3);
    assert!(note.contains("fixed strategies"), "{note}");

    // Failing optimizer command: fallback, honestly noted.
    let (variants, note) = generate_variants_pluggable(
        "base",
        3,
        42,
        &config_with(vec!["matd-no-such-program-xyz".to_string()]),
    );
    assert_eq!(variants.len(), 3);
    assert!(note.contains("fell back"), "{note}");
}

#[test]
fn optimizer_command_real_process() {
    let Some(python) = ["python3", "python"]
        .iter()
        .find(|name| {
            std::process::Command::new(name)
                .arg("--version")
                .output()
                .map(|out| out.status.success())
                .unwrap_or(false)
        })
        .map(|name| name.to_string())
    else {
        return; // no Python on this machine; CI has it
    };
    // Optimizer returns only 2 of 4 asked: shortfall is filled
    // with fixed strategies and the note says so.
    let script = "import sys,json; req=json.load(sys.stdin); \
                  print(json.dumps([{'prompt':'opt A '+req['base_prompt'],'strategy':'llm-a'},'opt B']))";
    let (variants, note) = generate_variants_pluggable(
        "base prompt",
        4,
        42,
        &config_with(vec![python, "-c".to_string(), script.to_string()]),
    );
    assert_eq!(variants.len(), 4);
    assert_eq!(variants[0].prompt, "opt A base prompt");
    assert_eq!(variants[0].strategy, "llm-a");
    assert!(note.contains("2/4"), "{note}");
}

#[test]
fn optimizer_llm_endpoint_mock() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(String::new()));
    let seen_clone = seen.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut head = String::new();
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = value.trim().parse().unwrap_or(0);
                }
            }
            head.push_str(&line);
        }
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body).unwrap();
        *seen_clone.lock().unwrap() = format!("{head}{}", String::from_utf8_lossy(&body));
        let content = serde_json::json!([
            {"prompt": "llm variant one", "strategy": "clarify"},
            {"prompt": "llm variant two", "strategy": "constrain"}
        ])
        .to_string();
        let payload = serde_json::json!({
            "choices": [{"message": {"content": content}}]
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        stream.write_all(response.as_bytes()).unwrap();
    });
    let config = OptimizerConfig {
        url: Some(format!("http://127.0.0.1:{port}/v1/chat/completions")),
        model: Some("test-model".to_string()),
        api_key: Some("owner-key-123".to_string()),
        timeout_secs: 10,
        ..Default::default()
    };
    let (variants, note) = generate_variants_pluggable("base prompt", 2, 42, &config);
    server.join().unwrap();
    assert_eq!(variants.len(), 2);
    assert_eq!(variants[0].prompt, "llm variant one");
    assert!(note.contains("meta-optimizer LLM"), "{note}");
    assert!(!note.contains("owner-key-123"), "key leaked into note");
    let request = seen.lock().unwrap().clone();
    assert!(request.contains("Authorization: Bearer owner-key-123"));
    assert!(request.contains("test-model"));
    assert!(request.contains("base prompt"));
}

// ---------- Postgres wire mock ----------

fn pg_send(stream: &mut impl Write, kind: u8, body: &[u8]) {
    let mut message = vec![kind];
    message.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    message.extend_from_slice(body);
    stream.write_all(&message).unwrap();
}

fn pg_read_frontend(reader: &mut impl Read) -> Option<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).ok()?;
    let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    let mut body = vec![0u8; length - 4];
    reader.read_exact(&mut body).ok()?;
    Some((header[0], body))
}

/// Mock Postgres: cleartext auth, records every simple query,
/// answers BEGIN/INSERT/SELECT/ROLLBACK/COMMIT/BAD.
fn spawn_pg_mock(auth: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let queries = Arc::new(Mutex::new(Vec::new()));
    let queries_clone = queries.clone();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        // Optional SSLRequest (8 bytes, code 80877103) -> 'N'.
        let mut first = [0u8; 8];
        reader.read_exact(&mut first).unwrap();
        let code = u32::from_be_bytes([first[4], first[5], first[6], first[7]]);
        let startup_len = if code == 80877103 {
            writer.write_all(b"N").unwrap();
            let mut len_bytes = [0u8; 4];
            reader.read_exact(&mut len_bytes).unwrap();
            u32::from_be_bytes(len_bytes) as usize
        } else {
            u32::from_be_bytes([first[0], first[1], first[2], first[3]]) as usize
        };
        let already = if code == 80877103 { 4 } else { 8 };
        let mut rest = vec![0u8; startup_len - already];
        reader.read_exact(&mut rest).unwrap();
        // Auth phase.
        match auth {
            "cleartext" => {
                pg_send(&mut writer, b'R', &3u32.to_be_bytes());
                let (kind, body) = pg_read_frontend(&mut reader).unwrap();
                assert_eq!(kind, b'p');
                assert_eq!(
                    String::from_utf8_lossy(&body).trim_end_matches('\0'),
                    "secret"
                );
            }
            "scram" => {
                let mut body = 10u32.to_be_bytes().to_vec();
                body.extend_from_slice(b"SCRAM-SHA-256\0\0");
                pg_send(&mut writer, b'R', &body);
                let (kind, body) = pg_read_frontend(&mut reader).unwrap();
                assert_eq!(kind, b'p');
                let text = String::from_utf8_lossy(&body).into_owned();
                let initial = text.split_once("n,,").unwrap().1.to_string();
                let client_nonce = initial.rsplit("r=").next().unwrap().to_string();
                let server_first = format!(
                    "r={client_nonce}SERVERNONCE,s={},i=4096",
                    matd::util::base64_encode(b"0123456789abcdef")
                );
                let mut body = 11u32.to_be_bytes().to_vec();
                body.extend_from_slice(server_first.as_bytes());
                pg_send(&mut writer, b'R', &body);
                let (kind, body) = pg_read_frontend(&mut reader).unwrap();
                assert_eq!(kind, b'p');
                let client_final = String::from_utf8_lossy(&body).into_owned();
                let (without_proof, proof) = client_final.rsplit_once(",p=").unwrap();
                let (expected_proof, server_signature) = scram_proof(
                    "secret",
                    b"0123456789abcdef",
                    4096,
                    &initial,
                    &server_first,
                    without_proof,
                );
                assert_eq!(proof, expected_proof, "client SCRAM proof mismatch");
                let mut body = 12u32.to_be_bytes().to_vec();
                body.extend_from_slice(format!("v={server_signature}").as_bytes());
                pg_send(&mut writer, b'R', &body);
            }
            _ => {}
        }
        pg_send(&mut writer, b'R', &0u32.to_be_bytes());
        pg_send(&mut writer, b'Z', b"I");
        let mut in_tx = false;
        while let Some((kind, body)) = pg_read_frontend(&mut reader) {
            if kind == b'X' {
                break;
            }
            assert_eq!(kind, b'Q');
            let sql = String::from_utf8_lossy(&body)
                .trim_end_matches('\0')
                .to_string();
            queries_clone.lock().unwrap().push(sql.clone());
            let upper = sql.to_ascii_uppercase();
            if upper.contains("BAD") {
                let mut error = Vec::new();
                for (field, value) in [(b'S', "ERROR"), (b'C', "42601"), (b'M', "syntax error")] {
                    error.push(field);
                    error.extend_from_slice(value.as_bytes());
                    error.push(0);
                }
                error.push(0);
                pg_send(&mut writer, b'E', &error);
                pg_send(&mut writer, b'Z', b"E");
            } else if upper.starts_with("SELECT") {
                // RowDescription (1 text column) + one DataRow.
                let mut desc = 1u16.to_be_bytes().to_vec();
                desc.extend_from_slice(b"n\0");
                desc.extend_from_slice(&[0u8; 18]);
                pg_send(&mut writer, b'T', &desc);
                let mut row = 1u16.to_be_bytes().to_vec();
                row.extend_from_slice(&1u32.to_be_bytes());
                row.extend_from_slice(b"7");
                pg_send(&mut writer, b'D', &row);
                pg_send(&mut writer, b'C', b"SELECT 1\0");
                pg_send(&mut writer, b'Z', if in_tx { b"T" } else { b"I" });
            } else {
                let tag = if upper.starts_with("BEGIN") {
                    in_tx = true;
                    "BEGIN"
                } else if upper.starts_with("ROLLBACK") {
                    in_tx = false;
                    "ROLLBACK"
                } else if upper.starts_with("COMMIT") {
                    in_tx = false;
                    "COMMIT"
                } else if upper.starts_with("INSERT") {
                    "INSERT 0 1"
                } else {
                    "OK"
                };
                pg_send(&mut writer, b'C', format!("{tag}\0").as_bytes());
                pg_send(&mut writer, b'Z', if in_tx { b"T" } else { b"I" });
            }
        }
    });
    (port, queries)
}

fn pg_config(port: u16, ssl_mode: SslMode) -> PgConfig {
    PgConfig {
        host: "127.0.0.1".to_string(),
        port,
        user: "alice".to_string(),
        password: Some("secret".to_string()),
        database: "shop".to_string(),
        ssl_mode,
    }
}

#[test]
fn pg_sandbox_over_wire() {
    let (port, queries) = spawn_pg_mock("cleartext");
    let mut sandbox = PgTxSandbox::connect(&pg_config(port, SslMode::Disable)).unwrap();
    assert_eq!(
        sandbox.execute("INSERT INTO t VALUES (1)").unwrap(),
        Some(1)
    );
    // Agent COMMIT is blocked locally, never sent.
    assert_eq!(sandbox.execute("COMMIT").unwrap(), None);
    assert_eq!(sandbox.execute("SELECT 1; COMMIT").unwrap(), None);
    let rows = sandbox.query("SELECT n FROM t").unwrap();
    assert_eq!(rows, vec![vec!["7".to_string()]]);
    // Error aborts the transaction; rewind recovers by replay.
    assert!(sandbox.execute("INSERT BAD").is_err());
    assert!(sandbox.tx_aborted());
    sandbox.rewind_to(1).unwrap();
    assert!(!sandbox.tx_aborted());
    sandbox.commit().unwrap();
    sandbox.execute("INSERT INTO t VALUES (2)").unwrap();
    sandbox.discard().unwrap();
    drop(sandbox);
    // Drop's ROLLBACK is fire-and-forget; wait for the mock
    // server to record it before asserting the sequence.
    for _ in 0..100 {
        if queries.lock().unwrap().len() >= 13 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let sent = queries.lock().unwrap().clone();
    assert_eq!(
        sent,
        vec![
            "BEGIN",
            "INSERT INTO t VALUES (1)",
            "SELECT n FROM t",
            "INSERT BAD",
            "ROLLBACK",
            "BEGIN",
            "INSERT INTO t VALUES (1)", // rewind replay
            "COMMIT",
            "BEGIN", // fresh sandbox after commit
            "INSERT INTO t VALUES (2)",
            "ROLLBACK", // discard
            "BEGIN",
            "ROLLBACK", // drop
        ]
    );
}

#[test]
fn pg_scram_auth_and_ssl_prefer() {
    let (port, _queries) = spawn_pg_mock("scram");
    // sslmode=prefer: SSLRequest answered 'N', falls back plain.
    let mut sandbox = PgTxSandbox::connect(&pg_config(port, SslMode::Prefer)).unwrap();
    assert_eq!(
        sandbox.execute("INSERT INTO t VALUES (1)").unwrap(),
        Some(1)
    );
    drop(sandbox);
}

// ---------- Redis wire mock ----------

fn read_resp_command(reader: &mut impl BufRead) -> Option<Vec<String>> {
    let mut line = String::new();
    if reader.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let count: usize = line.trim().strip_prefix('*')?.parse().ok()?;
    let mut args = Vec::new();
    for _ in 0..count {
        let mut len_line = String::new();
        reader.read_line(&mut len_line).ok()?;
        let length: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
        let mut buf = vec![0u8; length + 2];
        reader.read_exact(&mut buf).ok()?;
        buf.truncate(length);
        args.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Some(args)
}

#[test]
fn redis_sandbox_over_wire() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = seen.clone();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut queued = 0usize;
        while let Some(args) = read_resp_command(&mut reader) {
            seen_clone.lock().unwrap().push(args.join(" "));
            match args[0].to_ascii_uppercase().as_str() {
                "AUTH" | "SELECT" | "MULTI" | "QUIT" => {
                    if args[0].eq_ignore_ascii_case("MULTI") {
                        queued = 0;
                    }
                    writer.write_all(b"+OK\r\n").unwrap();
                    if args[0].eq_ignore_ascii_case("QUIT") {
                        break;
                    }
                }
                "DISCARD" => {
                    queued = 0;
                    writer.write_all(b"+OK\r\n").unwrap();
                }
                "EXEC" => {
                    let mut reply = format!("*{queued}\r\n").into_bytes();
                    for _ in 0..queued {
                        reply.extend_from_slice(b"+OK\r\n");
                    }
                    queued = 0;
                    writer.write_all(&reply).unwrap();
                }
                _ => {
                    queued += 1;
                    writer.write_all(b"+QUEUED\r\n").unwrap();
                }
            }
        }
    });
    let config = RedisConfig {
        host: "127.0.0.1".to_string(),
        port,
        user: None,
        password: Some("secret".to_string()),
        database: 2,
        tls: false,
    };
    let mut sandbox = RedisTxSandbox::connect(&config).unwrap();
    let reply = sandbox
        .execute(&["SET".into(), "k".into(), "v".into()])
        .unwrap()
        .unwrap();
    assert_eq!(reply, RedisReply::Simple("QUEUED".to_string()));
    // Blocked commands never reach the server.
    assert!(sandbox.execute(&["FLUSHALL".into()]).unwrap().is_none());
    assert!(sandbox.execute(&["EXEC".into()]).unwrap().is_none());
    sandbox.execute(&["INCR".into(), "counter".into()]).unwrap();
    // Rewind to 1: DISCARD + re-queue only the SET.
    sandbox.rewind_to(1).unwrap();
    let replies = sandbox.commit().unwrap();
    assert_eq!(replies.len(), 1);
    sandbox
        .execute(&["SET".into(), "x".into(), "y".into()])
        .unwrap();
    sandbox.discard().unwrap();
    drop(sandbox);
    server.join().unwrap();
    let sent = seen.lock().unwrap().clone();
    assert_eq!(
        sent,
        vec![
            "AUTH secret",
            "SELECT 2",
            "MULTI",
            "SET k v",
            "INCR counter",
            "DISCARD",
            "MULTI",
            "SET k v",
            "EXEC",
            "MULTI",
            "SET x y",
            "DISCARD",
            "MULTI",
            "DISCARD", // drop
            "QUIT",
        ]
    );
}

#[test]
fn sqlite_commit_then_write_stays_uncommitted() {
    // Regression: after .commit/.discard a fresh sandbox
    // transaction must open, or the next agent write would
    // autocommit permanently.
    let dir = std::env::temp_dir().join(format!("matd-sqlite-sandbox-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("t.sqlite");
    let _ = std::fs::remove_file(&path);
    {
        let mut sandbox = matd::txsandbox::SqliteTxSandbox::open(&path).unwrap();
        sandbox.execute("CREATE TABLE t (n INTEGER)").unwrap();
        sandbox.commit().unwrap();
        sandbox.execute("INSERT INTO t VALUES (1)").unwrap();
        sandbox.discard().unwrap();
        sandbox.execute("INSERT INTO t VALUES (2)").unwrap();
        // Drop without commit: the 2 must not survive either.
    }
    let conn = rusqlite::Connection::open(&path).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM t", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    let _ = std::fs::remove_dir_all(&dir);
}
