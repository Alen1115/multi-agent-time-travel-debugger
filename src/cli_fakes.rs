//! Binary-only fake servers for tests and demos
//! (`matd fake-mcp-server`, `matd fake-http-server`): a canned
//! MCP server and HTTP server so record/replay can be exercised
//! without real services. Written by Muse.

use crate::*;
use std::io::{BufRead, BufReader, Read, Write};

/// A tiny MCP server for demos and tests. `charge_card` appends to
/// the file named by MATD_FAKE_COUNTER so tests can prove whether
/// the real tool executed.
pub(crate) fn run_fake_mcp_server() {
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
pub(crate) fn run_fake_http_server(args: &[String]) {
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
