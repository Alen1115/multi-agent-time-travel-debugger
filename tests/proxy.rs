use matd::effects::EffectClass;
use matd::proxy::classify_http;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

#[test]
fn http_classification() {
    assert_eq!(classify_http("GET", false), EffectClass::ReadOnly);
    assert_eq!(classify_http("POST", false), EffectClass::Dangerous);
    assert_eq!(classify_http("POST", true), EffectClass::Idempotent);
    assert_eq!(classify_http("DELETE", false), EffectClass::Dangerous);
}

fn wait_for_port(port: u16) {
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("port {port} never opened");
}

fn proxy_post(proxy_port: u16, target_port: u16, amount: u64) -> String {
    let body = format!("{{\"amount\":{amount}}}");
    let request = format!(
        "POST http://127.0.0.1:{target_port}/charge HTTP/1.1\r\nhost: 127.0.0.1:{target_port}\r\nproxy-authorization: Bearer test-token-0123456789\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

fn stop(child: &mut Child) {
    // SIGINT so the proxy shuts down gracefully and saves its capsule.
    let pid = child.id();
    let _ = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status();
    for _ in 0..50 {
        if child.try_wait().unwrap().is_some() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn http_proxy_records_then_replays_without_hitting_server() {
    let bin = env!("CARGO_BIN_EXE_matd");
    let dir = std::env::temp_dir().join(format!("matd-proxy-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let capsule = dir.join("session.matd");
    let counter = dir.join("counter.txt");
    let _ = std::fs::remove_file(&counter);
    let server_port = 18181u16;
    let proxy_port = 18081u16;

    let mut server = Command::new(bin)
        .args(["fake-http-server", "--port", &server_port.to_string()])
        .env("MATD_FAKE_COUNTER", &counter)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_port(server_port);

    // Record: request flows through the proxy to the real server.
    let mut proxy = Command::new(bin)
        .args([
            "proxy",
            "--mode",
            "record",
            "--capsule",
            capsule.to_str().unwrap(),
            "--port",
            &proxy_port.to_string(),
            "--agent",
            "A",
        ])
        .env("MATD_PROXY_TOKEN", "test-token-0123456789")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_port(proxy_port);
    let response = proxy_post(proxy_port, server_port, 2000);
    assert!(
        response.contains("\"hits\":1"),
        "record response: {response}"
    );
    stop(&mut proxy);
    assert!(capsule.exists(), "capsule saved on shutdown");

    // Replay: same request answered from tape; server hit count stays 1.
    let mut proxy = Command::new(bin)
        .args([
            "proxy",
            "--mode",
            "replay",
            "--capsule",
            capsule.to_str().unwrap(),
            "--port",
            &proxy_port.to_string(),
            "--agent",
            "A",
        ])
        .env("MATD_PROXY_TOKEN", "test-token-0123456789")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_port(proxy_port);
    let response = proxy_post(proxy_port, server_port, 2000);
    assert!(
        response.contains("\"hits\":1"),
        "replay response: {response}"
    );
    assert!(
        response.to_lowercase().contains("x-matd-source: replay"),
        "replay header: {response}"
    );

    // Changed amount: breakpoint, still no server hit.
    let response = proxy_post(proxy_port, server_port, 9999);
    assert!(response.contains("409"), "breakpoint response: {response}");
    stop(&mut proxy);

    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().lines().count(),
        1,
        "real server must be hit exactly once"
    );
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
