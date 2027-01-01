use crate::coverage::ChannelStatus;
use crate::effects::{EffectClass, EffectRequest, EffectResponse, GatewayMode};
use crate::storage::Session;
use hudsucker::{
    certificate_authority::RcgenAuthority,
    hyper::{Request, Response, StatusCode},
    rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair},
    rustls::crypto::aws_lc_rs,
    Body, HttpContext, HttpHandler, Proxy, RequestOrResponse,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub fn classify_http(method: &str, has_idempotency_key: bool) -> EffectClass {
    classify_http_target(method, "", has_idempotency_key)
}

/// A GET can still move money (`GET /charge?amount=2000`). Method
/// alone does not make a request safe to execute live during
/// replay, so dangerous words in the target override the method.
pub fn classify_http_target(method: &str, target: &str, has_idempotency_key: bool) -> EffectClass {
    const DANGEROUS_WORDS: &[&str] = &[
        "charge",
        "pay",
        "transfer",
        "delete",
        "remove",
        "send",
        "create",
        "update",
        "deploy",
        "publish",
        "execute",
        "refund",
        "withdraw",
        "purchase",
        "order",
        "checkout",
        "billing",
        "payment",
        "payments",
        "subscribe",
        "cancel",
        "payout",
        "wire",
        "deposit",
        "broadcast",
        "approve",
        "grant",
        "revoke",
        // Action verbs a GET can still perform. A read-only
        // classification means replay executes the request
        // live, so "/admin/purge", "/run?cmd=..." or
        // "/cache/flush" must not slip through on method alone.
        "purge",
        "destroy",
        "wipe",
        "erase",
        "terminate",
        "exec",
        "run",
        "shell",
        "eval",
        "kill",
        "drop",
        "truncate",
        "exfiltrate",
        "forward",
        "modify",
        "reset",
        "clear",
        "flush",
        "reboot",
        "shutdown",
        "upload",
        "write",
        "edit",
        "rename",
        "insert",
        "patch",
        "mint",
        "sign",
        "buy",
        "book",
        "move",
        "debit",
        "redeem",
        "claim",
        "activate",
        "suspend",
        "ban",
        "logout",
        "unsubscribe",
        "invite",
        "install",
        "start",
        "stop",
        "trigger",
        "notify",
        "email",
        "post",
        "enable",
        "disable",
        "lock",
        "add",
        "set",
    ];
    // Match whole path/query segments, not substrings:
    // "payload.example.com" must not trip the "pay" rule,
    // while "/charge" and "?action=pay" must. Segments split
    // on separators AND camelCase humps: "/chargeCard",
    // "/payNow" and "/deleteUser" are the same actions as
    // their snake_case spellings and must classify the same.
    // Rails-style method override: GET /users/1?_method=delete
    // is a delete wearing a GET costume.
    let decoded = crate::effects::normalize_percent(target);
    if let Some(index) = decoded.to_lowercase().rfind("_method=") {
        let value: String = decoded[index + "_method=".len()..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_lowercase();
        if matches!(value.as_str(), "post" | "put" | "patch" | "delete") {
            return EffectClass::Dangerous;
        }
    }
    let mut segments: Vec<String> = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = decoded.chars().collect();
    for (i, ch) in chars.iter().enumerate() {
        if ch.is_ascii_alphanumeric() {
            let prev = current.chars().last();
            let next_is_lower = chars
                .get(i + 1)
                .is_some_and(|next| next.is_ascii_lowercase());
            let boundary = ch.is_ascii_uppercase()
                && prev.is_some_and(|prev| {
                    prev.is_ascii_lowercase()
                        || prev.is_ascii_digit()
                        // "URLCharge" -> "URL" + "Charge"
                        || (prev.is_ascii_uppercase() && next_is_lower)
                });
            if boundary && !current.is_empty() {
                segments.push(current.to_lowercase());
                current = String::new();
            }
            current.push(*ch);
        } else if !current.is_empty() {
            segments.push(current.to_lowercase());
            current = String::new();
        }
    }
    if !current.is_empty() {
        segments.push(current.to_lowercase());
    }
    if DANGEROUS_WORDS
        .iter()
        .any(|word| segments.iter().any(|segment| segment == word))
        || segments
            .iter()
            .any(|segment| crate::effects::segment_has_glued_dangerous(segment, DANGEROUS_WORDS))
    {
        return EffectClass::Dangerous;
    }
    match method.to_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => EffectClass::ReadOnly,
        _ if has_idempotency_key => EffectClass::Idempotent,
        _ => EffectClass::Dangerous,
    }
}

enum CollectOutcome {
    Complete(bytes::Bytes),
    /// Over the interception cap.
    TooLarge,
    /// The stream errored mid-body (reset, TLS failure, ...).
    /// The bytes collected so far are a partial body and must
    /// neither be forwarded under the original content-length
    /// nor recorded as if they were the whole message.
    Failed,
}

async fn collect_body(body: Body) -> CollectOutcome {
    use hudsucker::hyper::body::Body as HyperBody;
    let mut body = Box::pin(body);
    let mut collected = bytes::BytesMut::new();
    loop {
        let frame = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await;
        match frame {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    collected.extend_from_slice(&data);
                    if collected.len() > 64 * 1024 * 1024 {
                        return CollectOutcome::TooLarge;
                    }
                }
            }
            Some(Err(_)) => return CollectOutcome::Failed,
            None => break,
        }
    }
    CollectOutcome::Complete(collected.freeze())
}

fn body_to_value(bytes: &[u8]) -> Value {
    if bytes.is_empty() {
        return json!({});
    }
    if let Ok(value) = serde_json::from_slice(bytes) {
        return value;
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => json!({"text": text}),
        // Lossy UTF-8 would map different binary bodies onto
        // the same replacement-character string, giving them
        // the same semantic hash and replaying each other's
        // responses. Keep the exact bytes, base64-encoded.
        Err(_) => json!({"__matd_body_base64": base64_encode(bytes)}),
    }
}

const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(BASE64[(b[0] >> 2) as usize] as char);
        out.push(BASE64[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            BASE64[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            BASE64[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    // Strict: a crafted capsule's body_base64 must decode
    // exactly or not at all. The lenient version silently
    // ignored everything after the first '=', accepted
    // impossible lengths ("A" -> one zero byte), and replayed
    // bytes that were never recorded.
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2 {
        return None;
    }
    let data = &bytes[..bytes.len() - padding];
    let mut values = Vec::with_capacity(data.len());
    for ch in data {
        values.push(BASE64.iter().position(|c| c == ch)? as u32);
    }
    // Non-canonical trailing bits are not a valid encoding.
    if padding == 2 && values.last().is_some_and(|value| value & 0x0f != 0) {
        return None;
    }
    if padding == 1 && values.last().is_some_and(|value| value & 0x03 != 0) {
        return None;
    }
    let mut out = Vec::new();
    for chunk in values.chunks(4) {
        let mut acc = 0u32;
        for (i, value) in chunk.iter().enumerate() {
            acc |= value << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

fn value_to_body(value: &Value) -> Vec<u8> {
    if value.as_object().is_some_and(|map| map.len() == 1) {
        if let Some(text) = value.get("text").and_then(Value::as_str) {
            return text.as_bytes().to_vec();
        }
        if let Some(encoded) = value.get("__matd_body_base64").and_then(Value::as_str) {
            if let Some(bytes) = base64_decode(encoded) {
                return bytes;
            }
        }
    }
    serde_json::to_string(value).unwrap().into_bytes()
}

/// Hash the caller's credentials so a recording is bound to
/// the account that made it, without storing raw secrets.
/// Every common credential header counts, not just
/// Authorization/Cookie: two different `x-api-key` values are
/// two different accounts, and replaying one account's
/// response to the other is a cross-account leak. Values are
/// hashed as raw bytes so non-UTF8 credentials still differ.
fn auth_fingerprint(headers: &hudsucker::hyper::header::HeaderMap) -> Option<String> {
    use sha2::{Digest, Sha256};
    const CREDENTIAL_HEADERS: &[&str] = &[
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "x-access-token",
        "x-session-token",
        "x-amz-security-token",
    ];
    // Headers that change what the request means or which
    // response variant comes back are part of its identity
    // too: the same bytes as JSON vs form data, a different
    // idempotency key (a second, distinct charge), a method
    // override, or a different Accept variant must not replay
    // the first recording.
    const IDENTITY_HEADERS: &[&str] = &[
        "content-type",
        "accept",
        "idempotency-key",
        "x-http-method-override",
        "x-method-override",
    ];
    let mut material: Vec<u8> = Vec::new();
    for name in CREDENTIAL_HEADERS.iter().chain(IDENTITY_HEADERS) {
        for value in headers.get_all(*name).iter() {
            material.extend_from_slice(name.as_bytes());
            material.push(b'=');
            material.extend_from_slice(value.as_bytes());
            material.push(b';');
        }
    }
    if material.is_empty() {
        None
    } else {
        let digest = Sha256::digest(&material);
        Some(crate::util::hex_lower(&digest))
    }
}

/// Headers that must never be replayed from a recording:
/// framing headers would corrupt the replayed response (a
/// crafted capsule can spell them "Content-Length" — the
/// check is case-insensitive), and hop-by-hop headers belong
/// to the original connection, not this one.
fn replayable_header(name: &str) -> bool {
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "set-cookie"
            | "location"
            | "strict-transport-security"
            | "access-control-allow-origin"
            | "refresh"
            | "alt-svc"
    ) {
        return false;
    }
    !matches!(
        name.to_ascii_lowercase().as_str(),
        "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
            | "proxy-authenticate"
            | "proxy-authorization"
    )
}

/// Rebuild an absolute https URI from a Host header value.
/// The Host header is client-controlled: a value like
/// "good.example@evil.example" would otherwise redirect the
/// upstream dial (and TLS verification) to evil.example
/// while looking like good.example. Only a plain authority
/// that round-trips exactly is accepted.
fn rebuild_https_uri(host: &str, path: &str) -> Option<hudsucker::hyper::Uri> {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| matches!(b, b'@' | b'/' | b'?' | b'#' | b'%' | b'\\') || b <= b' ')
    {
        return None;
    }
    let uri: hudsucker::hyper::Uri = format!("https://{host}{path}").parse().ok()?;
    let authority = uri.authority()?;
    if authority.as_str().eq_ignore_ascii_case(host) {
        Some(uri)
    } else {
        None
    }
}

#[derive(Clone)]
pub struct ProxyHandler {
    pub session: Arc<Mutex<Session>>,
    pub mode: GatewayMode,
    pub agent: String,
    pub shield: bool,
    /// Chaos fault injected into the first intercepted request
    /// of this run (live chaos branches). Shared across handler
    /// clones so it fires exactly once per branch.
    pub fault: Option<crate::chaos::Fault>,
    fault_fired: Arc<std::sync::atomic::AtomicBool>,
    /// The one in-flight request for THIS handler instance.
    /// hudsucker clones the handler per request and passes the
    /// same clone to handle_response, and &mut self prevents
    /// concurrent use of one instance — so a single slot pairs
    /// correctly even when responses complete out of order,
    /// where a shared FIFO queue would misattribute them.
    pending: Option<(EffectRequest, String)>,
    /// Per-run access token. None only for library/test use;
    /// the CLI always sets one. Binding loopback alone let any
    /// local process read replayed responses or poison a
    /// recording.
    pub auth_token: Option<String>,
    /// Client addresses that proved the token on CONNECT.
    /// MITM-decrypted inner requests carry no proxy auth, so
    /// they are admitted only from a recently authed tunnel
    /// (same source address/port), refreshed on each request.
    authed_clients: Arc<Mutex<std::collections::HashMap<SocketAddr, std::time::Instant>>>,
    current_agent: String,
    events: crate::ring::RingBuffer<(String, String, Value)>,
}

impl ProxyHandler {
    pub fn new(session: Arc<Mutex<Session>>, mode: GatewayMode, agent: &str) -> Self {
        {
            let mut guard = session.lock().unwrap_or_else(|e| e.into_inner());
            guard.coverage.set("http", ChannelStatus::Intercepted);
            guard.coverage.set("https", ChannelStatus::Intercepted);
        }
        Self {
            session,
            mode,
            agent: agent.to_string(),
            shield: false,
            fault: None,
            fault_fired: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pending: None,
            auth_token: None,
            authed_clients: Arc::new(Mutex::new(std::collections::HashMap::new())),
            current_agent: agent.to_string(),
            events: crate::ring::RingBuffer::new(4096),
        }
    }

    fn record_event(&self, kind: &str, payload: Value) {
        self.record_event_as(&self.current_agent.clone(), kind, payload);
    }

    fn record_event_as(&self, agent: &str, kind: &str, payload: Value) {
        // Ring buffer first (never blocks on the session lock
        // for long), then flush into the causal DAG.
        self.events
            .push((agent.to_string(), kind.to_string(), payload));
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        for (agent, kind, payload) in self.events.drain() {
            let parents: Vec<u64> = guard
                .dag
                .events()
                .iter()
                .rev()
                .find(|event| event.agent == agent)
                .map(|event| vec![event.id])
                .unwrap_or_default();
            guard.dag.record(&agent, &kind, &parents, payload);
        }
    }

    /// Verify the per-run token. Accepts Proxy-Authorization
    /// (Basic matd:<token> or Bearer), an x-matd-token header,
    /// a /t/<token>/ path prefix (SDK base-URL mode, stripped
    /// before recording/forwarding), or a MITM inner request
    /// from a tunnel that already proved the token.
    fn check_auth(
        &self,
        ctx: &HttpContext,
        parts: &mut hudsucker::hyper::http::request::Parts,
    ) -> bool {
        let Some(token) = &self.auth_token else {
            return true;
        };
        let header_ok = parts
            .headers
            .get("x-matd-token")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| crate::token::token_matches(v.trim(), token))
            || parts
                .headers
                .get("proxy-authorization")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    let v = v.trim();
                    if let Some(bearer) = v
                        .strip_prefix("Bearer ")
                        .or_else(|| v.strip_prefix("bearer "))
                    {
                        crate::token::token_matches(bearer.trim(), token)
                    } else if let Some(basic) = v
                        .strip_prefix("Basic ")
                        .or_else(|| v.strip_prefix("basic "))
                    {
                        base64_decode(basic.trim()).is_some_and(|decoded| {
                            String::from_utf8(decoded).is_ok_and(|pair| {
                                pair.split_once(':').is_some_and(|(user, pass)| {
                                    user == "matd" && crate::token::token_matches(pass, token)
                                })
                            })
                        })
                    } else {
                        false
                    }
                });
        // SDK base-URL mode: http://127.0.0.1:<port>/t/<token>/v1
        let mut path_ok = false;
        if parts.uri.authority().is_none() {
            if let Some(pq) = parts.uri.path_and_query().cloned() {
                let path = pq.path();
                if let Some(rest) = path.strip_prefix("/t/") {
                    if let Some((presented, tail)) = rest.split_once('/') {
                        if crate::token::token_matches(presented, token) {
                            let query = pq.query().map(|q| format!("?{q}")).unwrap_or_default();
                            if let Ok(uri) = format!("/{tail}{query}").parse() {
                                parts.uri = uri;
                                path_ok = true;
                            }
                        }
                    }
                }
            }
        }
        let is_tunnel_inner =
            parts.method.as_str() != "CONNECT" && parts.uri.authority().is_none() && !path_ok;
        let tunnel_ok = is_tunnel_inner && {
            let mut map = self
                .authed_clients
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.retain(|_, seen| seen.elapsed() < std::time::Duration::from_secs(600));
            match map.get_mut(&ctx.client_addr) {
                Some(seen) => {
                    *seen = std::time::Instant::now();
                    true
                }
                None => false,
            }
        };
        let ok = header_ok || path_ok || tunnel_ok;
        if ok && (parts.method.as_str() == "CONNECT" || parts.uri.authority().is_some()) {
            self.authed_clients
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(ctx.client_addr, std::time::Instant::now());
        }
        // The token must never reach the upstream server or
        // the recording fingerprint (a fresh token next run
        // would otherwise break replay matching).
        parts.headers.remove("proxy-authorization");
        parts.headers.remove("x-matd-token");
        ok
    }

    fn begin_request(&mut self, effect: EffectRequest) {
        debug_assert!(
            self.pending.is_none(),
            "handler reused with request in flight"
        );
        self.pending = Some((effect, self.current_agent.clone()));
    }

    fn finish_request(&mut self) -> Option<(EffectRequest, String)> {
        self.pending.take()
    }
}

impl HttpHandler for ProxyHandler {
    async fn handle_request(&mut self, ctx: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        let (mut parts, body) = req.into_parts();
        if !self.check_auth(ctx, &mut parts) {
            let denied = Response::builder()
                .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                .header("proxy-authenticate", "Basic realm=\"matd\"")
                .header("x-matd-source", "proxy-auth-required")
                .body(Body::from(
                    "MATD: proxy token required (use the proxy URL printed by matd)",
                ))
                .unwrap_or_else(|_| {
                    Response::builder()
                        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                        .body(Body::empty())
                        .unwrap()
                });
            return RequestOrResponse::Response(denied);
        }
        let bytes = match collect_body(body).await {
            CollectOutcome::Complete(bytes) => bytes,
            CollectOutcome::TooLarge => {
                let too_big = Response::builder()
                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                    .header("x-matd-source", "body-too-large")
                    .body(Body::from(
                        "MATD: request body exceeds 64MiB interception cap; not forwarded",
                    ))
                    .unwrap_or_else(|_| {
                        Response::builder()
                            .status(StatusCode::PAYLOAD_TOO_LARGE)
                            .body(Body::empty())
                            .unwrap()
                    });
                return RequestOrResponse::Response(too_big);
            }
            CollectOutcome::Failed => {
                // Partial request body: forwarding it under the
                // original content-length would hang or corrupt
                // the upstream request.
                let failed = Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .header("x-matd-source", "body-read-failed")
                    .body(Body::from(
                        "MATD: request body stream failed; not forwarded",
                    ))
                    .unwrap_or_else(|_| {
                        Response::builder()
                            .status(StatusCode::BAD_GATEWAY)
                            .body(Body::empty())
                            .unwrap()
                    });
                return RequestOrResponse::Response(failed);
            }
        };
        if parts.method.as_str() == "CONNECT" {
            // Tunnel setup for HTTPS, not an effect. The real request
            // arrives inside the tunnel and is intercepted there.
            return RequestOrResponse::Request(Request::from_parts(parts, Body::from(bytes)));
        }
        let has_idempotency_key = parts.headers.contains_key("idempotency-key");
        // Bind the recording to the caller's identity without
        // storing credentials: hash every credential header.
        let auth_fingerprint = auth_fingerprint(&parts.headers);
        self.current_agent = crate::identity::infer_agent(
            parts
                .headers
                .get("x-agent-name")
                .and_then(|value| value.to_str().ok()),
            &body_to_value(&bytes),
            &self.agent,
        );
        // Bind recording to host: MITM requests arrive path-only,
        // so without Host two banks' /v1/me collide and replay
        // leaks across hosts.
        let bound_target = if parts.uri.authority().is_some() {
            parts.uri.to_string()
        } else if let Some(host) = parts.headers.get("host").and_then(|v| v.to_str().ok()) {
            format!("https://{}{}", host, parts.uri)
        } else {
            parts.uri.to_string()
        };
        let effect = EffectRequest {
            method: parts.method.to_string(),
            target: bound_target.clone(),
            body: body_to_value(&bytes),
            class: {
                // Override can upgrade (GET+DELETE) but never
                // downgrade (POST+GET stays dangerous).
                let real =
                    classify_http_target(parts.method.as_str(), &bound_target, has_idempotency_key);
                let over = parts
                    .headers
                    .get("x-http-method-override")
                    .or_else(|| parts.headers.get("x-method-override"))
                    .or_else(|| parts.headers.get("x-original-method"))
                    .and_then(|v| v.to_str().ok())
                    .map(|m| classify_http_target(m.trim(), &bound_target, has_idempotency_key));
                match over {
                    Some(EffectClass::Dangerous) => EffectClass::Dangerous,
                    _ => real,
                }
            },
            auth_fingerprint,
        };

        // Live chaos: the branch's fault replaces the first
        // intercepted response (tape or upstream), exactly once.
        // Later requests flow normally so we measure how the
        // agent recovers, not a permanently broken world.
        if let Some(fault) = self.fault {
            if !self
                .fault_fired
                .swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                if fault == crate::chaos::Fault::SlowResponse {
                    // Capped: a real 30s stall per branch would
                    // make chaos runs unusable; 3s still exercises
                    // client timeout/retry paths. Documented.
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                }
                let (status, body) = fault.injected_response();
                self.record_event(
                    "http:chaos-fault",
                    json!({"fault": fault.name(), "method": effect.method, "target": effect.target, "status": status}),
                );
                let injected = Response::builder()
                    .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
                    .header("content-type", "application/json")
                    .header("x-matd-source", "chaos-fault")
                    .body(Body::from(body.to_string()))
                    .unwrap_or_else(|_| {
                        Response::builder()
                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                            .body(Body::empty())
                            .unwrap()
                    });
                return RequestOrResponse::Response(injected);
            }
        }

        if self.mode == GatewayMode::Replay {
            let recorded = {
                let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
                guard.gateway.lookup(&effect).cloned()
            };
            match recorded {
                Some(response) => {
                    self.record_event(
                        "http:replay",
                        json!({"method": effect.method, "target": effect.target}),
                    );
                    let mut builder = Response::builder()
                        .status(StatusCode::from_u16(response.status).unwrap_or(StatusCode::OK))
                        .header("x-matd-source", "replay");
                    for (name, value) in &response.headers {
                        // A crafted capsule could carry invalid
                        // header names/values; skip them instead
                        // of panicking the proxy on replay.
                        let valid =
                            hudsucker::hyper::header::HeaderName::from_bytes(name.as_bytes())
                                .is_ok()
                                && hudsucker::hyper::header::HeaderValue::from_str(value).is_ok();
                        if valid && replayable_header(name) {
                            builder = builder.header(name.as_str(), value.as_str());
                        }
                    }
                    if !response
                        .headers
                        .keys()
                        .any(|name| name.eq_ignore_ascii_case("content-type"))
                    {
                        builder = builder.header("content-type", "application/json");
                    }
                    let replay_bytes = response
                        .body_base64
                        .as_deref()
                        .and_then(base64_decode)
                        .unwrap_or_else(|| value_to_body(&response.body));
                    let replayed = builder.body(Body::from(replay_bytes)).unwrap_or_else(|_| {
                        Response::builder()
                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                            .body(Body::empty())
                            .unwrap()
                    });
                    return RequestOrResponse::Response(replayed);
                }
                None if effect.class != EffectClass::ReadOnly => {
                    // Never print the raw body: it may carry
                    // API keys into terminal scrollback/logs.
                    eprintln!(
                        "MATD breakpoint: {} {} hash={}",
                        effect.method,
                        effect.target,
                        crate::effects::semantic_hash(&effect)
                    );
                    self.record_event(
                        "http:breakpoint",
                        json!({"method": effect.method, "target": effect.target}),
                    );
                    let breakpoint = Response::builder()
                        .status(StatusCode::CONFLICT)
                        .header("content-type", "application/json")
                        .header("x-matd-source", "breakpoint")
                        .body(Body::from(
                            json!({
                                "error": "MATD breakpoint: replay request does not match recording; human decision required",
                                "method": effect.method,
                                "target": effect.target
                            })
                            .to_string(),
                        ))
                        .unwrap();
                    return RequestOrResponse::Response(breakpoint);
                }
                None => {
                    // Read-only miss: let it through live.
                }
            }
        }

        // Speculative Execution Shield in the live path: a
        // red-line action is frozen before it reaches the real
        // network, in record mode too.
        if self.shield && self.mode == GatewayMode::Record && effect.class != EffectClass::ReadOnly
        {
            let proposed = json!({
                "method": effect.method,
                "target": effect.target,
                "body": effect.body,
            });
            let verdict =
                crate::shield::preview(&proposed, &[], &crate::shield::RedLine::defaults(), 3);
            if verdict.decision == crate::shield::ShieldDecision::Freeze {
                eprintln!("MATD shield FREEZE: {}", verdict.reason);
                self.record_event(
                    "http:shield-freeze",
                    json!({"method": effect.method, "target": effect.target, "reason": verdict.reason}),
                );
                let frozen = Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .header("content-type", "application/json")
                    .header("x-matd-source", "shield-freeze")
                    .body(Body::from(
                        json!({
                            "error": "MATD shield froze this action before execution",
                            "reason": verdict.reason
                        })
                        .to_string(),
                    ))
                    .unwrap_or_else(|_| {
                        Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .body(Body::empty())
                            .unwrap()
                    });
                return RequestOrResponse::Response(frozen);
            }
        }

        // MITM-decrypted requests arrive with a path-only URI;
        // hyper's client needs an absolute URI to dial upstream
        // (UserAbsoluteUriRequired otherwise, seen with POSTs
        // from Python urllib). Rebuild it from the Host header.
        if parts.uri.authority().is_none() {
            if let Some(host) = parts
                .headers
                .get("host")
                .and_then(|value| value.to_str().ok())
            {
                let path = parts
                    .uri
                    .path_and_query()
                    .map(|pq| pq.as_str())
                    .unwrap_or("/");
                if let Some(uri) = rebuild_https_uri(host, path) {
                    parts.uri = uri;
                }
            }
        }
        self.begin_request(effect);
        RequestOrResponse::Request(Request::from_parts(parts, Body::from(bytes)))
    }

    async fn handle_error(
        &mut self,
        _ctx: &HttpContext,
        err: hudsucker::hyper_util::client::legacy::Error,
    ) -> Response<Body> {
        // Upstream failed: no response will arrive for the
        // in-flight request, so clear its slot instead of
        // pairing the next response with it.
        self.pending = None;
        eprintln!("MATD proxy upstream error: {err}");
        Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(Body::empty())
            .unwrap()
    }

    async fn handle_response(&mut self, _ctx: &HttpContext, res: Response<Body>) -> Response<Body> {
        let (parts, body) = res.into_parts();
        let bytes = match collect_body(body).await {
            CollectOutcome::Complete(bytes) => bytes,
            outcome => {
                // Do not hand the client a partial body under
                // the original content-length, and do not
                // record it as if it were the whole response.
                // This covers both the size cap and a stream
                // that errored mid-body.
                self.pending = None;
                let (source, message) = match outcome {
                    CollectOutcome::TooLarge => (
                        "body-too-large",
                        "MATD: response body exceeds 64MiB interception cap",
                    ),
                    _ => (
                        "body-read-failed",
                        "MATD: response body stream failed mid-body",
                    ),
                };
                return Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .header("x-matd-source", source)
                    .body(Body::from(message))
                    .unwrap_or_else(|_| {
                        Response::builder()
                            .status(StatusCode::BAD_GATEWAY)
                            .body(Body::empty())
                            .unwrap()
                    });
            }
        };
        if let Some((effect, agent)) = self.finish_request() {
            if self.mode == GatewayMode::Record {
                let headers = parts
                    .headers
                    .iter()
                    .filter_map(|(name, value)| {
                        value
                            .to_str()
                            .ok()
                            .map(|value| (name.as_str().to_lowercase(), value.to_string()))
                    })
                    .collect();
                let is_text = std::str::from_utf8(&bytes).is_ok();
                let response = EffectResponse {
                    status: parts.status.as_u16(),
                    body: body_to_value(&bytes),
                    headers,
                    body_base64: if is_text {
                        None
                    } else {
                        Some(base64_encode(&bytes))
                    },
                };
                {
                    let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
                    guard.gateway.record_response(&effect, response);
                }
                self.record_event_as(
                    &agent,
                    "http:record",
                    json!({"method": effect.method, "target": effect.target, "status": parts.status.as_u16()}),
                );
            }
        }
        Response::from_parts(parts, Body::from(bytes))
    }
}

/// Load a persisted CA or generate one. The CA private key stays on
/// the owner's machine; only the certificate is meant to be trusted
/// by the agent's HTTP client. Never share the key file.
pub fn load_or_create_ca(cert_path: &Path, key_path: &Path) -> std::io::Result<RcgenAuthority> {
    // A half-present pair means something already went wrong
    // (interrupted setup, deleted key, planted file). Silently
    // generating a fresh pair would overwrite the surviving
    // half — destroying a CA clients may already trust, or
    // following a planted symlink — so refuse and let the
    // owner sort it out.
    if cert_path.exists() != key_path.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "MATD CA cert/key pair is incomplete; refusing to overwrite the surviving file",
        ));
    }
    let (cert_pem, key_pair) = if cert_path.exists() && key_path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // A key file created by older versions or copied
            // with loose permissions must not stay readable.
            std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600))?;
        }
        let cert_pem = std::fs::read_to_string(cert_path)?;
        let key_pem = std::fs::read_to_string(key_path)?;
        let key_pair = KeyPair::from_pem(&key_pem)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        (cert_pem, key_pair)
    } else {
        let key_pair = KeyPair::generate().map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(hudsucker::rcgen::DnType::CommonName, "MATD Local CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            hudsucker::rcgen::KeyUsagePurpose::KeyCertSign,
            hudsucker::rcgen::KeyUsagePurpose::CrlSign,
        ];
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let cert_pem = cert.pem();
        for path in [cert_path, key_path] {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
        }
        // create_new for both files: never follow a pre-planted
        // symlink (including a dangling one, which exists()
        // reports as absent) onto an unrelated file.
        {
            use std::io::Write as _;
            let mut cert_file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(cert_path)?;
            if let Err(e) = cert_file.write_all(cert_pem.as_bytes()) {
                drop(cert_file);
                let _ = std::fs::remove_file(cert_path);
                return Err(e);
            }
        }
        {
            // Create the key owner-only from the first byte;
            // chmod after write leaves a readable window.
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            use std::io::Write as _;
            let write_key = (|| -> std::io::Result<()> {
                let mut key_file = options.open(key_path)?;
                key_file.write_all(key_pair.serialize_pem().as_bytes())
            })();
            if let Err(e) = write_key {
                // Do not leave a half pair behind.
                let _ = std::fs::remove_file(key_path);
                let _ = std::fs::remove_file(cert_path);
                return Err(e);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // The CA private key can mint certificates for any site.
            // Owner-only, always.
            let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
        }
        (cert_pem, key_pair)
    };
    let issuer = Issuer::from_ca_cert_pem(&cert_pem, key_pair)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(RcgenAuthority::new(
        issuer,
        1_000,
        aws_lc_rs::default_provider(),
    ))
}

pub struct ProxyConfig {
    pub addr: SocketAddr,
    pub mode: GatewayMode,
    pub agent: String,
    pub ca_cert: PathBuf,
    pub ca_key: PathBuf,
    pub shield: bool,
    pub auth_token: Option<String>,
    /// Chaos fault for live branches (None = normal proxy).
    pub fault: Option<crate::chaos::Fault>,
    /// Programmatic shutdown for wrapped runs (dream/chaos run
    /// many proxies in one process; Ctrl-C alone would leak a
    /// listener per variant). None = Ctrl-C only.
    pub shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
}

/// Run the intercepting proxy until Ctrl-C. The caller owns the
/// session so it can save the capsule after shutdown.
pub async fn run_proxy(
    config: ProxyConfig,
    session: Arc<Mutex<Session>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let ca = load_or_create_ca(&config.ca_cert, &config.ca_key)?;
    let mut handler = ProxyHandler::new(session, config.mode, &config.agent);
    handler.shield = config.shield;
    handler.fault = config.fault;
    handler.auth_token = config.auth_token.clone();
    let shutdown = config.shutdown;
    let shutdown_fut = async move {
        match shutdown {
            Some(rx) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = rx => {}
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    };

    // Optional extra upstream root (enterprise/private CA, or a local
    // test CA). It is ADDED to the public webpki roots, never a
    // replacement, so real providers keep verifying normally.
    if let Ok(extra_ca_path) = std::env::var("MATD_UPSTREAM_CA") {
        use hudsucker::rustls::pki_types::pem::PemObject;
        let pem = std::fs::read(&extra_ca_path)?;
        let mut roots = hudsucker::rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let certs: Vec<_> = hudsucker::rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<_, _>>()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        }
        let tls_config = hudsucker::rustls::ClientConfig::builder_with_provider(
            std::sync::Arc::new(aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::other(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls_config)
            .https_or_http()
            .enable_http1()
            .build();
        let proxy = Proxy::builder()
            .with_addr(config.addr)
            .with_ca(ca)
            .with_http_connector(connector)
            .with_http_handler(handler)
            .with_graceful_shutdown(shutdown_fut)
            .build()?;
        proxy.start().await?;
        return Ok(());
    }

    let proxy = Proxy::builder()
        .with_addr(config.addr)
        .with_ca(ca)
        .with_rustls_connector(aws_lc_rs::default_provider())
        .with_http_handler(handler)
        .with_graceful_shutdown(shutdown_fut)
        .build()?;
    proxy.start().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn effect(target: &str) -> EffectRequest {
        EffectRequest {
            method: "POST".to_string(),
            target: target.to_string(),
            body: json!({}),
            class: EffectClass::Dangerous,
            auth_fingerprint: None,
        }
    }

    /// Concurrent pairs live on separate handler clones;
    /// completing them in reverse order must not cross-pair.
    #[test]
    fn out_of_order_completion_pairs_correctly() {
        let session = Arc::new(Mutex::new(Session::default()));
        let base = ProxyHandler::new(session, GatewayMode::Record, "agent");
        let mut first = base.clone();
        first.current_agent = "Planner AI".to_string();
        first.begin_request(effect("http://example.com/first"));
        let mut second = base.clone();
        second.current_agent = "Coder AI".to_string();
        second.begin_request(effect("http://example.com/second"));

        let (effect2, agent2) = second.finish_request().unwrap();
        assert_eq!(effect2.target, "http://example.com/second");
        assert_eq!(agent2, "Coder AI");
        let (effect1, agent1) = first.finish_request().unwrap();
        assert_eq!(effect1.target, "http://example.com/first");
        assert_eq!(agent1, "Planner AI");
        assert!(first.finish_request().is_none());
    }
    #[tokio::test]
    async fn collect_body_stream_error_is_not_a_partial_body() {
        use hudsucker::futures::stream;
        let body = Body::from_stream(stream::iter(vec![
            Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"partial")),
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "reset",
            )),
        ]));
        assert!(matches!(collect_body(body).await, CollectOutcome::Failed));

        let body = Body::from_stream(stream::iter(vec![Ok::<_, std::io::Error>(
            bytes::Bytes::from_static(b"whole"),
        )]));
        match collect_body(body).await {
            CollectOutcome::Complete(bytes) => assert_eq!(&bytes[..], b"whole"),
            _ => panic!("complete stream must collect"),
        }
    }

    #[test]
    fn auth_fingerprint_covers_api_key_headers_and_raw_bytes() {
        use hudsucker::hyper::header::{HeaderMap, HeaderValue};
        let mut a = HeaderMap::new();
        a.insert("x-api-key", HeaderValue::from_static("key-one"));
        let mut b = HeaderMap::new();
        b.insert("x-api-key", HeaderValue::from_static("key-two"));
        assert_ne!(auth_fingerprint(&a), auth_fingerprint(&b));
        assert!(auth_fingerprint(&a).is_some());

        // Non-UTF8 credential values must still differ.
        let mut c = HeaderMap::new();
        c.insert(
            "authorization",
            HeaderValue::from_bytes(&[0xff, 0x80]).unwrap(),
        );
        let mut d = HeaderMap::new();
        d.insert(
            "authorization",
            HeaderValue::from_bytes(&[0xff, 0x81]).unwrap(),
        );
        assert_ne!(auth_fingerprint(&c), auth_fingerprint(&d));
        assert_eq!(auth_fingerprint(&HeaderMap::new()), None);
    }

    #[test]
    fn replay_headers_and_host_rebuild_reject_smuggling() {
        assert!(!replayable_header("Content-Length"));
        assert!(!replayable_header("TRANSFER-ENCODING"));
        assert!(!replayable_header("Connection"));
        assert!(replayable_header("content-type"));

        assert!(rebuild_https_uri("api.example.com", "/v1").is_some());
        assert!(rebuild_https_uri("api.example.com:8443", "/v1").is_some());
        // Userinfo smuggling would dial evil.example.
        assert!(rebuild_https_uri("good.example@evil.example", "/v1").is_none());
        assert!(rebuild_https_uri("evil.example/path", "/v1").is_none());
        assert!(rebuild_https_uri("", "/v1").is_none());
    }
    #[test]
    fn binary_bodies_hash_distinctly_and_round_trip() {
        // Different invalid-UTF8 bodies must not collapse onto
        // the same lossy replacement-character string.
        let a = body_to_value(&[0xff, 0x01]);
        let b = body_to_value(&[0xfe, 0x01]);
        assert_ne!(a, b);
        assert_eq!(value_to_body(&a), vec![0xff, 0x01]);
        assert_eq!(value_to_body(&body_to_value(b"plain")), b"plain");
    }

    #[test]
    fn fingerprint_binds_content_type_and_idempotency_key() {
        use hudsucker::hyper::header::{HeaderMap, HeaderValue};
        let mut json_headers = HeaderMap::new();
        json_headers.insert("content-type", HeaderValue::from_static("application/json"));
        let mut form_headers = HeaderMap::new();
        form_headers.insert(
            "content-type",
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        assert_ne!(
            auth_fingerprint(&json_headers),
            auth_fingerprint(&form_headers)
        );
        let mut key1 = HeaderMap::new();
        key1.insert("idempotency-key", HeaderValue::from_static("k1"));
        let mut key2 = HeaderMap::new();
        key2.insert("idempotency-key", HeaderValue::from_static("k2"));
        assert_ne!(auth_fingerprint(&key1), auth_fingerprint(&key2));
    }
}
