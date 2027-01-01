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
    ];
    // Match whole path/query segments, not substrings:
    // "payload.example.com" and "/payments-status" must not trip
    // the "pay" rule, while "/charge" and "?action=pay" must.
    let lowered = crate::effects::normalize_percent(target).to_lowercase();
    let segments: Vec<&str> = lowered
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|segment| !segment.is_empty())
        .collect();
    if DANGEROUS_WORDS
        .iter()
        .any(|word| segments.iter().any(|segment| segment == word))
    {
        return EffectClass::Dangerous;
    }
    match method.to_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => EffectClass::ReadOnly,
        _ if has_idempotency_key => EffectClass::Idempotent,
        _ => EffectClass::Dangerous,
    }
}

async fn collect_body(body: Body) -> (bytes::Bytes, bool) {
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
                        // Truncated: caller must not forward a
                        // partial body under the original
                        // content-length (hang/corruption).
                        return (collected.freeze(), true);
                    }
                }
            }
            _ => break,
        }
    }
    (collected.freeze(), false)
}

fn body_to_value(bytes: &[u8]) -> Value {
    if bytes.is_empty() {
        return json!({});
    }
    serde_json::from_slice(bytes)
        .unwrap_or_else(|_| json!({"text": String::from_utf8_lossy(bytes).to_string()}))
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
    let mut values = Vec::new();
    for ch in text.bytes() {
        if ch == b'=' {
            break;
        }
        values.push(BASE64.iter().position(|c| *c == ch)? as u32);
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

fn value_to_body(value: &Value) -> String {
    if let Some(text) = value.get("text").and_then(Value::as_str) {
        if value.as_object().is_some_and(|map| map.len() == 1) {
            return text.to_string();
        }
    }
    serde_json::to_string(value).unwrap()
}

#[derive(Clone)]
pub struct ProxyHandler {
    pub session: Arc<Mutex<Session>>,
    pub mode: GatewayMode,
    pub agent: String,
    pub shield: bool,
    /// The one in-flight request for THIS handler instance.
    /// hudsucker clones the handler per request and passes the
    /// same clone to handle_response, and &mut self prevents
    /// concurrent use of one instance — so a single slot pairs
    /// correctly even when responses complete out of order,
    /// where a shared FIFO queue would misattribute them.
    pending: Option<(EffectRequest, String)>,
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
            pending: None,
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
    async fn handle_request(
        &mut self,
        _ctx: &HttpContext,
        req: Request<Body>,
    ) -> RequestOrResponse {
        let (mut parts, body) = req.into_parts();
        let (bytes, truncated) = collect_body(body).await;
        if truncated {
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
        if parts.method.as_str() == "CONNECT" {
            // Tunnel setup for HTTPS, not an effect. The real request
            // arrives inside the tunnel and is intercepted there.
            return RequestOrResponse::Request(Request::from_parts(parts, Body::from(bytes)));
        }
        let has_idempotency_key = parts.headers.contains_key("idempotency-key");
        // Bind the recording to the caller's identity without
        // storing credentials: hash authorization + cookie.
        let auth_fingerprint = {
            use sha2::{Digest, Sha256};
            let mut material = String::new();
            for name in ["authorization", "cookie"] {
                if let Some(value) = parts.headers.get(name) {
                    if let Ok(value) = value.to_str() {
                        material.push_str(name);
                        material.push('=');
                        material.push_str(value);
                        material.push(';');
                    }
                }
            }
            if material.is_empty() {
                None
            } else {
                let digest = Sha256::digest(material.as_bytes());
                Some(
                    digest
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>(),
                )
            }
        };
        self.current_agent = crate::identity::infer_agent(
            parts
                .headers
                .get("x-agent-name")
                .and_then(|value| value.to_str().ok()),
            &body_to_value(&bytes),
            &self.agent,
        );
        let effect = EffectRequest {
            method: parts.method.to_string(),
            target: parts.uri.to_string(),
            body: body_to_value(&bytes),
            class: classify_http_target(
                parts.method.as_str(),
                &parts.uri.to_string(),
                has_idempotency_key,
            ),
            auth_fingerprint,
        };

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
                        if valid && name != "content-length" && name != "transfer-encoding" {
                            builder = builder.header(name.as_str(), value.as_str());
                        }
                    }
                    if !response.headers.contains_key("content-type") {
                        builder = builder.header("content-type", "application/json");
                    }
                    let replay_bytes = response
                        .body_base64
                        .as_deref()
                        .and_then(base64_decode)
                        .unwrap_or_else(|| value_to_body(&response.body).into_bytes());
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
                if let Ok(uri) = format!("https://{host}{path}").parse() {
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
        let (bytes, truncated) = collect_body(body).await;
        if truncated {
            // Do not hand the client a partial body under the
            // original content-length, and do not record it as
            // if it were the whole response.
            self.pending = None;
            return Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .header("x-matd-source", "body-too-large")
                .body(Body::from(
                    "MATD: response body exceeds 64MiB interception cap",
                ))
                .unwrap_or_else(|_| {
                    Response::builder()
                        .status(StatusCode::BAD_GATEWAY)
                        .body(Body::empty())
                        .unwrap()
                });
        }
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
    let (cert_pem, key_pair) = if cert_path.exists() && key_path.exists() {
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
        if let Some(parent) = cert_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(cert_path, &cert_pem)?;
        {
            // Create the key owner-only from the first byte;
            // chmod after write leaves a readable window.
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            use std::io::Write as _;
            let mut key_file = options.open(key_path)?;
            key_file.write_all(key_pair.serialize_pem().as_bytes())?;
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
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .build()?;
        proxy.start().await?;
        return Ok(());
    }

    let proxy = Proxy::builder()
        .with_addr(config.addr)
        .with_ca(ca)
        .with_rustls_connector(aws_lc_rs::default_provider())
        .with_http_handler(handler)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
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
}
