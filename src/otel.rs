//! OpenTelemetry receiver.
//!
//! MATD does not chase framework internals. Tool calls converge
//! on MCP, AI tracing converges on OpenTelemetry GenAI. This
//! module accepts OTLP/HTTP JSON trace exports and converts
//! spans into MATD causal events: parent span = causal parent,
//! gen_ai.* attributes preserved.

use crate::storage::Session;
use serde_json::Value;

pub fn ingest_otlp(session: &mut Session, payload: &Value) -> usize {
    let mut added = 0;
    let mut span_to_event: std::collections::HashMap<String, u64> =
        std::collections::HashMap::new();
    let resource_spans = payload
        .get("resourceSpans")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    for resource in &resource_spans {
        let service = resource
            .get("resource")
            .and_then(|r| r.get("attributes"))
            .and_then(|a| a.as_array())
            .and_then(|attrs| {
                attrs.iter().find_map(|attr| {
                    if attr.get("key")?.as_str()? == "service.name" {
                        attr.get("value")?
                            .get("stringValue")?
                            .as_str()
                            .map(str::to_string)
                    } else {
                        None
                    }
                })
            })
            .unwrap_or_else(|| "agent".to_string());
        let scope_spans = resource
            .get("scopeSpans")
            .and_then(|value| value.as_array())
            .cloned()
            .unwrap_or_default();
        for scope in &scope_spans {
            let spans = scope
                .get("spans")
                .and_then(|value| value.as_array())
                .cloned()
                .unwrap_or_default();
            for span in &spans {
                let name = span
                    .get("name")
                    .and_then(|value| value.as_str())
                    .unwrap_or("span");
                let mut attributes = serde_json::Map::new();
                if let Some(attrs) = span.get("attributes").and_then(|a| a.as_array()) {
                    for attr in attrs {
                        if let (Some(key), Some(value)) =
                            (attr.get("key").and_then(|v| v.as_str()), attr.get("value"))
                        {
                            let plain = value
                                .get("stringValue")
                                .cloned()
                                .or_else(|| value.get("intValue").cloned())
                                .or_else(|| value.get("doubleValue").cloned())
                                .or_else(|| value.get("boolValue").cloned())
                                .unwrap_or(Value::Null);
                            attributes.insert(key.to_string(), plain);
                        }
                    }
                }
                let agent = attributes
                    .get("gen_ai.agent.name")
                    .and_then(|value| value.as_str())
                    .unwrap_or(&service)
                    .to_string();
                let parents = span
                    .get("parentSpanId")
                    .and_then(|value| value.as_str())
                    .and_then(|parent| span_to_event.get(parent).copied())
                    .into_iter()
                    .collect::<Vec<_>>();
                let id = session.dag.record(
                    &agent,
                    &format!("otel:{name}"),
                    &parents,
                    Value::Object(attributes),
                );
                if let Some(span_id) = span.get("spanId").and_then(|v| v.as_str()) {
                    span_to_event.insert(span_id.to_string(), id);
                }
                added += 1;
            }
        }
    }
    session
        .coverage
        .set("otel", crate::coverage::ChannelStatus::Intercepted);
    added
}

/// Decode an HTTP chunked transfer body.
pub fn decode_chunked(body: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let (size_line, after) = rest.split_once("\r\n")?;
        // Chunk extensions ("a;foo=bar") are legal HTTP.
        let size_text = size_line.trim().split(';').next()?.trim();
        let size = usize::from_str_radix(size_text, 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        if after.len() < size {
            return None;
        }
        // get() not indexing: a crafted size splitting a UTF-8
        // char must error, not panic the receiver thread.
        out.push_str(after.get(..size)?);
        rest = after.get(size..)?.strip_prefix("\r\n")?;
    }
}
