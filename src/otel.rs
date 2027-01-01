//! OpenTelemetry receiver.
//!
//! MATD does not chase framework internals. Tool calls converge
//! on MCP, AI tracing converges on OpenTelemetry GenAI. This
//! module accepts OTLP/HTTP JSON trace exports and converts
//! spans into MATD causal events: parent span = causal parent,
//! gen_ai.* attributes preserved.

use crate::storage::Session;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

struct PendingSpan {
    trace_id: String,
    span_id: String,
    parent_span_id: String,
    agent: String,
    name: String,
    attributes: serde_json::Map<String, Value>,
}

/// Caller-controlled span fields end up in logs and the UI:
/// strip control/format characters and cap length, exactly as
/// agent identity headers are treated.
fn clean_label(raw: &str, fallback: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
        })
        .take(128)
        .collect();
    let clean = clean.trim().to_string();
    if clean.is_empty() {
        fallback.to_string()
    } else {
        clean
    }
}

fn attribute_value(value: &Value) -> Value {
    if let Some(v) = value.get("stringValue") {
        return v.clone();
    }
    if let Some(v) = value.get("intValue") {
        // OTLP/JSON encodes int64 as a string; downstream token
        // accounting expects a number, not "1200".
        if let Some(text) = v.as_str() {
            if let Ok(n) = text.parse::<i64>() {
                return Value::from(n);
            }
        }
        return v.clone();
    }
    if let Some(v) = value.get("doubleValue") {
        if let Some(text) = v.as_str() {
            if let Ok(n) = text.parse::<f64>() {
                if let Some(number) = serde_json::Number::from_f64(n) {
                    return Value::Number(number);
                }
            }
        }
        return v.clone();
    }
    if let Some(v) = value.get("boolValue") {
        return v.clone();
    }
    if let Some(values) = value
        .get("arrayValue")
        .and_then(|a| a.get("values"))
        .and_then(Value::as_array)
    {
        return Value::Array(values.iter().map(attribute_value).collect());
    }
    if let Some(values) = value
        .get("kvlistValue")
        .and_then(|a| a.get("values"))
        .and_then(Value::as_array)
    {
        let mut map = serde_json::Map::new();
        for entry in values {
            if let (Some(key), Some(inner)) =
                (entry.get("key").and_then(Value::as_str), entry.get("value"))
            {
                map.insert(key.to_string(), attribute_value(inner));
            }
        }
        return Value::Object(map);
    }
    Value::Null
}

pub fn ingest_otlp(session: &mut Session, payload: &Value) -> usize {
    // Collect first, record second. Exporters do not guarantee
    // parent-before-child order within a batch, and span ids
    // are only unique inside a trace: keying parents by spanId
    // alone (in arrival order) both lost out-of-order parents
    // and linked children to same-id spans from other traces.
    let mut pending: Vec<PendingSpan> = Vec::new();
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
                let name = clean_label(
                    span.get("name").and_then(Value::as_str).unwrap_or("span"),
                    "span",
                );
                let mut attributes = serde_json::Map::new();
                if let Some(attrs) = span.get("attributes").and_then(|a| a.as_array()) {
                    for attr in attrs {
                        if let (Some(key), Some(value)) =
                            (attr.get("key").and_then(|v| v.as_str()), attr.get("value"))
                        {
                            attributes.insert(key.to_string(), attribute_value(value));
                        }
                    }
                }
                let agent = clean_label(
                    attributes
                        .get("gen_ai.agent.name")
                        .and_then(Value::as_str)
                        .unwrap_or(&service),
                    "agent",
                );
                let id_of = |field: &str| {
                    span.get(field)
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string()
                };
                pending.push(PendingSpan {
                    trace_id: id_of("traceId"),
                    span_id: id_of("spanId"),
                    parent_span_id: id_of("parentSpanId"),
                    agent,
                    name,
                    attributes,
                });
            }
        }
    }

    // Parents may arrive in an earlier export batch than their
    // children (exporters batch by time, not by trace), so the
    // span map persists in the session between ingest calls.
    // Loaded ids are validated against the DAG: a crafted
    // attachment must not make record() panic on a bogus parent.
    let mut span_to_event: HashMap<(String, String), u64> = session
        .attachments
        .get("otel-span-map.json")
        .and_then(|bytes| serde_json::from_slice::<Vec<(String, String, u64)>>(bytes).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, _, id)| session.dag.get(*id).is_some())
        .map(|(trace, span, id)| ((trace, span), id))
        .collect();
    let mut remaining: Vec<PendingSpan> = pending;
    let mut added = 0;
    // Record in causal order: a span is ready when its parent
    // is recorded, absent from this batch, or it has no parent.
    // A parent cycle leaves a pass with no progress; those
    // spans are then recorded parentless rather than dropped
    // or looping forever.
    while !remaining.is_empty() {
        let batch_keys: HashSet<(String, String)> = remaining
            .iter()
            .filter(|span| !span.span_id.is_empty())
            .map(|span| (span.trace_id.clone(), span.span_id.clone()))
            .collect();
        let mut deferred = Vec::new();
        let mut progressed = false;
        for span in remaining {
            let parent_key = (span.trace_id.clone(), span.parent_span_id.clone());
            let parent_in_batch = !span.parent_span_id.is_empty()
                && span.parent_span_id != span.span_id
                && batch_keys.contains(&parent_key);
            if parent_in_batch && !span_to_event.contains_key(&parent_key) {
                deferred.push(span);
                continue;
            }
            progressed = true;
            let parents: Vec<u64> =
                if span.parent_span_id.is_empty() || span.parent_span_id == span.span_id {
                    Vec::new()
                } else {
                    span_to_event
                        .get(&parent_key)
                        .copied()
                        .into_iter()
                        .collect()
                };
            let id = session.dag.record(
                &span.agent,
                &format!("otel:{}", span.name),
                &parents,
                Value::Object(span.attributes),
            );
            if !span.span_id.is_empty() {
                // First span with an id wins parent lookups; a
                // duplicate id must not steal existing children.
                span_to_event
                    .entry((span.trace_id.clone(), span.span_id.clone()))
                    .or_insert(id);
            }
            added += 1;
        }
        remaining = deferred;
        if !progressed {
            for span in remaining.drain(..) {
                session.dag.record(
                    &span.agent,
                    &format!("otel:{}", span.name),
                    &[],
                    Value::Object(span.attributes),
                );
                added += 1;
            }
        }
    }
    if added > 0 {
        // An empty/malformed export observed nothing; claiming
        // the channel is intercepted would inflate coverage.
        session
            .coverage
            .set("otel", crate::coverage::ChannelStatus::Intercepted);
        // Bound the persisted map; oldest entries are the least
        // likely to gain children.
        let mut entries: Vec<(String, String, u64)> = span_to_event
            .into_iter()
            .map(|((trace, span), id)| (trace, span, id))
            .collect();
        entries.sort_by_key(|(_, _, id)| *id);
        if entries.len() > 20_000 {
            entries.drain(..entries.len() - 20_000);
        }
        if let Ok(bytes) = serde_json::to_vec(&entries) {
            session
                .attachments
                .insert("otel-span-map.json".to_string(), bytes);
        }
    }
    added
}

/// Decode an HTTP chunked transfer body. Byte-based: chunk
/// sizes are byte counts, so decoding after a lossy UTF-8
/// conversion misaligns on any non-UTF8 byte in the payload.
pub fn decode_chunked_bytes(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest.iter().position(|b| *b == b'\n')?;
        let size_line = rest[..line_end]
            .strip_suffix(b"\r")
            .unwrap_or(&rest[..line_end]);
        let after = &rest[line_end + 1..];
        // Chunk extensions ("a;foo=bar") are legal HTTP.
        let size_text = std::str::from_utf8(size_line).ok()?.trim();
        let size_text = size_text.split(';').next()?.trim();
        let size = usize::from_str_radix(size_text, 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        if after.len() < size {
            return None;
        }
        out.extend_from_slice(&after[..size]);
        rest = &after[size..];
        rest = rest
            .strip_prefix(b"\r\n")
            .or_else(|| rest.strip_prefix(b"\n"))?;
    }
}

/// Decode an HTTP chunked transfer body.
pub fn decode_chunked(body: &str) -> Option<String> {
    String::from_utf8(decode_chunked_bytes(body.as_bytes())?).ok()
}
