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

/// Ingest bounds. The receiver caps the HTTP body at 16 MiB,
/// but a small body can still describe a huge number of spans
/// or deeply nested attribute values; retained state is capped
/// here regardless of transport.
const MAX_SPANS_PER_PAYLOAD: usize = 10_000;
const MAX_ATTRIBUTES_PER_SPAN: usize = 128;
const MAX_ATTRIBUTE_DEPTH: usize = 8;
const MAX_ATTRIBUTE_ITEMS: usize = 100;
const MAX_ATTRIBUTE_STRING_CHARS: usize = 8192;
const MAX_ID_BYTES: usize = 128;
const MAX_SPAN_MAP_BYTES: usize = 4 * 1024 * 1024;
const MAX_SPAN_MAP_ENTRIES: usize = 20_000;

/// Caller-controlled attribute strings end up in logs, the UI,
/// and capsules: strip control/bidi characters (keeping tab
/// and newline, which prompt attributes legitimately contain)
/// and cap length.
fn sanitize_attribute_string(text: &str) -> String {
    let mut out: String = text
        .chars()
        .filter(|c| {
            (!c.is_control() || matches!(c, '\t' | '\n'))
                && !matches!(
                    c,
                    '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
        .take(MAX_ATTRIBUTE_STRING_CHARS)
        .collect();
    if text.chars().count() > MAX_ATTRIBUTE_STRING_CHARS {
        out.push_str("<truncated>");
    }
    out
}

fn sanitize_attribute_key(key: &str) -> Option<String> {
    let clean = crate::util::clean_label(key, "");
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn attribute_value(value: &Value) -> Value {
    attribute_value_depth(value, 0)
}

fn attribute_value_depth(value: &Value, depth: usize) -> Value {
    if depth > MAX_ATTRIBUTE_DEPTH {
        return Value::Null;
    }
    if let Some(v) = value.get("stringValue") {
        return match v.as_str() {
            Some(text) => Value::String(sanitize_attribute_string(text)),
            None => Value::Null,
        };
    }
    if let Some(v) = value.get("intValue") {
        // OTLP/JSON encodes int64 as a string; downstream token
        // accounting expects a number, not "1200".
        if let Some(text) = v.as_str() {
            if let Ok(n) = text.parse::<i64>() {
                return Value::from(n);
            }
        }
        return match v.as_i64() {
            Some(n) => Value::from(n),
            None => Value::Null,
        };
    }
    if let Some(v) = value.get("doubleValue") {
        let parsed = v
            .as_f64()
            .or_else(|| v.as_str().and_then(|text| text.parse::<f64>().ok()));
        return match parsed.and_then(serde_json::Number::from_f64) {
            Some(number) => Value::Number(number),
            None => Value::Null,
        };
    }
    if let Some(v) = value.get("boolValue") {
        return match v.as_bool() {
            Some(b) => Value::Bool(b),
            None => Value::Null,
        };
    }
    if let Some(values) = value
        .get("arrayValue")
        .and_then(|a| a.get("values"))
        .and_then(Value::as_array)
    {
        return Value::Array(
            values
                .iter()
                .take(MAX_ATTRIBUTE_ITEMS)
                .map(|item| attribute_value_depth(item, depth + 1))
                .collect(),
        );
    }
    if let Some(values) = value
        .get("kvlistValue")
        .and_then(|a| a.get("values"))
        .and_then(Value::as_array)
    {
        let mut map = serde_json::Map::new();
        for entry in values.iter().take(MAX_ATTRIBUTE_ITEMS) {
            if let (Some(key), Some(inner)) = (
                entry
                    .get("key")
                    .and_then(Value::as_str)
                    .and_then(sanitize_attribute_key),
                entry.get("value"),
            ) {
                map.insert(key, attribute_value_depth(inner, depth + 1));
            }
        }
        return Value::Object(map);
    }
    Value::Null
}

fn clean_id(span: &Value, field: &str) -> String {
    // Ids are map keys and log text: accept only bounded,
    // printable ids. An overlong id is dropped (span recorded
    // parentless/unlinkable) rather than truncated, which
    // could collide with a different span.
    let raw = span.get(field).and_then(Value::as_str).unwrap_or("").trim();
    if raw.len() > MAX_ID_BYTES || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        String::new()
    } else {
        raw.to_string()
    }
}

pub fn ingest_otlp(session: &mut Session, payload: &Value) -> usize {
    // Collect first, record second. Exporters do not guarantee
    // parent-before-child order within a batch, and span ids
    // are only unique inside a trace: keying parents by spanId
    // alone (in arrival order) both lost out-of-order parents
    // and linked children to same-id spans from other traces.
    // Iterate by reference: cloning the whole span tree would
    // double the memory of an already-parsed payload.
    let mut pending: Vec<PendingSpan> = Vec::new();
    let Some(resource_spans) = payload.get("resourceSpans").and_then(Value::as_array) else {
        return 0;
    };
    'collect: for resource in resource_spans {
        let service = resource
            .get("resource")
            .and_then(|r| r.get("attributes"))
            .and_then(|a| a.as_array())
            .and_then(|attrs| {
                attrs.iter().take(MAX_ATTRIBUTES_PER_SPAN).find_map(|attr| {
                    if attr.get("key")?.as_str()? == "service.name" {
                        attr.get("value")?
                            .get("stringValue")?
                            .as_str()
                            .map(sanitize_attribute_string)
                    } else {
                        None
                    }
                })
            })
            .unwrap_or_else(|| "agent".to_string());
        let Some(scope_spans) = resource.get("scopeSpans").and_then(Value::as_array) else {
            continue;
        };
        for scope in scope_spans {
            let Some(spans) = scope.get("spans").and_then(Value::as_array) else {
                continue;
            };
            for span in spans {
                if pending.len() >= MAX_SPANS_PER_PAYLOAD {
                    break 'collect;
                }
                let name = crate::util::clean_label(
                    span.get("name").and_then(Value::as_str).unwrap_or("span"),
                    "span",
                );
                let mut attributes = serde_json::Map::new();
                if let Some(attrs) = span.get("attributes").and_then(Value::as_array) {
                    for attr in attrs.iter().take(MAX_ATTRIBUTES_PER_SPAN) {
                        if let (Some(key), Some(value)) = (
                            attr.get("key")
                                .and_then(Value::as_str)
                                .and_then(sanitize_attribute_key),
                            attr.get("value"),
                        ) {
                            attributes.insert(key, attribute_value(value));
                        }
                    }
                }
                let agent = crate::util::clean_label(
                    attributes
                        .get("gen_ai.agent.name")
                        .and_then(Value::as_str)
                        .unwrap_or(&service),
                    "agent",
                );
                pending.push(PendingSpan {
                    trace_id: clean_id(span, "traceId"),
                    span_id: clean_id(span, "spanId"),
                    parent_span_id: clean_id(span, "parentSpanId"),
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
    // The attachment itself is size/entry capped before parsing.
    let mut span_to_event: HashMap<(String, String), u64> = session
        .attachments
        .get("otel-span-map.json")
        .filter(|bytes| bytes.len() <= MAX_SPAN_MAP_BYTES)
        .and_then(|bytes| serde_json::from_slice::<Vec<(String, String, u64)>>(bytes).ok())
        .unwrap_or_default()
        .into_iter()
        .take(MAX_SPAN_MAP_ENTRIES)
        .filter(|(trace, span, id)| {
            trace.len() <= MAX_ID_BYTES
                && span.len() <= MAX_ID_BYTES
                && session.dag.get(*id).is_some()
        })
        .map(|(trace, span, id)| ((trace, span), id))
        .collect();
    let mut remaining: Vec<PendingSpan> = pending;
    let mut added = 0;
    // Record in causal order: a span is ready when its parent
    // is recorded, absent from this batch, or it has no parent.
    // A parent cycle leaves a pass with no progress; those
    // spans are then recorded parentless rather than dropped
    // or looping forever. The batch key set is computed once:
    // rebuilding it per pass made long parent chains quadratic.
    let batch_keys: HashSet<(String, String)> = remaining
        .iter()
        .filter(|span| !span.span_id.is_empty())
        .map(|span| (span.trace_id.clone(), span.span_id.clone()))
        .collect();
    while !remaining.is_empty() {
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
        if entries.len() > MAX_SPAN_MAP_ENTRIES {
            entries.drain(..entries.len() - MAX_SPAN_MAP_ENTRIES);
        }
        if let Ok(bytes) = serde_json::to_vec(&entries) {
            if bytes.len() <= MAX_SPAN_MAP_BYTES {
                session
                    .attachments
                    .insert("otel-span-map.json".to_string(), bytes);
            }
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
        if after.len() < size || out.len().checked_add(size)? > 16 * 1024 * 1024 {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn attributes_are_sanitized_and_capped() {
        let mut session = Session::default();
        let long = "y".repeat(50_000);
        let mut attrs: Vec<Value> = (0..500)
            .map(|i| json!({"key": format!("k{i}"), "value": {"intValue": "1"}}))
            .collect();
        attrs.push(json!({"key": "evil\u{202e}key", "value": {"stringValue": "a\u{1b}[31mb"}}));
        attrs.push(json!({"key": "long", "value": {"stringValue": long}}));
        // Deeply nested array value must not recurse unbounded.
        let mut nested = json!({"stringValue": "leaf"});
        for _ in 0..64 {
            nested = json!({"arrayValue": {"values": [nested]}});
        }
        attrs.push(json!({"key": "nested", "value": nested}));
        let payload = json!({"resourceSpans": [{"scopeSpans": [{"spans": [
            {"name": "s", "traceId": "t", "spanId": "a", "attributes": attrs}
        ]}]}]});
        assert_eq!(ingest_otlp(&mut session, &payload), 1);
        let event = session.dag.events().last().unwrap();
        let map = event.payload.as_object().unwrap();
        assert!(map.len() <= MAX_ATTRIBUTES_PER_SPAN, "{}", map.len());
        // First 128 attributes kept; the hostile ones beyond the
        // cap never landed. Direct sanitizer checks:
        assert_eq!(sanitize_attribute_string("a\u{1b}[31mb"), "a[31mb");
        assert!(sanitize_attribute_string(&"y".repeat(50_000)).len() < 9000);
        assert!(sanitize_attribute_key("\u{202e}").is_none());
        let deep = attribute_value(&{
            let mut v = json!({"stringValue": "leaf"});
            for _ in 0..64 {
                v = json!({"arrayValue": {"values": [v]}});
            }
            v
        });
        assert!(deep.to_string().len() < 4096);
    }

    #[test]
    fn span_count_and_ids_are_capped() {
        let mut session = Session::default();
        let spans: Vec<Value> = (0..MAX_SPANS_PER_PAYLOAD + 50)
            .map(|i| json!({"name": "s", "traceId": "t", "spanId": format!("s{i}")}))
            .collect();
        let payload = json!({"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]});
        assert_eq!(ingest_otlp(&mut session, &payload), MAX_SPANS_PER_PAYLOAD);
        // Overlong id: span recorded, id dropped (no truncation
        // collision), parent link absent rather than wrong.
        let mut session = Session::default();
        let payload = json!({"resourceSpans": [{"scopeSpans": [{"spans": [
            {"name": "x", "traceId": "t", "spanId": "z".repeat(500),
             "parentSpanId": "z".repeat(500)}
        ]}]}]});
        assert_eq!(ingest_otlp(&mut session, &payload), 1);
        assert!(session.dag.events()[0].parents.is_empty());
        // Non-trace payloads add nothing.
        assert_eq!(
            ingest_otlp(&mut session, &json!({"resourceMetrics": []})),
            0
        );
        assert_eq!(ingest_otlp(&mut session, &json!([])), 0);
    }
}
