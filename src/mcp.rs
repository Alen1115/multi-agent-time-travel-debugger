use crate::coverage::ChannelStatus;
use crate::dag::EventId;
use crate::effects::{EffectClass, EffectOutcome, EffectRequest, EffectResponse, GatewayMode};
use crate::storage::Session;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Classify an MCP tool by name. Unknown tools default to Dangerous:
/// during replay they stop at a breakpoint rather than silently
/// executing something nobody vetted.
///
/// Segment-based, not substring: "already_done" contains
/// "read" and "checkout" contains "check", but neither is a
/// read-only tool. Dangerous verbs match in any inflection
/// and include share/export/notify/push/archive/trade/merge/
/// follow/sell/confirm: a leading read verb must not launder
/// a later action ("search_and_exfiltrate", "read_and_share",
/// "list_and_archive" are not read-only tools), so any
/// dangerous segment anywhere wins over the read lead.
pub fn classify_tool(name: &str) -> EffectClass {
    // Extra tool-only verbs. "email"/"message" are deliberately
    // absent: read_email / get_messages are reads, and
    // send_email / message_user are caught by "send" or by
    // the unknown-tool default.
    const EXTRA: &[&str] = &["put", "append", "unlink", "chmod", "chown", "symlink"];
    let segments = crate::effects::split_segments(name);
    if segments
        .iter()
        .any(|s| crate::effects::segment_is_dangerous(s, EXTRA))
        || segments.iter().any(|s| {
            crate::effects::segment_has_glued_dangerous(s, crate::effects::DANGEROUS_VERBS)
                || crate::effects::segment_has_glued_dangerous(s, EXTRA)
        })
    {
        return EffectClass::Dangerous;
    }
    const READ_ONLY: &[&str] = &[
        "read", "get", "list", "search", "fetch", "query", "view", "describe", "check", "find",
        "show", "inspect", "load", "lookup", "retrieve", "count", "exists",
    ];
    if segments
        .first()
        .is_some_and(|s| READ_ONLY.contains(&s.as_str()))
    {
        EffectClass::ReadOnly
    } else {
        EffectClass::Dangerous
    }
}

/// Classify a tool call by name AND arguments. A read-named
/// tool carrying a dangerous payload is dangerous:
/// run_query {"sql": "DELETE FROM users"}, fetch_url
/// {"url": "https://x/charge"}, admin {"operation": "purge"},
/// generic {"action": "share"}. Arguments can only upgrade
/// to Dangerous, never downgrade a dangerous tool name.
pub fn classify_tool_call(name: &str, arguments: &Value) -> EffectClass {
    if classify_tool(name) == EffectClass::Dangerous {
        return EffectClass::Dangerous;
    }
    match crate::effects::classify_body(arguments) {
        Some(EffectClass::Dangerous) => EffectClass::Dangerous,
        _ => EffectClass::ReadOnly,
    }
}

/// Redact secret-looking values before arguments land in the
/// DAG/capsule. The gateway hash still uses the original
/// arguments; only the recorded event is scrubbed.
fn redact_arguments(value: &Value, depth: usize) -> Value {
    if depth > 32 {
        return json!("[redacted: too deep]");
    }
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, child) in map {
                let key_norm: String = key
                    .to_ascii_lowercase()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .collect();
                if matches!(
                    key_norm.as_str(),
                    "password"
                        | "passwd"
                        | "secret"
                        | "token"
                        | "accesstoken"
                        | "refreshtoken"
                        | "apikey"
                        | "authorization"
                        | "cookie"
                        | "privatekey"
                        | "clientsecret"
                        | "session"
                        | "sessionid"
                        | "credential"
                        | "credentials"
                        | "auth"
                ) || key_norm.ends_with("password")
                    || key_norm.ends_with("secret")
                    || key_norm.ends_with("token")
                    || key_norm.ends_with("apikey")
                {
                    out.insert(key.clone(), json!("[redacted]"));
                } else {
                    out.insert(key.clone(), redact_arguments(child, depth + 1));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_arguments(item, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The MCP relay core: sits between an agent and a real MCP server.
///
/// - `initialize` / `tools/list` pass through live in both modes.
/// - `tools/call` goes through the effect gateway. Record mode
///   forwards to the real server and tapes the response. Replay mode
///   answers from tape; a changed call stops at a breakpoint error
///   instead of executing.
/// - Every intercepted call becomes a causal DAG event, chained to
///   the same agent's previous event.
pub struct McpRelay {
    pub session: Session,
    pub mode: GatewayMode,
    pub agent: String,
    last_event_by_agent: BTreeMap<String, EventId>,
}

impl McpRelay {
    pub fn new(session: Session, mode: GatewayMode, agent: &str) -> Self {
        let mut relay = Self {
            session,
            mode,
            agent: agent.to_string(),
            last_event_by_agent: BTreeMap::new(),
        };
        relay
            .session
            .coverage
            .set("mcp", ChannelStatus::Intercepted);
        relay
    }

    fn record_event(&mut self, kind: &str, payload: Value) -> EventId {
        let parents: Vec<EventId> = self
            .last_event_by_agent
            .get(&self.agent)
            .copied()
            .into_iter()
            .collect();
        let agent = self.agent.clone();
        let id = self.session.dag.record(&agent, kind, &parents, payload);
        self.last_event_by_agent.insert(agent, id);
        id
    }

    /// Handle one JSON-RPC message. `forward` sends the message to
    /// the real MCP server and returns its response (None for
    /// notifications). Returns the response to give back to the
    /// agent, or None if the message was a notification.
    pub fn handle<F>(&mut self, message: &Value, forward: &mut F) -> Option<Value>
    where
        F: FnMut(&Value) -> Option<Value>,
    {
        if message.is_array() {
            // JSON-RPC batch: elements could hide tools/call.
            // Replay already blocks it as an unknown method; in
            // record mode label the gap instead of pretending the
            // batch was intercepted.
            self.session
                .coverage
                .set("mcp-batch", ChannelStatus::Unknown);
            if self.mode == GatewayMode::Replay {
                self.record_event("mcp:blocked:batch", json!({}));
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32001,
                        "message": "MATD breakpoint: batch MCP messages blocked during replay"
                    }
                }));
            }
            self.record_event("mcp:batch-unrecorded", json!({}));
            return forward(message);
        }
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let id = message.get("id").cloned();
        if method.is_empty()
            && id.is_some()
            && (message.get("result").is_some() || message.get("error").is_some())
        {
            // The agent answering a server-initiated request
            // (sampling, elicitation, roots). Forward it and
            // expect no reply; treating it as a request made
            // the relay wait for a response that never comes
            // and misalign every following message.
            let _ = forward(message);
            return None;
        }
        // A message with no "id" member is a notification: it
        // must never be answered, even when replay blocks it.
        // (An explicit "id": null is a request and is answered.)
        let has_id = message.get("id").is_some();

        if method != "tools/call" {
            // resources/read is NOT safe in replay: it reads
            // live files/DB rows that were never taped, so
            // forwarding it touches the real world during a
            // replay that promised not to. It is blocked like
            // any unknown method (record mode still forwards).
            const KNOWN_SAFE: &[&str] = &[
                "initialize",
                "notifications/initialized",
                "ping",
                "tools/list",
                "resources/list",
                "prompts/list",
                "prompts/get",
            ];
            if self.mode == GatewayMode::Replay && !KNOWN_SAFE.contains(&method) {
                // Unknown methods are not forwarded live during
                // replay: a custom method could carry a side effect
                // nobody classified.
                self.record_event(&format!("mcp:blocked:{method}"), json!({}));
                return id.map(|id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32001,
                            "message": "MATD breakpoint: unknown MCP method blocked during replay",
                            "data": {"method": method}
                        }
                    })
                });
            }
            if id.is_some() {
                self.record_event(&format!("mcp:{method}"), json!({}));
            }
            return forward(message);
        }

        let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
        let tool = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let request = EffectRequest {
            method: "MCP".to_string(),
            target: tool.clone(),
            body: arguments.clone(),
            class: classify_tool_call(&tool, &arguments),
            ..Default::default()
        };

        // The gateway needs a live executor; for MCP that means
        // forwarding the original message to the real server.
        let mut forwarded: Option<Value> = None;
        let outcome = {
            let message_clone = message.clone();
            let forwarded_ref = &mut forwarded;
            self.session.gateway.execute(self.mode, &request, |_| {
                let response = forward(&message_clone);
                // An error response (or no response to a request)
                // must not be taped as a successful {} result:
                // replay would then report success for a call
                // that actually failed. Tape it with a non-200
                // status and the error object as the body;
                // replay reconstructs the JSON-RPC error.
                let taped = match &response {
                    Some(r) if r.get("error").is_some_and(|e| !e.is_null()) => EffectResponse {
                        status: 500,
                        body: r.get("error").cloned().unwrap_or_else(|| json!({})),
                        ..Default::default()
                    },
                    Some(r) if r.get("result").is_some() => EffectResponse {
                        status: 200,
                        body: r.get("result").cloned().unwrap_or_else(|| json!({})),
                        ..Default::default()
                    },
                    Some(_) => EffectResponse {
                        status: 502,
                        body: json!({
                            "code": -32002,
                            "message": "MATD: MCP server returned a malformed response"
                        }),
                        ..Default::default()
                    },
                    None if has_id => EffectResponse {
                        status: 502,
                        body: json!({
                            "code": -32002,
                            "message": "MATD: MCP server returned no response"
                        }),
                        ..Default::default()
                    },
                    // Notification: no response is expected.
                    None => EffectResponse {
                        status: 200,
                        body: json!({}),
                        ..Default::default()
                    },
                };
                *forwarded_ref = response;
                taped
            })
        };

        match outcome {
            EffectOutcome::Live(_) => {
                self.record_event(
                    "mcp:tools/call",
                    json!({"tool": tool, "arguments": redact_arguments(&arguments, 0), "source": "live", "class": crate::taint::class_name(request.class)}),
                );
                forwarded
            }
            EffectOutcome::Replayed(response) | EffectOutcome::FuzzyReplayed(response) => {
                self.record_event(
                    "mcp:tools/call",
                    json!({"tool": tool, "arguments": redact_arguments(&arguments, 0), "source": "replay", "class": crate::taint::class_name(request.class)}),
                );
                if !has_id {
                    return None;
                }
                if response.status != 200 {
                    // Taped failure: replay the error, not a
                    // fabricated success.
                    let error = if response.body.is_object() {
                        response.body
                    } else {
                        json!({"code": -32002, "message": "MATD: recorded MCP error"})
                    };
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": error,
                    }));
                }
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": response.body,
                }))
            }
            EffectOutcome::Breakpoint { semantic_hash } => {
                self.record_event(
                    "mcp:breakpoint",
                    json!({"tool": tool, "arguments": redact_arguments(&arguments, 0), "hash": semantic_hash, "class": crate::taint::class_name(request.class)}),
                );
                if !has_id {
                    // Blocked, but a notification gets no reply.
                    return None;
                }
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32001,
                        "message": "MATD breakpoint: replay request does not match recording; human decision required",
                        "data": {"tool": tool, "semantic_hash": semantic_hash}
                    }
                }))
            }
        }
    }
}

/// True when `message` is the JSON-RPC response to request
/// `id` (matching id plus a result or error member).
pub fn is_response_for(message: &Value, id: &Value) -> bool {
    message.get("id") == Some(id)
        && message.get("method").is_none()
        && (message.get("result").is_some() || message.get("error").is_some())
}

/// True for server-initiated notifications/requests that may
/// arrive while waiting for a response (progress, logging,
/// sampling/createMessage, ...). They belong to the agent,
/// not in the response slot.
pub fn is_server_message(message: &Value) -> bool {
    message.get("method").and_then(Value::as_str).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synonym_and_inflected_tool_verbs_are_dangerous() {
        for tool in [
            "share_document",
            "export_data",
            "notify_users",
            "push_notification",
            "archive_project",
            "trade_stock",
            "merge_branch",
            "follow_user",
            "sell_item",
            "confirm_order",
            "charges_create",
            "transferring_funds",
            "archived_items",
            "read_and_share",
            "list_and_archive",
            "get_and_merge",
            "search_and_export",
            "fetch_and_notify",
            "view_and_follow",
        ] {
            assert_eq!(classify_tool(tool), EffectClass::Dangerous, "{tool}");
        }
        for tool in [
            "read_file",
            "get_user",
            "list_items",
            "read_email",
            "get_messages",
            "search_docs",
        ] {
            assert_eq!(classify_tool(tool), EffectClass::ReadOnly, "{tool}");
        }
    }

    #[test]
    fn arguments_can_upgrade_read_named_tools() {
        // SQL DELETE under a query tool.
        assert_eq!(
            classify_tool_call("run_query", &json!({"sql": "DELETE FROM users"})),
            EffectClass::Dangerous
        );
        assert_eq!(
            classify_tool_call(
                "query_db",
                &json!({"query": "UPDATE users SET admin = true"})
            ),
            EffectClass::Dangerous
        );
        assert_eq!(
            classify_tool_call("query_db", &json!({"query": "SELECT id FROM users"})),
            EffectClass::ReadOnly
        );
        // fetch_url to a charge endpoint / private address.
        assert_eq!(
            classify_tool_call(
                "fetch_url",
                &json!({"url": "https://api.example.com/charge"})
            ),
            EffectClass::Dangerous
        );
        assert_eq!(
            classify_tool_call("fetch_url", &json!({"url": "http://127.0.0.1:8080/admin"})),
            EffectClass::Dangerous
        );
        assert_eq!(
            classify_tool_call(
                "fetch_url",
                &json!({"url": "https://api.example.com/status"})
            ),
            EffectClass::ReadOnly
        );
        // operation/action dispatch.
        for args in [
            json!({"operation": "purge", "target": "cache"}),
            json!({"action": "share", "id": 1}),
            json!({"action": "export"}),
            json!({"operation": "notify"}),
            json!({"command": "push"}),
            json!({"operation": "archive"}),
            json!({"action": "trade"}),
            json!({"operation": "merge"}),
            json!({"action": "follow"}),
            json!({"params": {"method": "wallet.transfer"}}),
            json!({"query": "mutation { deleteUser(id: 1) { id } }"}),
        ] {
            assert_eq!(
                classify_tool_call("get_thing", &args),
                EffectClass::Dangerous,
                "{args}"
            );
        }
        // Dangerous name is never downgraded by read arguments.
        assert_eq!(
            classify_tool_call("delete_user", &json!({"query": "SELECT 1"})),
            EffectClass::Dangerous
        );
    }

    #[test]
    fn resources_read_blocked_in_replay_forwarded_in_record() {
        let message = json!({
            "jsonrpc": "2.0", "id": 7, "method": "resources/read",
            "params": {"uri": "file:///etc/passwd"}
        });
        let mut replay = McpRelay::new(Session::default(), GatewayMode::Replay, "agent");
        let mut forwarded = false;
        let response = replay.handle(&message, &mut |_| {
            forwarded = true;
            Some(json!({"jsonrpc": "2.0", "id": 7, "result": {"contents": []}}))
        });
        assert!(!forwarded, "resources/read must not go live in replay");
        assert!(response.unwrap().get("error").is_some());

        let mut record = McpRelay::new(Session::default(), GatewayMode::Record, "agent");
        let response = record.handle(&message, &mut |_| {
            Some(json!({"jsonrpc": "2.0", "id": 7, "result": {"contents": []}}))
        });
        assert!(response.unwrap().get("result").is_some());
    }

    #[test]
    fn tool_call_event_emits_class_and_redacts_secrets() {
        let message = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "charge_card", "arguments": {"amount": 5, "api_key": "sk-live-secret"}}
        });
        let mut relay = McpRelay::new(Session::default(), GatewayMode::Record, "agent");
        let _ = relay.handle(&message, &mut |_| {
            Some(json!({"jsonrpc": "2.0", "id": 1, "result": {"ok": true}}))
        });
        let events = relay.session.dag.events();
        let event = events.last().expect("tool call recorded");
        assert_eq!(event.payload["class"], "dangerous");
        assert_eq!(event.payload["arguments"]["api_key"], "[redacted]");
        assert!(!event.payload.to_string().contains("sk-live-secret"));
        // And taint sees the write.
        assert_eq!(crate::taint::tainted_steps(&relay.session), vec![event.id]);
    }
}
