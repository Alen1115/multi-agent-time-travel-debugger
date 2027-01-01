use crate::coverage::ChannelStatus;
use crate::dag::EventId;
use crate::effects::{EffectClass, EffectOutcome, EffectRequest, EffectResponse, GatewayMode};
use crate::storage::Session;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Classify an MCP tool by name. Unknown tools default to Dangerous:
/// during replay they stop at a breakpoint rather than silently
/// executing something nobody vetted.
pub fn classify_tool(name: &str) -> EffectClass {
    // Segment-based, not substring: "already_done" contains
    // "read" and "checkout" contains "check", but neither is a
    // read-only tool. Split on separators and camelCase humps.
    let mut segments: Vec<String> = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = name.chars().collect();
    for (i, ch) in chars.iter().enumerate() {
        let ch = *ch;
        if ch.is_ascii_alphanumeric() {
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            if ch.is_ascii_uppercase()
                && current.chars().last().is_some_and(|c| {
                    c.is_ascii_lowercase() || (c.is_ascii_uppercase() && next_lower)
                })
            {
                segments.push(current.to_lowercase());
                current = String::new();
            }
            current.push(ch);
        } else if !current.is_empty() {
            segments.push(current.to_lowercase());
            current = String::new();
        }
    }
    if !current.is_empty() {
        segments.push(current.to_lowercase());
    }
    const READ_ONLY: &[&str] = &[
        "read", "get", "list", "search", "fetch", "query", "view", "describe", "check", "find",
        "show", "inspect", "load",
    ];
    const DANGEROUS: &[&str] = &[
        "delete",
        "remove",
        "send",
        "charge",
        "pay",
        "transfer",
        "execute",
        "exec",
        "run",
        "shell",
        "eval",
        "write",
        "create",
        "update",
        "post",
        "publish",
        "deploy",
        "upload",
        "move",
        "rename",
        "edit",
        "patch",
        "insert",
        "drop",
        "truncate",
        "kill",
        "grant",
        "revoke",
        "approve",
        "sign",
        "mint",
        "buy",
        "sell",
        "book",
        "cancel",
        "refund",
        "withdraw",
        "deposit",
        "checkout",
        "billing",
        "subscribe",
        "payout",
        "broadcast",
        // A leading read verb must not launder a later action:
        // "search_and_exfiltrate", "read_and_forward",
        // "list_and_purge" are not read-only tools.
        "exfiltrate",
        "leak",
        "forward",
        "purge",
        "destroy",
        "wipe",
        "erase",
        "terminate",
        "modify",
        "reset",
        "clear",
        "flush",
        "reboot",
        "shutdown",
        "install",
        "uninstall",
        "enable",
        "disable",
        "lock",
        "unlock",
        "invite",
        "set",
        "put",
        "add",
        "append",
    ];
    if segments.iter().any(|s| DANGEROUS.contains(&s.as_str()))
        || segments
            .iter()
            .any(|s| crate::effects::segment_has_glued_dangerous(s, DANGEROUS))
    {
        EffectClass::Dangerous
    } else if segments
        .first()
        .is_some_and(|s| READ_ONLY.contains(&s.as_str()))
    {
        // Read-only verb must lead: "search_and_exfiltrate"
        // style names do not get a free pass from a later word.
        EffectClass::ReadOnly
    } else {
        EffectClass::Dangerous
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
            const KNOWN_SAFE: &[&str] = &[
                "initialize",
                "notifications/initialized",
                "ping",
                "tools/list",
                "resources/list",
                "resources/read",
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
            class: classify_tool(&tool),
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
                    json!({"tool": tool, "arguments": arguments, "source": "live"}),
                );
                forwarded
            }
            EffectOutcome::Replayed(response) | EffectOutcome::FuzzyReplayed(response) => {
                self.record_event(
                    "mcp:tools/call",
                    json!({"tool": tool, "arguments": arguments, "source": "replay"}),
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
                    json!({"tool": tool, "arguments": arguments, "hash": semantic_hash}),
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
