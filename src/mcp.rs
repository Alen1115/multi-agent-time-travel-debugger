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
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase()
                && current
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_ascii_lowercase())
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
    ];
    if segments.iter().any(|s| DANGEROUS.contains(&s.as_str())) {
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
                let result = response
                    .as_ref()
                    .and_then(|r| r.get("result"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                *forwarded_ref = response;
                EffectResponse {
                    status: 200,
                    body: result,
                    ..Default::default()
                }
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
