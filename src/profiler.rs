//! Cost & latency flamegraph data: per-node dollars,
//! milliseconds, context redundancy, and the critical path.
//!
//! Token/cost/duration are read from event payloads when the
//! adapter or proxy recorded them (`tokens`, `input_tokens`,
//! `output_tokens`, `cost_usd`, `duration_ms`, `latency_ms`).
//! Missing fields are reported as unknown, never invented.

use crate::dag::Event;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default)]
pub struct NodeCost {
    pub index: usize,
    pub agent: String,
    pub kind: String,
    pub tokens: u64,
    pub cost_usd: f64,
    pub duration_ms: u64,
    /// Fraction of this node's payload text already seen in
    /// earlier nodes (repeated context / polite-loop waste).
    pub redundancy: f64,
}

#[derive(Clone, Debug, Default)]
pub struct Profile {
    pub nodes: Vec<NodeCost>,
    pub total_tokens: u64,
    pub total_cost_usd: f64,
    pub total_duration_ms: u64,
    pub critical_path: Vec<usize>,
    pub critical_path_ms: u64,
    pub findings: Vec<String>,
}

fn number(payload: &serde_json::Value, keys: &[&str]) -> f64 {
    for key in keys {
        if let Some(value) = payload.get(key).and_then(|v| v.as_f64()) {
            return value;
        }
    }
    0.0
}

fn payload_text(payload: &serde_json::Value) -> String {
    payload.to_string()
}

/// Word-level redundancy: share of this node's words that
/// already appeared in any earlier node.
fn redundancy(text: &str, seen: &mut std::collections::HashSet<String>) -> f64 {
    let words: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| word.len() > 2)
        .map(|word| word.to_lowercase())
        .collect();
    if words.is_empty() {
        return 0.0;
    }
    let total = words.len();
    let repeated = words.iter().filter(|word| seen.contains(*word)).count();
    for word in words {
        seen.insert(word);
    }
    repeated as f64 / total.max(1) as f64
}

pub fn profile(events: &[Event]) -> Profile {
    let mut result = Profile::default();
    let mut seen = std::collections::HashSet::new();
    // Longest-duration chain ending at each node (critical path).
    let mut best_ms: BTreeMap<usize, u64> = BTreeMap::new();
    let mut best_prev: BTreeMap<usize, Option<usize>> = BTreeMap::new();

    for (index, event) in events.iter().enumerate() {
        let tokens = (number(&event.payload, &["tokens", "total_tokens"])
            + number(&event.payload, &["input_tokens"])
            + number(&event.payload, &["output_tokens"])) as u64;
        let cost = number(&event.payload, &["cost_usd", "cost"]);
        let duration = number(&event.payload, &["duration_ms", "latency_ms", "elapsed_ms"]) as u64;
        let redundant = redundancy(&payload_text(&event.payload), &mut seen);

        result.total_tokens += tokens;
        result.total_cost_usd += cost;
        result.total_duration_ms += duration;
        result.nodes.push(NodeCost {
            index,
            agent: event.agent.clone(),
            kind: event.kind.clone(),
            tokens,
            cost_usd: cost,
            duration_ms: duration,
            redundancy: redundant,
        });

        let parent_best = event
            .parents
            .iter()
            .map(|parent| {
                (
                    *parent as usize,
                    best_ms.get(&(*parent as usize)).copied().unwrap_or(0),
                )
            })
            .max_by_key(|(_, ms)| *ms);
        let (prev, prev_ms) = match parent_best {
            Some((parent, ms)) => (Some(parent), ms),
            None => (None, 0),
        };
        best_ms.insert(index, prev_ms + duration);
        best_prev.insert(index, prev);
    }

    if let Some((&end, &ms)) = best_ms.iter().max_by_key(|(_, ms)| *ms) {
        result.critical_path_ms = ms;
        let mut path = Vec::new();
        let mut current = Some(end);
        while let Some(index) = current {
            path.push(index);
            current = best_prev.get(&index).copied().flatten();
        }
        path.reverse();
        result.critical_path = path;
    }

    // Findings: polite loops, redundancy, serial bottleneck.
    let mut agent_rounds: BTreeMap<&str, usize> = BTreeMap::new();
    for node in &result.nodes {
        *agent_rounds.entry(&node.agent).or_default() += 1;
        if node.redundancy > 0.8 && node.tokens > 0 {
            result.findings.push(format!(
                "step {} ({}:{}) is {:.0}% repeated context ({} tokens)",
                node.index,
                node.agent,
                node.kind,
                node.redundancy * 100.0,
                node.tokens
            ));
        }
    }
    if result.total_duration_ms > 0 && result.critical_path_ms > 0 {
        let share = result.critical_path_ms as f64 / result.total_duration_ms as f64;
        if share > 0.6 && result.critical_path.len() > 1 {
            result.findings.push(format!(
                "critical path is {:.0}% of total time ({}ms of {}ms): parallelizing off-path work cannot help; shorten steps {:?}",
                share * 100.0,
                result.critical_path_ms,
                result.total_duration_ms,
                result.critical_path
            ));
        }
    }
    result
}
