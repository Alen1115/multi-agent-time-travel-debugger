//! Regression diff: structured causal-tree comparison between
//! two branches of a run (Branch A = original, Branch B = after
//! a prompt change and safe re-run). Comparing only the final
//! message hides downstream breakage; this aligns every node.
//!
//! Three tiers, rendered green / yellow / red in the UI:
//! - `Same`    — same agent, kind, parents shape and payload.
//! - `Changed` — same step, different payload (the prompt edit
//!   took effect here, or downstream drifted).
//! - `Broken`  — step missing, extra, reordered to a different
//!   agent/kind, or a breakpoint appeared in Branch B.

use crate::dag::Event;
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffTier {
    Same,
    Changed,
    Broken,
}

impl DiffTier {
    pub fn color(&self) -> &'static str {
        match self {
            DiffTier::Same => "green",
            DiffTier::Changed => "yellow",
            DiffTier::Broken => "red",
        }
    }
}

#[derive(Clone, Debug)]
pub struct NodeDiff {
    pub index: usize,
    pub tier: DiffTier,
    pub a: Option<Event>,
    pub b: Option<Event>,
    pub reason: String,
    /// Payload keys whose values differ (tier Changed).
    pub changed_keys: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct TreeDiff {
    pub nodes: Vec<NodeDiff>,
    pub same: usize,
    pub changed: usize,
    pub broken: usize,
    /// First index where the branches diverge, if any.
    pub first_divergence: Option<usize>,
}

impl TreeDiff {
    pub fn verdict(&self) -> &'static str {
        if self.broken > 0 {
            "regression: downstream breakage detected"
        } else if self.changed > 0 {
            "changed: review the yellow nodes"
        } else {
            "identical: branches match"
        }
    }
}

/// Align two branches node by node in deterministic causal
/// order. `fork_at` is the shared prefix length: nodes before
/// it must be identical, divergence is expected only after.
pub fn diff_branches(a: &[Event], b: &[Event], fork_at: usize) -> TreeDiff {
    let mut diff = TreeDiff::default();
    let len = a.len().max(b.len());
    for index in 0..len {
        let left = a.get(index);
        let right = b.get(index);
        let (tier, reason, changed_keys) = match (left, right) {
            (Some(_), None) => (
                DiffTier::Broken,
                "step missing in branch B".to_string(),
                Vec::new(),
            ),
            (None, Some(_)) => (
                DiffTier::Broken,
                "extra step in branch B".to_string(),
                Vec::new(),
            ),
            (Some(left), Some(right)) => {
                if right.kind.to_lowercase().contains("breakpoint")
                    && !left.kind.to_lowercase().contains("breakpoint")
                {
                    (
                        DiffTier::Broken,
                        "breakpoint appeared in branch B".to_string(),
                        Vec::new(),
                    )
                } else if left.agent != right.agent || left.kind != right.kind {
                    (
                        DiffTier::Broken,
                        format!(
                            "step changed shape: {}:{} -> {}:{}",
                            left.agent, left.kind, right.agent, right.kind
                        ),
                        Vec::new(),
                    )
                } else if !same_parents(&left.parents, &right.parents) {
                    // Same agent/kind/payload but rewired causality is
                    // not "identical": the step now depends on a
                    // different history, which the tier docs promise
                    // to surface (Same requires parents shape).
                    (
                        DiffTier::Broken,
                        format!(
                            "step changed parents: {:?} -> {:?}",
                            left.parents, right.parents
                        ),
                        Vec::new(),
                    )
                } else if !payload_equal(&left.payload, &right.payload) {
                    let keys = changed_keys(&left.payload, &right.payload);
                    (
                        DiffTier::Changed,
                        if index < fork_at {
                            "shared prefix changed (should not happen)".to_string()
                        } else {
                            "payload changed".to_string()
                        },
                        keys,
                    )
                } else {
                    (DiffTier::Same, "identical".to_string(), Vec::new())
                }
            }
            (None, None) => unreachable!(),
        };
        match tier {
            DiffTier::Same => diff.same += 1,
            DiffTier::Changed => diff.changed += 1,
            DiffTier::Broken => diff.broken += 1,
        }
        if tier != DiffTier::Same && diff.first_divergence.is_none() {
            diff.first_divergence = Some(index);
        }
        diff.nodes.push(NodeDiff {
            index,
            tier,
            a: left.cloned(),
            b: right.cloned(),
            reason,
            changed_keys,
        });
    }
    diff
}

fn same_parents(a: &[u64], b: &[u64]) -> bool {
    // Parent order carries no causal meaning; compare as sets.
    let mut left: Vec<u64> = a.to_vec();
    let mut right: Vec<u64> = b.to_vec();
    left.sort_unstable();
    left.dedup();
    right.sort_unstable();
    right.dedup();
    left == right
}

/// JSON equality with numeric coercion: producers in other
/// languages emit `1500.0` where Rust recorded `1500`; that is
/// the same amount, not a payload change. Integers above 2^53
/// still compare exactly via the i64/u64 paths.
pub(crate) fn payload_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(left), Value::Number(right)) => {
            if left == right {
                return true;
            }
            match (left.as_i64(), right.as_i64(), left.as_u64(), right.as_u64()) {
                (Some(x), Some(y), _, _) => x == y,
                (_, _, Some(x), Some(y)) => x == y,
                _ => match (left.as_f64(), right.as_f64()) {
                    (Some(x), Some(y)) => x.is_finite() && y.is_finite() && x == y,
                    _ => false,
                },
            }
        }
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right.iter())
                    .all(|(x, y)| payload_equal(x, y))
        }
        (Value::Object(left), Value::Object(right)) => {
            left.len() == right.len()
                && left.iter().all(|(key, value)| {
                    right
                        .get(key)
                        .is_some_and(|other| payload_equal(value, other))
                })
        }
        _ => a == b,
    }
}

fn changed_keys(a: &Value, b: &Value) -> Vec<String> {
    let mut keys = Vec::new();
    if let (Value::Object(left), Value::Object(right)) = (a, b) {
        for (key, value) in left {
            if !right
                .get(key)
                .is_some_and(|other| payload_equal(value, other))
            {
                keys.push(key.clone());
            }
        }
        for key in right.keys() {
            if !left.contains_key(key) {
                keys.push(key.clone());
            }
        }
    }
    keys.sort();
    keys.dedup();
    keys
}
