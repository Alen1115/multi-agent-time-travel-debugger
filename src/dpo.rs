//! Failure genome library: step-level DPO dataset generator.
//!
//! Every "rewind, fix, re-run successfully" operation labels a
//! high-quality contrast pair for free: the old branch's wrong
//! decision (rejected) vs the new branch's correct decision
//! (chosen), at the exact step where they diverged. Exported
//! as standard JSONL for OpenAI / HuggingFace fine-tuning and
//! process-reward-model training.

use crate::dag::Event;
use crate::diff::{diff_branches, DiffTier};
use serde_json::json;

#[derive(Clone, Debug)]
pub struct DpoPair {
    pub step: usize,
    pub agent: String,
    pub prompt: String,
    pub chosen: String,
    pub rejected: String,
}

/// Build contrast pairs from a failed branch A and the fixed
/// branch B. Only divergent steps become pairs; the shared
/// prefix is the prompt context.
pub fn pairs_from_branches(failed: &[Event], fixed: &[Event], fork_at: usize) -> Vec<DpoPair> {
    let diff = diff_branches(failed, fixed, fork_at);
    let context: Vec<String> = fixed
        .iter()
        .take(fork_at)
        .map(|event| format!("{}:{} {}", event.agent, event.kind, event.payload))
        .collect();
    let prompt = context.join("\n");
    let mut pairs = Vec::new();
    for node in &diff.nodes {
        if node.tier == DiffTier::Same || node.index < fork_at {
            continue;
        }
        let (Some(rejected), Some(chosen)) = (&node.a, &node.b) else {
            continue;
        };
        // Training data must never carry real secrets/PII.
        let scrub = |text: String| crate::storage::scrub_text(&text).0;
        pairs.push(DpoPair {
            step: node.index,
            agent: chosen.agent.clone(),
            prompt: scrub(prompt.clone()),
            chosen: scrub(format!(
                "{}:{} {}",
                chosen.agent, chosen.kind, chosen.payload
            )),
            rejected: scrub(format!(
                "{}:{} {}",
                rejected.agent, rejected.kind, rejected.payload
            )),
        });
    }
    pairs
}

/// HuggingFace TRL DPO format: {"prompt", "chosen", "rejected"}.
pub fn to_jsonl(pairs: &[DpoPair]) -> String {
    pairs
        .iter()
        .map(|pair| {
            json!({
                "prompt": pair.prompt,
                "chosen": pair.chosen,
                "rejected": pair.rejected,
                "metadata": {
                    "source": "matd",
                    "step": pair.step,
                    "agent": pair.agent,
                    "kind": "step-level-dpo",
                }
            })
            .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}
