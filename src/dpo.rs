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

fn scrub(text: &str) -> String {
    crate::storage::scrub_text(text).0
}

/// Render one event for training data. The payload goes through
/// structured redaction first (values under password/api_key/
/// token-like keys), because free-text scrubbing alone cannot
/// tell that `{"password":"hunter2"}` is a secret: the value
/// matches no known key prefix and is not high-entropy.
fn render_event(event: &Event) -> String {
    let mut payload = event.payload.clone();
    crate::storage::redact_value(&mut payload);
    scrub(&format!("{}:{} {}", event.agent, event.kind, payload))
}

/// Build contrast pairs from a failed branch A and the fixed
/// branch B. Only divergent steps become pairs; the shared
/// prefix is the prompt context.
pub fn pairs_from_branches(failed: &[Event], fixed: &[Event], fork_at: usize) -> Vec<DpoPair> {
    // A fork point past either branch would put divergent (or
    // chosen) steps into the prompt context, leaking the answer
    // into the training prompt. Clamp to the real shared prefix.
    let fork_at = fork_at.min(failed.len()).min(fixed.len());
    let diff = diff_branches(failed, fixed, fork_at);
    let context: Vec<String> = fixed.iter().take(fork_at).map(render_event).collect();
    // Scrub the shared prompt once, not once per pair.
    let prompt = scrub(&context.join("\n"));
    let mut pairs = Vec::new();
    for node in &diff.nodes {
        if node.tier == DiffTier::Same || node.index < fork_at {
            continue;
        }
        let (Some(rejected), Some(chosen)) = (&node.a, &node.b) else {
            continue;
        };
        let chosen_text = render_event(chosen);
        let rejected_text = render_event(rejected);
        // If redaction/scrubbing erased the only difference
        // (e.g. the branches differ only in a secret value),
        // chosen == rejected: a contrast pair with no contrast
        // is harmful training data, not a pair.
        if chosen_text == rejected_text {
            continue;
        }
        pairs.push(DpoPair {
            step: node.index,
            // Agent names are capsule-controlled text and can
            // themselves be an email or key; metadata is exported
            // too, so it gets the same scrubbing.
            agent: scrub(&chosen.agent),
            prompt: prompt.clone(),
            chosen: chosen_text,
            rejected: rejected_text,
        });
    }
    pairs
}

/// HuggingFace TRL DPO format: {"prompt", "chosen", "rejected"}.
pub fn to_jsonl(pairs: &[DpoPair]) -> String {
    pairs
        .iter()
        .map(|pair| {
            // Scrub again at export: a DpoPair built by hand must
            // not bypass the redaction pairs_from_branches does.
            json!({
                "prompt": scrub(&pair.prompt),
                "chosen": scrub(&pair.chosen),
                "rejected": scrub(&pair.rejected),
                "metadata": {
                    "source": "matd",
                    "step": pair.step,
                    "agent": scrub(&pair.agent),
                    "kind": "step-level-dpo",
                }
            })
            .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}
