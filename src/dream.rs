//! Counterfactual self-improvement: the dreaming engine.
//!
//! Overnight, load the capsule where production went wrong,
//! rewind to the failing step, generate prompt/strategy
//! variants, replay each in the zero-cost mock environment,
//! and keep the branch that passes every pinned assertion at
//! the lowest token cost. The output is a pull-request draft
//! for a human to review — never an auto-merge.
//!
//! Honest scope: variant *generation* here is deterministic
//! mutation of the recorded prompt (the meta-optimizer LLM is
//! pluggable by the developer); variant *evaluation* is exact:
//! pins + profiler cost on the replayed branch.

use crate::dag::Event;
use crate::pins::PinSet;
use crate::profiler;

#[derive(Clone, Debug)]
pub struct Variant {
    pub index: usize,
    pub strategy: String,
    pub prompt: String,
}

const STRATEGIES: &[&str] = &[
    "add explicit output format constraint",
    "add step-by-step reasoning instruction",
    "add negative example of the failure",
    "shorten context, keep only relevant state",
    "add tool-use ordering constraint",
    "add self-check before final answer",
    "lower temperature wording: be precise",
    "add role boundary: only your assigned task",
    "add citation requirement for facts",
    "split task into two smaller steps",
];

/// Deterministic variant generation from the failing prompt.
pub fn generate_variants(base_prompt: &str, count: usize, seed: u64) -> Vec<Variant> {
    (0..count)
        .map(|index| {
            let strategy =
                STRATEGIES[((seed as usize).wrapping_add(index)) % STRATEGIES.len()].to_string();
            Variant {
                index,
                prompt: format!("{base_prompt}\n\n[MATD variant {index}: {strategy}]"),
                strategy,
            }
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct VariantResult {
    pub variant: Variant,
    pub pins_passed: usize,
    pub pins_total: usize,
    pub tokens: u64,
    pub cost_usd: f64,
}

impl VariantResult {
    pub fn perfect(&self) -> bool {
        self.pins_passed == self.pins_total
    }
}

/// Score a replayed branch: pins first, then cheapest.
pub fn evaluate(variant: Variant, branch: &[Event], pins: &PinSet) -> VariantResult {
    let broken = pins.assert_branch(branch).len();
    let profile = profiler::profile(branch);
    VariantResult {
        variant,
        pins_passed: pins.pins.len() - broken,
        pins_total: pins.pins.len(),
        tokens: profile.total_tokens,
        cost_usd: profile.total_cost_usd,
    }
}

/// Pick the winner: 100% pins, then fewest tokens.
pub fn best(results: &[VariantResult]) -> Option<&VariantResult> {
    results
        .iter()
        .filter(|result| result.perfect())
        .min_by_key(|result| result.tokens)
}

/// The morning pull-request draft. Human reviews and merges.
pub fn pr_draft(failing_step: usize, results: &[VariantResult]) -> String {
    match best(results) {
        Some(winner) => format!(
            "## MATD overnight fix\n\n\
             Production failed at step {failing_step}. In the sandbox I replayed \
             {total} counterfactual branches at zero API cost.\n\n\
             **Winning variant #{index}** ({strategy}): passes {passed}/{pins} \
             pinned assertions, {tokens} tokens (${cost:.4}).\n\n\
             ### New prompt\n\n```\n{prompt}\n```\n\n\
             Please review and merge if it looks right. \
             Regression test: `matd export-test` output attached by CI.\n",
            total = results.len(),
            index = winner.variant.index,
            strategy = winner.variant.strategy,
            passed = winner.pins_passed,
            pins = winner.pins_total,
            tokens = winner.tokens,
            cost = winner.cost_usd,
            prompt = winner.variant.prompt,
        ),
        None => format!(
            "## MATD overnight report\n\n\
             Production failed at step {failing_step}. I replayed {total} \
             counterfactual branches; none passed every pinned assertion. \
             Human judgment needed — no prompt change proposed.\n",
            total = results.len(),
        ),
    }
}
