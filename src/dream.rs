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
/// Beyond the ten base strategies, variants combine two
/// strategies instead of repeating an earlier variant verbatim
/// apart from its index label (the CLI asks for 50 by default,
/// so plain cycling made 40 of them duplicates). `count` is
/// capped so a stray huge value cannot clone the prompt into
/// an OOM.
pub fn generate_variants(base_prompt: &str, count: usize, seed: u64) -> Vec<Variant> {
    const MAX_VARIANTS: usize = 10_000;
    (0..count.min(MAX_VARIANTS))
        .map(|index| {
            let offset = (seed % STRATEGIES.len() as u64) as usize;
            let primary = STRATEGIES[(offset + index) % STRATEGIES.len()];
            let cycle = index / STRATEGIES.len();
            let strategy = if cycle == 0 {
                primary.to_string()
            } else {
                // Distinct ordered pairs for cycles 1..=9.
                let secondary = STRATEGIES[(offset + index + cycle) % STRATEGIES.len()];
                if secondary == primary {
                    format!("{primary} (stronger wording, round {cycle})")
                } else {
                    format!("{primary} + {secondary}")
                }
            };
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
        // Zero pins is not a pass: with nothing asserted, every
        // variant is vacuously "perfect" and the PR draft would
        // propose a prompt change verified by nothing.
        self.pins_total > 0 && self.pins_passed == self.pins_total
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

/// Pick the winner: 100% pins, then fewest tokens. Ties go to
/// the earliest variant, not whichever equal element the
/// iterator happens to keep last.
pub fn best(results: &[VariantResult]) -> Option<&VariantResult> {
    results
        .iter()
        .filter(|result| result.perfect())
        .min_by(|a, b| {
            a.tokens
                .cmp(&b.tokens)
                .then_with(|| a.variant.index.cmp(&b.variant.index))
        })
}

/// The morning pull-request draft. Human reviews and merges.
pub fn pr_draft(failing_step: usize, results: &[VariantResult]) -> String {
    match best(results) {
        Some(winner) => {
            // The recorded prompt is untrusted text: a ``` run
            // inside it would close the fence and inject
            // arbitrary Markdown into the PR draft. Fence with
            // a longer run than any in the prompt.
            let longest_run = winner
                .variant
                .prompt
                .split(|ch| ch != '`')
                .map(str::len)
                .max()
                .unwrap_or(0);
            let fence = "`".repeat(longest_run.max(2) + 1);
            format!(
                "## MATD overnight fix\n\n\
                 Production failed at step {failing_step}. I scored {total} prompt variants \
                 against the recorded branch and its pinned assertions (no live replay).\n\n\
                 **Winning variant #{index}** ({strategy}): passes {passed}/{pins} \
                 pinned assertions, {tokens} tokens (${cost:.4}).\n\n\
                 ### New prompt\n\n{fence}\n{prompt}\n{fence}\n\n\
                 Please review and merge if it looks right. \
                 Regression test: `matd export-test` output attached by CI.\n",
                total = results.len(),
                index = winner.variant.index,
                strategy = winner.variant.strategy,
                passed = winner.pins_passed,
                pins = winner.pins_total,
                tokens = winner.tokens,
                cost = if winner.cost_usd.is_finite() {
                    winner.cost_usd
                } else {
                    0.0
                },
                prompt = winner.variant.prompt,
                fence = fence,
            )
        }
        None => {
            let reason = if results.iter().all(|result| result.pins_total == 0) {
                "no pinned assertions exist, so no variant can be verified; \
                 pin the expected behavior first"
            } else {
                "none passed every pinned assertion"
            };
            format!(
                "## MATD overnight report\n\n\
                 Production failed at step {failing_step}. I scored {total} \
                 prompt variants against the recorded branch; {reason}. \
                 Human judgment needed — no prompt change proposed.\n",
                total = results.len(),
                reason = reason,
            )
        }
    }
}
