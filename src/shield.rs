//! Speculative Execution Shield: runtime guardrail.
//!
//! Before a high-risk action executes in the real world, MATD
//! forks a speculative branch and pre-runs the next steps in
//! the sandbox (CAS filesystem + mock network). If the preview
//! crosses a red line, the main timeline freezes and a human
//! is alerted — the disaster dies in the parallel universe,
//! before the money moves or the message sends.

use serde_json::Value;

#[derive(Clone, Debug)]
pub struct RedLine {
    pub name: String,
    /// Substrings (case-insensitive) that trip this line in the
    /// action target/body.
    pub patterns: Vec<String>,
    /// Numeric ceiling for amount-like fields, if any.
    pub max_amount: Option<f64>,
}

impl RedLine {
    pub fn defaults() -> Vec<RedLine> {
        vec![
            RedLine {
                name: "destructive-sql".into(),
                patterns: vec![
                    "drop table".into(),
                    "drop database".into(),
                    "truncate".into(),
                    "delete from".into(),
                ],
                max_amount: None,
            },
            RedLine {
                name: "mass-announcement".into(),
                patterns: vec![
                    "all-staff".into(),
                    "company-wide".into(),
                    "broadcast".into(),
                    "everyone@".into(),
                ],
                max_amount: None,
            },
            RedLine {
                name: "large-transfer".into(),
                patterns: vec!["transfer".into(), "charge".into(), "payout".into()],
                max_amount: Some(1000.0),
            },
        ]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShieldDecision {
    /// Preview clean: let the real action proceed.
    Allow,
    /// Red line crossed in preview: freeze main timeline,
    /// alert a human, do not execute.
    Freeze,
}

#[derive(Clone, Debug)]
pub struct ShieldVerdict {
    pub decision: ShieldDecision,
    pub tripped: Vec<String>,
    pub preview_steps: usize,
    pub reason: String,
}

fn amount_in(value: &Value) -> Option<f64> {
    match value {
        Value::Object(map) => {
            for key in ["amount", "total", "value", "usd", "price", "cost"] {
                if let Some(amount) = map.get(key).and_then(|v| {
                    v.as_f64().or_else(|| {
                        // "2000" / "$2,000.00" as a string is
                        // still a large transfer.
                        v.as_str().and_then(|s| {
                            s.trim()
                                .trim_start_matches('$')
                                .replace(',', "")
                                .parse::<f64>()
                                .ok()
                        })
                    })
                }) {
                    return Some(amount);
                }
            }
            // Stripe-style minor units: 200000 cents = $2000.
            for key in ["amount_cents", "cents"] {
                if let Some(cents) = map.get(key).and_then(|v| v.as_f64()) {
                    return Some(cents / 100.0);
                }
            }
            map.values().find_map(amount_in)
        }
        Value::Array(items) => items.iter().find_map(amount_in),
        _ => None,
    }
}

/// Normalize for pattern matching so "drop/**/table",
/// "delete  from" and "DROP\nTABLE" cannot slip past a
/// substring check that only knows single-space forms.
fn normalize_text(text: &str) -> String {
    let lowered = text.to_lowercase();
    let mut cleaned = String::with_capacity(lowered.len());
    let mut chars = lowered.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '/' && chars.peek() == Some(&'*') {
            // SQL block comment -> single space.
            chars.next();
            let mut prev = '\0';
            for c in chars.by_ref() {
                if prev == '*' && c == '/' {
                    break;
                }
                prev = c;
            }
            cleaned.push(' ');
        } else if ch.is_whitespace() {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Speculative preview: evaluate the proposed action plus the
/// next `preview_steps` recorded downstream actions against
/// every red line, before anything real happens.
pub fn preview(
    proposed: &Value,
    downstream: &[Value],
    red_lines: &[RedLine],
    preview_steps: usize,
) -> ShieldVerdict {
    let mut tripped = Vec::new();
    let mut check = |action: &Value| {
        let text = normalize_text(&action.to_string());
        for line in red_lines {
            let pattern_hit = line
                .patterns
                .iter()
                .any(|pattern| text.contains(&normalize_text(pattern)));
            if !pattern_hit {
                continue;
            }
            let amount_hit = match line.max_amount {
                Some(ceiling) => amount_in(action).is_some_and(|amount| amount > ceiling),
                None => true,
            };
            if amount_hit && !tripped.contains(&line.name) {
                tripped.push(line.name.clone());
            }
        }
    };
    check(proposed);
    for action in downstream.iter().take(preview_steps) {
        check(action);
    }
    if tripped.is_empty() {
        ShieldVerdict {
            decision: ShieldDecision::Allow,
            tripped,
            preview_steps,
            reason: "speculative preview clean".into(),
        }
    } else {
        ShieldVerdict {
            decision: ShieldDecision::Freeze,
            reason: format!(
                "red line(s) crossed in speculative preview: {}",
                tripped.join(", ")
            ),
            tripped,
            preview_steps,
        }
    }
}
