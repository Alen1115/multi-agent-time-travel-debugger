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
                patterns: vec![
                    "transfer".into(),
                    "charge".into(),
                    "payout".into(),
                    "pay".into(),
                    "send money".into(),
                    "send_money".into(),
                    "wire".into(),
                    "debit".into(),
                    "withdraw".into(),
                    "payment".into(),
                ],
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

/// Parse an amount written as a string: "2000", "$2,000.00",
/// "2000 USD", "USD 2000", "€2_000" are all still amounts.
fn parse_amount_str(text: &str) -> Option<f64> {
    let mut cleaned: String = text
        .trim()
        .chars()
        .filter(|ch| !matches!(ch, '$' | '€' | '£' | '¥' | ',' | '_' | ' ' | '\t'))
        .collect();
    // Strip a leading/trailing 3-letter currency code. Char-
    // based, not byte slices: "éab" panicked the old code on a
    // non-char-boundary slice (a DoS in the proxy path).
    for _ in 0..2 {
        let chars: Vec<char> = cleaned.chars().collect();
        if chars.len() > 3
            && chars[..3].iter().all(|ch| ch.is_ascii_alphabetic())
            && (chars[3].is_ascii_digit() || chars[3] == '-' || chars[3] == '+')
        {
            cleaned = chars[3..].iter().collect();
        } else if chars.len() > 3
            && chars[chars.len() - 3..]
                .iter()
                .all(|ch| ch.is_ascii_alphabetic())
            && (chars[chars.len() - 4].is_ascii_digit() || chars[chars.len() - 4] == '.')
        {
            cleaned = chars[..chars.len() - 3].iter().collect();
        } else {
            break;
        }
    }
    cleaned
        .parse::<f64>()
        .ok()
        .filter(|amount| amount.is_finite())
}

/// Largest numeric magnitude anywhere in a subtree (numbers and
/// numeric strings). Used under an amount-like key, where the
/// value may be nested: {"amount": {"value": 5000}}.
fn max_number_in(value: &Value, depth: usize) -> Option<f64> {
    if depth > 128 {
        // Fail closed: nesting past inspection depth reads as
        // an unbounded amount, not as no amount.
        return Some(f64::INFINITY);
    }
    match value {
        Value::Number(number) => number.as_f64().filter(|n| n.is_finite()).map(f64::abs),
        Value::String(text) => parse_amount_str(text).map(f64::abs).or_else(|| {
            // Stringified JSON (OpenAI function-call arguments
            // are a JSON string): look inside it.
            let trimmed = text.trim();
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                serde_json::from_str::<Value>(trimmed)
                    .ok()
                    .and_then(|inner| max_number_in(&inner, depth + 1))
            } else {
                None
            }
        }),
        Value::Array(items) => items
            .iter()
            .filter_map(|item| max_number_in(item, depth + 1))
            .fold(None, |best: Option<f64>, amount| {
                Some(best.map_or(amount, |b| b.max(amount)))
            }),
        Value::Object(map) => map
            .values()
            .filter_map(|item| max_number_in(item, depth + 1))
            .fold(None, |best: Option<f64>, amount| {
                Some(best.map_or(amount, |b| b.max(amount)))
            }),
        _ => None,
    }
}

fn normalized_key(key: &str) -> String {
    key.to_lowercase()
        .chars()
        .filter(|ch| ch.is_alphanumeric())
        .collect()
}

/// The largest amount-like field anywhere in the action.
///
/// Taking the *first* amount field (the old behavior) is a
/// bypass: {"tool":"transfer","amount":5,"total":500000} or a
/// small decoy amount ahead of the real one in a nested object
/// or array reads as a small transfer. Key matching is
/// case/separator-insensitive and covers compound names
/// ("Amount", "amount_usd", "paymentAmount", "grand_total"),
/// because the producer's naming is not under our control.
/// Magnitude is compared, so a -5000 "transfer" also freezes
/// for a human instead of sailing under the ceiling.
fn amount_in(value: &Value) -> Option<f64> {
    fn walk(value: &Value, depth: usize) -> Option<f64> {
        if depth > 128 {
            return Some(f64::INFINITY);
        }
        match value {
            Value::Object(map) => {
                let mut best: Option<f64> = None;
                let mut consider = |candidate: Option<f64>| {
                    if let Some(amount) = candidate {
                        best = Some(best.map_or(amount, |b: f64| b.max(amount)));
                    }
                };
                for (key, child) in map {
                    let key = normalized_key(key);
                    // Stripe-style minor units: 200000 cents = $2000.
                    if key.ends_with("cents") || key == "centamount" || key.ends_with("minorunits")
                    {
                        consider(max_number_in(child, depth + 1).map(|cents| cents / 100.0));
                    } else if matches!(
                        key.as_str(),
                        "amount"
                            | "total"
                            | "value"
                            | "usd"
                            | "price"
                            | "cost"
                            | "amt"
                            | "sum"
                            | "payment"
                            | "subtotal"
                            | "dollars"
                            | "fee"
                            | "balance"
                    ) || key.contains("amount")
                        || key.ends_with("total")
                        || key.starts_with("price")
                        || key.ends_with("price")
                        || key.starts_with("cost")
                        || key.ends_with("cost")
                    {
                        consider(max_number_in(child, depth + 1));
                    } else {
                        consider(walk(child, depth + 1));
                    }
                }
                best
            }
            Value::Array(items) => items
                .iter()
                .filter_map(|item| walk(item, depth + 1))
                .fold(None, |best: Option<f64>, amount| {
                    Some(best.map_or(amount, |b| b.max(amount)))
                }),
            Value::String(text) => {
                let trimmed = text.trim();
                if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    serde_json::from_str::<Value>(trimmed)
                        .ok()
                        .and_then(|inner| walk(&inner, depth + 1))
                } else {
                    None
                }
            }
            _ => None,
        }
    }
    walk(value, 0)
}

/// Normalize for pattern matching so "drop/**/table",
/// "delete  from" and "DROP\nTABLE" cannot slip past a
/// substring check that only knows single-space forms.
/// Also folds fullwidth ASCII and strips zero-width characters,
/// which render identically but defeat substring matching.
/// With `strip_line_comments`, SQL `--`/`#` comments to end of
/// line become a space ("drop--x\ntable"); callers check both
/// variants so comment stripping can never hide a pattern that
/// the unstripped text would have caught.
fn normalize_text(text: &str, strip_line_comments: bool) -> String {
    let folded: String = text
        .chars()
        .filter_map(|ch| match ch {
            // Zero-width / soft hyphen: invisible separators.
            '\u{200b}'..='\u{200d}' | '\u{feff}' | '\u{00ad}' => None,
            // Fullwidth ASCII and ideographic space.
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(ch as u32 - 0xfee0).or(Some(ch)),
            '\u{3000}' => Some(' '),
            _ => Some(ch),
        })
        .collect();
    let lowered = folded.to_lowercase();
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
        } else if strip_line_comments && ((ch == '-' && chars.peek() == Some(&'-')) || ch == '#') {
            // SQL line comment -> single space.
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
            cleaned.push(' ');
        } else if ch.is_whitespace() || ch.is_control() {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Every string (keys and values) in the action, normalized.
/// Matching per-string matters: in serialized JSON a real
/// newline is the two characters `\` + `n`, so "DROP\nTABLE"
/// never contains "drop table" as serialized text.
fn haystacks(action: &Value) -> Vec<String> {
    fn collect<'a>(value: &'a Value, out: &mut Vec<&'a str>, depth: usize) {
        if depth > 64 {
            return;
        }
        match value {
            Value::String(text) => out.push(text),
            Value::Array(items) => {
                for item in items {
                    collect(item, out, depth + 1);
                }
            }
            Value::Object(map) => {
                for (key, child) in map {
                    out.push(key);
                    collect(child, out, depth + 1);
                }
            }
            _ => {}
        }
    }
    let mut raw = Vec::new();
    collect(action, &mut raw, 0);
    // Serialized form too, with JSON whitespace escapes decoded,
    // so patterns spanning JSON structure still match.
    let serialized = action
        .to_string()
        .replace("\\n", " ")
        .replace("\\r", " ")
        .replace("\\t", " ");
    let mut normalized = Vec::with_capacity(raw.len() + 1);
    for text in raw.into_iter().chain(std::iter::once(serialized.as_str())) {
        normalized.push(normalize_text(text, false));
        // The comment-stripped variant only differs when a line
        // comment marker is present; skip the second pass (and
        // its allocation) on the common live-proxy path.
        if text.contains("--") || text.contains('#') {
            normalized.push(normalize_text(text, true));
        }
    }
    normalized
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
    // Normalize patterns once. A pattern that normalizes to
    // empty ("", "   ", "/*x*/") must be skipped: every string
    // contains "", so it would trip on every action.
    let prepared: Vec<(&RedLine, Vec<String>)> = red_lines
        .iter()
        .map(|line| {
            (
                line,
                line.patterns
                    .iter()
                    .map(|pattern| normalize_text(pattern, false))
                    .filter(|pattern| !pattern.is_empty())
                    .collect(),
            )
        })
        .collect();
    let mut tripped = Vec::new();
    let mut check = |action: &Value| {
        let texts = haystacks(action);
        let amount = amount_in(action);
        for (line, patterns) in &prepared {
            let pattern_hit = patterns
                .iter()
                .any(|pattern| texts.iter().any(|text| text.contains(pattern.as_str())));
            if !pattern_hit {
                continue;
            }
            let amount_hit = match line.max_amount {
                // A non-finite ceiling (NaN) must fail closed,
                // not silently disable the line.
                Some(ceiling) if ceiling.is_finite() => {
                    amount.is_some_and(|amount| amount > ceiling)
                }
                Some(_) => true,
                None => true,
            };
            if amount_hit && !tripped.contains(&line.name) {
                tripped.push(line.name.clone());
            }
        }
    };
    check(proposed);
    let previewed = preview_steps.min(downstream.len());
    for action in downstream.iter().take(previewed) {
        check(action);
    }
    let preview_steps = previewed;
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
