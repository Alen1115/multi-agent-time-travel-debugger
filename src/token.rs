//! Per-run access tokens for MATD's local servers (proxy, UI,
//! OTel receiver). Binding 127.0.0.1 alone does not authenticate:
//! any local process — or a malicious website via DNS rebinding /
//! simple requests — could otherwise read recorded responses from
//! the replay proxy, read the timeline session JSON, or poison
//! the OTel capsule. Each server run mints a fresh token and
//! prints it only in the URL/instructions for the owner.

use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

/// Mint a fresh 192-bit token (hex). OS randomness where
/// available; otherwise a blake3 mix of per-process random hash
/// keys, time, pid and a counter (never a bare timestamp).
pub fn generate_token() -> String {
    let mut bytes = [0u8; 24];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        if file.read_exact(&mut bytes).is_ok() {
            return hex(&bytes);
        }
    }
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = blake3::Hasher::new();
    // RandomState keys are generated per process from OS
    // randomness; hashing fixed inputs under several fresh
    // states mixes that entropy in on platforms without
    // /dev/urandom (Windows).
    for _ in 0..4 {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        let mut state_hasher = RandomState::new().build_hasher();
        state_hasher.write_u128(nanos);
        hasher.update(&state_hasher.finish().to_le_bytes());
    }
    hasher.update(&nanos.to_le_bytes());
    hasher.update(&std::process::id().to_le_bytes());
    hasher.update(&counter.to_le_bytes());
    hex(&hasher.finalize().as_bytes()[..24])
}

/// Token from the environment override (tests, stable setups)
/// or freshly generated. Empty override means generate.
pub fn token_from_env_or_generate(var: &str) -> String {
    match std::env::var(var) {
        Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => generate_token(),
    }
}

/// Constant-time equality so token checks do not leak length
/// of the matching prefix through timing.
pub fn token_matches(presented: &str, expected: &str) -> bool {
    let presented = presented.as_bytes();
    let expected = expected.as_bytes();
    if presented.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in presented.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_long_and_unique() {
        let a = generate_token();
        let b = generate_token();
        assert_eq!(a.len(), 48);
        assert_ne!(a, b);
        assert!(token_matches(&a, &a));
        assert!(!token_matches(&a, &b));
        assert!(!token_matches("short", &a));
    }
}
