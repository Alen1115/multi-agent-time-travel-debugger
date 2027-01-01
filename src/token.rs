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
            return crate::util::hex_lower(&bytes);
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
    crate::util::hex_lower(&hasher.finalize().as_bytes()[..24])
}

/// Minimum length for an environment-supplied token. A short
/// override ("sekret", "test", "1234") is brute-forceable by
/// any local process or rebinding website that can reach the
/// loopback server, so it is rejected and a fresh token is
/// generated instead of silently running with a weak one.
/// The printed URL/instructions carry the generated token, so
/// the owner still connects; only the weak guess stops working.
pub const MIN_ENV_TOKEN_LEN: usize = 16;

fn env_token_is_strong(value: &str) -> bool {
    let value = value.trim();
    value.chars().count() >= MIN_ENV_TOKEN_LEN
        // One repeated character is not 16 characters of entropy.
        && value.chars().any(|c| c != value.chars().next().unwrap_or('\0'))
        && !matches!(
            value.to_ascii_lowercase().as_str(),
            "passwordpassword" | "changemechangeme" | "0123456789abcdef" | "aaaaaaaaaaaaaaaa"
        )
}

/// Token from the environment override (tests, stable setups)
/// or freshly generated. Empty or weak (<16 chars) override
/// means generate.
pub fn token_from_env_or_generate(var: &str) -> String {
    match std::env::var(var) {
        Ok(value) if env_token_is_strong(&value) => value.trim().to_string(),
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

    #[test]
    fn weak_env_token_is_rejected_and_replaced() {
        // Unique var name: env is process-global and tests run
        // in parallel.
        let var = "MATD_TEST_WEAK_TOKEN_XYZ";
        for weak in [
            "",
            "sekret",
            "123456789012345",
            "aaaaaaaaaaaaaaaa",
            "  short  ",
        ] {
            std::env::set_var(var, weak);
            let token = token_from_env_or_generate(var);
            assert_ne!(token, weak.trim(), "{weak:?} must not be used");
            assert_eq!(token.len(), 48, "{weak:?} replaced by generated token");
        }
        std::env::set_var(var, "a-strong-enough-token-123");
        assert_eq!(token_from_env_or_generate(var), "a-strong-enough-token-123");
        std::env::remove_var(var);
    }
}
