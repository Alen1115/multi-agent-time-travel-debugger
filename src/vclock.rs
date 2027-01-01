//! Virtual clock freezing + deterministic RNG seed.
//!
//! Time and randomness are invisible inputs: `get_current_time`,
//! `random`, UUID generators. Record the epoch and seed with
//! the capsule; on replay, inject them back into the child
//! environment so the same timeline replays identically the
//! next day, weekend logic and all.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct FrozenEnvironment {
    pub epoch_seconds: u64,
    pub seed: u64,
}

impl FrozenEnvironment {
    pub fn capture_now(seed: u64) -> Self {
        let epoch_seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        Self {
            epoch_seconds,
            seed,
        }
    }

    /// Environment variables injected into the wrapped program.
    /// SOURCE_DATE_EPOCH is the reproducible-builds standard;
    /// PYTHONHASHSEED pins Python hash randomization; the MATD_*
    /// variables let adapters and cooperating libraries freeze
    /// their own clocks and RNGs exactly.
    pub fn env_pairs(&self) -> Vec<(String, String)> {
        vec![
            ("SOURCE_DATE_EPOCH".into(), self.epoch_seconds.to_string()),
            ("MATD_FROZEN_TIME".into(), self.epoch_seconds.to_string()),
            ("MATD_RNG_SEED".into(), self.seed.to_string()),
            (
                "PYTHONHASHSEED".into(),
                (self.seed % 4_294_967_295).to_string(),
            ),
        ]
    }

    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    pub fn from_json(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = serde_json::from_slice(bytes).ok()?;
        // A crafted capsule must not inject an absurd epoch
        // into the replayed program's environment (children
        // reject or overflow on SOURCE_DATE_EPOCH past 2100).
        if parsed.epoch_seconds > 4_102_444_800 {
            return None;
        }
        Some(parsed)
    }
}

/// Deterministic RNG stream from a seed (xorshift64*), for
/// adapters that need reproducible random/UUID values.
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    pub fn new(seed: u64) -> Self {
        // SplitMix64 finalizer: seed 0 must not alias seed 1
        // (xorshift state can never be 0), and nearby seeds
        // (42, 43) should not produce correlated streams.
        let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        state = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        state = (state ^ (state >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        state ^= state >> 31;
        Self {
            state: state.max(1),
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut state = self.state;
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        self.state = state;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn next_uuid(&mut self) -> String {
        let a = self.next_u64();
        let b = self.next_u64();
        format!(
            "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
            (a >> 32) as u32,
            (a >> 16) as u16,
            a as u16 & 0x0fff,
            (b >> 48) as u16 & 0x3fff | 0x8000,
            b & 0xffff_ffff_ffff
        )
    }
}
