use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Honest accounting of what the interception layer actually saw.
///
/// No tool can intercept literally everything an arbitrary process
/// does. Instead of claiming otherwise, every channel is labeled.
/// A replay result is only as trustworthy as its coverage map.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelStatus {
    /// Passed through the gateway; recorded and replayable.
    Intercepted,
    /// Answered from a recording or mock during replay.
    Mocked,
    /// Known to have escaped interception (direct socket, subprocess).
    Bypassed,
    /// Not observed at all; state may have changed invisibly.
    Unknown,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CoverageMap {
    channels: BTreeMap<String, ChannelStatus>,
}

impl CoverageMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, channel: &str, status: ChannelStatus) {
        self.channels.insert(channel.to_string(), status);
    }

    pub fn status(&self, channel: &str) -> ChannelStatus {
        self.channels
            .get(channel)
            .copied()
            .unwrap_or(ChannelStatus::Unknown)
    }

    /// Channels a complete interception setup is expected to cover.
    /// Absent ones count as unknown, so confidence cannot be
    /// inflated by registering many trivial intercepted channels
    /// while the important ones were never observed.
    pub const EXPECTED: &[&str] = &["mcp", "https", "filesystem", "subprocess"];

    /// Fraction of expected-or-known channels intercepted or mocked.
    /// Unknown channels count against confidence, never for it.
    pub fn confidence(&self) -> f64 {
        let mut names: std::collections::BTreeSet<&str> =
            self.channels.keys().map(String::as_str).collect();
        names.extend(Self::EXPECTED.iter().copied());
        let covered = names
            .iter()
            .filter(|name| {
                matches!(
                    self.status(name),
                    ChannelStatus::Intercepted | ChannelStatus::Mocked
                )
            })
            .count();
        covered as f64 / names.len() as f64
    }

    pub fn entries(&self) -> impl Iterator<Item = (&String, &ChannelStatus)> {
        self.channels.iter()
    }

    pub fn gaps(&self) -> Vec<(&String, ChannelStatus)> {
        self.channels
            .iter()
            .filter(|(_, status)| {
                matches!(status, ChannelStatus::Bypassed | ChannelStatus::Unknown)
            })
            .map(|(channel, status)| (channel, *status))
            .collect()
    }
}
