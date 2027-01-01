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

impl ChannelStatus {
    /// Higher is worse. Used so conflicting records for the same
    /// channel resolve to the least flattering status.
    fn severity(self) -> u8 {
        match self {
            ChannelStatus::Intercepted | ChannelStatus::Mocked => 0,
            ChannelStatus::Unknown => 1,
            ChannelStatus::Bypassed => 2,
        }
    }

    fn covered(self) -> bool {
        matches!(self, ChannelStatus::Intercepted | ChannelStatus::Mocked)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CoverageMap {
    channels: BTreeMap<String, ChannelStatus>,
}

fn canonical(channel: &str) -> String {
    channel.trim().to_lowercase()
}

impl CoverageMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, channel: &str, status: ChannelStatus) {
        let channel = canonical(channel);
        if channel.is_empty() {
            return;
        }
        // A known bypass is a historical fact about this
        // session: later interception of the same channel must
        // not erase it from the map (that would rewrite the
        // coverage history the map exists to keep honest).
        if self.status(&channel) == ChannelStatus::Bypassed && status != ChannelStatus::Bypassed {
            return;
        }
        self.channels.insert(channel, status);
    }

    pub fn status(&self, channel: &str) -> ChannelStatus {
        // Case/whitespace-insensitive, worst record wins: a map
        // deserialized with both "MCP" (intercepted) and "mcp"
        // (bypassed) must not report the flattering one.
        let wanted = canonical(channel);
        self.channels
            .iter()
            .filter(|(name, _)| canonical(name) == wanted)
            .map(|(_, status)| *status)
            .max_by_key(|status| status.severity())
            .unwrap_or(ChannelStatus::Unknown)
    }

    /// Channels a complete interception setup is expected to cover.
    /// Absent ones count as unknown, so confidence cannot be
    /// inflated by registering many trivial intercepted channels
    /// while the important ones were never observed.
    pub const EXPECTED: &[&str] = &["mcp", "https", "filesystem", "subprocess"];

    /// Fraction of expected-or-known channels intercepted or mocked.
    /// Unknown channels count against confidence, never for it.
    ///
    /// Confidence is also capped at the expected channels'
    /// coverage: registering 100 trivial intercepted channels
    /// while mcp/https/filesystem/subprocess were never observed
    /// previously scored ~96%, which is exactly the inflation
    /// the expected set exists to prevent.
    /// Canonical name -> worst recorded status, computed once
    /// so confidence/gaps stay O(n) instead of rescanning the
    /// map for every channel.
    fn canonical_statuses(&self) -> BTreeMap<String, ChannelStatus> {
        let mut map: BTreeMap<String, ChannelStatus> = BTreeMap::new();
        for (name, status) in &self.channels {
            let name = canonical(name);
            if name.is_empty() {
                continue;
            }
            map.entry(name)
                .and_modify(|existing| {
                    if status.severity() > existing.severity() {
                        *existing = *status;
                    }
                })
                .or_insert(*status);
        }
        map
    }

    pub fn confidence(&self) -> f64 {
        let statuses = self.canonical_statuses();
        let mut names: std::collections::BTreeSet<&str> =
            statuses.keys().map(String::as_str).collect();
        names.extend(Self::EXPECTED.iter().copied());
        let covered = names
            .iter()
            .filter(|name| statuses.get(**name).is_some_and(|status| status.covered()))
            .count();
        let overall = covered as f64 / names.len() as f64;
        let expected_covered = Self::EXPECTED
            .iter()
            .filter(|name| statuses.get(**name).is_some_and(|status| status.covered()))
            .count();
        let expected = expected_covered as f64 / Self::EXPECTED.len() as f64;
        overall.min(expected)
    }

    pub fn entries(&self) -> impl Iterator<Item = (&String, &ChannelStatus)> {
        self.channels.iter()
    }

    /// Registered channels that are not covered. Note this does
    /// not include expected channels that were never registered;
    /// use [`CoverageMap::all_gaps`] for the complete picture.
    pub fn gaps(&self) -> Vec<(&str, ChannelStatus)> {
        let statuses = self.canonical_statuses();
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut gaps = Vec::new();
        for channel in self.channels.keys() {
            let name = canonical(channel);
            if name.is_empty() || !seen.insert(name.clone()) {
                continue;
            }
            let status = statuses[&name];
            if !status.covered() {
                gaps.push((channel.as_str(), status));
            }
        }
        gaps
    }

    /// Every channel that is not covered, including expected
    /// channels that were never registered at all (reported as
    /// Unknown). This is the list a caller auditing coverage
    /// needs: absent expected channels are gaps, not invisible.
    pub fn all_gaps(&self) -> Vec<(&str, ChannelStatus)> {
        let mut gaps = self.gaps();
        let registered: std::collections::BTreeSet<String> =
            self.channels.keys().map(|name| canonical(name)).collect();
        for expected in Self::EXPECTED {
            if !registered.contains(*expected) {
                gaps.push((expected, ChannelStatus::Unknown));
            }
        }
        gaps
    }
}
