//! Ban state persistence and unban timer queue.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Persisted ban state, serialised as JSON to disk.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct BanState {
    pub bans: HashMap<IpAddr, BanEntry>,
}

/// A single active ban record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanEntry {
    pub banned_at_ms: u64,
    /// None = permanent ban (no automatic unban).
    pub unban_at_ms: Option<u64>,
    pub jail: String,
}

/// Priority queue entry for scheduled unbans (min-heap by expiry time).
#[derive(Debug, Eq, PartialEq)]
pub struct UnbanTimer {
    pub expires_at_ms: u64,
    pub ip: IpAddr,
}

impl Ord for UnbanTimer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.expires_at_ms
            .cmp(&other.expires_at_ms)
            .then_with(|| self.ip.cmp(&other.ip))
    }
}

impl PartialOrd for UnbanTimer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl BanState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load ban state from a JSON file, returning a fresh state on any error.
    pub fn load(path: &str) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&content)?)
    }

    /// Atomically persist state: write to a temporary file then rename.
    pub fn save(&self, path: &str) -> anyhow::Result<()> {
        let tmp = format!("{path}.tmp");
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Build the initial unban timer queue from persisted bans.
    ///
    /// Expired entries are removed and not returned.
    pub fn build_unban_queue(&mut self) -> BinaryHeap<Reverse<UnbanTimer>> {
        let now = now_millis();
        let mut queue = BinaryHeap::new();

        // Collect expired IPs first to avoid borrow conflict
        let expired: Vec<IpAddr> = self
            .bans
            .iter()
            .filter_map(|(ip, entry)| {
                entry
                    .unban_at_ms
                    .filter(|&unban_at| unban_at <= now)
                    .map(|_| *ip)
            })
            .collect();

        for ip in expired {
            self.bans.remove(&ip);
        }

        for (ip, entry) in &self.bans {
            if let Some(unban_at) = entry.unban_at_ms {
                queue.push(Reverse(UnbanTimer {
                    expires_at_ms: unban_at,
                    ip: *ip,
                }));
            }
        }

        queue
    }
}

/// Current time in milliseconds since UNIX epoch.
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Ensure the parent directory of the state file exists.
pub fn ensure_state_dir(path: &str) -> anyhow::Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}
