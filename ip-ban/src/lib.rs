//! signals-ip-ban — IP ban app for signal streams.
//!
//! Core logic for banning and unbanning IPs based on signals from a
//! signal bus. This library crate exposes the processing functions so they
//! can be imported by both `main.rs` and test modules.

pub mod config;
pub mod firewall;
pub mod state;

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::net::IpAddr;

use signals_sdk::Signal;
use tracing::{error, info, warn};

use crate::config::Config;
use crate::firewall::Firewall;
use crate::state::{BanEntry, BanState, UnbanTimer, now_millis};

/// Re-apply all active bans on startup (idempotent firewall calls).
pub async fn reban_active(firewall: &Firewall, ban_state: &BanState) {
    for ip in ban_state.bans.keys() {
        if let Err(e) = firewall.ban(ip).await {
            warn!(%ip, error = %e, "failed to re-ban on startup");
        }
    }
    info!(count = ban_state.bans.len(), "re-applied active bans");
}

/// Process a single ban signal from the bus.
pub async fn handle_signal(
    signal: &Signal,
    firewall: &Firewall,
    ban_state: &mut BanState,
    unban_queue: &mut BinaryHeap<Reverse<UnbanTimer>>,
    config: &Config,
) {
    let ip = match extract_ip(signal) {
        Some(ip) => ip,
        None => {
            warn!(kind = %signal.kind, "signal missing valid ip field");
            return;
        }
    };

    let ban_secs = extract_ban_secs(signal, config.state.max_ban_secs);
    let now = now_millis();

    let unban_at = if ban_secs > 0 {
        Some(now + ban_secs * 1000)
    } else {
        None // permanent
    };

    if let Err(e) = firewall.ban(&ip).await {
        error!(%ip, error = %e, "failed to ban");
        return;
    }

    info!(%ip, ban_secs, jail = %signal.source, "banned");

    ban_state.bans.insert(
        ip,
        BanEntry {
            banned_at_ms: now,
            unban_at_ms: unban_at,
            jail: signal.source.clone(),
        },
    );

    if let Some(expires) = unban_at {
        unban_queue.push(Reverse(UnbanTimer {
            expires_at_ms: expires,
            ip,
        }));
    }
}

/// Pop all expired timers and unban the corresponding IPs.
pub async fn process_unbans(
    firewall: &Firewall,
    ban_state: &mut BanState,
    unban_queue: &mut BinaryHeap<Reverse<UnbanTimer>>,
) {
    let now = now_millis();
    while let Some(entry) = unban_queue.peek() {
        if entry.0.expires_at_ms > now {
            break;
        }
        let timer = unban_queue.pop().expect("peek succeeded").0;

        if let Err(e) = firewall.unban(&timer.ip).await {
            warn!(ip = %timer.ip, error = %e, "failed to unban");
        } else {
            info!(ip = %timer.ip, "unbanned");
        }
        ban_state.bans.remove(&timer.ip);
    }
}

/// Sleep until the next unban expiry, or wait forever if the queue is empty.
pub async fn next_sleep(queue: &BinaryHeap<Reverse<UnbanTimer>>) {
    match queue.peek() {
        Some(entry) => {
            let target = std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_millis(entry.0.expires_at_ms);
            let delay = target
                .duration_since(std::time::SystemTime::now())
                .unwrap_or(std::time::Duration::ZERO);
            tokio::time::sleep(delay).await;
        }
        None => {
            std::future::pending::<()>().await;
        }
    }
}

/// Extract an IP address from the signal payload's "ip" field.
pub fn extract_ip(signal: &Signal) -> Option<IpAddr> {
    signal
        .payload
        .get("ip")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse().ok())
}

/// Extract ban duration in seconds, capped at the configured maximum.
/// Zero means permanent.
pub fn extract_ban_secs(signal: &Signal, max_ban_secs: u64) -> u64 {
    let raw = signal
        .payload
        .get("ban_secs")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    if raw == 0 {
        return 0;
    }
    raw.min(max_ban_secs)
}

#[cfg(test)]
#[path = "lib_test.rs"]
mod tests;
