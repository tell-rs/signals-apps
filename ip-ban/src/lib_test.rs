//! Unit tests for signals-ip-ban core logic.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::net::IpAddr;

use serde_json::json;
use signals_sdk::Signal;

use crate::config::{Config, StateSection};
use crate::firewall::{Firewall, FirewallAction};
use crate::state::{BanState, UnbanTimer};
use crate::{extract_ban_secs, extract_ip, handle_signal, process_unbans, reban_active};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_signal(ip: &str, ban_secs: Option<u64>) -> Signal {
    let mut payload = json!({"ip": ip});
    if let Some(secs) = ban_secs {
        payload["ban_secs"] = json!(secs);
    }
    Signal {
        id: 0,
        workspace_id: "ws-test".to_string(),
        kind: "ip.banned".to_string(),
        source: "transform:jail:sshd".to_string(),
        ts: 0,
        payload,
    }
}

fn test_config(max_ban_secs: u64) -> Config {
    Config {
        agent: crate::config::AgentSection {
            server_url: "http://localhost".to_string(),
            token: Some("test-token".to_string()),
            token_file: None,
            workspace_id: "ws-test".to_string(),
        },
        filter: crate::config::FilterSection {
            kind: "ip.*".to_string(),
            source: "transform:jail:*".to_string(),
        },
        firewall: crate::config::FirewallSection {
            backend: "nftables".to_string(),
            table: "test".to_string(),
            set_name: "banned".to_string(),
        },
        state: StateSection {
            path: "/tmp/test-state.json".to_string(),
            max_ban_secs,
        },
    }
}

// ---------------------------------------------------------------------------
// extract_ip
// ---------------------------------------------------------------------------

#[test]
fn test_extract_ip_valid() {
    let signal = make_signal("1.2.3.4", None);
    assert_eq!(extract_ip(&signal), Some("1.2.3.4".parse().unwrap()));
}

#[test]
fn test_extract_ip_v6() {
    let signal = make_signal("::1", None);
    assert_eq!(extract_ip(&signal), Some("::1".parse().unwrap()));
}

#[test]
fn test_extract_ip_missing() {
    let signal = Signal {
        id: 0,
        workspace_id: "ws-test".to_string(),
        kind: "ip.banned".to_string(),
        source: "transform:jail:sshd".to_string(),
        ts: 0,
        payload: json!({}),
    };
    assert_eq!(extract_ip(&signal), None);
}

#[test]
fn test_extract_ip_invalid() {
    let signal = make_signal("not-an-ip", None);
    assert_eq!(extract_ip(&signal), None);
}

// ---------------------------------------------------------------------------
// extract_ban_secs
// ---------------------------------------------------------------------------

#[test]
fn test_extract_ban_secs_normal() {
    let signal = make_signal("1.2.3.4", Some(3600));
    assert_eq!(extract_ban_secs(&signal, 86400), 3600);
}

#[test]
fn test_extract_ban_secs_capped() {
    let signal = make_signal("1.2.3.4", Some(999999));
    assert_eq!(extract_ban_secs(&signal, 86400), 86400);
}

#[test]
fn test_extract_ban_secs_zero_is_permanent() {
    let signal = make_signal("1.2.3.4", Some(0));
    assert_eq!(extract_ban_secs(&signal, 86400), 0);
}

#[test]
fn test_extract_ban_secs_missing() {
    let signal = make_signal("1.2.3.4", None);
    assert_eq!(extract_ban_secs(&signal, 86400), 0);
}

// ---------------------------------------------------------------------------
// handle_signal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_handle_signal_bans_ip() {
    let (firewall, actions) = Firewall::recording();
    let mut ban_state = BanState::new();
    let mut unban_queue = BinaryHeap::new();
    let config = test_config(86400);
    let signal = make_signal("10.0.0.1", Some(3600));

    handle_signal(
        &signal,
        &firewall,
        &mut ban_state,
        &mut unban_queue,
        &config,
    )
    .await;

    let recorded = actions.lock();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0],
        FirewallAction::Ban("10.0.0.1".parse().unwrap())
    );
    assert!(
        ban_state
            .bans
            .contains_key(&"10.0.0.1".parse::<IpAddr>().unwrap())
    );
}

#[tokio::test]
async fn test_handle_signal_schedules_unban() {
    let (firewall, _actions) = Firewall::recording();
    let mut ban_state = BanState::new();
    let mut unban_queue = BinaryHeap::new();
    let config = test_config(86400);
    let signal = make_signal("10.0.0.1", Some(3600));

    handle_signal(
        &signal,
        &firewall,
        &mut ban_state,
        &mut unban_queue,
        &config,
    )
    .await;

    assert_eq!(unban_queue.len(), 1);
    let timer = &unban_queue.peek().unwrap().0;
    assert_eq!(timer.ip, "10.0.0.1".parse::<IpAddr>().unwrap());
    assert!(timer.expires_at_ms > 0);
}

#[tokio::test]
async fn test_handle_signal_permanent_no_unban() {
    let (firewall, _actions) = Firewall::recording();
    let mut ban_state = BanState::new();
    let mut unban_queue = BinaryHeap::new();
    let config = test_config(86400);
    let signal = make_signal("10.0.0.1", Some(0));

    handle_signal(
        &signal,
        &firewall,
        &mut ban_state,
        &mut unban_queue,
        &config,
    )
    .await;

    // Ban was applied
    assert!(
        ban_state
            .bans
            .contains_key(&"10.0.0.1".parse::<IpAddr>().unwrap())
    );
    // No unban timer for permanent bans
    assert!(unban_queue.is_empty());
    // Entry has no unban_at_ms
    let entry = &ban_state.bans[&"10.0.0.1".parse::<IpAddr>().unwrap()];
    assert_eq!(entry.unban_at_ms, None);
}

#[tokio::test]
async fn test_handle_signal_invalid_ip_skipped() {
    let (firewall, actions) = Firewall::recording();
    let mut ban_state = BanState::new();
    let mut unban_queue = BinaryHeap::new();
    let config = test_config(86400);
    let signal = make_signal("not-an-ip", Some(3600));

    handle_signal(
        &signal,
        &firewall,
        &mut ban_state,
        &mut unban_queue,
        &config,
    )
    .await;

    assert!(actions.lock().is_empty());
    assert!(ban_state.bans.is_empty());
}

// ---------------------------------------------------------------------------
// process_unbans
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_process_unbans_removes_expired() {
    let (firewall, actions) = Firewall::recording();
    let mut ban_state = BanState::new();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    // Insert a ban that already expired (unban_at in the past)
    ban_state.bans.insert(
        ip,
        crate::state::BanEntry {
            banned_at_ms: 1000,
            unban_at_ms: Some(2000),
            jail: "test".to_string(),
        },
    );

    let mut unban_queue = BinaryHeap::new();
    unban_queue.push(Reverse(UnbanTimer {
        expires_at_ms: 2000, // well in the past
        ip,
    }));

    process_unbans(&firewall, &mut ban_state, &mut unban_queue).await;

    let recorded = actions.lock();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0], FirewallAction::Unban(ip));
    assert!(ban_state.bans.is_empty());
    assert!(unban_queue.is_empty());
}

#[tokio::test]
async fn test_process_unbans_skips_future() {
    let (firewall, actions) = Firewall::recording();
    let mut ban_state = BanState::new();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    ban_state.bans.insert(
        ip,
        crate::state::BanEntry {
            banned_at_ms: crate::state::now_millis(),
            unban_at_ms: Some(u64::MAX), // far future
            jail: "test".to_string(),
        },
    );

    let mut unban_queue = BinaryHeap::new();
    unban_queue.push(Reverse(UnbanTimer {
        expires_at_ms: u64::MAX,
        ip,
    }));

    process_unbans(&firewall, &mut ban_state, &mut unban_queue).await;

    // Nothing should be unbanned
    assert!(actions.lock().is_empty());
    assert_eq!(ban_state.bans.len(), 1);
    assert_eq!(unban_queue.len(), 1);
}

// ---------------------------------------------------------------------------
// reban_active
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_reban_active_rebans_all() {
    let (firewall, actions) = Firewall::recording();
    let mut ban_state = BanState::new();

    let ip1: IpAddr = "10.0.0.1".parse().unwrap();
    let ip2: IpAddr = "10.0.0.2".parse().unwrap();

    ban_state.bans.insert(
        ip1,
        crate::state::BanEntry {
            banned_at_ms: 1000,
            unban_at_ms: None,
            jail: "test".to_string(),
        },
    );
    ban_state.bans.insert(
        ip2,
        crate::state::BanEntry {
            banned_at_ms: 2000,
            unban_at_ms: Some(u64::MAX),
            jail: "test".to_string(),
        },
    );

    reban_active(&firewall, &ban_state).await;

    let recorded = actions.lock();
    assert_eq!(recorded.len(), 2);

    let mut banned_ips: Vec<IpAddr> = recorded
        .iter()
        .filter_map(|a| match a {
            FirewallAction::Ban(ip) => Some(*ip),
            _ => None,
        })
        .collect();
    banned_ips.sort();
    assert_eq!(banned_ips, vec![ip1, ip2]);
}
