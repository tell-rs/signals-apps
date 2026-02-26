//! Firewall backends for IP banning via nftables or iptables.

use std::net::IpAddr;
use std::path::PathBuf;

use thiserror::Error;
use tokio::process::Command;
use tracing::{debug, info};

#[derive(Debug, Error)]
pub enum FirewallError {
    #[error("firewall command failed: {cmd} — {message}")]
    CommandFailed { cmd: String, message: String },

    #[error("firewall binary not found: {0}")]
    BinaryNotFound(String),

    #[error("unsupported backend: {0}")]
    UnsupportedBackend(String),
}

/// Enum-dispatched firewall backend — avoids async-trait crate dependency.
pub enum Firewall {
    Nftables(NftablesBackend),
    Iptables(IptablesBackend),
    #[cfg(any(test, feature = "test-utils"))]
    Recording(RecordingBackend),
}

impl Firewall {
    /// Create a firewall backend from config values.
    pub fn from_config(backend: &str, table: &str, set_name: &str) -> Result<Self, FirewallError> {
        match backend {
            "nftables" => {
                let bin = resolve_binary(&["nft"], &SBIN_PATHS)?;
                Ok(Self::Nftables(NftablesBackend {
                    bin,
                    table: table.to_string(),
                    set_name: set_name.to_string(),
                }))
            }
            "iptables" => {
                let bin = resolve_binary(&["iptables"], &SBIN_PATHS)?;
                Ok(Self::Iptables(IptablesBackend {
                    bin,
                    chain: set_name.to_string(),
                }))
            }
            other => Err(FirewallError::UnsupportedBackend(other.to_string())),
        }
    }

    pub async fn init(&self) -> Result<(), FirewallError> {
        match self {
            Self::Nftables(b) => b.init().await,
            Self::Iptables(b) => b.init().await,
            #[cfg(any(test, feature = "test-utils"))]
            Self::Recording(b) => {
                b.actions.lock().push(FirewallAction::Init);
                Ok(())
            }
        }
    }

    pub async fn ban(&self, ip: &IpAddr) -> Result<(), FirewallError> {
        match self {
            Self::Nftables(b) => b.ban(ip).await,
            Self::Iptables(b) => b.ban(ip).await,
            #[cfg(any(test, feature = "test-utils"))]
            Self::Recording(b) => {
                b.actions.lock().push(FirewallAction::Ban(*ip));
                Ok(())
            }
        }
    }

    pub async fn unban(&self, ip: &IpAddr) -> Result<(), FirewallError> {
        match self {
            Self::Nftables(b) => b.unban(ip).await,
            Self::Iptables(b) => b.unban(ip).await,
            #[cfg(any(test, feature = "test-utils"))]
            Self::Recording(b) => {
                b.actions.lock().push(FirewallAction::Unban(*ip));
                Ok(())
            }
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Nftables(_) => "nftables",
            Self::Iptables(_) => "iptables",
            #[cfg(any(test, feature = "test-utils"))]
            Self::Recording(_) => "recording",
        }
    }

    /// Create a recording firewall for testing. Returns the firewall and a
    /// shared handle to the recorded actions.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn recording() -> (
        Self,
        std::sync::Arc<parking_lot::Mutex<Vec<FirewallAction>>>,
    ) {
        let actions = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let fw = Self::Recording(RecordingBackend {
            actions: std::sync::Arc::clone(&actions),
        });
        (fw, actions)
    }
}

// ---------------------------------------------------------------------------
// nftables
// ---------------------------------------------------------------------------

pub struct NftablesBackend {
    bin: PathBuf,
    table: String,
    set_name: String,
}

impl NftablesBackend {
    async fn init(&self) -> Result<(), FirewallError> {
        info!(table = %self.table, set = %self.set_name, "initialising nftables");
        self.run(&["add", "table", &self.table]).await?;
        let set_spec = format!(
            "add set {table} {set} {{ type ipv4_addr; flags interval; }}",
            table = self.table,
            set = self.set_name,
        );
        self.run_raw(&[&set_spec]).await?;
        Ok(())
    }

    async fn ban(&self, ip: &IpAddr) -> Result<(), FirewallError> {
        let element = format!(
            "add element {table} {set} {{ {ip} }}",
            table = self.table,
            set = self.set_name,
        );
        self.run_raw(&[&element]).await?;
        debug!(%ip, "nft ban applied");
        Ok(())
    }

    async fn unban(&self, ip: &IpAddr) -> Result<(), FirewallError> {
        let element = format!(
            "delete element {table} {set} {{ {ip} }}",
            table = self.table,
            set = self.set_name,
        );
        self.run_raw(&[&element]).await?;
        debug!(%ip, "nft ban removed");
        Ok(())
    }

    async fn run(&self, args: &[&str]) -> Result<(), FirewallError> {
        run_command(&self.bin, args).await
    }

    async fn run_raw(&self, nft_commands: &[&str]) -> Result<(), FirewallError> {
        for cmd in nft_commands {
            let args: Vec<&str> = cmd.split_whitespace().collect();
            run_command(&self.bin, &args).await?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// iptables
// ---------------------------------------------------------------------------

pub struct IptablesBackend {
    bin: PathBuf,
    chain: String,
}

impl IptablesBackend {
    async fn init(&self) -> Result<(), FirewallError> {
        info!(chain = %self.chain, "initialising iptables");

        // Create chain — ignore "already exists" errors
        let result =
            run_command_allow_failure(&self.bin, &["-N", &self.chain], "Chain already exists")
                .await;
        if let Err(e) = result {
            debug!(error = %e, "chain creation note");
        }

        // Append default RETURN rule (idempotent: iptables will add duplicate,
        // but that's harmless — the first DROP rules take precedence)
        run_command(&self.bin, &["-A", &self.chain, "-j", "RETURN"]).await?;
        Ok(())
    }

    async fn ban(&self, ip: &IpAddr) -> Result<(), FirewallError> {
        let ip_str = ip.to_string();
        run_command(&self.bin, &["-I", &self.chain, "-s", &ip_str, "-j", "DROP"]).await?;
        debug!(%ip, "iptables ban applied");
        Ok(())
    }

    async fn unban(&self, ip: &IpAddr) -> Result<(), FirewallError> {
        let ip_str = ip.to_string();
        run_command(&self.bin, &["-D", &self.chain, "-s", &ip_str, "-j", "DROP"]).await?;
        debug!(%ip, "iptables ban removed");
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const SBIN_PATHS: [&str; 4] = ["/usr/sbin", "/sbin", "/usr/bin", "/bin"];

/// Locate a binary by name across standard sbin directories.
fn resolve_binary(names: &[&str], dirs: &[&str]) -> Result<PathBuf, FirewallError> {
    for name in names {
        for dir in dirs {
            let path = PathBuf::from(dir).join(name);
            if path.exists() {
                return Ok(path);
            }
        }
    }
    Err(FirewallError::BinaryNotFound(
        names.first().unwrap_or(&"unknown").to_string(),
    ))
}

/// Run a command and return an error if it exits non-zero.
async fn run_command(bin: &PathBuf, args: &[&str]) -> Result<(), FirewallError> {
    let output =
        Command::new(bin)
            .args(args)
            .output()
            .await
            .map_err(|e| FirewallError::CommandFailed {
                cmd: format!("{} {}", bin.display(), args.join(" ")),
                message: e.to_string(),
            })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(FirewallError::CommandFailed {
            cmd: format!("{} {}", bin.display(), args.join(" ")),
            message: stderr.trim().to_string(),
        });
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Test-only recording backend
// ---------------------------------------------------------------------------

#[cfg(any(test, feature = "test-utils"))]
pub struct RecordingBackend {
    pub actions: std::sync::Arc<parking_lot::Mutex<Vec<FirewallAction>>>,
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallAction {
    Init,
    Ban(IpAddr),
    Unban(IpAddr),
}

/// Run a command, treating specific stderr patterns as non-fatal.
async fn run_command_allow_failure(
    bin: &PathBuf,
    args: &[&str],
    ignore_pattern: &str,
) -> Result<(), FirewallError> {
    let output =
        Command::new(bin)
            .args(args)
            .output()
            .await
            .map_err(|e| FirewallError::CommandFailed {
                cmd: format!("{} {}", bin.display(), args.join(" ")),
                message: e.to_string(),
            })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains(ignore_pattern) {
            return Ok(());
        }
        return Err(FirewallError::CommandFailed {
            cmd: format!("{} {}", bin.display(), args.join(" ")),
            message: stderr.trim().to_string(),
        });
    }

    Ok(())
}
