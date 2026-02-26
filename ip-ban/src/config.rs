//! TOML configuration for the IP ban app.

use serde::Deserialize;

/// Top-level configuration loaded from TOML.
#[derive(Debug, Deserialize)]
pub struct Config {
    pub agent: AgentSection,
    pub filter: FilterSection,
    pub firewall: FirewallSection,
    pub state: StateSection,
}

/// Connection settings for the signal bus.
#[derive(Debug, Deserialize)]
pub struct AgentSection {
    pub server_url: String,
    pub token: Option<String>,
    pub token_file: Option<String>,
    pub workspace_id: String,
}

/// Signal filtering criteria.
#[derive(Debug, Deserialize)]
pub struct FilterSection {
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default = "default_source")]
    pub source: String,
}

fn default_kind() -> String {
    "ip.*".to_string()
}

fn default_source() -> String {
    "transform:jail:*".to_string()
}

/// Firewall backend selection and naming.
#[derive(Debug, Deserialize)]
pub struct FirewallSection {
    /// "nftables" or "iptables"
    pub backend: String,
    #[serde(default = "default_table")]
    pub table: String,
    #[serde(default = "default_set_name")]
    pub set_name: String,
}

fn default_table() -> String {
    "inet tell-banner".to_string()
}

fn default_set_name() -> String {
    "banned".to_string()
}

/// Ban state persistence and safety limits.
#[derive(Debug, Deserialize)]
pub struct StateSection {
    pub path: String,
    #[serde(default = "default_max_ban_secs")]
    pub max_ban_secs: u64,
}

fn default_max_ban_secs() -> u64 {
    604800 // 1 week
}

impl Config {
    /// Load configuration from a TOML file.
    pub fn load(path: &str) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&content)?)
    }

    /// Resolve the auth token from inline value or file reference.
    pub fn resolve_token(&self) -> anyhow::Result<String> {
        if let Some(ref token) = self.agent.token {
            return Ok(token.clone());
        }
        if let Some(ref path) = self.agent.token_file {
            return Ok(std::fs::read_to_string(path)?.trim().to_string());
        }
        anyhow::bail!("either agent.token or agent.token_file must be set")
    }
}
