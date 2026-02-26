//! signals-ip-ban — IP ban app for signal streams.
//!
//! Subscribes to a signal bus via SSE, banning and unbanning IPs
//! through nftables or iptables based on incoming signals.

use clap::Parser;
use signals_sdk::{AgentClient, AgentConfig, ReconnectConfig};
use tracing::{error, info, warn};

use signals_ip_ban::config::Config;
use signals_ip_ban::firewall::Firewall;
use signals_ip_ban::state::{self, BanState};
use signals_ip_ban::{handle_signal, next_sleep, process_unbans, reban_active};

#[derive(Parser)]
#[command(name = "signals-ip-ban", about = "IP ban app for signal streams")]
struct Cli {
    /// Path to config file
    #[arg(short, long, default_value = "/etc/signals/ip-ban.toml")]
    config: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;
    let token = config.resolve_token()?;

    let firewall = Firewall::from_config(
        &config.firewall.backend,
        &config.firewall.table,
        &config.firewall.set_name,
    )?;
    firewall.init().await?;
    info!(backend = firewall.name(), "firewall initialised");

    state::ensure_state_dir(&config.state.path)?;
    let mut ban_state = BanState::load(&config.state.path).unwrap_or_else(|_| BanState::new());
    let mut unban_queue = ban_state.build_unban_queue();

    reban_active(&firewall, &ban_state).await;

    let mut stream = connect_signal_bus(&config, &token)?;

    loop {
        let sleep_fut = next_sleep(&unban_queue);

        tokio::select! {
            signal = stream.next() => {
                match signal {
                    Some(sig) => {
                        handle_signal(&sig, &firewall, &mut ban_state, &mut unban_queue, &config).await;
                    }
                    None => {
                        error!("signal stream ended, exiting");
                        break;
                    }
                }
            }
            () = sleep_fut => {
                process_unbans(&firewall, &mut ban_state, &mut unban_queue).await;
            }
            _ = tokio::signal::ctrl_c() => {
                info!("shutting down");
                break;
            }
        }

        if let Err(e) = ban_state.save(&config.state.path) {
            warn!(error = %e, "failed to save state");
        }
    }

    Ok(())
}

/// Connect to the signal bus.
fn connect_signal_bus(config: &Config, token: &str) -> anyhow::Result<signals_sdk::SignalStream> {
    let agent_config = AgentConfig {
        server_url: config.agent.server_url.clone(),
        token: token.to_string(),
        workspace_id: config.agent.workspace_id.clone(),
        kind_filter: Some(config.filter.kind.clone()),
        source_filter: Some(config.filter.source.clone()),
        reconnect: ReconnectConfig::default(),
    };
    let client = AgentClient::new(agent_config)?;
    Ok(client.connect())
}
