use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing::{error, info, warn};

mod agent;
mod claim;
mod config;
mod device_id;
mod local_handler;
mod mqtt;
mod tls;

use config::AgentConfig;

#[derive(Parser)]
#[command(name = "avocado-conn", about = "Avocado Connect device daemon")]
struct Cli {
    /// Path to config file
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the daemon (connect to MQTT broker and handle commands)
    Run,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    let config_path = match &cli.config {
        Some(p) => p.clone(),
        None => AgentConfig::default_path()?,
    };

    let config = AgentConfig::load(&config_path)?;
    config.validate_claim_config()?;

    tls::install_default(config.tls_post_quantum);
    if !config.tls_post_quantum {
        info!("tls_post_quantum = false: TLS offers classical key exchange only");
    }

    match cli.command {
        Commands::Run => run_daemon(config).await?,
    }

    Ok(())
}

async fn run_daemon(config: AgentConfig) -> Result<()> {
    // Phase 1: Resolve credentials — either from saved state, by claiming, or
    // from the static [mqtt] config section.
    let (mqtt_cfg, tuf_url, artifacts_url) = if let Some(state) = config.load_claimed_state()? {
        info!(device_id = %state.device_id, "loaded saved credentials");
        (state.mqtt, state.tuf_url, state.artifacts_url)
    } else if let Some(path) = config.missing_claim_token_file() {
        // Restarting can't make the file appear: idle like a terminal claim
        // rejection (ENG-1822) rather than loop on systemd restarts. Placing
        // the file and restarting the service resumes the claim.
        error!(path = %path, "claim_token_file not found and device not claimed; idling until restart");
        shutdown_signal().await;
        return Ok(());
    } else if config.needs_claim() {
        info!("no saved credentials, starting claim flow");

        // Run the claim loop as a background task that is cancellable via
        // SIGTERM/SIGINT so systemd can stop the service cleanly.
        let result = tokio::select! {
            result = claim::claim_with_retry(&config) => result,
            _ = shutdown_signal() => {
                info!("shutdown received during claim flow");
                return Ok(());
            }
        };

        match result {
            Ok(state) => {
                config.save_claimed_state(&state)?;
                info!(device_id = %state.device_id, "claim successful, credentials saved");
                (state.mqtt, state.tuf_url, state.artifacts_url)
            }
            Err(_) => {
                // 409 identifier_taken, invalid/expired token, malformed
                // request, etc. Retrying cannot recover — stay alive and idle
                // until operator intervention (config fix, stale device
                // record cleanup, new token) triggers a process restart.
                // Crash-looping here would mean systemd immediately
                // re-hammering /api/device/claim (ENG-1822). The error
                // itself is logged in claim_with_retry with attempt context.
                info!("claim rejected as terminal; idling until restart");
                shutdown_signal().await;
                return Ok(());
            }
        }
    } else {
        let mqtt_cfg = config.resolve_mqtt()?;
        (
            mqtt_cfg,
            config.tuf_url.clone(),
            config.artifacts_url.clone(),
        )
    };

    config.remove_claim_token_file_if_claimed();

    // Never plain TCP unless the device opts in: it would carry the device
    // JWT and tunnel keys in the clear. Upgrade to TLS on the same host
    // (1883 becomes 8883) instead of idling, so a device with old plain-TCP
    // settings stays reachable over the air; if that host has no TLS, conn
    // keeps retrying with backoff.
    let mqtt_cfg = if !mqtt_cfg.wants_tls() && !config.allow_plaintext_mqtt {
        let upgraded = mqtt_cfg.upgraded_to_tls();
        warn!(
            host = %mqtt_cfg.host,
            port = mqtt_cfg.port,
            tls_port = upgraded.port,
            "MQTT broker settings ask for plain TCP; using TLS instead \
             (set allow_plaintext_mqtt = true for a plain-TCP broker)"
        );
        upgraded
    } else {
        mqtt_cfg
    };

    // Phase 2: Run the MQTT agent with resolved credentials.
    info!(host = %mqtt_cfg.host, port = mqtt_cfg.port, "starting avocado-conn");
    agent::run(
        mqtt_cfg,
        config.intervals,
        config.tunnel,
        config.api_url,
        tuf_url,
        artifacts_url,
        config.runtime,
        config.avocadoctl_socket,
        config.local_handler.map(|h| h.socket),
        config.tls_post_quantum,
    )
    .await
}

/// Wait for SIGTERM or SIGINT.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("register SIGTERM handler");
        tokio::select! {
            r = tokio::signal::ctrl_c() => { r.expect("register SIGINT handler"); }
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .expect("register SIGINT handler");
    }
}

#[cfg(test)]
mod tests {
    /// Regression guard for the rustls 0.23 dual-provider panic (PR #12):
    /// with the process provider installed, the builder path mqtt.rs and
    /// reqwest rely on works and offers X25519MLKEM768 first.
    #[test]
    fn installed_provider_builds_a_post_quantum_client_config() {
        crate::tls::install_default(true);
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(crate::tls::webpki_roots())
            .with_no_client_auth();
        assert_eq!(
            config.crypto_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}
