use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing::{error, info};

mod agent;
mod claim;
mod config;
mod device_id;
mod local_handler;
mod mqtt;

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

/// Install aws-lc-rs as this process's rustls 0.23 crypto provider.
///
/// Its default key-exchange order (with rustls' `prefer-post-quantum`) puts the
/// hybrid X25519MLKEM768 first, so every TLS connection conn makes (MQTT,
/// claim, API) offers it and falls back to X25519 against servers without it.
///
/// Cargo.toml keeps aws-lc-rs the only provider in the tree, so rustls would
/// auto-pick it anyway; installing it explicitly keeps the choice fixed if a
/// transitive change ever re-adds a second provider on this rustls crate. A
/// side-by-side rustls major would have its own config, and is caught by the
/// duplicate-rustls CI guard instead.
///
/// `post_quantum = false` (config `tls_post_quantum`) drops X25519MLKEM768 and
/// offers only the classical groups, an escape hatch for networks that drop
/// the larger ClientHello. It must run before any TLS client is built:
/// reqwest panics without an installed provider.
fn install_crypto_provider(post_quantum: bool) {
    // Err only means a provider is already installed (e.g. by another test).
    let _ = crypto_provider(post_quantum).install_default();
}

fn crypto_provider(post_quantum: bool) -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let mut provider = default_provider();
    if !post_quantum {
        provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    }
    provider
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

    install_crypto_provider(config.tls_post_quantum);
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

    if !mqtt_cfg.wants_tls() && !config.allow_plaintext_mqtt {
        // A server or config can't downgrade the channel on its own: plain
        // TCP would carry the device JWT and tunnel keys in the clear.
        // Restarting can't change that, so idle (ENG-1822) until the broker
        // settings or the device-side opt-in change.
        error!(
            host = %mqtt_cfg.host,
            port = mqtt_cfg.port,
            "MQTT broker settings ask for plain TCP, which needs allow_plaintext_mqtt = true \
             in the device config; idling until restart"
        );
        shutdown_signal().await;
        return Ok(());
    }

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
    use rustls::NamedGroup;

    /// Regression guard for the rustls 0.23 dual-provider panic (PR #12) and
    /// for the post-quantum key exchange. Mirrors mqtt.rs's TLS config.
    ///
    /// Catches: the `aws_lc_rs` feature dropped from rustls (compile error),
    /// `ClientConfig::builder()` panicking because a second provider came
    /// back, rustls API drift on the path mqtt.rs uses, and X25519MLKEM768
    /// no longer being the first group offered (e.g. `prefer-post-quantum`
    /// dropped, or the provider swapped back to ring, which has no ML-KEM).
    #[test]
    fn rustls_provider_offers_x25519mlkem768_first() {
        super::install_crypto_provider(true);

        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let groups: Vec<NamedGroup> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            groups.first(),
            Some(&NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
        // Classical fallback for servers without ML-KEM.
        assert!(groups.contains(&NamedGroup::X25519), "{groups:?}");
    }

    /// The `tls_post_quantum = false` escape hatch: classical groups only,
    /// X25519 first. Not installed, so it can't race the process-wide
    /// default the other tests rely on.
    #[test]
    fn post_quantum_can_be_turned_off() {
        let names = |pq| -> Vec<NamedGroup> {
            super::crypto_provider(pq)
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect()
        };
        assert_eq!(names(true)[0], NamedGroup::X25519MLKEM768);
        let off = names(false);
        assert_eq!(
            off,
            [
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );
    }
}
