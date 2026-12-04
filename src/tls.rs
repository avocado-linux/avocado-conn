//! TLS setup: the aws-lc-rs provider, client configs, and the automatic
//! fallback from post-quantum to classical key exchange.
//!
//! The hybrid X25519MLKEM768 key share makes the ClientHello about 1.4 KB, so
//! it spans two TCP segments. Some firewalls drop or stall that. The
//! `tls_post_quantum` config switch lives in a config extension that can only
//! arrive over the connection that's failing, so conn also falls back on its
//! own. After a failed MQTT connect, [`pq_handshake_blocked`] tries one TLS
//! handshake with and one without post-quantum: only "classical works,
//! post-quantum doesn't" counts, so certificate errors, a down network or a
//! slow broker never do. After [`FALLBACK_AFTER`] such failures in a row it
//! uses classical groups, says so in the shadow (`tls_pq`), and tries
//! post-quantum again on a reconnect after [`RETRY_PQ_AFTER`].
//!
//! An on-path attacker who drops post-quantum ClientHellos can force this
//! downgrade, and so record classical sessions for a future quantum attack.
//! That is accepted: the same attacker could block the device outright, the
//! downgrade is visible in the shadow, and `tls_post_quantum = false` vs the
//! default is the operator's choice. Authentication is unaffected.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustls::crypto::CryptoProvider;
use tracing::{info, warn};

/// Consecutive suspect handshake failures before falling back to classical.
pub const FALLBACK_AFTER: u32 = 3;
/// How long to stay classical before trying post-quantum again.
pub const RETRY_PQ_AFTER: Duration = Duration::from_secs(3600);

/// Whether the current MQTT connection offers post-quantum key exchange
/// (not whether the broker negotiated it). Reported in every shadow as
/// `tls_pq`.
static PQ_ACTIVE: AtomicBool = AtomicBool::new(true);

pub fn pq_active() -> bool {
    PQ_ACTIVE.load(Ordering::Relaxed)
}

pub fn set_pq_active(on: bool) {
    PQ_ACTIVE.store(on, Ordering::Relaxed);
}

/// The aws-lc-rs provider. Its default key-exchange order (with rustls'
/// `prefer-post-quantum`) puts X25519MLKEM768 first, with an X25519 key
/// share alongside it. `post_quantum = false` offers classical groups only.
pub fn crypto_provider(post_quantum: bool) -> CryptoProvider {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let mut provider = default_provider();
    if !post_quantum {
        provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    }
    provider
}

/// Install the process-wide rustls provider. Cargo.toml keeps aws-lc-rs the
/// only provider in the tree; installing it explicitly keeps the choice fixed
/// if a transitive change ever re-adds a second one. It must run before any
/// TLS client is built: reqwest panics without an installed provider.
pub fn install_default(post_quantum: bool) {
    // Err only means a provider is already installed (e.g. by another test).
    let _ = crypto_provider(post_quantum).install_default();
}

/// The public web PKI roots conn trusts.
pub fn webpki_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// A client config with its own provider, so one connection can be
/// classical while the process default stays post-quantum.
pub fn client_config(roots: rustls::RootCertStore, post_quantum: bool) -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider(post_quantum)))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// How long each probe handshake may take, TCP connect included. The MQTT
/// connect gets the same budget (see `mqtt::connect_and_run`).
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq)]
enum Probe {
    /// The TLS handshake completed.
    Ok,
    /// TCP connected, then the handshake failed or ran out of time.
    TlsFailed,
    /// No TCP connection: nothing to learn about key exchange.
    NoTcp,
}

/// One TLS handshake to `host:port` within [`PROBE_TIMEOUT`].
async fn handshake(
    host: &str,
    port: u16,
    roots: &rustls::RootCertStore,
    post_quantum: bool,
) -> Probe {
    let Ok(name) = rustls::pki_types::ServerName::try_from(host.to_string()) else {
        return Probe::NoTcp;
    };
    let connector = rumqttc::tokio_rustls::TlsConnector::from(Arc::new(client_config(
        roots.clone(),
        post_quantum,
    )));
    let deadline = tokio::time::Instant::now() + PROBE_TIMEOUT;
    let tcp = match tokio::time::timeout_at(deadline, tokio::net::TcpStream::connect((host, port)))
        .await
    {
        Ok(Ok(tcp)) => tcp,
        _ => return Probe::NoTcp,
    };
    match tokio::time::timeout_at(deadline, connector.connect(name, tcp)).await {
        Ok(Ok(_)) => Probe::Ok,
        _ => Probe::TlsFailed,
    }
}

/// Whether `host:port` completes a classical TLS handshake but not a
/// post-quantum one: the signature of a path that drops the larger
/// ClientHello. Anything that fails both ways (network, certificate, a
/// non-TLS listener) or works both ways (a slow MQTT broker) is not.
pub async fn pq_handshake_blocked(host: &str, port: u16, roots: &rustls::RootCertStore) -> bool {
    // Only a TLS failure after TCP connected is worth a classical try; a
    // black-holed network would otherwise cost two full timeouts.
    if handshake(host, port, roots, true).await != Probe::TlsFailed {
        return false;
    }
    let classical = handshake(host, port, roots, false).await == Probe::Ok;
    if classical {
        warn!(
            host,
            port, "TLS handshake fails with post-quantum key exchange but works without it"
        );
    }
    classical
}

/// Post-quantum or classical for the next connection attempt.
#[derive(Debug)]
pub struct PqFallback {
    /// `tls_post_quantum` from the config. Off: always classical.
    enabled: bool,
    failures: u32,
    classical_since: Option<Instant>,
}

impl PqFallback {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            failures: 0,
            classical_since: None,
        }
    }

    /// Whether the next attempt should offer post-quantum key exchange.
    pub fn use_pq(&mut self, now: Instant) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(since) = self.classical_since
            && now.duration_since(since) >= RETRY_PQ_AFTER
        {
            info!("retrying post-quantum TLS key exchange");
            self.classical_since = None;
            self.failures = 0;
        }
        self.classical_since.is_none()
    }

    /// A post-quantum connect failed and [`pq_handshake_blocked`] confirmed
    /// the path drops post-quantum handshakes. Returns true when this
    /// switches to classical.
    pub fn handshake_failed(&mut self, now: Instant) -> bool {
        if !self.enabled || self.classical_since.is_some() {
            return false;
        }
        self.failures += 1;
        if self.failures < FALLBACK_AFTER {
            return false;
        }
        warn!(
            failures = self.failures,
            "TLS handshakes keep failing with post-quantum key exchange; \
             using classical key exchange for now (a firewall may be dropping the larger ClientHello)"
        );
        self.classical_since = Some(now);
        true
    }

    /// A connection got through the handshake, or a probe didn't confirm a
    /// block: failures start over.
    pub fn connected(&mut self) {
        self.failures = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    fn groups(pq: bool) -> Vec<NamedGroup> {
        crypto_provider(pq)
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect()
    }

    #[test]
    fn post_quantum_is_offered_first_and_can_be_turned_off() {
        let on = groups(true);
        assert_eq!(on[0], NamedGroup::X25519MLKEM768, "{on:?}");
        assert!(on.contains(&NamedGroup::X25519), "{on:?}");
        assert_eq!(
            groups(false),
            [
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );
    }

    #[test]
    fn falls_back_after_repeated_failures_and_retries_later() {
        let t0 = Instant::now();
        let mut f = PqFallback::new(true);
        assert!(f.use_pq(t0));
        assert!(!f.handshake_failed(t0));
        assert!(!f.handshake_failed(t0));
        assert!(f.handshake_failed(t0), "third failure switches");
        assert!(!f.use_pq(t0));
        // Classical failures don't count further or re-switch.
        assert!(!f.handshake_failed(t0));
        assert!(!f.use_pq(t0 + RETRY_PQ_AFTER - Duration::from_secs(1)));
        assert!(
            f.use_pq(t0 + RETRY_PQ_AFTER),
            "post-quantum again after an hour"
        );
    }

    #[test]
    fn a_successful_handshake_resets_the_count() {
        let t0 = Instant::now();
        let mut f = PqFallback::new(true);
        f.handshake_failed(t0);
        f.handshake_failed(t0);
        f.connected();
        assert!(!f.handshake_failed(t0));
        assert!(!f.handshake_failed(t0));
        assert!(f.use_pq(t0));
    }

    /// A loopback TLS server with a self-signed cert, optionally behind a
    /// "firewall" that closes any connection whose first read is a
    /// ClientHello larger than 1 KB (i.e. one with an ML-KEM key share).
    /// Returns the port and the roots that trust it.
    async fn server(drop_large_hello: bool) -> (u16, rustls::RootCertStore) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider(true)))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into()),
                )
                .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let cfg = cfg.clone();
                tokio::spawn(async move {
                    if drop_large_hello {
                        let mut peek = [0u8; 2048];
                        // Wait for the whole first flight, then judge its size.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        if tcp.peek(&mut peek).await.unwrap_or(0) > 1024 {
                            return; // dropped: closed mid-handshake
                        }
                    }
                    let _ = rumqttc::tokio_rustls::TlsAcceptor::from(cfg)
                        .accept(tcp)
                        .await;
                });
            }
        });
        (port, roots)
    }

    #[tokio::test]
    async fn a_path_that_drops_the_pq_hello_is_detected() {
        let (port, roots) = server(true).await;
        assert_eq!(
            handshake("localhost", port, &roots, true).await,
            Probe::TlsFailed
        );
        assert_eq!(handshake("localhost", port, &roots, false).await, Probe::Ok);
        assert!(pq_handshake_blocked("localhost", port, &roots).await);
    }

    #[tokio::test]
    async fn a_working_path_is_not_blocked() {
        let (port, roots) = server(false).await;
        assert!(!pq_handshake_blocked("localhost", port, &roots).await);
    }

    #[tokio::test]
    async fn a_certificate_error_is_not_blamed_on_pq() {
        // Untrusted cert: both handshakes fail, so not a PQ problem.
        let (port, _) = server(false).await;
        assert!(!pq_handshake_blocked("localhost", port, &webpki_roots()).await);
    }

    #[tokio::test]
    async fn a_closed_port_is_not_blamed_on_pq() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        assert_eq!(
            handshake("127.0.0.1", port, &webpki_roots(), true).await,
            Probe::NoTcp
        );
        assert!(!pq_handshake_blocked("127.0.0.1", port, &webpki_roots()).await);
    }

    #[test]
    fn turned_off_in_config_is_always_classical() {
        let mut f = PqFallback::new(false);
        assert!(!f.use_pq(Instant::now()));
        assert!(!f.handshake_failed(Instant::now()));
    }
}
