//! # Tor Transport
//!
//! Routes relay communication through Tor:
//! 1. Uses a local Tor SOCKS5 proxy on `127.0.0.1:9050` if already running (instant).
//! 2. Otherwise bootstraps an embedded in-process `arti-client` Tor circuit (zero external daemon).
//!
//! Message content is already E2E encrypted, so Tor hides client IP & metadata.

use std::sync::Arc;
use tokio::sync::RwLock;
use log::{info, warn};

use crate::error::CipherError;
use crate::transport::direct::{DirectTransport, DirectTransportConfig, RelayRequest};

/// Tor transport configuration
#[derive(Debug, Clone)]
pub struct TorConfig {
    /// SOCKS5 proxy port for Tor (default: 9050)
    pub socks_port: u16,
    /// Whether to use the Tor network
    pub enabled: bool,
    /// Relay URL to connect to through Tor
    pub relay_url: String,
    /// Circuit isolation: use a new circuit per conversation
    pub isolate_circuits: bool,
}

impl Default for TorConfig {
    fn default() -> Self {
        Self {
            socks_port: 9050,
            enabled: false,
            relay_url: "https://relay.tokenkickstarter.com/relay".to_string(),
            isolate_circuits: true,
        }
    }
}

/// Tor transport state
#[derive(Debug, Clone, PartialEq)]
pub enum TorState {
    /// Tor is not initialized
    Disabled,
    /// Tor is bootstrapping (connecting to guard nodes)
    Bootstrapping,
    /// Tor circuit is established and ready
    Connected,
    /// Tor connection failed
    Failed(String),
}

/// Tor transport wrapper — routes DirectTransport traffic through Tor.
pub struct TorTransport {
    /// Underlying direct transport (reuses all message logic)
    inner: Arc<DirectTransport>,
    /// Tor configuration
    config: TorConfig,
    /// Current Tor state
    state: Arc<RwLock<TorState>>,
    /// Embedded Arti TorClient (initialized when local SOCKS5 is unavailable)
    #[cfg(feature = "embedded-tor")]
    arti_client: Arc<RwLock<Option<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>>>,
    /// Our EVM address
    #[allow(dead_code)]
    peer_id: String,
}

impl TorTransport {
    /// Create a new Tor transport wrapping a DirectTransport.
    pub fn new(peer_id: String, config: TorConfig) -> Self {
        let direct_config = DirectTransportConfig::default();
        let pool = crate::network_bundle::RelayPool::global();
        let inner = Arc::new(DirectTransport::new(peer_id.clone(), direct_config, pool));

        Self {
            inner,
            config,
            state: Arc::new(RwLock::new(TorState::Disabled)),
            #[cfg(feature = "embedded-tor")]
            arti_client: Arc::new(RwLock::new(None)),
            peer_id,
        }
    }

    /// Check if a local Tor SOCKS5 proxy is listening.
    pub async fn try_socks_only(&self) -> Result<(), CipherError> {
        let socks_addr = format!("127.0.0.1:{}", self.config.socks_port);
        tokio::net::TcpStream::connect(&socks_addr)
            .await
            .map(|_| ())
            .map_err(|_| CipherError::Network(format!("Tor SOCKS5 proxy not available at {}", socks_addr)))
    }

    /// Bootstrap the Tor connection: tries local SOCKS5 first, then embedded Arti TorClient.
    pub async fn bootstrap(&self) -> Result<(), CipherError> {
        *self.state.write().await = TorState::Bootstrapping;
        info!("[Tor] Bootstrapping Tor circuit to relay...");

        if self.try_socks_only().await.is_ok() {
            *self.state.write().await = TorState::Connected;
            info!("[Tor] ✅ Tor SOCKS5 proxy available at 127.0.0.1:{}", self.config.socks_port);
            return Ok(());
        }

        #[cfg(feature = "embedded-tor")]
        {
            info!("[Tor] No local SOCKS5 proxy — bootstrapping embedded Arti TorClient...");
            let cfg = arti_client::TorClientConfig::default();
            match arti_client::TorClient::create_bootstrapped(cfg).await {
                Ok(client) => {
                    *self.arti_client.write().await = Some(client);
                    *self.state.write().await = TorState::Connected;
                    info!("[Tor] ✅ Embedded Arti Tor circuit connected!");
                    return Ok(());
                }
                Err(e) => {
                    let msg = format!("Embedded Arti bootstrap failed: {e}");
                    *self.state.write().await = TorState::Failed(msg.clone());
                    warn!("[Tor] {msg}");
                    return Err(CipherError::Network(msg));
                }
            }
        }

        #[cfg(not(feature = "embedded-tor"))]
        {
            let msg = format!("Tor SOCKS5 proxy not available at 127.0.0.1:{}", self.config.socks_port);
            *self.state.write().await = TorState::Failed(msg.clone());
            warn!("[Tor] {}", msg);
            Err(CipherError::Network(msg))
        }
    }

    /// Send a request through Tor (SOCKS5 proxy or embedded Arti) to the relay.
    pub async fn send_through_tor(&self, request: &RelayRequest) -> Result<Vec<u8>, CipherError> {
        let state = self.state.read().await.clone();
        if state != TorState::Connected {
            warn!("[Tor] Not connected");
            return Err(CipherError::Network("Tor not connected".into()));
        }

        let request_bytes = bincode::serialize(request)
            .map_err(|e| CipherError::Network(format!("Serialize error: {}", e)))?;

        #[cfg(feature = "embedded-tor")]
        if let Some(client) = self.arti_client.read().await.clone() {
            return self.send_via_arti(&client, &self.config.relay_url, &request_bytes).await;
        }

        let socks_port = self.config.socks_port;
        let relay_url = self.config.relay_url.clone();
        let response = tokio::task::spawn_blocking(move || {
            let proxy = ureq::Proxy::new(format!("socks5://127.0.0.1:{}", socks_port))
                .map_err(|e| CipherError::Network(format!("SOCKS5 error: {}", e)))?;
            let agent = ureq::AgentBuilder::new().proxy(proxy).build();
            agent
                .post(&relay_url)
                .set("Content-Type", "application/octet-stream")
                .send_bytes(&request_bytes)
                .map_err(|e| CipherError::Network(format!("Tor HTTP error: {}", e)))
        })
        .await
        .map_err(|e| CipherError::Network(format!("Join error: {}", e)))??;

        let mut body = Vec::new();
        use std::io::Read;
        response
            .into_reader()
            .read_to_end(&mut body)
            .map_err(|e| CipherError::Network(format!("Read error: {}", e)))?;
        Ok(body)
    }

    #[cfg(feature = "embedded-tor")]
    async fn send_via_arti(
        &self,
        client: &arti_client::TorClient<tor_rtcompat::PreferredRuntime>,
        url_str: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, CipherError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (is_https, rest) = if let Some(r) = url_str.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url_str.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(CipherError::Network(format!("Invalid Tor relay URL: {url_str}")));
        };

        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port): (&str, u16) = match host_port.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().unwrap_or(if is_https { 443 } else { 80 })),
            None => (host_port, if is_https { 443 } else { 80 }),
        };

        let stream = client
            .connect((host, port))
            .await
            .map_err(|e| CipherError::Network(format!("Arti connect error: {e}")))?;

        let http_req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );

        let mut raw_resp = Vec::new();
        if is_https {
            let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let tls_cfg = tokio_rustls::rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
            let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|e| CipherError::Network(format!("Invalid TLS host {host}: {e}")))?;
            let mut tls_stream = connector
                .connect(server_name, stream)
                .await
                .map_err(|e| CipherError::Network(format!("Arti TLS error: {e}")))?;
            tls_stream.write_all(http_req.as_bytes()).await.map_err(|e| CipherError::Network(e.to_string()))?;
            tls_stream.write_all(body).await.map_err(|e| CipherError::Network(e.to_string()))?;
            tls_stream.flush().await.map_err(|e| CipherError::Network(e.to_string()))?;
            tls_stream.read_to_end(&mut raw_resp).await.map_err(|e| CipherError::Network(e.to_string()))?;
        } else {
            let mut plain = stream;
            plain.write_all(http_req.as_bytes()).await.map_err(|e| CipherError::Network(e.to_string()))?;
            plain.write_all(body).await.map_err(|e| CipherError::Network(e.to_string()))?;
            plain.flush().await.map_err(|e| CipherError::Network(e.to_string()))?;
            plain.read_to_end(&mut raw_resp).await.map_err(|e| CipherError::Network(e.to_string()))?;
        }

        if let Some(pos) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") {
            Ok(raw_resp[pos + 4..].to_vec())
        } else {
            Ok(raw_resp)
        }
    }

    /// Queue a message (delegates to inner transport).
    pub async fn queue_message(&self, recipient: &str, data: Vec<u8>) -> Result<(), CipherError> {
        self.inner.queue_message(recipient, data).await
    }

    /// Get current Tor state.
    pub async fn tor_state(&self) -> TorState {
        self.state.read().await.clone()
    }

    /// Get the inner direct transport (for fallback).
    pub fn inner(&self) -> &Arc<DirectTransport> {
        &self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_tor_config_defaults() {
        let config = TorConfig::default();
        assert_eq!(config.socks_port, 9050);
        assert!(!config.enabled);
        assert!(config.relay_url.contains("tokenkickstarter.com"));
    }

    #[tokio::test]
    async fn test_tor_transport_creation() {
        let transport = TorTransport::new("0xTest".into(), TorConfig::default());
        assert_eq!(transport.tor_state().await, TorState::Disabled);
    }

    #[tokio::test]
    async fn test_tor_socks_check_no_proxy() {
        let mut cfg = TorConfig::default();
        cfg.socks_port = 59999;
        let transport = TorTransport::new("0xTest".into(), cfg);
        assert!(transport.try_socks_only().await.is_err());
    }
}
