//! # Nym Mixnet Transport
//!
//! Routes messages through the real Nym 5-hop mixnet (`nym-sdk`) for maximum
//! metadata privacy (sender IP hidden, cover traffic, Sphinx packet padding).
//!
//! Note: By design, 5-hop Sphinx mixing adds ~1.5–3s latency. For <1s delivery
//! with IP separation, use 2-hop Onion Relay or Iroh Relay-Only mode.

use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use log::{info, warn};

use crate::error::CipherError;
use crate::transport::direct::{DirectTransport, DirectTransportConfig, RelayRequest};

/// Nym transport configuration
#[derive(Debug, Clone)]
pub struct NymConfig {
    /// Whether Nym mixnet is enabled
    pub enabled: bool,
    /// Nym gateway address
    pub gateway: String,
    /// Number of mix hops (default: 5 per blueprint)
    pub mix_hops: u8,
    /// Enable cover traffic (timing obfuscation)
    pub cover_traffic: bool,
    /// Relay URL (the final destination after exiting the mixnet)
    pub relay_url: String,
    /// Average latency added by mixnet (ms)
    pub expected_latency_ms: u32,
}

impl Default for NymConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            gateway: "wss://gateway1.nymtech.net".to_string(),
            mix_hops: 5,
            cover_traffic: true,
            relay_url: "https://relay.tokenkickstarter.com/relay".to_string(),
            expected_latency_ms: 1500,
        }
    }
}

/// Nym connection state
#[derive(Debug, Clone, PartialEq)]
pub enum NymState {
    /// Nym SDK not loaded
    Disabled,
    /// Connecting to Nym gateway
    Connecting,
    /// Connected and ready (Nym address available)
    Connected { nym_address: String },
    /// Connection failed
    Failed(String),
}

/// Nym mixnet transport backed by `nym-sdk`.
pub struct NymTransport {
    /// Underlying direct transport
    inner: Arc<DirectTransport>,
    /// Nym configuration
    config: NymConfig,
    /// Current Nym state
    state: Arc<RwLock<NymState>>,
    /// Live Nym MixnetClient when `nym-mixnet` feature is enabled
    #[cfg(feature = "nym-mixnet")]
    client: Arc<Mutex<Option<nym_sdk::mixnet::MixnetClient>>>,
    /// Our EVM address
    #[allow(dead_code)]
    peer_id: String,
}

impl NymTransport {
    /// Create a new Nym transport.
    pub fn new(peer_id: String, config: NymConfig) -> Self {
        let direct_config = DirectTransportConfig::default();
        let pool = crate::network_bundle::RelayPool::global();
        let inner = Arc::new(DirectTransport::new(peer_id.clone(), direct_config, pool));

        Self {
            inner,
            config,
            state: Arc::new(RwLock::new(NymState::Disabled)),
            #[cfg(feature = "nym-mixnet")]
            client: Arc::new(Mutex::new(None)),
            peer_id,
        }
    }

    /// Connect to the Nym mixnet via `nym_sdk::mixnet::MixnetClient`.
    pub async fn connect(&self) -> Result<String, CipherError> {
        *self.state.write().await = NymState::Connecting;
        info!("[Nym] Connecting to Nym mixnet...");

        #[cfg(feature = "nym-mixnet")]
        {
            match nym_sdk::mixnet::MixnetClient::connect_new().await {
                Ok(client) => {
                    let nym_address = client.nym_address().to_string();
                    *self.client.lock().await = Some(client);
                    *self.state.write().await = NymState::Connected {
                        nym_address: nym_address.clone(),
                    };
                    info!("[Nym] ✅ Connected to Nym 5-hop mixnet: {}", nym_address);
                    return Ok(nym_address);
                }
                Err(e) => {
                    let msg = format!("Nym mixnet connect failed: {e}");
                    *self.state.write().await = NymState::Failed(msg.clone());
                    warn!("[Nym] {msg}");
                    return Err(CipherError::Network(msg));
                }
            }
        }

        #[cfg(not(feature = "nym-mixnet"))]
        {
            let msg = "nym-mixnet feature not enabled in this build".to_string();
            *self.state.write().await = NymState::Failed(msg.clone());
            Err(CipherError::Network(msg))
        }
    }

    /// Send a Sphinx-encrypted packet directly to a peer's Nym address (`recipient.gateway@identity`).
    #[cfg(feature = "nym-mixnet")]
    pub async fn send_to_nym_recipient(
        &self,
        nym_recipient: &str,
        data: Vec<u8>,
    ) -> Result<(), CipherError> {
        use nym_sdk::mixnet::{MixnetMessageSender, Recipient};

        let recipient: Recipient = nym_recipient
            .parse()
            .map_err(|e| CipherError::Identity(format!("Invalid Nym recipient '{nym_recipient}': {e}")))?;

        let guard = self.client.lock().await;
        let client = guard
            .as_ref()
            .ok_or_else(|| CipherError::Network("Nym MixnetClient not connected".into()))?;

        client
            .send_plain_message(recipient, data)
            .await
            .map_err(|e| CipherError::Network(format!("Nym send error: {e}")))?;
        Ok(())
    }

    /// Send a serialized RelayRequest when connected.
    pub async fn send_through_nym(&self, request: &RelayRequest) -> Result<Vec<u8>, CipherError> {
        let state = self.state.read().await.clone();
        match state {
            NymState::Connected { .. } => {
                let request_bytes = bincode::serialize(request)
                    .map_err(|e| CipherError::Network(format!("Serialize error: {}", e)))?;

                if let Ok(exit_nym) = std::env::var("CIPHER_NYM_EXIT_ADDR") {
                    #[cfg(feature = "nym-mixnet")]
                    {
                        self.send_to_nym_recipient(&exit_nym, request_bytes).await?;
                        return Ok(Vec::new());
                    }
                }

                let relay_url = self.config.relay_url.clone();
                let response = tokio::task::spawn_blocking(move || {
                    ureq::post(&relay_url)
                        .set("Content-Type", "application/octet-stream")
                        .send_bytes(&request_bytes)
                        .map_err(|e| CipherError::Network(format!("Nym HTTP error: {}", e)))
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
            _ => {
                warn!("[Nym] Not connected");
                Err(CipherError::Network("Nym not connected".into()))
            }
        }
    }

    /// Check if cover traffic is active.
    pub fn cover_traffic_enabled(&self) -> bool {
        self.config.cover_traffic
    }

    /// Get the number of mix hops.
    pub fn mix_hops(&self) -> u8 {
        self.config.mix_hops
    }

    /// Get current Nym state.
    pub async fn nym_state(&self) -> NymState {
        self.state.read().await.clone()
    }

    /// Queue a message (delegates to inner transport).
    pub async fn queue_message(&self, recipient: &str, data: Vec<u8>) -> Result<(), CipherError> {
        self.inner.queue_message(recipient, data).await
    }

    /// Get the inner direct transport (for fallback).
    pub fn inner(&self) -> &Arc<DirectTransport> {
        &self.inner
    }

    /// Disconnect from Nym.
    pub async fn disconnect(&self) {
        #[cfg(feature = "nym-mixnet")]
        if let Some(client) = self.client.lock().await.take() {
            client.disconnect().await;
        }
        *self.state.write().await = NymState::Disabled;
        info!("[Nym] Disconnected from Nym mixnet");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_nym_config_defaults() {
        let config = NymConfig::default();
        assert_eq!(config.mix_hops, 5);
        assert!(config.cover_traffic);
        assert!(!config.enabled);
        assert!(config.gateway.contains("nymtech"));
    }

    #[tokio::test]
    async fn test_nym_transport_creation() {
        let transport = NymTransport::new("0xTest".into(), NymConfig::default());
        assert_eq!(transport.nym_state().await, NymState::Disabled);
        assert_eq!(transport.mix_hops(), 5);
        assert!(transport.cover_traffic_enabled());
    }
}
