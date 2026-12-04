//! Federated network bootstrap — no single relay or RPC hostname in code paths.
//!
//! Override with `CIPHER_NETWORK_BUNDLE=/path/to/bundle.json`.
//! v1 bundles are unsigned; operators should ship multiple `http_relays` entries.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use log::{debug, info, warn};
use tokio::sync::Mutex;

use crate::error::CipherError;

fn shared_http_client() -> &'static reqwest::Client {
    static HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    HTTP_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .pool_max_idle_per_host(32)
            .pool_idle_timeout(Duration::from_secs(60))
            .tcp_nodelay(true)
            .connect_timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

static GLOBAL: OnceLock<Arc<NetworkBundle>> = OnceLock::new();
static GLOBAL_POOL: OnceLock<Arc<RelayPool>> = OnceLock::new();
static GLOBAL_SIGNAL_POOL: OnceLock<Arc<SignalPool>> = OnceLock::new();

pub const DEFAULT_STORE_POW_BITS: u32 = 18;
const MAX_ADAPTIVE_POW_BITS: u32 = 24;

/// Counts from the latest `refresh_network` (hints merged, not necessarily unique hosts).
#[derive(Debug, Clone, Default)]
pub struct NetworkRefreshStats {
    pub chain_hints: usize,
    pub discovery_hints: usize,
    pub pool_size: usize,
    pub signal_hints: usize,
    pub signal_pool_size: usize,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NetworkBundle {
    pub version: u32,
    pub bundle_id: String,
    #[serde(default)]
    pub http_relays: Vec<String>,
    #[serde(default)]
    pub signal_ws: Vec<String>,
    #[serde(default, rename = "rpc_http")]
    pub rpc_http: Vec<String>,
    #[serde(default)]
    pub iroh_relays: Vec<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct ChainSwarmValidator {
    endpoint: String,
    #[serde(default)]
    active: bool,
}

impl NetworkBundle {
    pub fn load() -> Arc<Self> {
        if let Ok(path) = std::env::var("CIPHER_NETWORK_BUNDLE") {
            match Self::load_from_path(&path) {
                Ok(b) => {
                    info!("[Network] Loaded bundle from {path} ({})", b.bundle_id);
                    return Arc::new(b);
                }
                Err(e) => warn!("[Network] CIPHER_NETWORK_BUNDLE invalid: {e} — using embedded default"),
            }
        }
        match serde_json::from_str(include_str!("../network_bundle.default.json")) {
            Ok(b) => Arc::new(b),
            Err(e) => {
                warn!("[Network] Embedded bundle parse error: {e}");
                Arc::new(Self::fallback())
            }
        }
    }

    pub fn global() -> Arc<Self> {
        GLOBAL.get_or_init(Self::load).clone()
    }

    pub fn fallback() -> Self {
        Self {
            version: 1,
            bundle_id: "cipher-network-fallback-v1".into(),
            http_relays: vec![],
            signal_ws: vec![],
            rpc_http: vec!["http://127.0.0.1:9944".into()],
            iroh_relays: vec![],
            notes: Some("Federated-only: merge relays from chain + /discovery".into()),
        }
    }

    fn load_from_path(path: &str) -> Result<Self, CipherError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| CipherError::Network(format!("read bundle {path}: {e}")))?;
        serde_json::from_str(&text)
            .map_err(|e| CipherError::Network(format!("parse bundle {path}: {e}")))
    }

    pub fn normalize_http_bases(urls: Vec<String>) -> Vec<String> {
        let mut out = Vec::new();
        for u in urls {
            let t = u.trim().trim_end_matches('/').to_string();
            if t.is_empty() || out.iter().any(|x| x == &t) {
                continue;
            }
            out.push(t);
        }
        out
    }

    pub fn primary_rpc(&self) -> String {
        self.rpc_http
            .first()
            .cloned()
            .unwrap_or_else(|| "http://127.0.0.1:9944".into())
    }
}

/// Derive federated signal WebSocket URL from HTTP relay base (same-host `/ws` pattern).
/// Shard ingest vhosts (e.g. `shard.example.com`, `:4010`) are not cipher mailboxes.
pub fn endpoint_is_mailbox_http(http: &str) -> bool {
    let h = http.trim().to_lowercase();
    if h.is_empty() {
        return false;
    }
    !(h.contains("shard.") || h.contains(":4010"))
}

/// POST `/fetch` response from a real cipher-relay (includes `Chunks`, even when empty).
pub fn fetch_response_is_mailbox_api(body: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    if v.get("Chunks").is_some() {
        return true;
    }
    if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
        return !err.eq_ignore_ascii_case("not found");
    }
    false
}

async fn probe_mailbox_base_async(base: &str) -> bool {
    if !endpoint_is_mailbox_http(base) {
        return false;
    }
    let url = format!("{}/fetch", base.trim_end_matches('/'));
    let body = r#"{"recipient_id":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
    match shared_http_client()
        .post(&url)
        .header("Content-Type", "application/json")
        .body(body)
        .timeout(Duration::from_secs(3))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            let text = resp.text().await.unwrap_or_default();
            fetch_response_is_mailbox_api(&text)
        }
        _ => false,
    }
}

pub fn http_base_to_signal_ws(http: &str) -> Option<String> {
    let http = http.trim().trim_end_matches('/');
    if http.is_empty() {
        return None;
    }
    if let Some(rest) = http.strip_prefix("https://") {
        return Some(format!("wss://{rest}/ws"));
    }
    if let Some(rest) = http.strip_prefix("http://") {
        return Some(format!("ws://{rest}/ws"));
    }
    None
}

fn normalize_ws_urls(urls: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for u in urls {
        let t = u.trim().trim_end_matches('/').to_string();
        if t.is_empty() || out.iter().any(|x| x == &t) {
            continue;
        }
        out.push(t);
    }
    out
}

fn signal_ws_to_health_probe(ws: &str) -> Option<String> {
    let ws = ws.trim().trim_end_matches('/');
    if let Some(rest) = ws.strip_prefix("wss://") {
        let host = rest.strip_suffix("/ws").unwrap_or(rest);
        return Some(format!("https://{host}/health"));
    }
    if let Some(rest) = ws.strip_prefix("ws://") {
        let host = rest.strip_suffix("/ws").unwrap_or(rest);
        return Some(format!("http://{host}/health"));
    }
    None
}

/// Federated WebSocket signal endpoints (RTT-ranked for ~100ms delivery).
pub struct SignalPool {
    urls: tokio::sync::RwLock<Vec<String>>,
    ranked: tokio::sync::RwLock<Vec<String>>,
    last_rank: tokio::sync::RwLock<Option<Instant>>,
}

impl SignalPool {
    const RANK_INTERVAL: Duration = Duration::from_secs(120);

    pub fn new_from_bundle(bundle: &NetworkBundle) -> Self {
        let urls = normalize_ws_urls(bundle.signal_ws.clone());
        if !urls.is_empty() {
            info!("[SignalPool] {} bootstrap WebSocket(s)", urls.len());
        }
        Self {
            urls: tokio::sync::RwLock::new(urls),
            ranked: tokio::sync::RwLock::new(Vec::new()),
            last_rank: tokio::sync::RwLock::new(None),
        }
    }

    pub fn global() -> Arc<Self> {
        GLOBAL_SIGNAL_POOL
            .get_or_init(|| Arc::new(Self::new_from_bundle(&NetworkBundle::global())))
            .clone()
    }

    pub async fn merge_urls(&self, extra: Vec<String>) -> usize {
        let mut urls = self.urls.write().await;
        let mut added = 0usize;
        for u in normalize_ws_urls(extra) {
            if !urls.iter().any(|x| x == &u) {
                debug!("[SignalPool] +signal {}", u);
                urls.push(u);
                added += 1;
            }
        }
        if added > 0 {
            *self.last_rank.write().await = None;
        }
        added
    }

    pub async fn snapshot(&self) -> Vec<String> {
        self.urls.read().await.clone()
    }

    pub async fn len(&self) -> usize {
        self.urls.read().await.len()
    }

    /// Merge signal URLs from bundle, chain-derived HTTP bases, and GET /discovery.
    pub async fn refresh_from_network(&self, relay_pool: &RelayPool, rpc_http: &[String]) {
        let bundle = NetworkBundle::global();
        self.merge_urls(bundle.signal_ws.clone()).await;

        for http in relay_pool.snapshot().await {
            if !endpoint_is_mailbox_http(&http) {
                continue;
            }
            if let Some(ws) = http_base_to_signal_ws(&http) {
                self.merge_urls(vec![ws]).await;
            }
        }

        let mut from_disc = Vec::new();
        for (_base, body) in relay_pool.get_json_all("/discovery", 8).await {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                if let Some(ws) = v.get("self_signal_ws").and_then(|s| s.as_str()) {
                    if !ws.is_empty() {
                        from_disc.push(ws.to_string());
                    }
                }
                if let Some(arr) = v.get("relays").and_then(|r| r.as_array()) {
                    for item in arr {
                        if let Some(ws) = item.get("signal_ws").and_then(|s| s.as_str()) {
                            if !ws.is_empty() {
                                from_disc.push(ws.to_string());
                            }
                        }
                        if let Some(http) = item.get("http_base").and_then(|h| h.as_str()) {
                            if let Some(ws) = http_base_to_signal_ws(http) {
                                from_disc.push(ws);
                            }
                        }
                    }
                }
            }
        }

        let n = self.merge_urls(from_disc).await;
        if n > 0 {
            info!("[SignalPool] Discovery merged {n} signal hint(s)");
        }

        let _ = rpc_http;
        self.ensure_ranked().await;
    }

    async fn ensure_ranked(&self) {
        let stale = {
            let last = self.last_rank.read().await;
            last.map(|t| t.elapsed() > Self::RANK_INTERVAL)
                .unwrap_or(true)
        };
        if !stale {
            return;
        }
        let urls = self.urls.read().await.clone();
        if urls.is_empty() {
            return;
        }

        let probe_futures = urls.into_iter().map(|url| async move {
            let probe = signal_ws_to_health_probe(&url);
            let ms = if let Some(health) = probe {
                let start = Instant::now();
                let ok = match shared_http_client()
                    .get(&health)
                    .timeout(Duration::from_secs(2))
                    .send()
                    .await
                {
                    Ok(resp) => resp.status().is_success(),
                    Err(_) => false,
                };
                if ok {
                    start.elapsed().as_millis() as u64
                } else {
                    u64::MAX / 2
                }
            } else {
                u64::MAX / 2
            };
            (ms, url)
        });

        let mut scored: Vec<(u64, String)> = join_all(probe_futures).await;
        scored.sort_by_key(|(ms, _)| *ms);
        let ordered: Vec<String> = scored.into_iter().map(|(_, u)| u).collect();
        *self.ranked.write().await = ordered;
        *self.last_rank.write().await = Some(Instant::now());
    }

    /// RTT-ranked WebSocket bases (lowest latency first).
    pub async fn ordered_urls(&self) -> Vec<String> {
        self.ensure_ranked().await;
        let ranked = self.ranked.read().await.clone();
        if !ranked.is_empty() {
            return ranked;
        }
        self.urls.read().await.clone()
    }
}

/// Mutable pool of HTTP relay bases (store/fetch/ack + discovery).
pub struct RelayPool {
    bases: tokio::sync::RwLock<Vec<String>>,
    ranked: tokio::sync::RwLock<Vec<String>>,
    last_rank: tokio::sync::RwLock<Option<Instant>>,
    last_refresh: tokio::sync::RwLock<Option<Instant>>,
    refresh_lock: Mutex<()>,
    onion_pubkeys: tokio::sync::RwLock<std::collections::HashMap<String, String>>,
}

impl RelayPool {
    const REFRESH_INTERVAL: Duration = Duration::from_secs(300);
    const RANK_INTERVAL: Duration = Duration::from_secs(120);

    pub fn new_from_bundle(bundle: &NetworkBundle) -> Self {
        let bases = NetworkBundle::normalize_http_bases(bundle.http_relays.clone());
        if bases.is_empty() {
            info!(
                "[RelayPool] Federated bootstrap: no static http_relays — merging from chain + /discovery on first connect"
            );
        } else {
            info!(
                "[RelayPool] {} bootstrap HTTP relay(s): {}",
                bases.len(),
                bases.join(", ")
            );
        }
        Self {
            bases: tokio::sync::RwLock::new(bases),
            ranked: tokio::sync::RwLock::new(Vec::new()),
            last_rank: tokio::sync::RwLock::new(None),
            last_refresh: tokio::sync::RwLock::new(None),
            refresh_lock: Mutex::new(()),
            onion_pubkeys: tokio::sync::RwLock::new(std::collections::HashMap::new()),
        }
    }

    /// Process-wide relay pool (bundle bootstrap + merged discovery).
    pub fn global() -> Arc<Self> {
        GLOBAL_POOL
            .get_or_init(|| Arc::new(Self::new_from_bundle(&NetworkBundle::global())))
            .clone()
    }

    /// Independent pool (tests / custom bundles).
    pub fn from_bundle(bundle: &NetworkBundle) -> Arc<Self> {
        Arc::new(Self::new_from_bundle(bundle))
    }

    /// Refresh if never refreshed or older than [`Self::REFRESH_INTERVAL`].
    pub async fn ensure_fresh(&self, rpc_http: &[String]) {
        let stale = {
            let last = self.last_refresh.read().await;
            last.map(|t| t.elapsed() > Self::REFRESH_INTERVAL)
                .unwrap_or(true)
        };
        if !stale {
            return;
        }
        let _guard = self.refresh_lock.lock().await;
        let still_stale = {
            let last = self.last_refresh.read().await;
            last.map(|t| t.elapsed() > Self::REFRESH_INTERVAL)
                .unwrap_or(true)
        };
        if still_stale {
            self.refresh_network_unlocked(rpc_http).await;
        }
    }

    /// Background refresh every 5 minutes (call once from transport startup).
    pub fn spawn_periodic_refresh(self: &Arc<Self>, rpc_http: Vec<String>) {
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Self::REFRESH_INTERVAL);
            tick.tick().await;
            loop {
                tick.tick().await;
                info!("[RelayPool] Periodic federated refresh");
                pool.refresh_network(&rpc_http).await;
            }
        });
    }

    pub async fn merge_bases(&self, extra: Vec<String>) -> usize {
        let mut bases = self.bases.write().await;
        let mut added = 0usize;
        for u in NetworkBundle::normalize_http_bases(extra) {
            if !endpoint_is_mailbox_http(&u) {
                debug!("[RelayPool] skip shard/non-mailbox {}", u);
                continue;
            }
            if !bases.iter().any(|x| x == &u) {
                debug!("[RelayPool] +relay {}", u);
                bases.push(u);
                added += 1;
            }
        }
        if added > 0 {
            *self.last_rank.write().await = None;
        }
        added
    }

    pub async fn snapshot(&self) -> Vec<String> {
        self.bases.read().await.clone()
    }

    pub async fn len(&self) -> usize {
        self.bases.read().await.len()
    }

    pub async fn post_to_base(
        base: &str,
        path: &str,
        body: String,
        timeout_secs: u64,
    ) -> Option<String> {
        Self::post_to_base_with_auth(base, path, body, None, timeout_secs).await
    }

    pub async fn post_to_base_with_auth(
        base: &str,
        path: &str,
        body: String,
        auth: Option<(u64, String)>,
        timeout_secs: u64,
    ) -> Option<String> {
        let url = format!("{}{path}", base.trim_end_matches('/'));
        let mut req = shared_http_client()
            .post(&url)
            .header("Content-Type", "application/json")
            .body(body)
            .timeout(Duration::from_secs(timeout_secs));
        if let Some((ts, sig)) = auth {
            req = req
                .header("X-TKS-Ts", ts.to_string())
                .header("X-TKS-Sig", sig);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => resp.text().await.ok(),
            Ok(resp) => {
                debug!("[RelayPool] POST {url} returned HTTP {}", resp.status());
                None
            }
            Err(e) => {
                debug!("[RelayPool] POST {url} failed: {e}");
                None
            }
        }
    }

    /// POST JSON to `{base}{path}`; try each base until one succeeds.
    pub async fn post_json_failover(
        &self,
        path: &str,
        body: String,
        timeout_secs: u64,
    ) -> Option<(String, String)> {
        self.post_json_failover_with_auth(path, body, None, timeout_secs)
            .await
    }

    /// POST JSON to `{base}{path}` with optional `X-TKS-Ts`/`X-TKS-Sig` mailbox auth headers.
    pub async fn post_json_failover_with_auth(
        &self,
        path: &str,
        body: String,
        auth: Option<(u64, String)>,
        timeout_secs: u64,
    ) -> Option<(String, String)> {
        let rpcs = NetworkBundle::global().rpc_http.clone();
        self.ensure_fresh(&rpcs).await;
        let bases = self.ranked_mailbox_bases().await;
        for base in bases {
            let url = format!("{base}{path}");
            let mut req = shared_http_client()
                .post(&url)
                .header("Content-Type", "application/json")
                .body(body.clone())
                .timeout(Duration::from_secs(timeout_secs));
            if let Some((ts, ref sig)) = auth {
                req = req
                    .header("X-TKS-Ts", ts.to_string())
                    .header("X-TKS-Sig", sig.as_str());
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(text) = resp.text().await {
                        return Some((base, text));
                    }
                }
                Ok(resp) => {
                    debug!("[RelayPool] POST {url} returned HTTP {}", resp.status());
                }
                Err(e) => {
                    debug!("[RelayPool] POST {url} failed: {e}");
                }
            }
        }
        None
    }

    /// POST `/store` with `TKS-CIPHER-STORE-V1` signature + adaptive `X-TKS-Pow` Hashcash proof.
    pub async fn post_store_json(
        &self,
        recipient_id: &str,
        body: String,
        ciphertext: &[u8],
        auth_key: Option<&k256::ecdsa::SigningKey>,
        timeout_secs: u64,
    ) -> Option<(String, String)> {
        use sha2::{Digest as _, Sha256};

        let rpcs = NetworkBundle::global().rpc_http.clone();
        self.ensure_fresh(&rpcs).await;
        let bases = self.ranked_mailbox_bases().await;
        let payload_sha256 = hex::encode(Sha256::digest(ciphertext));

        let build_headers = |bits: u32| -> Option<(u64, String, u64)> {
            let sk = auth_key?;
            let ts_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let sig = crate::identity::sign_relay_store_with_key_ts(
                sk,
                recipient_id,
                &payload_sha256,
                ts_ms,
            )
            .ok()?;
            let sender_evm = crate::identity::evm_address_for_key(sk);
            let nonce = crate::identity::solve_store_pow(
                &sender_evm,
                recipient_id,
                &payload_sha256,
                ts_ms,
                bits,
            );
            Some((ts_ms, sig, nonce))
        };

        let mut pow_bits = DEFAULT_STORE_POW_BITS;
        let mut cached_hdrs = build_headers(pow_bits);

        // Attempt 2-hop oblivious onion routing (<1s, hides client IP from exit relay)
        if std::env::var("CIPHER_ONION_ROUTING").as_deref() != Ok("0") && bases.len() >= 2 {
            let onion_map = self.onion_pubkeys.read().await.clone();
            if let Some((entry_base, entry_pk_hex)) = bases
                .iter()
                .find_map(|b| onion_map.get(b).map(|pk| (b.clone(), pk.clone())))
            {
                if let Some(exit_base) = bases.iter().find(|b| *b != &entry_base).cloned() {
                    if let Some(onion_body) = build_onion_store_packet(
                        &entry_pk_hex,
                        &format!("{exit_base}/store"),
                        &body,
                        cached_hdrs.as_ref(),
                    ) {
                        let onion_url = format!("{entry_base}/onion");
                        if let Ok(resp) = shared_http_client()
                            .post(&onion_url)
                            .header("Content-Type", "application/json")
                            .body(onion_body)
                            .timeout(Duration::from_secs(timeout_secs))
                            .send()
                            .await
                        {
                            if resp.status().is_success() {
                                if let Ok(text) = resp.text().await {
                                    debug!("[RelayPool] ✅ 2-hop onion store via {entry_base} → {exit_base}");
                                    return Some((exit_base, text));
                                }
                            }
                        }
                    }
                }
            }
        }

        for base in bases {
            let url = format!("{base}/store");
            for attempt in 0..2 {
                let mut req = shared_http_client()
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .body(body.clone())
                    .timeout(Duration::from_secs(timeout_secs));
                if let Some((ts_ms, ref sig, nonce)) = cached_hdrs {
                    req = req
                        .header("X-TKS-Ts", ts_ms.to_string())
                        .header("X-TKS-Sig", sig.as_str())
                        .header("X-TKS-Pow", nonce.to_string());
                }
                match req.send().await {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(text) = resp.text().await {
                            return Some((base, text));
                        }
                        break;
                    }
                    Ok(resp)
                        if attempt == 0
                            && resp.status().as_u16() == 429
                            && auth_key.is_some() =>
                    {
                        if let Some(req_bits) = resp
                            .headers()
                            .get("x-tks-pow-required-bits")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.trim().parse::<u32>().ok())
                            .filter(|&b| b > pow_bits && b <= MAX_ADAPTIVE_POW_BITS)
                        {
                            pow_bits = req_bits;
                            cached_hdrs = build_headers(pow_bits);
                            continue;
                        }
                        break;
                    }
                    Ok(resp) => {
                        debug!("[RelayPool] POST {url} returned HTTP {}", resp.status());
                        break;
                    }
                    Err(e) => {
                        debug!("[RelayPool] POST {url} failed: {e}");
                        break;
                    }
                }
            }
        }
        None
    }

    /// GET `{base}{path}` from all relays concurrently; returns all successful bodies.
    pub async fn get_json_all(&self, path: &str, timeout_secs: u64) -> Vec<(String, String)> {
        let bases = self.bases.read().await.clone();
        let futures = bases.into_iter().map(|base| async move {
            let url = format!("{base}{path}");
            match shared_http_client()
                .get(&url)
                .timeout(Duration::from_secs(timeout_secs))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    resp.text().await.ok().map(|text| (base, text))
                }
                _ => None,
            }
        });
        join_all(futures).await.into_iter().flatten().collect()
    }

    /// Map on-chain `endpoint` (HTTPS URL or libp2p multiaddr) to Cipher HTTP relay base.
    pub fn endpoint_to_http_relay(endpoint: &str) -> Option<String> {
        let endpoint = endpoint.trim();
        if endpoint.is_empty() {
            return None;
        }
        if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
            return Some(endpoint.trim_end_matches('/').to_string());
        }
        // /ip4/1.2.3.4/tcp/4002 → http://1.2.3.4:4002 (cipher-relay default port)
        let parts: Vec<&str> = endpoint.split('/').filter(|s| !s.is_empty()).collect();
        let mut ip = None;
        let mut port = "4002";
        let mut i = 0;
        while i < parts.len() {
            match parts[i] {
                "ip4" | "ip6" if i + 1 < parts.len() => {
                    ip = Some(parts[i + 1]);
                    i += 2;
                }
                "tcp" if i + 1 < parts.len() => {
                    port = parts[i + 1];
                    i += 2;
                }
                _ => i += 1,
            }
        }
        ip.map(|host| format!("http://{host}:{port}"))
    }

    /// Merge relay bases from `tks_listSwarmValidators` on any reachable TKS RPC concurrently.
    async fn refresh_from_chain(&self, rpc_http: &[String]) -> usize {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "tks_listSwarmValidators",
            "params": [],
            "id": 1
        })
        .to_string();

        let futures = rpc_http.iter().filter_map(|rpc| {
            let rpc = rpc.trim().trim_end_matches('/').to_string();
            if rpc.is_empty() {
                return None;
            }
            let body = body.clone();
            Some(async move {
                match shared_http_client()
                    .post(&rpc)
                    .header("Content-Type", "application/json")
                    .body(body)
                    .timeout(Duration::from_secs(12))
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => resp.text().await.ok(),
                    _ => {
                        debug!("[RelayPool] tks_listSwarmValidators failed on {rpc}");
                        None
                    }
                }
            })
        });

        let mut found = Vec::new();
        for text in join_all(futures).await.into_iter().flatten() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            let Some(arr) = v.get("result").and_then(|r| r.as_array()) else {
                continue;
            };
            for item in arr {
                let Ok(val) = serde_json::from_value::<ChainSwarmValidator>(item.clone()) else {
                    continue;
                };
                if !val.active {
                    continue;
                }
                if let Some(http) = Self::endpoint_to_http_relay(&val.endpoint) {
                    if endpoint_is_mailbox_http(&http) {
                        found.push(http);
                    }
                }
            }
        }
        let n = found.len();
        if !found.is_empty() {
            info!(
                "[RelayPool] On-chain registry merged {} relay hint(s)",
                n
            );
            self.merge_bases(found).await;
        }
        n
    }

    /// Chain registry + HTTP `/discovery` on all known relays.
    pub async fn refresh_network(&self, rpc_http: &[String]) -> NetworkRefreshStats {
        let _guard = self.refresh_lock.lock().await;
        self.refresh_network_unlocked(rpc_http).await
    }

    async fn refresh_network_unlocked(&self, rpc_http: &[String]) -> NetworkRefreshStats {
        let chain_hints = self.refresh_from_chain(rpc_http).await;
        let discovery_hints = self.refresh_from_discovery().await;
        *self.last_refresh.write().await = Some(Instant::now());
        // Force fresh concurrent RTT ranking during scheduled/explicit network refreshes.
        *self.last_rank.write().await = None;
        let pool_size = self.len().await;

        let signal_pool = SignalPool::global();
        let before = signal_pool.len().await;
        signal_pool.refresh_from_network(self, rpc_http).await;
        let signal_pool_size = signal_pool.len().await;
        let signal_hints = signal_pool_size.saturating_sub(before);

        NetworkRefreshStats {
            chain_hints,
            discovery_hints,
            pool_size,
            signal_hints,
            signal_pool_size,
        }
    }

    /// Mailbox-capable relay bases (excludes shard ingest), cached and concurrently RTT-ranked.
    pub async fn ranked_mailbox_bases(&self) -> Vec<String> {
        let bases: Vec<String> = self
            .snapshot()
            .await
            .into_iter()
            .filter(|b| endpoint_is_mailbox_http(b))
            .collect();
        if bases.is_empty() || bases.len() == 1 {
            return bases;
        }

        let cache_fresh = {
            let last = self.last_rank.read().await;
            last.map(|t| t.elapsed() <= Self::RANK_INTERVAL)
                .unwrap_or(false)
        };
        if cache_fresh {
            let cached = self.ranked.read().await.clone();
            if cached.len() == bases.len() {
                return cached;
            }
        }

        let probe_futures = bases.into_iter().map(|base| async move {
            let start = Instant::now();
            let ok = probe_mailbox_base_async(&base).await;
            let ms = if ok {
                start.elapsed().as_millis() as u64
            } else {
                u64::MAX / 2
            };
            (ms, base)
        });

        let mut scored: Vec<(u64, String)> = join_all(probe_futures).await;
        scored.sort_by_key(|(ms, _)| *ms);
        let ordered: Vec<String> = scored.into_iter().map(|(_, b)| b).collect();
        *self.ranked.write().await = ordered.clone();
        *self.last_rank.write().await = Some(Instant::now());
        ordered
    }

    /// Parallel POST `/fetch` on all mailbox relays (3s each); returns successful responses.
    pub async fn post_fetch_parallel(
        &self,
        body: String,
        timeout_secs: u64,
    ) -> Vec<(String, String)> {
        self.post_fetch_parallel_with_auth(body, None, timeout_secs)
            .await
    }

    /// Parallel POST `/fetch` with optional `X-TKS-Ts`/`X-TKS-Sig` mailbox auth headers.
    pub async fn post_fetch_parallel_with_auth(
        &self,
        body: String,
        auth: Option<(u64, String)>,
        timeout_secs: u64,
    ) -> Vec<(String, String)> {
        let rpcs = NetworkBundle::global().rpc_http.clone();
        self.ensure_fresh(&rpcs).await;
        let bases = self.ranked_mailbox_bases().await;
        let futures = bases.into_iter().map(|base| {
            let body = body.clone();
            let auth = auth.clone();
            async move {
                let text =
                    Self::post_to_base_with_auth(&base, "/fetch", body, auth, timeout_secs)
                        .await?;
                if fetch_response_is_mailbox_api(&text) {
                    Some((base, text))
                } else {
                    None
                }
            }
        });
        join_all(futures).await.into_iter().flatten().collect()
    }

    /// Pull extra relay URLs from `GET /discovery` on known peers (TKS cipher-relay format).
    async fn refresh_from_discovery(&self) -> usize {
        let responses = self.get_json_all("/discovery", 12).await;
        let mut found = Vec::new();
        let mut new_onion_keys = std::collections::HashMap::new();
        for (base, body) in responses {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                if let Some(pk) = v.get("onion_pubkey").and_then(|x| x.as_str()) {
                    if pk.len() == 64 {
                        new_onion_keys.insert(base.clone(), pk.to_string());
                    }
                }
                if let Some(arr) = v.get("relays").and_then(|r| r.as_array()) {
                    for item in arr {
                        if let Some(http) = item.get("http_base").and_then(|h| h.as_str()) {
                            if http.is_empty() {
                                continue;
                            }
                            let mailbox = item
                                .get("message_relay")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(true);
                            if mailbox && endpoint_is_mailbox_http(http) {
                                found.push(http.to_string());
                            }
                        }
                    }
                }
            }
        }
        let n = found.len();
        if !new_onion_keys.is_empty() {
            let mut guard = self.onion_pubkeys.write().await;
            for (k, v) in new_onion_keys {
                guard.insert(k, v);
            }
        }
        if !found.is_empty() {
            info!(
                "[RelayPool] Discovery merged {} relay hint(s)",
                n
            );
            self.merge_bases(found).await;
        }
        n
    }
}

/// Merge bootstrap bundle + on-chain swarm list + relay `/discovery` into global HTTP/WSS pools.
pub async fn ensure_federated_pools() -> NetworkRefreshStats {
    let bundle = NetworkBundle::global();
    RelayPool::global()
        .refresh_network(&bundle.rpc_http)
        .await
}

/// Build a single-layer X25519 + HKDF-SHA256 + AES-256-GCM onion packet for `POST /onion`.
pub fn build_onion_store_packet(
    entry_pubkey_hex: &str,
    next_hop: &str,
    store_body_json: &str,
    auth_hdrs: Option<&(u64, String, u64)>,
) -> Option<String> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use base64::Engine;
    use hkdf::Hkdf;
    use rand::RngCore;
    use sha2::Sha256;
    use x25519_dalek::{PublicKey, StaticSecret};

    let pk_bytes = hex::decode(entry_pubkey_hex.trim()).ok()?;
    if pk_bytes.len() != 32 {
        return None;
    }
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pk_bytes);
    let entry_pk = PublicKey::from(pk_arr);

    let eph_sk = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let eph_pk = PublicKey::from(&eph_sk);
    let shared = eph_sk.diffie_hellman(&entry_pk);

    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(b"cipher-onion-v1", &mut key).ok()?;

    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let mut headers = std::collections::HashMap::new();
    if let Some((ts_ms, sig, pow)) = auth_hdrs {
        headers.insert("X-TKS-Ts".to_string(), ts_ms.to_string());
        headers.insert("X-TKS-Sig".to_string(), sig.clone());
        headers.insert("X-TKS-Pow".to_string(), pow.to_string());
    }
    let body_val: serde_json::Value = serde_json::from_str(store_body_json).ok()?;
    let inner = serde_json::json!({
        "next_hop": next_hop,
        "headers": headers,
        "body": body_val,
    });
    let pt = serde_json::to_vec(&inner).ok()?;
    let ct = Aes256Gcm::new_from_slice(&key)
        .ok()?
        .encrypt(Nonce::from_slice(&nonce), pt.as_ref())
        .ok()?;

    Some(
        serde_json::json!({
            "ephemeral_pk": hex::encode(eph_pk.as_bytes()),
            "nonce": hex::encode(nonce),
            "ciphertext": base64::engine::general_purpose::STANDARD.encode(ct),
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::RelayPool;

    #[test]
    fn fetch_response_detects_mailbox_vs_shard() {
        assert!(super::fetch_response_is_mailbox_api(r#"{"Chunks":[]}"#));
        assert!(!super::fetch_response_is_mailbox_api(r#"{"error":"not found"}"#));
    }

    #[test]
    fn endpoint_is_mailbox_http_excludes_shard_hosts() {
        assert!(!super::endpoint_is_mailbox_http("https://shard.tokenkickstarter.com"));
        assert!(super::endpoint_is_mailbox_http("https://relay.tokenkickstarter.com"));
    }

    #[test]
    fn endpoint_to_http_relay_parses_https_and_multiaddr() {
        assert_eq!(
            RelayPool::endpoint_to_http_relay("https://relay.example.com/"),
            Some("https://relay.example.com".into())
        );
        assert_eq!(
            RelayPool::endpoint_to_http_relay("/ip4/203.0.113.10/tcp/4002"),
            Some("http://203.0.113.10:4002".into())
        );
        assert!(RelayPool::endpoint_to_http_relay("").is_none());
    }

    #[tokio::test]
    async fn ranked_mailbox_bases_caches_probes_until_merge() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn spawn_mock_relay(counter: Arc<AtomicUsize>) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    counter.fetch_add(1, Ordering::Relaxed);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = sock.read(&mut buf).await;
                        let body = r#"{"Chunks":[]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });
            format!("http://{addr}")
        }

        let hits_a = Arc::new(AtomicUsize::new(0));
        let hits_b = Arc::new(AtomicUsize::new(0));
        let base_a = spawn_mock_relay(hits_a.clone()).await;
        let base_b = spawn_mock_relay(hits_b.clone()).await;

        let bundle = super::NetworkBundle {
            version: 1,
            bundle_id: "test".into(),
            http_relays: vec![base_a.clone(), base_b.clone()],
            signal_ws: vec![],
            rpc_http: vec![],
            iroh_relays: vec![],
            notes: None,
        };
        let pool = RelayPool::from_bundle(&bundle);

        let first = pool.ranked_mailbox_bases().await;
        assert_eq!(first.len(), 2);
        let probes_after_first = hits_a.load(Ordering::Relaxed) + hits_b.load(Ordering::Relaxed);
        assert_eq!(probes_after_first, 2);

        // Second call hits cache with zero extra HTTP probes.
        let second = pool.ranked_mailbox_bases().await;
        assert_eq!(second.len(), 2);
        assert_eq!(
            hits_a.load(Ordering::Relaxed) + hits_b.load(Ordering::Relaxed),
            2
        );
    }
}
