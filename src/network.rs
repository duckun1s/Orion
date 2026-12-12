use crate::blockchain::{
    Account, Block, Blockchain, SyncHeader, Transaction, CHAIN_ID, SYNC_BATCH_MAX,
};
use crate::storage::restrict_file_permissions;
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use iroh::{
    address_lookup::memory::MemoryLookup,
    endpoint::{presets, Connection},
    protocol::{AcceptError, ProtocolHandler, Router},
    Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey, TransportAddr,
};
use iroh_gossip::{Event, Gossip, TopicId};
use mainline::{Dht, Id as MainlineId};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use n0_future::StreamExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    fs::{self, OpenOptions},
    io::Write,
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6},
    path::{Path, PathBuf},
    str::FromStr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::UdpSocket,
    sync::{watch, Mutex, Semaphore},
};

const SYNC_ALPN: &[u8] = b"/orion/sync/3";
const DISCOVERY_DOMAIN: &str = "ORION-MAINLINE-DISCOVERY-V1";
const MAX_DISCOVERY_PACKET_BYTES: usize = 2 * 1024;
const MAX_PENDING_DISCOVERIES: usize = 512;
const MAX_SYNC_REQUEST_BYTES: usize = 4 * 1024;
const MAX_SYNC_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_SYNC_CONNECTIONS: usize = 4;
const HEADER_BATCH_MAX: usize = 256;
const MDNS_SERVICE_TYPE: &str = "_orion._udp.local.";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
enum Message {
    Heartbeat {
        node_id: String,
        height: u64,
        cumulative_work: u128,
        timestamp: u64,
        peers: Vec<String>,
    },
    Transaction {
        transaction: Transaction,
        timestamp: u64,
    },
    Block {
        block: Block,
        timestamp: u64,
    },
    Branch {
        blocks: Vec<Block>,
        timestamp: u64,
    },
}

fn error_is_invalid_peer_data(error: &str) -> bool {
    [
        "invalid block state root",
        "invalid transaction root or proof of work",
        "invalid proof-of-work difficulty",
        "invalid cumulative work",
        "invalid synchronized block",
        "invalid synchronized header",
        "invalid header commitment",
        "invalid header cumulative work",
        "snapshot accounts do not match",
        "peer headers do not match",
        "invalid transaction nonce",
        "invalid ML-DSA-65 signature",
        "invalid transaction version",
        "invalid Orion address",
        "invalid chain sync page",
        "invalid synchronization page",
        "peer chain changed during synchronization",
        "peer archive does not match",
        "does not match",
        "non-contiguous",
        "exceeds maximum",
        "block timestamp is too far in the future",
        "block timestamp precedes its parent",
        "insufficient balance",
        "nonce overflow",
    ]
    .iter()
    .any(|marker| error.contains(marker))
}

impl Message {
    fn timestamp(&self) -> u64 {
        match self {
            Self::Heartbeat { timestamp, .. }
            | Self::Transaction { timestamp, .. }
            | Self::Block { timestamp, .. }
            | Self::Branch { timestamp, .. } => *timestamp,
        }
    }

    fn is_heartbeat(&self) -> bool {
        matches!(self, Self::Heartbeat { .. })
    }
}

const GOSSIP_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(120);
const PEER_RATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);
const PEER_RATE_LIMIT: usize = 40;
const PEER_TRANSACTION_RATE_LIMIT: usize = 256;
const HEARTBEAT_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
const HEARTBEAT_RATE_LIMIT: usize = 2;
const PEER_BAN_DURATION: std::time::Duration = std::time::Duration::from_secs(5 * 60);
const MAX_TRACKED_PEERS: usize = 4096;
const MAX_PERSISTED_PEERS: usize = 256;
const MAX_ADVERTISED_PEERS: usize = 128;
const DISCOVERY_RATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);
const DISCOVERY_RATE_LIMIT: usize = 20;

#[derive(Default)]
struct PeerRecord {
    messages: VecDeque<Instant>,
    transactions: VecDeque<Instant>,
    heartbeats: VecDeque<Instant>,
    score: u8,
    score_updated: Option<Instant>,
    banned_until: Option<Instant>,
}

#[derive(Default)]
struct PeerProtection {
    peers: HashMap<String, PeerRecord>,
}

impl PeerProtection {
    fn admit(&mut self, peer: &str, now: Instant) -> bool {
        self.expire_records(now);
        let over_limit = {
            let record = self.peers.entry(peer.to_owned()).or_default();
            if record.banned_until.is_some_and(|until| until > now) {
                return false;
            }
            record.banned_until = None;
            retain_recent(&mut record.messages, now, PEER_RATE_WINDOW);
            retain_recent(&mut record.heartbeats, now, HEARTBEAT_WINDOW);
            record.messages.push_back(now);
            record.messages.len() > PEER_RATE_LIMIT
        };
        if over_limit {
            self.penalize(peer, 2, now);
            return false;
        }
        true
    }

    fn admit_heartbeat(&mut self, peer: &str, now: Instant) -> bool {
        self.expire_records(now);
        let over_limit = {
            let record = self.peers.entry(peer.to_owned()).or_default();
            if record.banned_until.is_some_and(|until| until > now) {
                return false;
            }
            retain_recent(&mut record.heartbeats, now, HEARTBEAT_WINDOW);
            record.heartbeats.push_back(now);
            record.heartbeats.len() > HEARTBEAT_RATE_LIMIT
        };
        if over_limit {
            self.penalize(peer, 2, now);
            return false;
        }
        true
    }

    fn admit_transaction(&mut self, peer: &str, now: Instant) -> bool {
        self.expire_records(now);
        let over_limit = {
            let record = self.peers.entry(peer.to_owned()).or_default();
            if record.banned_until.is_some_and(|until| until > now) {
                return false;
            }
            retain_recent(&mut record.transactions, now, PEER_RATE_WINDOW);
            record.transactions.push_back(now);
            record.transactions.len() > PEER_TRANSACTION_RATE_LIMIT
        };
        if over_limit {
            self.penalize(peer, 2, now);
            return false;
        }
        true
    }

    fn penalize(&mut self, peer: &str, points: u8, now: Instant) {
        self.expire_records(now);
        let record = self.peers.entry(peer.to_owned()).or_default();
        if let Some(updated) = record.score_updated {
            let decay = now.duration_since(updated).as_secs() / 60;
            record.score = record
                .score
                .saturating_sub(decay.min(u64::from(u8::MAX)) as u8);
        }
        record.score = record.score.saturating_add(points);
        record.score_updated = Some(now);
        if record.score >= 3 {
            record.banned_until = Some(now + PEER_BAN_DURATION);
        }
    }

    fn is_banned(&mut self, peer: &str, now: Instant) -> bool {
        self.expire_records(now);
        self.peers
            .get(peer)
            .and_then(|record| record.banned_until)
            .is_some_and(|until| until > now)
    }

    fn expire_records(&mut self, now: Instant) {
        self.peers.retain(|_, record| {
            retain_recent(&mut record.messages, now, PEER_RATE_WINDOW);
            retain_recent(&mut record.transactions, now, PEER_RATE_WINDOW);
            retain_recent(&mut record.heartbeats, now, HEARTBEAT_WINDOW);
            record.banned_until.is_some_and(|until| until > now)
                || record.score > 0
                || !record.messages.is_empty()
                || !record.transactions.is_empty()
                || !record.heartbeats.is_empty()
        });
        if self.peers.len() >= MAX_TRACKED_PEERS {
            if let Some(key) = self.peers.keys().next().cloned() {
                self.peers.remove(&key);
            }
        }
    }
}

#[derive(Default)]
struct AddressRecord {
    attempts: VecDeque<Instant>,
    banned_until: Option<Instant>,
}

#[derive(Default)]
struct AddressRateLimiter {
    addresses: HashMap<IpAddr, AddressRecord>,
}

impl AddressRateLimiter {
    fn admit(&mut self, address: IpAddr, now: Instant) -> bool {
        self.addresses.retain(|_, record| {
            retain_recent(&mut record.attempts, now, DISCOVERY_RATE_WINDOW);
            record.banned_until.is_some_and(|until| until > now) || !record.attempts.is_empty()
        });
        let allowed = {
            let record = self.addresses.entry(address).or_default();
            if record.banned_until.is_some_and(|until| until > now) {
                false
            } else {
                record.banned_until = None;
                if record.attempts.len() >= DISCOVERY_RATE_LIMIT {
                    record.banned_until = Some(now + PEER_BAN_DURATION);
                    false
                } else {
                    record.attempts.push_back(now);
                    true
                }
            }
        };
        if self.addresses.len() > MAX_TRACKED_PEERS {
            if let Some(key) = self
                .addresses
                .keys()
                .next()
                .copied()
                .filter(|key| *key != address)
            {
                self.addresses.remove(&key);
            }
        }
        allowed
    }
}

fn retain_recent(attempts: &mut VecDeque<Instant>, now: Instant, window: std::time::Duration) {
    while attempts
        .front()
        .is_some_and(|attempt| now.duration_since(*attempt) >= window)
    {
        attempts.pop_front();
    }
}

fn timestamp_is_fresh(timestamp: u64, now: u64) -> bool {
    let max_age = GOSSIP_MAX_AGE.as_secs();
    timestamp <= now.saturating_add(max_age) && now.saturating_sub(timestamp) <= max_age
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn unix_timestamp() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .context("system clock predates Unix epoch")
}

#[derive(Clone)]
pub struct Network {
    pub node_id: String,
    pub peers: Arc<Mutex<BTreeSet<String>>>,
    active_peers: Arc<AtomicUsize>,
    sender: Arc<Mutex<iroh_gossip::GossipSender>>,
    endpoint: Endpoint,
    chain: Arc<Blockchain>,
    data_dir: PathBuf,
    sync_lock: Arc<Mutex<()>>,
    router: Router,
    mdns: Option<ServiceDaemon>,
    mdns_service_name: Option<String>,
    discovery_shutdown: watch::Sender<bool>,
    peer_protection: Arc<Mutex<PeerProtection>>,
}

impl Network {
    pub fn active_count(&self) -> usize {
        self.active_peers.load(Ordering::Relaxed)
    }

    pub async fn known_peers(&self) -> Vec<String> {
        self.peers.lock().await.iter().cloned().collect()
    }

    pub async fn publish_transaction(&self, tx: Transaction) -> Result<()> {
        self.publish(Message::Transaction {
            transaction: tx,
            timestamp: unix_timestamp()?,
        })
        .await
    }

    pub async fn publish_block(&self, block: Block) -> Result<()> {
        self.publish(Message::Block {
            block,
            timestamp: unix_timestamp()?,
        })
        .await
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.discovery_shutdown.send_replace(true);
        self.router
            .shutdown()
            .await
            .context("shutting down Iroh router")?;
        if let (Some(mdns), Some(service_name)) = (&self.mdns, &self.mdns_service_name) {
            mdns.unregister(service_name)
                .context("unregistering local mDNS service")?;
            mdns.shutdown().context("stopping mDNS discovery")?;
        }
        Ok(())
    }

    async fn record_invalid_peer(&self, peer_id: &str) {
        self.peer_protection
            .lock()
            .await
            .penalize(peer_id, 3, Instant::now());
    }

    async fn admit_gossip(&self, peer_id: &str) -> bool {
        self.peer_protection
            .lock()
            .await
            .admit(peer_id, Instant::now())
    }

    async fn admit_transaction(&self, peer_id: &str) -> bool {
        self.peer_protection
            .lock()
            .await
            .admit_transaction(peer_id, Instant::now())
    }

    async fn admit_heartbeat(&self, peer_id: &str) -> bool {
        self.peer_protection
            .lock()
            .await
            .admit_heartbeat(peer_id, Instant::now())
    }

    async fn sync_peer(&self, peer_id: &str) -> Result<bool> {
        let result = self.sync_peer_inner(peer_id).await;
        if result.is_err() {
            if result
                .as_ref()
                .is_err_and(|error| error_is_invalid_peer_data(&format!("{error:#}")))
            {
                self.record_invalid_peer(peer_id).await;
            }
            eprintln!("Peer chain synchronization failed");
        }
        result
    }

    async fn sync_peer_inner(&self, peer_id: &str) -> Result<bool> {
        let Ok(_guard) = self.sync_lock.clone().try_lock_owned() else {
            return Ok(false);
        };
        if self
            .peer_protection
            .lock()
            .await
            .is_banned(peer_id, Instant::now())
        {
            return Ok(false);
        }
        let peer_id = EndpointId::from_str(peer_id).context("invalid peer NodeID")?;
        if peer_id.to_string() == self.node_id {
            return Ok(false);
        }
        let baseline = self.chain.snapshot().cumulative_work;
        let mut header_validator = self.chain.sync_header_validator();
        let mut headers = Vec::new();
        let mut next_height = 1u64;
        let mut expected_tip = None;
        let mut expected_work = None;

        loop {
            let response = self
                .request_sync(
                    peer_id,
                    SyncRequest {
                        chain_id: CHAIN_ID.to_owned(),
                        kind: SyncKind::Headers,
                        start_height: next_height,
                        max_items: HEADER_BATCH_MAX as u16,
                    },
                )
                .await?;
            validate_sync_response(&response, CHAIN_ID, SyncKind::Headers, next_height)?;
            set_expected_tip(
                &mut expected_tip,
                &mut expected_work,
                response.tip_height,
                response.cumulative_work,
            )?;
            if response.headers.is_empty()
                || response.headers.len() > HEADER_BATCH_MAX
                || next_height + response.headers.len() as u64 - 1 > response.tip_height
                || !response.blocks.is_empty()
                || response.snapshot.is_some()
            {
                if response.headers.is_empty() && response.tip_height == 0 && next_height == 1 {
                    break;
                }
                return Err(anyhow!("peer returned an invalid header page"));
            }
            header_validator.validate_page(next_height, &response.headers)?;
            next_height += response.headers.len() as u64;
            headers.extend(response.headers);
            if next_height > response.tip_height {
                break;
            }
        }
        let expected_tip = expected_tip.context("missing peer chain height")?;
        let expected_work = expected_work.context("missing peer cumulative work")?;
        if header_validator.tip() != (expected_tip, expected_work) {
            return Err(anyhow!("peer headers do not match advertised chain work"));
        }
        if expected_work <= baseline {
            return Ok(false);
        }

        let anchor_height = if self.chain.is_archive() {
            0
        } else {
            expected_tip.saturating_sub(50)
        };
        let snapshot_response = self
            .request_sync(
                peer_id,
                SyncRequest {
                    chain_id: CHAIN_ID.to_owned(),
                    kind: SyncKind::Snapshot,
                    start_height: anchor_height,
                    max_items: 1,
                },
            )
            .await?;
        validate_sync_response(
            &snapshot_response,
            CHAIN_ID,
            SyncKind::Snapshot,
            anchor_height,
        )?;
        let snapshot = snapshot_response
            .snapshot
            .ok_or_else(|| anyhow!("peer omitted requested state snapshot"))?;
        if snapshot.height != anchor_height
            || snapshot_response.tip_height != expected_tip
            || snapshot_response.cumulative_work != expected_work
            || !snapshot_response.headers.is_empty()
            || !snapshot_response.blocks.is_empty()
        {
            return Err(anyhow!("peer returned an invalid state snapshot"));
        }

        let mut blocks = Vec::new();
        next_height = anchor_height + 1;
        while next_height <= expected_tip {
            let response = self
                .request_sync(
                    peer_id,
                    SyncRequest {
                        chain_id: CHAIN_ID.to_owned(),
                        kind: SyncKind::Blocks,
                        start_height: next_height,
                        max_items: SYNC_BATCH_MAX as u16,
                    },
                )
                .await?;
            validate_sync_response(&response, CHAIN_ID, SyncKind::Blocks, next_height)?;
            if response.tip_height != expected_tip || response.cumulative_work != expected_work {
                return Err(anyhow!("peer chain changed during fast synchronization"));
            }
            if response.blocks.is_empty()
                || response.blocks.len() > SYNC_BATCH_MAX
                || next_height + response.blocks.len() as u64 - 1 > expected_tip
                || !response.headers.is_empty()
                || response.snapshot.is_some()
            {
                return Err(anyhow!("peer returned an invalid fast-sync block page"));
            }
            next_height += response.blocks.len() as u64;
            blocks.extend(response.blocks);
        }
        self.chain.install_fast_sync(
            &headers,
            anchor_height,
            snapshot.accounts,
            &blocks,
            expected_tip,
            expected_work,
        )
    }

    async fn request_sync(
        &self,
        peer_id: EndpointId,
        request: SyncRequest,
    ) -> Result<SyncResponse> {
        let connection = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            self.endpoint.connect(peer_id, SYNC_ALPN),
        )
        .await
        .context("timed out connecting to chain sync peer")?
        .context("connecting to chain sync peer")?;
        let (mut send, mut receive) = connection
            .open_bi()
            .await
            .context("opening chain sync stream")?;
        let request = serde_json::to_vec(&request)?;
        send.write_all(&request)
            .await
            .context("sending chain sync request")?;
        send.finish().context("finishing chain sync request")?;
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            receive.read_to_end(MAX_SYNC_RESPONSE_BYTES),
        )
        .await
        .context("timed out receiving chain sync response")?
        .context("reading chain sync response")?;
        connection.close(0u32.into(), b"sync complete");
        serde_json::from_slice(&response).context("decoding chain sync response")
    }

    async fn publish(&self, message: Message) -> Result<()> {
        self.sender
            .lock()
            .await
            .broadcast(Bytes::from(serde_json::to_vec(&message)?))
            .await
            .context("broadcasting gossip message")?;
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SyncRequest {
    chain_id: String,
    kind: SyncKind,
    start_height: u64,
    max_items: u16,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum SyncKind {
    Headers,
    Snapshot,
    Blocks,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StateSnapshotData {
    height: u64,
    accounts: BTreeMap<String, Account>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SyncResponse {
    chain_id: String,
    kind: SyncKind,
    start_height: u64,
    tip_height: u64,
    cumulative_work: u128,
    #[serde(default)]
    headers: Vec<SyncHeader>,
    #[serde(default)]
    snapshot: Option<StateSnapshotData>,
    #[serde(default)]
    blocks: Vec<Block>,
}

fn validate_sync_response(
    response: &SyncResponse,
    chain_id: &str,
    kind: SyncKind,
    start_height: u64,
) -> Result<()> {
    if response.chain_id != chain_id
        || response.kind != kind
        || response.start_height != start_height
    {
        return Err(anyhow!("peer returned an invalid chain sync page"));
    }
    Ok(())
}

fn set_expected_tip(
    expected_tip: &mut Option<u64>,
    expected_work: &mut Option<u128>,
    tip_height: u64,
    cumulative_work: u128,
) -> Result<()> {
    if expected_tip.is_some_and(|tip| tip != tip_height)
        || expected_work.is_some_and(|work| work != cumulative_work)
    {
        return Err(anyhow!("peer chain changed during synchronization"));
    }
    *expected_tip = Some(tip_height);
    *expected_work = Some(cumulative_work);
    Ok(())
}

#[derive(Clone)]
struct SyncProtocol {
    chain: Arc<Blockchain>,
    permits: Arc<Semaphore>,
}

impl std::fmt::Debug for SyncProtocol {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SyncProtocol")
            .finish_non_exhaustive()
    }
}

impl ProtocolHandler for SyncProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(AcceptError::from_err)?;
        let result = self.serve(connection).await;
        drop(permit);
        result.map_err(|_| {
            eprintln!("Rejected chain sync request");
            AcceptError::from_err(std::io::Error::other("invalid chain sync request"))
        })
    }
}

impl SyncProtocol {
    async fn serve(&self, connection: Connection) -> Result<()> {
        let (mut send, mut receive) = connection
            .accept_bi()
            .await
            .context("accepting sync stream")?;
        let request = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            receive.read_to_end(MAX_SYNC_REQUEST_BYTES),
        )
        .await
        .context("timed out receiving sync request")??;
        let request: SyncRequest =
            serde_json::from_slice(&request).context("decoding sync request")?;
        if request.chain_id != CHAIN_ID {
            return Err(anyhow!("invalid chain sync request"));
        }
        let (tip_height, cumulative_work) = {
            let snapshot = self.chain.snapshot();
            (snapshot.height, snapshot.cumulative_work)
        };
        let mut response = SyncResponse {
            chain_id: CHAIN_ID.to_owned(),
            kind: request.kind,
            start_height: request.start_height,
            tip_height,
            cumulative_work,
            headers: Vec::new(),
            snapshot: None,
            blocks: Vec::new(),
        };
        match request.kind {
            SyncKind::Headers => {
                if request.start_height == 0
                    || request.max_items == 0
                    || usize::from(request.max_items) > HEADER_BATCH_MAX
                {
                    return Err(anyhow!("invalid header sync request"));
                }
                let (tip, work, headers) = self
                    .chain
                    .export_header_page(request.start_height, usize::from(request.max_items))?;
                response.tip_height = tip;
                response.cumulative_work = work;
                response.headers = headers;
            }
            SyncKind::Snapshot => {
                if request.max_items != 1 || request.start_height > tip_height {
                    return Err(anyhow!("invalid state snapshot request"));
                }
                let snapshot = self.chain.export_state_snapshot(request.start_height)?;
                response.snapshot = Some(StateSnapshotData {
                    height: snapshot.height,
                    accounts: snapshot.accounts,
                });
            }
            SyncKind::Blocks => {
                if request.start_height == 0
                    || request.max_items == 0
                    || usize::from(request.max_items) > SYNC_BATCH_MAX
                {
                    return Err(anyhow!("invalid block sync request"));
                }
                let (tip, work, blocks) = self
                    .chain
                    .export_sync_page(request.start_height, usize::from(request.max_items))?;
                response.tip_height = tip;
                response.cumulative_work = work;
                response.blocks = blocks;
            }
        }
        let mut encoded = serde_json::to_vec(&response)?;
        while encoded.len() > MAX_SYNC_RESPONSE_BYTES
            && (!response.blocks.is_empty() || !response.headers.is_empty())
        {
            if !response.blocks.is_empty() {
                response.blocks.pop();
            } else {
                response.headers.pop();
            }
            encoded = serde_json::to_vec(&response)?;
        }
        if encoded.len() > MAX_SYNC_RESPONSE_BYTES {
            return Err(anyhow!("state snapshot exceeds maximum sync response size"));
        }
        if request.kind == SyncKind::Blocks
            && request.start_height <= tip_height
            && response.blocks.is_empty()
        {
            return Err(anyhow!("block exceeds maximum sync response size"));
        }
        if request.kind == SyncKind::Headers
            && request.start_height <= tip_height
            && response.headers.is_empty()
        {
            return Err(anyhow!("header page exceeds maximum response size"));
        }
        send.write_all(&encoded)
            .await
            .context("writing sync response")?;
        send.finish().context("finishing sync response")?;
        connection.closed().await;
        Ok(())
    }
}

fn start_mdns_discovery(
    receiver: mdns_sd::Receiver<ServiceEvent>,
    address_lookup: MemoryLookup,
    local_node_id: String,
    discovered_peers: tokio::sync::mpsc::Sender<EndpointId>,
) {
    std::thread::spawn(move || {
        while let Ok(event) = receiver.recv() {
            let ServiceEvent::ServiceResolved(service) = event else {
                continue;
            };
            let Some(peer_id) = service.get_property_val_str("node-id") else {
                continue;
            };
            if peer_id == local_node_id {
                continue;
            }
            let Ok(peer_id) = EndpointId::from_str(peer_id) else {
                eprintln!("Ignoring malformed NodeID from local mDNS");
                continue;
            };
            let addresses: Vec<_> = service
                .get_addresses()
                .iter()
                .filter_map(|address| match address {
                    mdns_sd::ScopedIp::V4(address) => Some(TransportAddr::Ip(SocketAddr::new(
                        IpAddr::V4(*address.addr()),
                        service.get_port(),
                    ))),
                    mdns_sd::ScopedIp::V6(address) => {
                        Some(TransportAddr::Ip(SocketAddr::V6(SocketAddrV6::new(
                            *address.addr(),
                            service.get_port(),
                            0,
                            address.scope_id().index,
                        ))))
                    }
                    _ => None,
                })
                .collect();
            if addresses.is_empty() {
                continue;
            }
            address_lookup.add_endpoint_info(EndpointAddr::from_parts(peer_id, addresses));
            let _ = discovered_peers.try_send(peer_id);
        }
    });
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DiscoveryPacket {
    kind: DiscoveryKind,
    version: u8,
    chain_id: String,
    node_id: String,
    endpoint_port: u16,
    nonce: [u8; 16],
    timestamp: u64,
    recipient: Option<String>,
    signature: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
enum DiscoveryKind {
    Probe,
    Challenge,
    Confirm,
}

#[derive(Serialize)]
struct DiscoveryPayload<'a> {
    domain: &'static str,
    kind: DiscoveryKind,
    version: u8,
    chain_id: &'a str,
    node_id: &'a str,
    endpoint_port: u16,
    nonce: &'a [u8; 16],
    timestamp: u64,
    recipient: Option<&'a str>,
}

enum PendingDiscovery {
    AwaitingChallenge {
        address: SocketAddrV4,
        created: Instant,
    },
    AwaitingConfirmation {
        address: SocketAddrV4,
        node_id: EndpointId,
        endpoint_port: u16,
        created: Instant,
    },
}

impl PendingDiscovery {
    fn created(&self) -> Instant {
        match self {
            Self::AwaitingChallenge { created, .. }
            | Self::AwaitingConfirmation { created, .. } => *created,
        }
    }
}

fn discovery_payload(packet: &DiscoveryPacket) -> DiscoveryPayload<'_> {
    DiscoveryPayload {
        domain: DISCOVERY_DOMAIN,
        kind: packet.kind,
        version: packet.version,
        chain_id: &packet.chain_id,
        node_id: &packet.node_id,
        endpoint_port: packet.endpoint_port,
        nonce: &packet.nonce,
        timestamp: packet.timestamp,
        recipient: packet.recipient.as_deref(),
    }
}

fn sign_discovery_packet(
    secret: &SecretKey,
    chain_id: &str,
    endpoint_port: u16,
    nonce: [u8; 16],
    kind: DiscoveryKind,
    recipient: Option<String>,
) -> Result<Vec<u8>> {
    let mut packet = DiscoveryPacket {
        kind,
        version: 1,
        chain_id: chain_id.to_owned(),
        node_id: secret.public().to_string(),
        endpoint_port,
        nonce,
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock predates Unix epoch")?
            .as_secs(),
        recipient,
        signature: String::new(),
    };
    let payload = serde_json::to_vec(&discovery_payload(&packet))?;
    packet.signature = hex::encode(secret.sign(&payload).to_bytes());
    serde_json::to_vec(&packet).context("encoding signed discovery packet")
}

fn verify_discovery_packet(
    packet: &DiscoveryPacket,
    chain_id: &str,
    now: u64,
) -> Result<EndpointId> {
    if packet.version != 1
        || packet.chain_id != chain_id
        || packet.endpoint_port == 0
        || packet.timestamp > now.saturating_add(120)
        || packet.timestamp.saturating_add(120) < now
    {
        return Err(anyhow!("discovery packet has invalid metadata"));
    }
    let node_id = EndpointId::from_str(&packet.node_id)
        .context("discovery packet contains an invalid NodeID")?;
    let signature: [u8; 64] = hex::decode(&packet.signature)
        .context("decoding discovery signature")?
        .try_into()
        .map_err(|_| anyhow!("discovery signature has an invalid length"))?;
    let payload = serde_json::to_vec(&discovery_payload(packet))?;
    node_id
        .verify(&payload, &iroh::Signature::from_bytes(&signature))
        .context("discovery packet signature verification failed")?;
    Ok(node_id)
}

fn mainline_swarm_id() -> Result<MainlineId> {
    let genesis_hash = blake3::hash(CHAIN_ID.as_bytes());
    MainlineId::from_bytes(&genesis_hash.as_bytes()[..20])
        .context("deriving Mainline infohash from genesis hash")
}

async fn start_mainline_discovery(
    secret: SecretKey,
    node_id: String,
    chain_id: String,
    endpoint_port: u16,
    address_lookup: MemoryLookup,
    discovered_peers: tokio::sync::mpsc::Sender<EndpointId>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let socket = Arc::new(
        UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))
            .await
            .context("binding Mainline discovery handshake socket")?,
    );
    let discovery_port = socket
        .local_addr()
        .context("reading discovery handshake socket address")?
        .port();
    let infohash = mainline_swarm_id()?;
    let dht = Dht::client()
        .context("starting Mainline DHT client")?
        .as_async();
    let pending = Arc::new(Mutex::new(std::collections::HashMap::<
        [u8; 16],
        PendingDiscovery,
    >::new()));
    let address_limiter = Arc::new(Mutex::new(AddressRateLimiter::default()));

    let listener_socket = socket.clone();
    let listener_pending = pending.clone();
    let listener_limiter = address_limiter.clone();
    let listener_shutdown = shutdown.clone();
    let listener_secret = secret.clone();
    let listener_node_id = node_id.clone();
    let listener_chain_id = chain_id.clone();
    tokio::spawn(async move {
        let mut shutdown = listener_shutdown;
        let mut buffer = [0u8; MAX_DISCOVERY_PACKET_BYTES];
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                received = listener_socket.recv_from(&mut buffer) => {
                    let (length, source) = match received {
                        Ok(result) => result,
                        Err(_) => {
                            eprintln!("Mainline discovery receive failed");
                            continue;
                        }
                    };
                    if !listener_limiter.lock().await.admit(source.ip(), Instant::now()) {
                        continue;
                    }
                    if length == buffer.len() {
                        continue;
                    }
                    let packet = match serde_json::from_slice::<DiscoveryPacket>(&buffer[..length]) {
                        Ok(packet) => packet,
                        Err(_) => continue,
                    };
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |duration| duration.as_secs());
                    let peer_id = match verify_discovery_packet(&packet, &listener_chain_id, now) {
                        Ok(peer_id) if peer_id.to_string() != listener_node_id => peer_id,
                        _ => continue,
                    };
                    let IpAddr::V4(source_ip) = source.ip() else {
                        continue;
                    };
                    match (packet.kind, packet.recipient.as_deref()) {
                        (DiscoveryKind::Probe, None) => {
                            {
                                let mut pending = listener_pending.lock().await;
                                let now = Instant::now();
                                pending.retain(|_, entry| {
                                    now.duration_since(entry.created())
                                        < std::time::Duration::from_secs(30)
                                });
                                if pending.len() >= MAX_PENDING_DISCOVERIES
                                    || pending.contains_key(&packet.nonce)
                                {
                                    continue;
                                }
                                pending.insert(
                                    packet.nonce,
                                    PendingDiscovery::AwaitingConfirmation {
                                        address: SocketAddrV4::new(source_ip, source.port()),
                                        node_id: peer_id,
                                        endpoint_port: packet.endpoint_port,
                                        created: now,
                                    },
                                );
                            }
                            let challenge = match sign_discovery_packet(
                                &listener_secret,
                                &listener_chain_id,
                                endpoint_port,
                                packet.nonce,
                                DiscoveryKind::Challenge,
                                Some(packet.node_id),
                            ) {
                                Ok(challenge) => challenge,
                                Err(_) => {
                                    eprintln!("Failed to sign Mainline discovery challenge");
                                    continue;
                                }
                            };
                            if let Err(error) = listener_socket.send_to(&challenge, source).await {
                                let _ = error;
                                eprintln!("Failed to send Mainline discovery challenge");
                            }
                        }
                        (DiscoveryKind::Challenge, Some(recipient))
                            if recipient == listener_node_id =>
                        {
                            let expected = listener_pending.lock().await.remove(&packet.nonce);
                            if !matches!(
                                expected,
                                Some(PendingDiscovery::AwaitingChallenge { address, .. })
                                    if IpAddr::V4(*address.ip()) == source.ip()
                            ) {
                                continue;
                            }
                            address_lookup.add_endpoint_info(EndpointAddr::from_parts(
                                peer_id,
                                [TransportAddr::Ip(SocketAddr::new(
                                    IpAddr::V4(source_ip),
                                    packet.endpoint_port,
                                ))],
                            ));
                            let confirmation = match sign_discovery_packet(
                                &listener_secret,
                                &listener_chain_id,
                                endpoint_port,
                                packet.nonce,
                                DiscoveryKind::Confirm,
                                Some(packet.node_id),
                            ) {
                                Ok(confirmation) => confirmation,
                                Err(_) => {
                                    eprintln!("Failed to sign Mainline discovery confirmation");
                                    continue;
                                }
                            };
                            if let Err(error) =
                                listener_socket.send_to(&confirmation, source).await
                            {
                                let _ = error;
                                eprintln!("Failed to send Mainline discovery confirmation");
                            }
                            let _ = discovered_peers.try_send(peer_id);
                        }
                        (DiscoveryKind::Confirm, Some(recipient))
                            if recipient == listener_node_id =>
                        {
                            let expected = listener_pending.lock().await.remove(&packet.nonce);
                            let Some(PendingDiscovery::AwaitingConfirmation {
                                address,
                                node_id: expected_id,
                                endpoint_port: expected_port,
                                ..
                            }) = expected
                            else {
                                continue;
                            };
                            if expected_id != peer_id
                                || expected_port != packet.endpoint_port
                                || address != SocketAddrV4::new(source_ip, source.port())
                            {
                                continue;
                            }
                            address_lookup.add_endpoint_info(EndpointAddr::from_parts(
                                peer_id,
                                [TransportAddr::Ip(SocketAddr::new(
                                    IpAddr::V4(source_ip),
                                    packet.endpoint_port,
                                ))],
                            ));
                            let _ = discovered_peers.try_send(peer_id);
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    let announce_dht = dht.clone();
    let mut announce_shutdown = shutdown.clone();
    tokio::spawn(async move {
        let mut next_announce = std::time::Duration::ZERO;
        loop {
            tokio::select! {
                changed = announce_shutdown.changed() => {
                    if changed.is_err() || *announce_shutdown.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(next_announce) => {
                    next_announce = match announce_dht.announce_peer(infohash, Some(discovery_port)).await {
                        Ok(_) => std::time::Duration::from_secs(15 * 60),
                        Err(error) => {
                            let _ = error;
                            eprintln!("Mainline peer announcement failed");
                            std::time::Duration::from_secs(60)
                        }
                    };
                    }
            }
        }
    });

    let lookup_socket = socket;
    let lookup_pending = pending;
    let mut last_probes = HashMap::<SocketAddrV4, Instant>::new();
    let mut lookup_shutdown = shutdown;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(45));
        loop {
            tokio::select! {
                changed = lookup_shutdown.changed() => {
                    if changed.is_err() || *lookup_shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let mut results = dht.get_peers(infohash);
                    loop {
                        let peers = tokio::time::timeout(
                            std::time::Duration::from_secs(20),
                            results.next(),
                        )
                        .await;
                        let Ok(Some(peers)) = peers else {
                            break;
                        };
                        for peer in peers {
                            if peer.port() == discovery_port {
                                continue;
                            }
                            let now = Instant::now();
                            last_probes.retain(|_, last_probe| {
                                now.duration_since(*last_probe)
                                    < std::time::Duration::from_secs(10 * 60)
                            });
                            if last_probes.get(&peer).is_some_and(|last_probe| {
                                now.duration_since(*last_probe)
                                    < std::time::Duration::from_secs(5 * 60)
                            }) {
                                continue;
                            }
                            if last_probes.len() >= MAX_PENDING_DISCOVERIES {
                                continue;
                            }
                            let mut nonce = [0u8; 16];
                            if getrandom::fill(&mut nonce).is_err() {
                                eprintln!("Could not generate discovery nonce");
                                continue;
                            }
                            {
                                let mut pending = lookup_pending.lock().await;
                                pending.retain(|_, entry| {
                                    now.duration_since(entry.created())
                                        < std::time::Duration::from_secs(30)
                                });
                                if pending.len() >= MAX_PENDING_DISCOVERIES {
                                    continue;
                                }
                                pending.insert(
                                    nonce,
                                    PendingDiscovery::AwaitingChallenge {
                                        address: peer,
                                        created: now,
                                    },
                                );
                            }
                            let probe = match sign_discovery_packet(
                                &secret,
                                &chain_id,
                                endpoint_port,
                                nonce,
                                DiscoveryKind::Probe,
                                None,
                            ) {
                                Ok(probe) => probe,
                                Err(error) => {
                                    lookup_pending.lock().await.remove(&nonce);
                                    let _ = error;
                                    eprintln!("Could not sign Mainline discovery probe");
                                    continue;
                                }
                            };
                            if let Err(error) = lookup_socket.send_to(&probe, peer).await {
                                lookup_pending.lock().await.remove(&nonce);
                                let _ = error;
                                eprintln!("Could not send Mainline discovery probe");
                            } else {
                                last_probes.insert(peer, now);
                            }
                        }
                    }
                }
            }
        }
    });
    Ok(())
}

fn persist_peers(path: &Path, peers: &BTreeSet<String>) -> Result<()> {
    let peers: BTreeSet<_> = peers
        .iter()
        .filter(|peer| EndpointId::from_str(peer).is_ok())
        .take(MAX_PERSISTED_PEERS)
        .cloned()
        .collect();
    let temp_path = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(&peers)?;
    fs::write(&temp_path, bytes).context("writing temporary peers list")?;
    fs::rename(&temp_path, path).context("replacing peers.json")?;
    Ok(())
}

fn bound_peer_set(peers: &mut BTreeSet<String>) {
    let bounded: BTreeSet<_> = peers
        .iter()
        .filter(|peer| EndpointId::from_str(peer).is_ok())
        .take(MAX_PERSISTED_PEERS)
        .cloned()
        .collect();
    *peers = bounded;
}

pub async fn start(
    chain: Arc<Blockchain>,
    data_dir: &Path,
    bootstrap: &[String],
    manual_peers_only: bool,
    no_mdns: bool,
    no_dht: bool,
) -> Result<Network> {
    let node_key_path = data_dir.join("node-secret.key");
    let node_key = if node_key_path.exists() {
        let bytes = fs::read(&node_key_path).context("reading iroh node key")?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("iroh node key must contain exactly 32 bytes"))?;
        SecretKey::from_bytes(&bytes)
    } else {
        let key = SecretKey::generate();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&node_key_path)
            .context("creating iroh node key file")?;
        restrict_file_permissions(&file, 0o600, "node identity key");
        file.write_all(&key.to_bytes())
            .context("writing iroh node key")?;
        file.sync_all().context("syncing iroh node key")?;
        key
    };
    let discovery_key = node_key.clone();
    let address_lookup = MemoryLookup::new();
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(node_key)
        .relay_mode(RelayMode::Disabled)
        .address_lookup(address_lookup.clone())
        .bind()
        .await
        .context("binding direct-only Iroh endpoint")?;
    let node_id = endpoint.id().to_string();
    let endpoint_addr = endpoint.addr();
    let direct_addresses: Vec<_> = endpoint_addr
        .ip_addrs()
        .filter(|address| !address.ip().is_loopback() && !address.ip().is_unspecified())
        .map(|address| (address.ip(), address.port()))
        .collect();
    let endpoint_port = direct_addresses
        .first()
        .map(|(_, port)| *port)
        .context("Iroh endpoint has no direct IP address for local discovery")?;
    let local_addresses: Vec<_> = direct_addresses
        .into_iter()
        .filter(|(_, port)| *port == endpoint_port)
        .map(|(ip, _)| ip)
        .collect();
    let (discovered_tx, mut discovered_rx) = tokio::sync::mpsc::channel(256);
    let (mdns, mdns_service_name) = if no_mdns {
        (None, None)
    } else {
        let mdns = ServiceDaemon::new().context("starting local mDNS discovery")?;
        let instance_name = node_id.chars().take(32).collect::<String>();
        let hostname = format!("orion-{instance_name}.local.");
        let service_info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance_name,
            &hostname,
            local_addresses.as_slice(),
            endpoint_port,
            &[("node-id", node_id.as_str())][..],
        )
        .context("creating local mDNS service")?;
        let mdns_service_name = service_info.get_fullname().to_owned();
        mdns.register(service_info)
            .context("registering local mDNS service")?;
        let mdns_receiver = mdns
            .browse(MDNS_SERVICE_TYPE)
            .context("browsing for local Orion peers")?;
        start_mdns_discovery(
            mdns_receiver,
            address_lookup.clone(),
            node_id.clone(),
            discovered_tx.clone(),
        );
        (Some(mdns), Some(mdns_service_name))
    };
    let known_path = data_dir.join("peers.json");
    let mut peers: BTreeSet<String> = if known_path.exists() {
        serde_json::from_slice::<BTreeSet<String>>(
            &fs::read(&known_path).context("reading peers.json")?,
        )
        .context("invalid peers.json")?
        .into_iter()
        .filter(|peer| EndpointId::from_str(peer).is_ok())
        .take(MAX_PERSISTED_PEERS)
        .collect()
    } else {
        BTreeSet::new()
    };
    peers.extend(bootstrap.iter().cloned());
    bound_peer_set(&mut peers);
    persist_peers(&known_path, &peers)?;
    let bootstrap_ids = peers
        .iter()
        .map(|peer| EndpointId::from_str(peer).context("invalid --peer NodeID"))
        .take(256)
        .collect::<Result<Vec<_>>>()?;
    for peer in bootstrap {
        let peer_id = EndpointId::from_str(peer).context("invalid --peer NodeID")?;
        if !no_mdns && manual_peers_only {
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while address_lookup.get_endpoint_info(peer_id).is_none() {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            })
            .await
            .with_context(|| format!("peer {peer} was not found via local discovery"))?;
        }
    }

    let gossip = Gossip::builder()
        .max_message_size(2 * 1_048_576)
        .spawn(endpoint.clone());
    let router = Router::builder(endpoint)
        .accept(iroh_gossip::ALPN, gossip.clone())
        .accept(
            SYNC_ALPN,
            SyncProtocol {
                chain: chain.clone(),
                permits: Arc::new(Semaphore::new(MAX_SYNC_CONNECTIONS)),
            },
        )
        .spawn();
    let genesis_hash = *blake3::hash(CHAIN_ID.as_bytes()).as_bytes();
    let topic = TopicId::from_bytes(genesis_hash);
    let topic = gossip.subscribe(topic, bootstrap_ids).await?;
    let (sender, mut receiver) = topic.split();
    let peers = Arc::new(Mutex::new(peers));
    let active_peers = Arc::new(AtomicUsize::new(0));
    let (discovery_shutdown, discovery_shutdown_rx) = watch::channel(false);
    let network = Network {
        node_id: node_id.clone(),
        peers: peers.clone(),
        active_peers: active_peers.clone(),
        sender: Arc::new(Mutex::new(sender)),
        endpoint: router.endpoint().clone(),
        chain: chain.clone(),
        data_dir: data_dir.to_path_buf(),
        sync_lock: Arc::new(Mutex::new(())),
        router: router.clone(),
        mdns,
        mdns_service_name,
        discovery_shutdown: discovery_shutdown.clone(),
        peer_protection: Arc::new(Mutex::new(PeerProtection::default())),
    };

    if !manual_peers_only && !no_dht {
        if let Err(error) = start_mainline_discovery(
            discovery_key,
            node_id.clone(),
            CHAIN_ID.to_owned(),
            endpoint_port,
            address_lookup.clone(),
            discovered_tx.clone(),
            discovery_shutdown_rx,
        )
        .await
        {
            let _ = error;
            eprintln!("Global Mainline discovery unavailable");
        }
    }

    let discovered_network = network.clone();
    tokio::spawn(async move {
        while let Some(peer_id) = discovered_rx.recv().await {
            let peer_name = peer_id.to_string();
            let mut known = discovered_network.peers.lock().await;
            let was_known = known.contains(&peer_name);
            if !manual_peers_only {
                known.insert(peer_name.clone());
                bound_peer_set(&mut known);
                if let Err(error) =
                    persist_peers(&discovered_network.data_dir.join("peers.json"), &known)
                {
                    let _ = error;
                    eprintln!("Failed to save peers.json");
                }
            }
            drop(known);
            if manual_peers_only && !was_known {
                continue;
            }
            if let Err(error) = discovered_network
                .sender
                .lock()
                .await
                .join_peers(vec![peer_id])
                .await
            {
                let _ = error;
                eprintln!("Failed to join discovered gossip peer");
            }
            if let Err(error) = discovered_network.sync_peer(&peer_name).await {
                let _ = error;
                eprintln!("Discovered peer synchronization failed");
            }
        }
    });
    let receiver_chain = chain.clone();
    let receiver_network = network.clone();
    let receiver_peers = peers.clone();
    let receiver_active = active_peers.clone();
    let receiver_node_id = node_id.clone();
    let persist_path: PathBuf = known_path;
    tokio::spawn(async move {
        let mut neighbors = BTreeSet::new();
        while let Some(event) = receiver.next().await {
            match event {
                Ok(Event::NeighborUp(id)) => {
                    neighbors.insert(id.to_string());
                    receiver_active.store(neighbors.len(), Ordering::Relaxed);
                    let peer_id = id.to_string();
                    {
                        let mut known = receiver_peers.lock().await;
                        known.insert(peer_id.clone());
                        bound_peer_set(&mut known);
                        if let Err(error) = persist_peers(&persist_path, &known) {
                            let _ = error;
                            eprintln!("Failed to save peers.json");
                        }
                    }
                    let synchronizer = receiver_network.clone();
                    tokio::spawn(async move {
                        if let Err(error) = synchronizer.sync_peer(&peer_id).await {
                            let _ = error;
                            eprintln!("Neighbor synchronization failed");
                        }
                    });
                }
                Ok(Event::NeighborDown(id)) => {
                    neighbors.remove(&id.to_string());
                    receiver_active.store(neighbors.len(), Ordering::Relaxed);
                }
                Ok(Event::Received(gossip_message)) => {
                    let sender_id = gossip_message.delivered_from.to_string();
                    // Non-canonical or malformed frames stay on the stricter general quota.
                    let transaction_message = gossip_message
                        .content
                        .starts_with(br#"{"type":"Transaction""#);
                    let admitted = if transaction_message {
                        receiver_network.admit_transaction(&sender_id).await
                    } else {
                        receiver_network.admit_gossip(&sender_id).await
                    };
                    if !admitted {
                        continue;
                    }
                    let message = match serde_json::from_slice::<Message>(&gossip_message.content) {
                        Ok(message) => message,
                        Err(_) => {
                            receiver_network.record_invalid_peer(&sender_id).await;
                            continue;
                        }
                    };
                    if message.is_heartbeat() && !receiver_network.admit_heartbeat(&sender_id).await
                    {
                        continue;
                    }
                    if !timestamp_is_fresh(message.timestamp(), unix_now()) {
                        continue;
                    }
                    match message {
                        Message::Heartbeat {
                            node_id,
                            height: _,
                            cumulative_work,
                            peers: advertised,
                            ..
                        } => {
                            if node_id == sender_id && node_id != receiver_node_id {
                                let mut known = receiver_peers.lock().await;
                                known.insert(node_id.clone());
                                known.extend(
                                    advertised
                                        .into_iter()
                                        .take(MAX_ADVERTISED_PEERS)
                                        .filter(|id| id != &receiver_node_id)
                                        .filter(|id| EndpointId::from_str(id).is_ok()),
                                );
                                bound_peer_set(&mut known);
                                if let Err(error) = persist_peers(&persist_path, &known) {
                                    let _ = error;
                                    eprintln!("Failed to save peers.json");
                                }
                                drop(known);
                                if cumulative_work > receiver_chain.snapshot().cumulative_work {
                                    let synchronizer = receiver_network.clone();
                                    let peer = node_id.clone();
                                    tokio::spawn(async move {
                                        if synchronizer.sync_peer(&peer).await.is_err() {
                                            eprintln!("Peer synchronization failed");
                                        }
                                    });
                                }
                            }
                        }
                        Message::Transaction { transaction, .. } => {
                            if let Err(error) = receiver_chain.add_transaction(transaction) {
                                eprintln!("Rejected gossip transaction");
                                if error_is_invalid_peer_data(&format!("{error:#}")) {
                                    receiver_network.record_invalid_peer(&sender_id).await;
                                }
                            }
                        }
                        Message::Block { block, .. } => {
                            if let Err(error) = receiver_chain.accept_block(block) {
                                eprintln!("Rejected gossip block");
                                if error_is_invalid_peer_data(&format!("{error:#}")) {
                                    receiver_network.record_invalid_peer(&sender_id).await;
                                }
                            }
                        }
                        Message::Branch { blocks, .. } => {
                            if let Err(error) = receiver_chain.accept_branch(blocks) {
                                eprintln!("Rejected gossip branch");
                                if error_is_invalid_peer_data(&format!("{error:#}")) {
                                    receiver_network.record_invalid_peer(&sender_id).await;
                                }
                            }
                        }
                    }
                }
                Ok(Event::Lagged) => {
                    eprintln!("Gossip receiver lagged; messages may have been missed")
                }
                Err(_) => eprintln!("Gossip receiver error"),
                _ => {}
            }
        }
    });

    let heartbeat_network = network.clone();
    tokio::spawn(async move {
        loop {
            let snapshot = chain.snapshot();
            let timestamp = unix_now();
            let peers = heartbeat_network.known_peers().await;
            if let Err(error) = heartbeat_network
                .publish(Message::Heartbeat {
                    node_id: heartbeat_network.node_id.clone(),
                    height: snapshot.height,
                    cumulative_work: snapshot.cumulative_work,
                    timestamp,
                    peers,
                })
                .await
            {
                let _ = error;
                eprintln!("Heartbeat broadcast failed");
            }
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
    });
    for peer in network.known_peers().await {
        let synchronizer = network.clone();
        tokio::spawn(async move {
            if synchronizer.sync_peer(&peer).await.is_err() {
                eprintln!("Initial peer synchronization failed");
            }
        });
    }
    Ok(network)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_packets_require_a_valid_signature_and_current_chain() {
        let requester = SecretKey::generate();
        let responder = SecretKey::generate();
        let nonce = [7; 16];
        let requester_id = requester.public().to_string();
        let responder_id = responder.public().to_string();
        let encoded = sign_discovery_packet(
            &requester,
            CHAIN_ID,
            12345,
            nonce,
            DiscoveryKind::Probe,
            None,
        )
        .unwrap();
        let mut packet: DiscoveryPacket = serde_json::from_slice(&encoded).unwrap();
        let now = packet.timestamp;
        assert_eq!(
            verify_discovery_packet(&packet, CHAIN_ID, now).unwrap(),
            requester.public()
        );

        let encoded = sign_discovery_packet(
            &responder,
            CHAIN_ID,
            23456,
            nonce,
            DiscoveryKind::Challenge,
            Some(requester_id.clone()),
        )
        .unwrap();
        let challenge: DiscoveryPacket = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            verify_discovery_packet(&challenge, CHAIN_ID, now).unwrap(),
            responder.public()
        );
        assert_eq!(challenge.recipient.as_deref(), Some(requester_id.as_str()));

        let encoded = sign_discovery_packet(
            &requester,
            CHAIN_ID,
            12345,
            nonce,
            DiscoveryKind::Confirm,
            Some(responder_id),
        )
        .unwrap();
        let confirmation: DiscoveryPacket = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            verify_discovery_packet(&confirmation, CHAIN_ID, now).unwrap(),
            requester.public()
        );

        packet.endpoint_port += 1;
        assert!(verify_discovery_packet(&packet, CHAIN_ID, now).is_err());
        packet.endpoint_port -= 1;
        assert!(verify_discovery_packet(&packet, "different-chain", now).is_err());
    }

    #[test]
    fn mainline_swarm_id_uses_the_genesis_hash() {
        let expected = blake3::hash(CHAIN_ID.as_bytes());
        assert_eq!(
            mainline_swarm_id().unwrap(),
            MainlineId::from_bytes(&expected.as_bytes()[..20]).unwrap()
        );
    }

    #[test]
    fn peer_message_rate_limit_temporarily_bans_a_flooding_peer() {
        let now = Instant::now();
        let mut protection = PeerProtection::default();
        let peer = "cryptographic-node-id";
        for offset in 0..PEER_RATE_LIMIT {
            assert!(protection.admit(peer, now + std::time::Duration::from_millis(offset as u64)));
        }
        assert!(!protection.admit(peer, now + std::time::Duration::from_secs(1)));
        assert!(!protection.admit(peer, now + std::time::Duration::from_secs(1)));
        assert!(protection.is_banned(peer, now + std::time::Duration::from_secs(2)));
        assert!(protection.admit(
            peer,
            now + PEER_BAN_DURATION + std::time::Duration::from_secs(1)
        ));
    }

    #[test]
    fn transaction_batch_quota_allows_two_hundred_then_bans_a_flood() {
        let now = Instant::now();
        let mut protection = PeerProtection::default();
        let peer = "transaction-batch-peer";
        for offset in 0..200 {
            assert!(
                protection.admit_transaction(peer, now + std::time::Duration::from_millis(offset))
            );
        }
        let rejected = (0..1_000)
            .filter(|_| {
                !protection.admit_transaction(peer, now + std::time::Duration::from_secs(1))
            })
            .count();
        assert!(rejected > 0);
        assert!(protection.is_banned(peer, now + std::time::Duration::from_secs(1)));
    }

    #[test]
    fn signed_transaction_gossip_uses_its_bounded_batch_quota() {
        let message = Message::Transaction {
            transaction: Transaction {
                version: 2,
                chain_id: CHAIN_ID.to_owned(),
                public_key: String::new(),
                sender: String::new(),
                recipient: String::new(),
                amount: 1,
                nonce: 0,
                memo: String::new(),
                signature: String::new(),
            },
            timestamp: unix_now(),
        };
        let encoded = serde_json::to_vec(&message).unwrap();
        assert!(encoded.starts_with(br#"{"type":"Transaction""#));
    }

    #[test]
    fn invalid_peer_is_banned_and_heartbeat_frequency_is_limited() {
        let now = Instant::now();
        let mut protection = PeerProtection::default();
        protection.penalize("malicious-node-id", 3, now);
        assert!(protection.is_banned("malicious-node-id", now));

        assert!(protection.admit("heartbeat-peer", now));
        assert!(protection.admit_heartbeat("heartbeat-peer", now));
        assert!(protection.admit("heartbeat-peer", now + std::time::Duration::from_secs(1)));
        assert!(
            protection.admit_heartbeat("heartbeat-peer", now + std::time::Duration::from_secs(1))
        );
        assert!(protection.admit("heartbeat-peer", now + std::time::Duration::from_secs(2)));
        assert!(
            !protection.admit_heartbeat("heartbeat-peer", now + std::time::Duration::from_secs(2))
        );
    }

    #[test]
    fn discovery_rate_limit_temporarily_bans_an_address() {
        let now = Instant::now();
        let mut limiter = AddressRateLimiter::default();
        let address = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        for offset in 0..DISCOVERY_RATE_LIMIT {
            assert!(limiter.admit(
                address,
                now + std::time::Duration::from_millis(offset as u64)
            ));
        }
        let rejected = (0..10_000)
            .filter(|_| !limiter.admit(address, now + std::time::Duration::from_secs(1)))
            .count();
        assert_eq!(rejected, 10_000);
        assert!(limiter.admit(
            address,
            now + PEER_BAN_DURATION + std::time::Duration::from_secs(1)
        ));
    }

    #[test]
    fn discovery_parser_rejects_bounded_random_datagrams_without_panicking() {
        let now = unix_now();
        for sample in 0u64..2_048 {
            let length = (sample as usize * 97) % MAX_DISCOVERY_PACKET_BYTES;
            let mut payload = Vec::with_capacity(length);
            let mut block = 0u64;
            while payload.len() < length {
                let mut input = sample.to_le_bytes().to_vec();
                input.extend_from_slice(&block.to_le_bytes());
                payload.extend_from_slice(blake3::hash(&input).as_bytes());
                block += 1;
            }
            payload.truncate(length);
            if let Ok(packet) = serde_json::from_slice::<DiscoveryPacket>(&payload) {
                let _ = verify_discovery_packet(&packet, CHAIN_ID, now);
            }
        }
    }

    #[test]
    fn gossip_flood_is_rate_limited_and_banned() {
        let now = Instant::now();
        let peer = "flooding-local-peer";
        let mut protection = PeerProtection::default();
        let rejected = (0..10_000).filter(|_| !protection.admit(peer, now)).count();
        assert!(rejected > 0);
        assert!(protection.is_banned(peer, now));
    }

    #[test]
    fn invalid_state_roots_are_malicious_but_stale_blocks_are_not() {
        assert!(error_is_invalid_peer_data(
            "invalid synchronized block at 4: invalid block state root"
        ));
        assert!(error_is_invalid_peer_data(
            "invalid transaction root or proof of work"
        ));
        assert!(!error_is_invalid_peer_data("invalid previous block hash"));
        assert!(!error_is_invalid_peer_data("timed out connecting to peer"));
    }

    #[test]
    fn gossip_timestamp_window_rejects_stale_and_future_messages() {
        assert!(timestamp_is_fresh(1_000, 1_000));
        assert!(timestamp_is_fresh(880, 1_000));
        assert!(timestamp_is_fresh(1_120, 1_000));
        assert!(!timestamp_is_fresh(879, 1_000));
        assert!(!timestamp_is_fresh(1_121, 1_000));
    }

    #[test]
    fn peers_file_only_persists_bounded_cryptographic_node_ids() {
        let directory = std::env::temp_dir().join(format!(
            "orion-peers-test-{}-{}",
            std::process::id(),
            unix_now()
        ));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("peers.json");
        let node_id = SecretKey::generate().public().to_string();
        let peers = BTreeSet::from([
            node_id.clone(),
            "192.0.2.1:1234".to_owned(),
            "private-hostname.local".to_owned(),
        ]);
        persist_peers(&path, &peers).unwrap();
        let stored: BTreeSet<String> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored, BTreeSet::from([node_id]));
        fs::remove_dir_all(directory).unwrap();
    }
}
