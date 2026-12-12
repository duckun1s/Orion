use crate::blockchain::{Block, Blockchain, Transaction, CHAIN_ID, SYNC_BATCH_MAX};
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
    collections::BTreeSet,
    fs,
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

const SYNC_ALPN: &[u8] = b"/orion/sync/2";
const DISCOVERY_DOMAIN: &str = "ORION-MAINLINE-DISCOVERY-V1";
const MAX_DISCOVERY_PACKET_BYTES: usize = 2 * 1024;
const MAX_PENDING_DISCOVERIES: usize = 512;
const MAX_SYNC_REQUEST_BYTES: usize = 4 * 1024;
const MAX_SYNC_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SYNC_CONNECTIONS: usize = 4;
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
    Transaction(Transaction),
    Block(Block),
    Branch(Vec<Block>),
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
    mdns: ServiceDaemon,
    mdns_service_name: String,
    discovery_shutdown: watch::Sender<bool>,
}

impl Network {
    pub fn active_count(&self) -> usize {
        self.active_peers.load(Ordering::Relaxed)
    }

    pub async fn known_peers(&self) -> Vec<String> {
        self.peers.lock().await.iter().cloned().collect()
    }

    pub async fn publish_transaction(&self, tx: Transaction) -> Result<()> {
        self.publish(Message::Transaction(tx)).await
    }

    pub async fn publish_block(&self, block: Block) -> Result<()> {
        self.publish(Message::Block(block)).await
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.discovery_shutdown.send_replace(true);
        self.router
            .shutdown()
            .await
            .context("shutting down Iroh router")?;
        self.mdns
            .unregister(&self.mdns_service_name)
            .context("unregistering local mDNS service")?;
        self.mdns.shutdown().context("stopping mDNS discovery")?;
        Ok(())
    }

    async fn sync_peer(&self, peer_id: &str) -> Result<bool> {
        let Ok(_guard) = self.sync_lock.clone().try_lock_owned() else {
            return Ok(false);
        };
        let peer_id = EndpointId::from_str(peer_id).context("invalid peer NodeID")?;
        if peer_id.to_string() == self.node_id {
            return Ok(false);
        }
        let baseline = self.chain.snapshot().cumulative_work;
        let staging_path = self.data_dir.join("sync-incoming.jsonl");
        if staging_path.exists() {
            fs::remove_file(&staging_path)
                .context("removing stale chain synchronization archive")?;
        }
        let mut archive = fs::File::create(&staging_path)
            .context("creating temporary chain synchronization archive")?;
        let mut validator = self.chain.sync_validator();
        let mut next_height = 1u64;
        let mut expected_tip = None;
        let mut expected_work = None;

        loop {
            let request = SyncRequest {
                chain_id: CHAIN_ID.to_owned(),
                start_height: next_height,
                max_blocks: SYNC_BATCH_MAX as u8,
            };
            let response = self.request_blocks(peer_id, request).await?;
            if response.chain_id != CHAIN_ID || response.start_height != next_height {
                return Err(anyhow!("peer returned an invalid chain sync page"));
            }
            if expected_tip.is_some_and(|height| height != response.tip_height)
                || expected_work.is_some_and(|work| work != response.cumulative_work)
            {
                return Err(anyhow!("peer chain changed during synchronization"));
            }
            expected_tip = Some(response.tip_height);
            expected_work = Some(response.cumulative_work);
            if response.cumulative_work <= baseline {
                return Ok(false);
            }
            if response.tip_height < next_height
                || response.blocks.is_empty()
                || response.blocks.len() > SYNC_BATCH_MAX
                || next_height + response.blocks.len() as u64 - 1 > response.tip_height
            {
                return Err(anyhow!("peer returned an invalid synchronization page"));
            }
            validator.validate_page(next_height, &response.blocks)?;
            for (offset, block) in response.blocks.iter().enumerate() {
                if block.header.height != next_height + offset as u64 {
                    return Err(anyhow!("peer returned a non-contiguous block page"));
                }
                serde_json::to_writer(&mut archive, block)?;
                archive.write_all(b"\n")?;
            }
            next_height += response.blocks.len() as u64;
            if next_height > response.tip_height {
                break;
            }
        }
        archive
            .sync_all()
            .context("syncing temporary chain archive")?;
        drop(archive);
        let expected_tip = expected_tip.context("missing peer chain height")?;
        let expected_work = expected_work.context("missing peer cumulative work")?;
        if next_height != expected_tip.saturating_add(1) {
            return Err(anyhow!(
                "peer synchronization ended before its advertised tip"
            ));
        }
        if validator.tip() != (expected_tip, expected_work) {
            return Err(anyhow!("peer archive does not match advertised chain work"));
        }
        let changed = self
            .chain
            .replace_from_archive(&staging_path, Some((expected_tip, expected_work)))?;
        if !changed {
            return Ok(false);
        }
        let applied = self.chain.snapshot();
        if applied.height != expected_tip || applied.cumulative_work != expected_work {
            return Err(anyhow!(
                "validated peer archive does not match the advertised chain tip"
            ));
        }
        Ok(true)
    }

    async fn request_blocks(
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
    start_height: u64,
    max_blocks: u8,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SyncResponse {
    chain_id: String,
    start_height: u64,
    tip_height: u64,
    cumulative_work: u128,
    blocks: Vec<Block>,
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
        result.map_err(|error| {
            eprintln!("Rejected chain sync request: {error:#}");
            AcceptError::from_err(std::io::Error::other(error.to_string()))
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
        if request.chain_id != CHAIN_ID
            || request.start_height == 0
            || request.max_blocks == 0
            || usize::from(request.max_blocks) > SYNC_BATCH_MAX
        {
            return Err(anyhow!("invalid chain sync request"));
        }
        let (tip_height, cumulative_work, blocks) = self
            .chain
            .export_sync_page(request.start_height, usize::from(request.max_blocks))?;
        let mut response = SyncResponse {
            chain_id: CHAIN_ID.to_owned(),
            start_height: request.start_height,
            tip_height,
            cumulative_work,
            blocks,
        };
        let mut encoded = serde_json::to_vec(&response)?;
        while encoded.len() > MAX_SYNC_RESPONSE_BYTES && !response.blocks.is_empty() {
            response.blocks.pop();
            encoded = serde_json::to_vec(&response)?;
        }
        if request.start_height <= tip_height && response.blocks.is_empty() {
            return Err(anyhow!("block exceeds maximum sync response size"));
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
    discovered_peers: tokio::sync::mpsc::UnboundedSender<EndpointId>,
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
            let _ = discovered_peers.send(peer_id);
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
    discovered_peers: tokio::sync::mpsc::UnboundedSender<EndpointId>,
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

    let listener_socket = socket.clone();
    let listener_pending = pending.clone();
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
                        Err(error) => {
                            eprintln!("Mainline discovery receive failed: {error}");
                            continue;
                        }
                    };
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
                                Err(error) => {
                                    eprintln!("Failed to sign Mainline discovery challenge: {error:#}");
                                    continue;
                                }
                            };
                            if let Err(error) = listener_socket.send_to(&challenge, source).await {
                                eprintln!("Failed to send Mainline discovery challenge: {error}");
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
                                Err(error) => {
                                    eprintln!("Failed to sign Mainline discovery confirmation: {error:#}");
                                    continue;
                                }
                            };
                            if let Err(error) =
                                listener_socket.send_to(&confirmation, source).await
                            {
                                eprintln!(
                                    "Failed to send Mainline discovery confirmation: {error}"
                                );
                            }
                            let _ = discovered_peers.send(peer_id);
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
                            let _ = discovered_peers.send(peer_id);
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
                            eprintln!("Mainline peer announcement failed: {error}");
                            std::time::Duration::from_secs(60)
                        }
                    };
                    }
            }
        }
    });

    let lookup_socket = socket;
    let lookup_pending = pending;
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
                            let mut nonce = [0u8; 16];
                            if let Err(error) = getrandom::fill(&mut nonce) {
                                eprintln!("Could not generate discovery nonce: {error}");
                                continue;
                            }
                            {
                                let mut pending = lookup_pending.lock().await;
                                let now = Instant::now();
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
                                    eprintln!("Could not sign Mainline discovery probe: {error:#}");
                                    continue;
                                }
                            };
                            if let Err(error) = lookup_socket.send_to(&probe, peer).await {
                                lookup_pending.lock().await.remove(&nonce);
                                eprintln!("Could not send Mainline discovery probe: {error}");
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
    let temp_path = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(peers)?;
    fs::write(&temp_path, bytes).context("writing temporary peers list")?;
    fs::rename(&temp_path, path).context("replacing peers.json")?;
    Ok(())
}

pub async fn start(
    chain: Arc<Blockchain>,
    data_dir: &Path,
    bootstrap: &[String],
    manual_peers_only: bool,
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
        fs::write(&node_key_path, key.to_bytes()).context("writing iroh node key")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&node_key_path, fs::Permissions::from_mode(0o600))?;
        }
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
    let (discovered_tx, mut discovered_rx) = tokio::sync::mpsc::unbounded_channel();
    start_mdns_discovery(
        mdns_receiver,
        address_lookup.clone(),
        node_id.clone(),
        discovered_tx.clone(),
    );
    let known_path = data_dir.join("peers.json");
    let mut peers: BTreeSet<String> = if known_path.exists() {
        serde_json::from_slice(&fs::read(&known_path).context("reading peers.json")?)
            .context("invalid peers.json")?
    } else {
        BTreeSet::new()
    };
    peers.extend(bootstrap.iter().cloned());
    let bootstrap_ids = peers
        .iter()
        .map(|peer| EndpointId::from_str(peer).context("invalid --peer NodeID"))
        .take(256)
        .collect::<Result<Vec<_>>>()?;
    for peer in bootstrap {
        let peer_id = EndpointId::from_str(peer).context("invalid --peer NodeID")?;
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while address_lookup.get_endpoint_info(peer_id).is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .with_context(|| format!("peer {peer} was not found on the local network via mDNS"))?;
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
        mdns: mdns.clone(),
        mdns_service_name,
        discovery_shutdown: discovery_shutdown.clone(),
    };

    if !manual_peers_only {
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
            eprintln!("Global Mainline discovery unavailable: {error:#}");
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
                if let Err(error) =
                    persist_peers(&discovered_network.data_dir.join("peers.json"), &known)
                {
                    eprintln!("Failed to save peers.json: {error:#}");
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
                eprintln!("Failed to join discovered gossip peer: {error:#}");
            }
            if let Err(error) = discovered_network.sync_peer(&peer_name).await {
                eprintln!("Discovered peer synchronization failed: {error:#}");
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
                    receiver_peers.lock().await.insert(peer_id.clone());
                    let synchronizer = receiver_network.clone();
                    tokio::spawn(async move {
                        if let Err(error) = synchronizer.sync_peer(&peer_id).await {
                            eprintln!("Neighbor synchronization failed: {error:#}");
                        }
                    });
                }
                Ok(Event::NeighborDown(id)) => {
                    neighbors.remove(&id.to_string());
                    receiver_active.store(neighbors.len(), Ordering::Relaxed);
                }
                Ok(Event::Received(message)) => {
                    if let Ok(message) = serde_json::from_slice::<Message>(&message.content) {
                        match message {
                            Message::Heartbeat {
                                node_id,
                                height: _,
                                cumulative_work,
                                timestamp,
                                peers: advertised,
                            } => {
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map_or(0, |duration| duration.as_secs());
                                if timestamp <= now.saturating_add(120)
                                    && timestamp.saturating_add(300) >= now
                                    && node_id != receiver_node_id
                                {
                                    let mut known = receiver_peers.lock().await;
                                    known.insert(node_id.clone());
                                    known.extend(
                                        advertised.into_iter().filter(|id| id != &receiver_node_id),
                                    );
                                    if let Err(error) = persist_peers(&persist_path, &known) {
                                        eprintln!("Failed to save peers.json: {error:#}");
                                    }
                                    drop(known);
                                    if cumulative_work > receiver_chain.snapshot().cumulative_work {
                                        let synchronizer = receiver_network.clone();
                                        let peer = node_id.clone();
                                        tokio::spawn(async move {
                                            if let Err(error) = synchronizer.sync_peer(&peer).await
                                            {
                                                eprintln!("Peer synchronization failed: {error:#}");
                                            }
                                        });
                                    }
                                }
                            }
                            Message::Transaction(tx) => {
                                if let Err(error) = receiver_chain.add_transaction(tx) {
                                    eprintln!("Rejected gossip transaction: {error:#}");
                                }
                            }
                            Message::Block(block) => {
                                if let Err(error) = receiver_chain.accept_block(block) {
                                    eprintln!("Rejected gossip block: {error:#}");
                                }
                            }
                            Message::Branch(blocks) => {
                                if let Err(error) = receiver_chain.accept_branch(blocks) {
                                    eprintln!("Rejected gossip branch: {error:#}");
                                }
                            }
                        }
                    }
                }
                Ok(Event::Lagged) => {
                    eprintln!("Gossip receiver lagged; messages may have been missed")
                }
                Err(error) => eprintln!("Gossip receiver error: {error:#}"),
                _ => {}
            }
        }
    });

    let heartbeat_network = network.clone();
    tokio::spawn(async move {
        loop {
            let snapshot = chain.snapshot();
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |duration| duration.as_secs());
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
                eprintln!("Heartbeat broadcast failed: {error:#}");
            }
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
    });
    for peer in network.known_peers().await {
        let synchronizer = network.clone();
        tokio::spawn(async move {
            if let Err(error) = synchronizer.sync_peer(&peer).await {
                eprintln!("Initial peer synchronization failed: {error:#}");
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
}
