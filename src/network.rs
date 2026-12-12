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
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use n0_future::StreamExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    path::{Path, PathBuf},
    str::FromStr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, Semaphore};

const SYNC_ALPN: &[u8] = b"/orion/sync/2";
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
        discovered_tx,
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
    let topic = TopicId::from_bytes(*blake3::hash(b"ORION-EXPERIMENTAL-V2").as_bytes());
    let topic = gossip.subscribe(topic, bootstrap_ids).await?;
    let (sender, mut receiver) = topic.split();
    let peers = Arc::new(Mutex::new(peers));
    let active_peers = Arc::new(AtomicUsize::new(0));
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
    };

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
