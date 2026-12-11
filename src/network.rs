use crate::blockchain::{Block, Blockchain, Transaction};
use anyhow::{Context, Result};
use bytes::Bytes;
use iroh::{endpoint::presets, protocol::Router, Endpoint, EndpointId, SecretKey};
use iroh_gossip::{Event, Gossip, TopicId};
use n0_future::StreamExt;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
enum Message {
    Heartbeat {
        node_id: String,
        height: u64,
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

pub async fn start(
    chain: Arc<Blockchain>,
    data_dir: &Path,
    bootstrap: &[String],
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
    let endpoint = Endpoint::builder(presets::N0)
        .secret_key(node_key)
        .bind()
        .await
        .context("binding iroh endpoint")?;
    let node_id = endpoint.id().to_string();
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

    let gossip = Gossip::builder()
        .max_message_size(1_048_576)
        .spawn(endpoint.clone());
    let router = Router::builder(endpoint)
        .accept(iroh_gossip::ALPN, gossip.clone())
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
    };

    let receiver_chain = chain.clone();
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
                    receiver_peers.lock().await.insert(id.to_string());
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
                                timestamp,
                                peers: advertised,
                                ..
                            } => {
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map_or(0, |duration| duration.as_secs());
                                if timestamp <= now.saturating_add(120)
                                    && timestamp.saturating_add(300) >= now
                                    && node_id != receiver_node_id
                                {
                                    let mut known = receiver_peers.lock().await;
                                    known.insert(node_id);
                                    known.extend(
                                        advertised.into_iter().filter(|id| id != &receiver_node_id),
                                    );
                                    if let Err(error) = persist_peers(&persist_path, &known) {
                                        eprintln!("Failed to save peers.json: {error:#}");
                                    }
                                }

                                fn persist_peers(
                                    path: &Path,
                                    peers: &BTreeSet<String>,
                                ) -> Result<()> {
                                    let temp_path = path.with_extension("json.tmp");
                                    let bytes = serde_json::to_vec_pretty(peers)?;
                                    fs::write(&temp_path, bytes)
                                        .context("writing temporary peers list")?;
                                    fs::rename(&temp_path, path).context("replacing peers.json")?;
                                    Ok(())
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
    tokio::spawn(async move {
        if let Err(error) = tokio::signal::ctrl_c().await {
            eprintln!("Failed to listen for shutdown signal: {error}");
        }
        if let Err(error) = router.shutdown().await {
            eprintln!("Iroh shutdown failed: {error:#}");
        }
    });
    Ok(network)
}
