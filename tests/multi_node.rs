use iroh::{
    endpoint::presets,
    protocol::{AcceptError, ProtocolHandler, Router},
    Endpoint, EndpointAddr, RelayMode, SecretKey, TransportAddr,
};
use iroh_gossip::Gossip;
use mdns_sd::{ServiceDaemon, ServiceInfo};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MDNS_SERVICE_TYPE: &str = "_orion._udp.local.";
const SYNC_ALPN: &[u8] = b"/orion/sync/3";
const CHAIN_ID: &str = "ORION-EXPERIMENTAL-V3";
const MINER: &str = "orn1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Header {
    height: u64,
    previous_hash: String,
    transaction_root: String,
    state_root: String,
    timestamp: u64,
    target_zero_bits: u16,
    miner_address: String,
    nonce: u64,
}

#[derive(Deserialize, Serialize)]
struct TestTransaction {
    version: u8,
    chain_id: String,
    public_key: String,
    sender: String,
    recipient: String,
    amount: u64,
    nonce: u64,
    memo: String,
    signature: String,
}

#[derive(Deserialize)]
struct Work {
    job_id: String,
    header: Header,
}

struct TestNode {
    child: Child,
    api: SocketAddr,
    api_token: String,
    log_path: PathBuf,
}

impl TestNode {
    fn start(root: &Path, name: &str, peer: Option<&str>) -> Self {
        let data_dir = root.join(format!("{name}-data"));
        let log_path = root.join(format!("{name}.log"));
        fs::create_dir_all(&data_dir).unwrap();
        let api = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
        let log = File::create(&log_path).unwrap();
        let stdout = log.try_clone().unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_orion-node"));
        command
            .arg("--no-mine")
            .arg("--threads")
            .arg("0")
            .arg("--manual-peers-only")
            .arg("--api-port")
            .arg("0")
            .arg("--data-dir")
            .arg(&data_dir)
            .env("ORION_WALLET_PASS", "integration-test-only")
            .env("ORION_TEST_INITIAL_BITS", "1")
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(log));
        if let Some(peer) = peer {
            command.arg("--peer").arg(peer);
        }
        let mut child = command.spawn().unwrap();
        let token_path = data_dir.join("api.token");
        wait_until(Duration::from_secs(20), "API token creation", || {
            child.try_wait().unwrap().is_none() && token_path.is_file()
        });
        let mut node = Self {
            child,
            api,
            api_token: fs::read_to_string(token_path).unwrap(),
            log_path,
        };
        node.wait_ready();
        node
    }

    fn wait_ready(&mut self) {
        wait_until(Duration::from_secs(20), "node API startup", || {
            self.child.try_wait().unwrap().is_none()
                && self
                    .log_contents()
                    .contains("API locale : http://127.0.0.1:")
        });
        self.api = self
            .log_contents()
            .lines()
            .find_map(|line| {
                line.strip_prefix("API locale : http://")
                    .and_then(|address| address.parse().ok())
            })
            .expect("node should log its selected loopback port");
        wait_until(Duration::from_secs(10), "node API listener", || {
            TcpStream::connect_timeout(&self.api, Duration::from_millis(100)).is_ok()
        });
        assert!(
            self.log_contents().contains("Identifiant de connexion :"),
            "node did not report its identity: {}",
            self.log_contents()
        );
    }

    fn node_id(&self) -> String {
        self.log_contents()
            .lines()
            .find_map(|line| line.strip_prefix("Identifiant de connexion : "))
            .expect("node identity should be present in startup log")
            .trim()
            .to_owned()
    }

    fn wallet_address(&self) -> String {
        self.log_contents()
            .lines()
            .find_map(|line| line.strip_prefix("Adresse Orion : "))
            .expect("wallet address should be present in startup log")
            .trim()
            .to_owned()
    }

    fn log_contents(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    fn status(&self) -> serde_json::Value {
        http_json(self.api, "GET", "/status", None, None)
    }

    fn mine_one_block(&self) {
        self.mine_one_block_for(MINER);
    }

    fn mine_one_block_for(&self, miner_address: &str) -> serde_json::Value {
        let work: Work = serde_json::from_value(http_json(
            self.api,
            "GET",
            &format!("/work?miner_address={miner_address}"),
            None,
            Some(&self.api_token),
        ))
        .unwrap();
        let mut header = work.header;
        let (nonce, _) = mine_header(&mut header);
        let body = serde_json::json!({
            "job_id": work.job_id,
            "miner_address": miner_address,
            "nonce": nonce,
            "timestamp": header.timestamp,
        });
        let response = http_json(
            self.api,
            "POST",
            "/work/submit",
            Some(body.to_string().as_bytes()),
            Some(&self.api_token),
        );
        assert_eq!(response["header"]["height"].as_u64(), Some(header.height));
        response
    }

    fn stop(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            self.child.kill().unwrap();
            self.child.wait().unwrap();
        }
    }
}

impl Drop for TestNode {
    fn drop(&mut self) {
        self.stop();
    }
}

fn http_json(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    api_token: Option<&str>,
) -> serde_json::Value {
    let (status, content) = http_response(address, method, path, body, api_token);
    assert_eq!(status, 200, "unexpected API status: {content}");
    serde_json::from_str(&content).unwrap()
}

fn http_response(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    api_token: Option<&str>,
) -> (u16, String) {
    let body = body.unwrap_or_default();
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let authorization = api_token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/json\r\n{authorization}\r\n",
        body.len(),
    )
    .unwrap();
    stream.write_all(body).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (headers, content) = response.split_once("\r\n\r\n").unwrap();
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap()
        .parse()
        .unwrap();
    (status, content.to_owned())
}

fn leading_zero_bits(hash: &[u8], bits: u16) -> bool {
    let full_bytes = usize::from(bits / 8);
    hash[..full_bytes].iter().all(|byte| *byte == 0)
        && (bits.is_multiple_of(8) || hash[full_bytes] >> (8 - bits % 8) == 0)
}

fn decimal_u64(value: u64, buffer: &mut [u8; 20]) -> std::ops::Range<usize> {
    let mut value = value;
    let mut index = buffer.len();
    loop {
        index -= 1;
        buffer[index] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            return index..buffer.len();
        }
    }
}

fn mine_header(header: &mut Header) -> (u64, String) {
    header.nonce = 0;
    let mut encoded_header = serde_json::to_vec(header).unwrap();
    let nonce_suffix = b",\"nonce\":0}";
    assert!(encoded_header.ends_with(nonce_suffix));
    encoded_header.truncate(encoded_header.len() - 1);
    let nonce_offset = encoded_header.len() - 1;
    encoded_header.truncate(nonce_offset);
    (0..u64::MAX)
        .find_map(|nonce| {
            let mut decimal = [0u8; 20];
            let decimal_range = decimal_u64(nonce, &mut decimal);
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"ORION-BLOCK-V3\0");
            hasher.update(&encoded_header);
            hasher.update(&decimal[decimal_range]);
            hasher.update(b"}");
            let hash = hasher.finalize();
            if leading_zero_bits(hash.as_bytes(), header.target_zero_bits) {
                header.nonce = nonce;
                Some((nonce, hex::encode(hash.as_bytes())))
            } else {
                None
            }
        })
        .expect("expected to find proof of work")
}

fn wait_until(timeout: Duration, label: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(predicate(), "{label} not met within {timeout:?}");
}

fn temp_workspace() -> PathBuf {
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("orion-multi-node-{}-{id}", std::process::id()));
    fs::create_dir_all(&path).unwrap();
    path
}

struct TempWorkspace(PathBuf);

impl std::ops::Deref for TempWorkspace {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct InvalidSync {
    requests: Arc<AtomicUsize>,
    response: Vec<u8>,
}

impl std::fmt::Debug for InvalidSync {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InvalidSync")
            .finish_non_exhaustive()
    }
}

impl ProtocolHandler for InvalidSync {
    async fn accept(&self, connection: iroh::endpoint::Connection) -> Result<(), AcceptError> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let result = async {
            let (mut send, _) = connection.accept_bi().await?;
            send.write_all(&self.response).await?;
            send.finish()?;
            connection.closed().await;
            Ok::<_, std::io::Error>(())
        }
        .await;
        result.map_err(AcceptError::from_err)
    }
}

struct FakePeer {
    _router: Router,
    _mdns: ServiceDaemon,
}

impl FakePeer {
    async fn start() -> (Self, String, Arc<AtomicUsize>) {
        let endpoint = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .secret_key(SecretKey::generate())
            .bind()
            .await
            .unwrap();
        let node_id = endpoint.id().to_string();
        let address = endpoint.addr();
        let direct_addresses: Vec<_> = address
            .ip_addrs()
            .filter(|address| !address.ip().is_loopback() && !address.ip().is_unspecified())
            .map(|address| (address.ip(), address.port()))
            .collect();
        let port = direct_addresses.first().unwrap().1;
        let local_addresses: Vec<_> = direct_addresses
            .into_iter()
            .filter(|(_, advertised_port)| *advertised_port == port)
            .map(|(ip, _)| ip)
            .collect();
        let mdns = ServiceDaemon::new().unwrap();
        let instance_name = node_id.chars().take(32).collect::<String>();
        let hostname = format!("orion-{instance_name}.local.");
        let service = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance_name,
            &hostname,
            local_addresses.as_slice(),
            port,
            &[("node-id", node_id.as_str())][..],
        )
        .unwrap();
        mdns.register(service).unwrap();

        let mut tx_root = blake3::Hasher::new();
        tx_root.update(b"ORION-TX-ROOT-V3\0");
        let mut invalid_header = Header {
            height: 1,
            previous_hash: hex::encode(blake3::hash(CHAIN_ID.as_bytes()).as_bytes()),
            transaction_root: hex::encode(tx_root.finalize().as_bytes()),
            state_root: "00".repeat(32),
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            target_zero_bits: 22,
            miner_address: MINER.to_owned(),
            nonce: 0,
        };
        let (_, invalid_hash) = mine_header(&mut invalid_header);
        let invalid_block = serde_json::json!({
            "header": invalid_header,
            "transactions": [],
            "hash": invalid_hash,
            "cumulative_work": 1u64 << 22
        });
        let response = serde_json::json!({
            "chain_id": CHAIN_ID,
            "start_height": 1,
            "tip_height": 1,
            "cumulative_work": 1u64 << 22,
            "blocks": [invalid_block]
        });
        let requests = Arc::new(AtomicUsize::new(0));
        let gossip = Gossip::builder().spawn(endpoint.clone());
        let router = Router::builder(endpoint)
            .accept(iroh_gossip::ALPN, gossip)
            .accept(
                SYNC_ALPN,
                InvalidSync {
                    requests: requests.clone(),
                    response: serde_json::to_vec(&response).unwrap(),
                },
            )
            .spawn();
        (
            Self {
                _router: router,
                _mdns: mdns,
            },
            node_id,
            requests,
        )
    }
}

#[test]
fn fork_syncs_peer_to_peer_and_invalid_remote_chain_is_rejected() {
    let workspace = TempWorkspace(temp_workspace());
    let mut upstream = TestNode::start(&workspace, "upstream", None);
    upstream.mine_one_block();
    upstream.mine_one_block();

    let mut isolated = TestNode::start(&workspace, "isolated", None);
    isolated.mine_one_block();
    assert_eq!(isolated.status()["height"].as_u64(), Some(1));
    assert_eq!(upstream.status()["height"].as_u64(), Some(2));
    assert_ne!(
        isolated.status()["current_hash"],
        upstream.status()["current_hash"]
    );

    isolated.stop();
    let upstream_id = upstream.node_id();
    let isolated = TestNode::start(&workspace, "isolated", Some(&upstream_id));
    wait_until(Duration::from_secs(30), "fork synchronization", || {
        isolated.status()["current_hash"] == upstream.status()["current_hash"]
    });
    assert_eq!(isolated.status()["height"].as_u64(), Some(2));

    let downstream = TestNode::start(&workspace, "downstream", Some(&upstream.node_id()));
    wait_until(
        Duration::from_secs(30),
        "hop-by-hop synchronization",
        || downstream.status()["current_hash"] == upstream.status()["current_hash"],
    );
    assert_eq!(downstream.status()["height"].as_u64(), Some(2));
    assert_eq!(
        downstream.status()["cumulative_work"],
        upstream.status()["cumulative_work"]
    );

    drop(downstream);
    drop(isolated);
    upstream.stop();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (fake_peer, fake_id, requests) = runtime.block_on(FakePeer::start());
    let invalid = TestNode::start(&workspace, "invalid-source", Some(&fake_id));
    wait_until(Duration::from_secs(20), "invalid peer request", || {
        requests.load(Ordering::Relaxed) > 0
    });
    thread::sleep(Duration::from_millis(500));
    assert_eq!(invalid.status()["height"].as_u64(), Some(0));
    assert_eq!(invalid.status()["cumulative_work"].as_u64(), Some(0));
    drop(invalid);
    drop(fake_peer);
}

#[test]
fn fast_sync_uses_a_verified_snapshot_and_only_recent_blocks() {
    let workspace = TempWorkspace(temp_workspace());
    let mut source = TestNode::start(&workspace, "fast-source", None);
    for _ in 0..121 {
        source.mine_one_block();
    }
    assert_eq!(source.status()["height"].as_u64(), Some(121));
    let source_blocks =
        fs::read_to_string(workspace.join("fast-source-data/blocks.jsonl")).unwrap();
    assert_eq!(source_blocks.lines().count(), 100);
    let source_checkpoint: serde_json::Value = serde_json::from_slice(
        &fs::read(workspace.join("fast-source-data/checkpoint.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(source_checkpoint["snapshot"]["height"].as_u64(), Some(21));
    source.stop();
    let source = TestNode::start(&workspace, "fast-source", None);
    assert_eq!(source.status()["height"].as_u64(), Some(121));

    let joining = TestNode::start(&workspace, "fast-joining", Some(&source.node_id()));
    wait_until(Duration::from_secs(60), "fast synchronization", || {
        joining.status()["current_hash"] == source.status()["current_hash"]
    });
    assert_eq!(joining.status()["height"].as_u64(), Some(121));
    let joining_blocks =
        fs::read_to_string(workspace.join("fast-joining-data/blocks.jsonl")).unwrap();
    assert_eq!(joining_blocks.lines().count(), 50);
    let joining_checkpoint: serde_json::Value = serde_json::from_slice(
        &fs::read(workspace.join("fast-joining-data/checkpoint.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(joining_checkpoint["snapshot"]["height"].as_u64(), Some(71));

    joining.mine_one_block();
    assert_eq!(joining.status()["height"].as_u64(), Some(122));
    assert_eq!(
        fs::read_to_string(workspace.join("fast-joining-data/blocks.jsonl"))
            .unwrap()
            .lines()
            .count(),
        51
    );
}

#[test]
fn sensitive_api_routes_require_a_token_and_new_wallet_returns_only_address() {
    let workspace = TempWorkspace(temp_workspace());
    let node = TestNode::start(&workspace, "api-security", None);

    assert_eq!(http_response(node.api, "GET", "/work", None, None).0, 401);
    assert_eq!(
        http_response(node.api, "POST", "/wallet/new", Some(b"{}"), None).0,
        401
    );
    assert_eq!(http_response(node.api, "GET", "/status", None, None).0, 200);
    assert_eq!(
        fs::read_to_string(workspace.join("api-security-data/api.token")).unwrap(),
        node.api_token
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(workspace.join("api-security-data/api.token"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let created: serde_json::Value = serde_json::from_str(
        &http_response(
            node.api,
            "POST",
            "/wallet/new",
            Some(b"{}"),
            Some(&node.api_token),
        )
        .1,
    )
    .unwrap();
    assert_eq!(created.as_object().unwrap().len(), 1);
    assert!(created.as_object().unwrap().contains_key("address"));
    let address = created["address"].as_str().unwrap();
    assert!(address.starts_with("orn1"));
    let wallet_path = workspace
        .join("api-security-data/wallets")
        .join(format!("{address}.json"));
    let encrypted_wallet = fs::read_to_string(&wallet_path).unwrap();
    assert!(encrypted_wallet.contains("\"ciphertext\""));
    assert!(!encrypted_wallet.contains("secret_key"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(wallet_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn explorer_routes_return_blocks_and_pending_then_confirmed_transactions() {
    let workspace = TempWorkspace(temp_workspace());
    let node = TestNode::start(&workspace, "explorer", None);
    assert!(workspace.join("explorer-data/wallet.json").is_file());
    assert!(workspace.join("explorer-data/api.token").is_file());
    let wallet_address = node.wallet_address();

    let first_block = node.mine_one_block_for(&wallet_address);
    assert_eq!(first_block["header"]["height"].as_u64(), Some(1));
    let latest = http_json(node.api, "GET", "/block/latest", None, None);
    assert_eq!(latest["hash"], first_block["hash"]);
    assert_eq!(
        http_json(node.api, "GET", "/block/1", None, None)["hash"],
        first_block["hash"]
    );
    assert_eq!(
        http_json(
            node.api,
            "GET",
            &format!("/block/hash/{}", first_block["hash"].as_str().unwrap()),
            None,
            None,
        )["header"]["height"],
        1
    );

    let recipient = format!("orn1{}", "0".repeat(64));
    let request = serde_json::json!({
        "recipient": recipient,
        "amount_orn": "0.1",
        "memo": "exchange"
    });
    let transaction: TestTransaction = serde_json::from_value(http_json(
        node.api,
        "POST",
        "/transaction/send",
        Some(request.to_string().as_bytes()),
        Some(&node.api_token),
    ))
    .unwrap();
    let tx_hash = hex::encode(blake3::hash(&serde_json::to_vec(&transaction).unwrap()).as_bytes());
    let pending = http_json(node.api, "GET", &format!("/tx/{tx_hash}"), None, None);
    assert_eq!(pending["status"], "pending");
    assert_eq!(pending["confirmations"], 0);
    assert_eq!(
        http_json(
            node.api,
            "GET",
            &format!("/address/{wallet_address}/txs"),
            None,
            None,
        )[0]["hash"],
        tx_hash
    );

    let second_block = node.mine_one_block_for(&wallet_address);
    assert_eq!(second_block["header"]["height"].as_u64(), Some(2));
    let confirmed = http_json(node.api, "GET", &format!("/tx/{tx_hash}"), None, None);
    assert_eq!(confirmed["status"], "confirmed");
    assert_eq!(confirmed["block_height"], 2);
    assert_eq!(confirmed["confirmations"], 1);
    let history = http_json(
        node.api,
        "GET",
        &format!("/address/{wallet_address}/txs"),
        None,
        None,
    );
    assert_eq!(history[0]["hash"], tx_hash);
    assert_eq!(history[0]["status"], "confirmed");
    assert_eq!(history[0]["confirmations"], 1);
}

#[test]
fn noninteractive_wallet_startup_rejects_an_empty_password_by_default() {
    let workspace = TempWorkspace(temp_workspace());
    let result = Command::new(env!("CARGO_BIN_EXE_orion-node"))
        .arg("--no-mine")
        .arg("--threads")
        .arg("0")
        .arg("--data-dir")
        .arg(workspace.join("password-data"))
        .env_remove("ORION_WALLET_PASS")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("--insecure-empty-pass"));
    assert!(!workspace.join("password-data/wallet.json").exists());
}

#[test]
fn privileged_api_ports_are_rejected_without_starting_the_node() {
    let workspace = TempWorkspace(temp_workspace());
    let data_dir = workspace.join("privileged-port-data");
    let result = Command::new(env!("CARGO_BIN_EXE_orion-node"))
        .arg("--api-port")
        .arg("80")
        .arg("--data-dir")
        .arg(&data_dir)
        .env("ORION_WALLET_PASS", "integration-test-only")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("--api-port"));
    assert!(!data_dir.exists());
}

#[tokio::test]
async fn local_discovery_only_advertises_direct_addresses() {
    let endpoint = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .secret_key(SecretKey::generate())
        .bind()
        .await
        .unwrap();
    let address: EndpointAddr = endpoint.addr();
    assert!(address
        .addrs
        .iter()
        .all(|addr| matches!(addr, TransportAddr::Ip(_))));
}
