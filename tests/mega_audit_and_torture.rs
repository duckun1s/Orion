use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const REWARD: u128 = 1_000_000;
const INITIAL_BITS: u16 = 1;
const MAX_TXS_PER_BLOCK: usize = 128;
static E2E_LOCK: Mutex<()> = Mutex::new(());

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

#[derive(Deserialize)]
struct Work {
    job_id: String,
    header: Header,
}

#[derive(Deserialize, Serialize)]
struct WireTransaction {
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

struct AuditNode {
    child: Child,
    api: SocketAddr,
    api_token: String,
    data_dir: PathBuf,
    log_path: PathBuf,
}

impl AuditNode {
    fn start_debug(
        root: &Path,
        name: &str,
        peer: Option<&str>,
        previous_token: Option<&str>,
    ) -> Self {
        Self::start(
            env!("CARGO_BIN_EXE_orion-node"),
            root,
            name,
            peer,
            Some(INITIAL_BITS),
            previous_token,
        )
    }

    fn start(
        binary: impl AsRef<Path>,
        root: &Path,
        name: &str,
        peer: Option<&str>,
        test_difficulty: Option<u16>,
        previous_token: Option<&str>,
    ) -> Self {
        let data_dir = root.join(format!("{name}-data"));
        let log_path = root.join(format!("{name}.log"));
        fs::create_dir_all(&data_dir).unwrap();
        let log = File::create(&log_path).unwrap();
        let stdout = log.try_clone().unwrap();
        let mut command = Command::new(binary.as_ref());
        command
            .env_clear()
            .env("ORION_WALLET_PASS", "local-mega-audit-test")
            .env("HOME", root)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .current_dir(root)
            .arg("--no-mine")
            .arg("--threads")
            .arg("0")
            .arg("--manual-peers-only")
            .arg("--api-port")
            .arg("0")
            .arg("--data-dir")
            .arg(&data_dir)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(log));
        if let Some(test_difficulty) = test_difficulty {
            command.env("ORION_TEST_INITIAL_BITS", test_difficulty.to_string());
        }
        #[cfg(windows)]
        if let Some(system_root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", system_root);
        }
        if let Some(peer) = peer {
            command.arg("--peer").arg(peer);
        }
        let child = command.spawn().unwrap();
        let mut node = Self {
            child,
            api: SocketAddr::from(([127, 0, 0, 1], 0)),
            api_token: String::new(),
            data_dir,
            log_path,
        };
        let token_path = node.data_dir.join("api.token");
        wait_until(Duration::from_secs(30), "API token creation", || {
            node.child.try_wait().unwrap().is_none()
                && token_path.is_file()
                && previous_token.is_none_or(|previous| {
                    fs::read_to_string(&token_path)
                        .is_ok_and(|current| current.trim() != previous.trim())
                })
        });
        node.api_token = fs::read_to_string(token_path).unwrap();
        node.wait_ready();
        node
    }

    fn wait_ready(&mut self) {
        wait_until(Duration::from_secs(30), "local API startup", || {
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
            .expect("node should print its selected loopback port");
        wait_until(Duration::from_secs(10), "local API listener", || {
            TcpStream::connect_timeout(&self.api, Duration::from_millis(100)).is_ok()
        });
    }

    fn log_contents(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    fn node_id(&self) -> String {
        self.log_contents()
            .lines()
            .find_map(|line| line.strip_prefix("Identifiant de connexion : "))
            .expect("node identity should be available for local peer tests")
            .trim()
            .to_owned()
    }

    fn wallet_address(&self) -> String {
        self.log_contents()
            .lines()
            .find_map(|line| line.strip_prefix("Adresse Orion : "))
            .expect("wallet address should appear in startup output")
            .trim()
            .to_owned()
    }

    fn status(&self) -> Value {
        get_json(self.api, "/status", None)
    }

    fn send_transaction(&self, recipient: &str, amount: &str) -> Value {
        let body = serde_json::json!({
            "recipient": recipient,
            "amount_orn": amount,
            "memo": ""
        });
        let (status, response) = http_response(
            self.api,
            "POST",
            "/transaction/send",
            Some(body.to_string().as_bytes()),
            Some(&self.api_token),
        );
        assert_eq!(status, 200, "transaction request failed: {response}");
        serde_json::from_str(&response).unwrap()
    }

    fn mine_one_block_for(&self, miner_address: &str) -> Value {
        let work: Work = serde_json::from_value(get_json(
            self.api,
            &format!("/work?miner_address={miner_address}"),
            Some(&self.api_token),
        ))
        .unwrap();
        let mut header = work.header;
        mine_header(&mut header);
        let body = serde_json::json!({
            "job_id": work.job_id,
            "miner_address": miner_address,
            "nonce": header.nonce,
            "timestamp": header.timestamp
        });
        let (status, response) = http_response(
            self.api,
            "POST",
            "/work/submit",
            Some(body.to_string().as_bytes()),
            Some(&self.api_token),
        );
        assert_eq!(status, 200, "mining submission failed: {response}");
        serde_json::from_str(&response).unwrap()
    }

    fn stop(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            self.child.kill().unwrap();
            self.child.wait().unwrap();
        }
    }
}

impl Drop for AuditNode {
    fn drop(&mut self) {
        self.stop();
    }
}

struct TempWorkspace(PathBuf);

impl TempWorkspace {
    fn new() -> Self {
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("orion-mega-audit-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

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

fn get_json(address: SocketAddr, path: &str, token: Option<&str>) -> Value {
    let (status, response) = http_response(address, "GET", path, None, token);
    assert_eq!(status, 200, "GET {path} failed: {response}");
    serde_json::from_str(&response).unwrap()
}

fn http_response(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    token: Option<&str>,
) -> (u16, String) {
    let body = body.unwrap_or_default();
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let authorization = token
        .map(|value| format!("Authorization: Bearer {value}\r\n"))
        .unwrap_or_default();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/json\r\n{authorization}\r\n",
        body.len()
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

fn mine_header(header: &mut Header) {
    header.nonce = 0;
    let mut encoded = serde_json::to_vec(header).unwrap();
    let nonce_suffix = b",\"nonce\":0}";
    assert!(encoded.ends_with(nonce_suffix));
    encoded.truncate(encoded.len() - 1);
    let nonce_offset = encoded.len() - 1;
    encoded.truncate(nonce_offset);
    for nonce in 0..u64::MAX {
        let mut decimal = [0u8; 20];
        let range = decimal_u64(nonce, &mut decimal);
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ORION-BLOCK-V3\0");
        hasher.update(&encoded);
        hasher.update(&decimal[range]);
        hasher.update(b"}");
        let hash = hasher.finalize();
        if leading_zero_bits(hash.as_bytes(), header.target_zero_bits) {
            header.nonce = nonce;
            return;
        }
    }
    panic!("proof of work search exhausted");
}

fn leading_zero_bits(hash: &[u8], bits: u16) -> bool {
    let bytes = usize::from(bits / 8);
    hash[..bytes].iter().all(|byte| *byte == 0)
        && (bits.is_multiple_of(8) || hash[bytes] >> (8 - bits % 8) == 0)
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

fn transaction_hash(value: &Value) -> String {
    let transaction: WireTransaction = serde_json::from_value(value.clone()).unwrap();
    hex::encode(blake3::hash(&serde_json::to_vec(&transaction).unwrap()).as_bytes())
}

fn destination() -> String {
    format!("orn1{}", "0".repeat(64))
}

fn wait_until(timeout: Duration, label: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(condition(), "{label} was not reached within {timeout:?}");
}

fn serialize_e2e() -> std::sync::MutexGuard<'static, ()> {
    E2E_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn cli_help_and_api_input_rejections_are_clear_and_process_survives() {
    let _guard = serialize_e2e();
    let help = Command::new(env!("CARGO_BIN_EXE_orion-node"))
        .arg("--help")
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(
        help.contains("Crée ou déverrouille le portefeuille"),
        "{help}"
    );
    assert!(help.contains("--api-port"));
    assert!(help.contains("Tests uniquement"));

    let workspace = TempWorkspace::new();
    let mut node = AuditNode::start_debug(&workspace, "input-checks", None, None);
    node.mine_one_block_for(&node.wallet_address());
    for amount in [
        "-1",
        "0",
        "18446744073709.551615",
        "18446744073709.551616",
        "999999999999999999999999999",
    ] {
        let body = serde_json::json!({
            "recipient": destination(),
            "amount_orn": amount,
            "memo": ""
        });
        let (status, _) = http_response(
            node.api,
            "POST",
            "/transaction/send",
            Some(body.to_string().as_bytes()),
            Some(&node.api_token),
        );
        assert_eq!(status, 400, "invalid amount accepted: {amount}");
    }
    assert_eq!(node.status()["height"].as_u64(), Some(1));
    assert!(node.child.try_wait().unwrap().is_none());
}

#[test]
fn two_hundred_concurrent_transactions_fast_sync_and_supply_invariant() {
    let _guard = serialize_e2e();
    let workspace = TempWorkspace::new();
    let source = AuditNode::start_debug(&workspace, "mass-source", None, None);
    let source_wallet = source.wallet_address();
    for _ in 0..121 {
        source.mine_one_block_for(&source_wallet);
    }
    assert_eq!(source.status()["height"].as_u64(), Some(121));

    let joining = AuditNode::start_debug(&workspace, "mass-joining", Some(&source.node_id()), None);
    wait_until(Duration::from_secs(60), "joining node fast sync", || {
        joining.status()["current_hash"] == source.status()["current_hash"]
    });
    assert_eq!(joining.status()["height"].as_u64(), Some(121));
    let checkpoint: Value =
        serde_json::from_slice(&fs::read(joining.data_dir.join("checkpoint.json")).unwrap())
            .unwrap();
    assert_eq!(checkpoint["snapshot"]["height"].as_u64(), Some(71));
    assert_eq!(
        fs::read_to_string(joining.data_dir.join("blocks.jsonl"))
            .unwrap()
            .lines()
            .count(),
        50
    );

    let joining_wallet = joining.wallet_address();
    source.mine_one_block_for(&joining_wallet);
    wait_until(
        Duration::from_secs(30),
        "joining wallet miner reward",
        || joining.status()["current_hash"] == source.status()["current_hash"],
    );
    let joining_transaction = joining.send_transaction(&source_wallet, "0.000001");
    let joining_transaction_hash = transaction_hash(&joining_transaction);
    wait_until(
        Duration::from_secs(15),
        "transaction from second wallet",
        || {
            let (status, body) = http_response(
                source.api,
                "GET",
                &format!("/tx/{joining_transaction_hash}"),
                None,
                None,
            );
            status == 200
                && serde_json::from_str::<Value>(&body)
                    .is_ok_and(|record| record["status"] == "pending")
        },
    );

    let total_transactions = 199;
    let next = AtomicUsize::new(0);
    let transactions = Mutex::new(Vec::with_capacity(total_transactions));
    let source_api = source.api;
    let source_token = source.api_token.clone();
    let body = serde_json::json!({
        "recipient": joining_wallet,
        "amount_orn": "0.000001",
        "memo": ""
    })
    .to_string();
    thread::scope(|scope| {
        for _ in 0..16 {
            let body = body.clone();
            let token = source_token.clone();
            let transactions = &transactions;
            let next = &next;
            scope.spawn(move || loop {
                if next.fetch_add(1, Ordering::Relaxed) >= total_transactions {
                    break;
                }
                let (status, response) = http_response(
                    source_api,
                    "POST",
                    "/transaction/send",
                    Some(body.as_bytes()),
                    Some(&token),
                );
                assert_eq!(status, 200, "concurrent transaction rejected: {response}");
                transactions
                    .lock()
                    .unwrap()
                    .push(serde_json::from_str::<Value>(&response).unwrap());
            });
        }
    });
    let source_transactions = transactions.into_inner().unwrap();
    assert_eq!(source_transactions.len(), total_transactions);
    let mut source_nonces: Vec<_> = source_transactions
        .iter()
        .map(|transaction| transaction["nonce"].as_u64().unwrap())
        .collect();
    source_nonces.sort_unstable();
    assert_eq!(
        source_nonces,
        (0..total_transactions as u64).collect::<Vec<_>>()
    );

    let work_first = source.mine_one_block_for(&source_wallet);
    let work_second = source.mine_one_block_for(&source_wallet);
    assert_eq!(work_first["header"]["height"].as_u64(), Some(123));
    assert_eq!(work_second["header"]["height"].as_u64(), Some(124));
    assert_eq!(
        work_first["transactions"].as_array().unwrap().len(),
        MAX_TXS_PER_BLOCK
    );
    assert_eq!(
        work_second["transactions"].as_array().unwrap().len(),
        200 - MAX_TXS_PER_BLOCK
    );
    wait_until(
        Duration::from_secs(45),
        "block gossip to joining node",
        || joining.status()["current_hash"] == source.status()["current_hash"],
    );

    let joining_history = get_json(
        joining.api,
        &format!("/address/{joining_wallet}/txs?limit=1000"),
        None,
    );
    assert_eq!(joining_history.as_array().unwrap().len(), 200);
    assert!(joining_history
        .as_array()
        .unwrap()
        .iter()
        .all(|record| record["status"] == "confirmed"));
    let source_history = get_json(
        joining.api,
        &format!("/address/{source_wallet}/txs?limit=1000"),
        None,
    );
    let mut confirmed_nonces: Vec<_> = source_history
        .as_array()
        .unwrap()
        .iter()
        .filter(|record| record["transaction"]["sender"] == source_wallet)
        .map(|record| record["transaction"]["nonce"].as_u64().unwrap())
        .collect();
    confirmed_nonces.sort_unstable();
    assert_eq!(
        confirmed_nonces,
        (0..total_transactions as u64).collect::<Vec<_>>()
    );
    assert_eq!(
        get_json(joining.api, &format!("/balance/{joining_wallet}"), None)["nonce"].as_u64(),
        Some(1)
    );

    let source_latest = get_json(source.api, "/block/latest", None);
    let joining_latest = get_json(joining.api, "/block/latest", None);
    assert_eq!(
        source_latest["header"]["state_root"],
        joining_latest["header"]["state_root"]
    );
    assert_eq!(source_latest["hash"], joining_latest["hash"]);
    let state: Value =
        serde_json::from_slice(&fs::read(source.data_dir.join("state.json")).unwrap()).unwrap();
    let supply: u128 = state["snapshot"]["accounts"]
        .as_object()
        .unwrap()
        .values()
        .map(|account| u128::from(account["balance"].as_u64().unwrap()))
        .sum();
    let fees = 200u128 * 1_000;
    assert_eq!(
        supply,
        u128::from(source.status()["height"].as_u64().unwrap()) * REWARD - fees
    );
}

#[test]
fn deep_fork_reorganization_requeues_nonconflicting_transaction() {
    let _guard = serialize_e2e();
    let workspace = TempWorkspace::new();
    let mut left = AuditNode::start_debug(&workspace, "fork-left", None, None);
    let right = AuditNode::start_debug(&workspace, "fork-right", None, None);
    let left_wallet = left.wallet_address();
    let right_wallet = right.wallet_address();

    left.mine_one_block_for(&left_wallet);
    right.mine_one_block_for(&right_wallet);
    left.mine_one_block_for(&right_wallet);
    right.mine_one_block_for(&left_wallet);
    let left_tx = left.send_transaction(&right_wallet, "0.001");
    let left_tx_hash = transaction_hash(&left_tx);
    right.send_transaction(&left_wallet, "0.001");
    left.mine_one_block_for(&left_wallet);
    right.mine_one_block_for(&right_wallet);

    while left.status()["height"].as_u64().unwrap() < 40 {
        left.mine_one_block_for(&left_wallet);
    }
    while right.status()["height"].as_u64().unwrap() < 41 {
        right.mine_one_block_for(&right_wallet);
    }
    while right.status()["cumulative_work"].as_u64().unwrap()
        <= left.status()["cumulative_work"].as_u64().unwrap()
    {
        right.mine_one_block_for(&right_wallet);
    }
    assert!(right.status()["height"].as_u64().unwrap() <= 50);
    assert_ne!(
        left.status()["current_hash"],
        right.status()["current_hash"]
    );

    let old_left_token = left.api_token.clone();
    left.stop();
    drop(left);
    left = AuditNode::start_debug(
        &workspace,
        "fork-left",
        Some(&right.node_id()),
        Some(&old_left_token),
    );
    wait_until(
        Duration::from_secs(60),
        "deeper fork reorganization",
        || left.status()["current_hash"] == right.status()["current_hash"],
    );
    let pending = get_json(left.api, &format!("/tx/{left_tx_hash}"), None);
    assert_eq!(pending["status"], "pending");
    left.mine_one_block_for(&left_wallet);
    wait_until(
        Duration::from_secs(30),
        "reorganized block propagation",
        || left.status()["current_hash"] == right.status()["current_hash"],
    );
    assert_eq!(
        get_json(left.api, &format!("/tx/{left_tx_hash}"), None)["status"],
        "confirmed"
    );
    assert_eq!(
        get_json(left.api, "/block/latest", None)["header"]["state_root"],
        get_json(right.api, "/block/latest", None)["header"]["state_root"]
    );
}

#[cfg(target_os = "linux")]
fn portable_binary_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("orion-linux")
}

#[cfg(target_os = "windows")]
fn portable_binary_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("orion.exe")
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[test]
fn compiled_portable_binary_mines_syncs_and_sends_a_real_transaction_as_user() {
    let _guard = serialize_e2e();
    let workspace = TempWorkspace::new();
    let binary = portable_binary_path();
    assert!(binary.is_file(), "portable executable was not built");
    let source = AuditNode::start(&binary, &workspace, "portable-source", None, None, None);
    assert!(source.log_contents().contains("Minage : désactivé"));
    assert!(source.log_contents().contains("Adresse Orion :"));
    assert!(source
        .log_contents()
        .contains("API locale : http://127.0.0.1:"));
    assert_eq!(source.status()["height"].as_u64(), Some(0));
    let source_wallet = source.wallet_address();
    source.mine_one_block_for(&source_wallet);

    let joining = AuditNode::start(
        &binary,
        &workspace,
        "portable-joining",
        Some(&source.node_id()),
        None,
        None,
    );
    wait_until(
        Duration::from_secs(60),
        "portable node synchronization",
        || joining.status()["current_hash"] == source.status()["current_hash"],
    );
    let joining_wallet = joining.wallet_address();
    source.mine_one_block_for(&joining_wallet);
    wait_until(
        Duration::from_secs(30),
        "portable recipient funding",
        || joining.status()["current_hash"] == source.status()["current_hash"],
    );

    let transaction = source.send_transaction(&joining_wallet, "0.1");
    let tx_hash = transaction_hash(&transaction);
    source.mine_one_block_for(&source_wallet);
    wait_until(
        Duration::from_secs(45),
        "portable transaction confirmation",
        || joining.status()["current_hash"] == source.status()["current_hash"],
    );
    assert_eq!(
        get_json(joining.api, &format!("/tx/{tx_hash}"), None)["status"],
        "confirmed"
    );
    let source_tip = get_json(source.api, "/block/latest", None);
    let joining_tip = get_json(joining.api, "/block/latest", None);
    assert_eq!(source_tip["hash"], joining_tip["hash"]);
    assert_eq!(
        source_tip["header"]["state_root"],
        joining_tip["header"]["state_root"]
    );
    let account_sum: u128 =
        serde_json::from_slice::<Value>(&fs::read(source.data_dir.join("state.json")).unwrap())
            .unwrap()["snapshot"]["accounts"]
            .as_object()
            .unwrap()
            .values()
            .map(|account| u128::from(account["balance"].as_u64().unwrap()))
            .sum();
    assert_eq!(account_sum, 3 * REWARD - 1_000);
    assert!(source.data_dir.join("wallet.json").is_file());
    assert!(source.data_dir.join("api.token").is_file());
    assert!(!workspace.join("wallet.json").exists());
    assert!(!workspace.join("orion-data").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&source.data_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for path in ["wallet.json", "api.token", "node-secret.key"] {
            assert_eq!(
                fs::metadata(source.data_dir.join(path))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "unexpected permissions for {path}"
            );
        }
    }
}
