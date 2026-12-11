use crate::crypto::{self, Wallet};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

pub const CHAIN_ID: &str = "ORION-EXPERIMENTAL-V2";
pub const REWARD: u64 = 1_000_000;
pub const MAX_MEMO_BYTES: usize = 1_024;
const MAX_TXS: usize = 128;
const WINDOW: usize = 50;
const INITIAL_BITS: u16 = 22;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transaction {
    pub version: u8,
    pub chain_id: String,
    pub public_key: String,
    pub sender: String,
    pub recipient: String,
    pub amount: u64,
    pub nonce: u64,
    pub memo: String,
    pub signature: String,
}

#[derive(Serialize)]
struct SigningPayload<'a> {
    version: u8,
    chain_id: &'a str,
    public_key: &'a str,
    sender: &'a str,
    recipient: &'a str,
    amount: u64,
    nonce: u64,
    memo: &'a str,
}

impl Transaction {
    fn signing_bytes(&self) -> Result<Vec<u8>> {
        let payload = SigningPayload {
            version: self.version,
            chain_id: &self.chain_id,
            public_key: &self.public_key,
            sender: &self.sender,
            recipient: &self.recipient,
            amount: self.amount,
            nonce: self.nonce,
            memo: &self.memo,
        };
        let mut bytes = b"ORION-TX-V2\0".to_vec();
        bytes.extend(serde_json::to_vec(&payload)?);
        Ok(bytes)
    }

    fn id(&self) -> Result<String> {
        Ok(hex::encode(
            blake3::hash(&serde_json::to_vec(self)?).as_bytes(),
        ))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub previous_hash: String,
    pub transaction_root: String,
    pub timestamp: u64,
    pub target_zero_bits: u16,
    pub miner_address: String,
    pub nonce: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
    pub hash: String,
    #[serde(default)]
    pub cumulative_work: u128,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Account {
    pub balance: u64,
    pub nonce: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Work {
    pub job_id: String,
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainSnapshot {
    pub height: u64,
    pub current_hash: String,
    #[serde(default)]
    pub cumulative_work: u128,
    pub target_zero_bits: u16,
    pub accounts: BTreeMap<String, Account>,
    pub headers: Vec<BlockHeader>,
}

#[derive(Default, Serialize, Deserialize)]
struct BlockWindow {
    blocks: VecDeque<Block>,
}

#[derive(Serialize, Deserialize)]
struct PersistedState {
    chain_id: String,
    initial_bits: u16,
    snapshot: ChainSnapshot,
}

struct Inner {
    snapshot: ChainSnapshot,
    blocks: VecDeque<Block>,
    mempool: Vec<Transaction>,
    jobs: BTreeMap<String, Work>,
    initial_bits: u16,
}

pub struct Blockchain {
    data_dir: PathBuf,
    inner: Mutex<Inner>,
}

impl Blockchain {
    pub fn open(data_dir: &Path) -> Result<Self> {
        Self::open_with_initial_bits(data_dir, INITIAL_BITS)
    }

    fn open_with_initial_bits(data_dir: &Path, initial_bits: u16) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        let state_path = data_dir.join("state.json");
        let archive_path = data_dir.join("blocks.jsonl");
        if !archive_path.exists() && state_path.exists() {
            return Err(anyhow!(
                "V1 state cannot be migrated safely: back up and remove the old data directory to start Orion V2"
            ));
        }
        if state_path.exists() {
            let persisted: PersistedState =
                serde_json::from_slice(&fs::read(&state_path).context("reading state.json")?)
                    .context(
                        "invalid or legacy state.json; start with a clean V2 data directory",
                    )?;
            if persisted.chain_id != CHAIN_ID {
                return Err(anyhow!("state snapshot belongs to another chain"));
            }
            if persisted.initial_bits != initial_bits {
                return Err(anyhow!(
                    "genesis difficulty does not match the stored chain"
                ));
            }
        }
        let (snapshot, blocks) = if archive_path.exists() {
            replay_archive(&archive_path, initial_bits)?
        } else {
            File::create(&archive_path).context("creating canonical block archive")?;
            (genesis_snapshot(initial_bits), VecDeque::new())
        };
        let chain = Self {
            data_dir: data_dir.to_path_buf(),
            inner: Mutex::new(Inner {
                snapshot,
                blocks,
                mempool: Vec::new(),
                jobs: BTreeMap::new(),
                initial_bits,
            }),
        };
        chain.persist()?;
        Ok(chain)
    }

    pub fn snapshot(&self) -> ChainSnapshot {
        self.inner
            .lock()
            .expect("chain mutex poisoned")
            .snapshot
            .clone()
    }

    pub fn balance(&self, address: &str) -> Account {
        self.inner
            .lock()
            .expect("chain mutex poisoned")
            .snapshot
            .accounts
            .get(address)
            .cloned()
            .unwrap_or(Account {
                balance: 0,
                nonce: 0,
            })
    }

    pub fn feed(&self, limit: usize) -> Vec<Transaction> {
        self.inner
            .lock()
            .expect("chain mutex poisoned")
            .blocks
            .iter()
            .rev()
            .flat_map(|block| block.transactions.iter().rev().cloned())
            .take(limit.min(1_000))
            .collect()
    }

    pub fn add_transaction(&self, tx: Transaction) -> Result<()> {
        let mut inner = self.inner.lock().expect("chain mutex poisoned");
        validate_pool_transaction(&inner.snapshot, &inner.mempool, &tx)?;
        inner.mempool.push(tx);
        Ok(())
    }

    pub fn work(&self) -> Result<Work> {
        let mut inner = self.inner.lock().expect("chain mutex poisoned");
        let timestamp = now()?;
        let transactions: Vec<_> = inner.mempool.iter().take(MAX_TXS).cloned().collect();
        let header = BlockHeader {
            height: inner.snapshot.height + 1,
            previous_hash: inner.snapshot.current_hash.clone(),
            transaction_root: transaction_root(&transactions)?,
            timestamp,
            target_zero_bits: inner.snapshot.target_zero_bits,
            miner_address: String::new(),
            nonce: 0,
        };
        let mut bytes = b"ORION-WORK-V2\0".to_vec();
        bytes.extend(serde_json::to_vec(&header)?);
        let job = Work {
            job_id: hex::encode(blake3::hash(&bytes).as_bytes()),
            header,
            transactions,
            expires_at: timestamp + 120,
        };
        inner.jobs.insert(job.job_id.clone(), job.clone());
        inner.jobs.retain(|_, job| job.expires_at >= timestamp);
        while inner.jobs.len() > 128 {
            let Some(oldest) = inner.jobs.keys().next().cloned() else {
                break;
            };
            inner.jobs.remove(&oldest);
        }
        Ok(job)
    }

    pub fn submit_work(
        &self,
        job_id: &str,
        miner_address: &str,
        nonce: u64,
        timestamp: u64,
    ) -> Result<Block> {
        validate_address(miner_address)?;
        let work = {
            let inner = self.inner.lock().expect("chain mutex poisoned");
            inner
                .jobs
                .get(job_id)
                .cloned()
                .ok_or_else(|| anyhow!("unknown or expired work job"))?
        };
        if timestamp != work.header.timestamp || work.expires_at < now()? {
            return Err(anyhow!("stale or invalid work timestamp"));
        }
        let mut header = work.header;
        header.miner_address = miner_address.to_owned();
        header.nonce = nonce;
        let hash = block_hash(&header)?;
        if !has_leading_zero_bits(&hash, header.target_zero_bits) {
            return Err(anyhow!("proof of work does not meet target"));
        }
        let cumulative_work = self
            .snapshot()
            .cumulative_work
            .checked_add(work_for(header.target_zero_bits)?)
            .ok_or_else(|| anyhow!("cumulative work overflow"))?;
        let block = Block {
            header,
            transactions: work.transactions,
            hash,
            cumulative_work,
        };
        self.accept_block(block.clone())?;
        Ok(block)
    }

    pub fn accept_block(&self, block: Block) -> Result<()> {
        let mut inner = self.inner.lock().expect("chain mutex poisoned");
        let mut candidate = inner.snapshot.clone();
        apply_block(&mut candidate, &block)?;
        append_archive_block(&self.data_dir.join("blocks.jsonl"), &block)?;
        inner.snapshot = candidate;
        let included: std::collections::BTreeSet<_> = block
            .transactions
            .iter()
            .filter_map(|tx| tx.id().ok())
            .collect();
        inner
            .mempool
            .retain(|tx| tx.id().map_or(true, |id| !included.contains(&id)));
        inner.jobs.clear();
        inner.blocks.push_back(block);
        while inner.blocks.len() > WINDOW {
            inner.blocks.pop_front();
        }
        self.persist_locked(&inner)
    }

    pub fn accept_branch(&self, branch: Vec<Block>) -> Result<bool> {
        if branch.is_empty() || branch.len() > WINDOW {
            return Err(anyhow!("branch must contain between 1 and {WINDOW} blocks"));
        }
        let mut inner = self.inner.lock().expect("chain mutex poisoned");
        let first = &branch[0];
        let fork_height = first.header.height.saturating_sub(1);
        let fork_hash = &first.header.previous_hash;
        if fork_height > inner.snapshot.height {
            return Err(anyhow!("branch does not connect to the known chain"));
        }
        let window_start = inner
            .blocks
            .front()
            .map_or(inner.snapshot.height.saturating_add(1), |block| {
                block.header.height
            });
        if fork_height != 0 && fork_height < window_start {
            return Err(anyhow!(
                "branch fork point is outside the retained block window"
            ));
        }

        let mut candidate = inner.snapshot.clone();
        while candidate.height > fork_height {
            let block = inner
                .blocks
                .iter()
                .find(|block| block.header.height == candidate.height)
                .ok_or_else(|| anyhow!("cannot reorganize beyond the retained block window"))?;
            undo_block(&mut candidate.accounts, block)?;
            candidate.headers.pop();
            candidate.height -= 1;
            candidate.current_hash = block.header.previous_hash.clone();
        }
        if candidate.current_hash != *fork_hash {
            return Err(anyhow!("branch does not connect to the retained chain"));
        }
        candidate.cumulative_work = inner
            .blocks
            .iter()
            .find(|block| block.header.height == fork_height)
            .map_or(0, |block| block.cumulative_work);
        candidate.target_zero_bits = if candidate.headers.is_empty() {
            inner.initial_bits
        } else {
            target_after_headers(&candidate.headers, inner.initial_bits)
        };

        for block in &branch {
            validate_block_shape(&candidate, block).with_context(|| {
                format!("invalid branch block at height {}", block.header.height)
            })?;
            let expected_work = candidate
                .cumulative_work
                .checked_add(work_for(block.header.target_zero_bits)?)
                .ok_or_else(|| anyhow!("cumulative work overflow"))?;
            if block.cumulative_work != expected_work {
                return Err(anyhow!("invalid cumulative work in branch"));
            }
            for tx in &block.transactions {
                apply_transaction(&mut candidate.accounts, tx)?;
            }
            let miner = candidate
                .accounts
                .entry(block.header.miner_address.clone())
                .or_insert(Account {
                    balance: 0,
                    nonce: 0,
                });
            miner.balance = miner
                .balance
                .checked_add(REWARD)
                .ok_or_else(|| anyhow!("miner balance overflow"))?;
            candidate.height = block.header.height;
            candidate.current_hash = block.hash.clone();
            candidate.cumulative_work = block.cumulative_work;
            candidate.headers.push(block.header.clone());
            if candidate.headers.len().is_multiple_of(10) {
                candidate.target_zero_bits =
                    retarget(&candidate.headers, candidate.target_zero_bits);
            }
        }
        if candidate.cumulative_work <= inner.snapshot.cumulative_work {
            return Ok(false);
        }

        let mut replacement_blocks: VecDeque<_> = inner
            .blocks
            .iter()
            .filter(|block| block.header.height <= fork_height)
            .cloned()
            .collect();
        replacement_blocks.extend(branch.iter().cloned());
        while replacement_blocks.len() > WINDOW {
            replacement_blocks.pop_front();
        }
        rewrite_archive(&self.data_dir.join("blocks.jsonl"), fork_height, &branch)?;

        let mut pending = inner.mempool.clone();
        pending.extend(
            inner
                .blocks
                .iter()
                .filter(|block| block.header.height > fork_height)
                .flat_map(|block| block.transactions.iter().cloned()),
        );
        let included: std::collections::BTreeSet<_> = branch
            .iter()
            .flat_map(|block| block.transactions.iter())
            .filter_map(|tx| tx.id().ok())
            .collect();
        inner.mempool.clear();
        for tx in pending {
            if !tx.id().is_ok_and(|id| included.contains(&id))
                && inner.mempool.len() < MAX_TXS
                && validate_pool_transaction(&candidate, &inner.mempool, &tx).is_ok()
            {
                inner.mempool.push(tx);
            }
        }
        inner.snapshot = candidate;
        inner.blocks = replacement_blocks;
        inner.jobs.clear();
        self.persist_locked(&inner)?;
        Ok(true)
    }

    fn persist(&self) -> Result<()> {
        let inner = self.inner.lock().expect("chain mutex poisoned");
        self.persist_locked(&inner)
    }

    fn persist_locked(&self, inner: &Inner) -> Result<()> {
        atomic_json(
            &self.data_dir.join("state.json"),
            &PersistedState {
                chain_id: CHAIN_ID.to_owned(),
                initial_bits: inner.initial_bits,
                snapshot: inner.snapshot.clone(),
            },
        )?;
        atomic_json(
            &self.data_dir.join("blocks_window.json"),
            &BlockWindow {
                blocks: inner.blocks.clone(),
            },
        )
    }
}

fn genesis_snapshot(initial_bits: u16) -> ChainSnapshot {
    ChainSnapshot {
        height: 0,
        current_hash: hex::encode(blake3::hash(CHAIN_ID.as_bytes()).as_bytes()),
        cumulative_work: 0,
        target_zero_bits: initial_bits,
        accounts: BTreeMap::new(),
        headers: Vec::new(),
    }
}

fn replay_archive(path: &Path, initial_bits: u16) -> Result<(ChainSnapshot, VecDeque<Block>)> {
    let file = File::open(path).context("opening canonical block archive")?;
    let mut snapshot = genesis_snapshot(initial_bits);
    let mut window = VecDeque::new();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.context("reading canonical block archive")?;
        if line.is_empty() {
            return Err(anyhow!("empty line in canonical block archive"));
        }
        let block: Block = serde_json::from_str(&line)
            .with_context(|| format!("invalid archived block at height {}", index + 1))?;
        apply_block(&mut snapshot, &block)
            .with_context(|| format!("invalid archived block at height {}", index + 1))?;
        window.push_back(block);
        if window.len() > WINDOW {
            window.pop_front();
        }
    }
    Ok((snapshot, window))
}

fn apply_block(snapshot: &mut ChainSnapshot, block: &Block) -> Result<()> {
    validate_block_shape(snapshot, block)?;
    let expected_work = snapshot
        .cumulative_work
        .checked_add(work_for(block.header.target_zero_bits)?)
        .ok_or_else(|| anyhow!("cumulative work overflow"))?;
    if block.cumulative_work != expected_work {
        return Err(anyhow!("invalid cumulative work"));
    }
    for tx in &block.transactions {
        apply_transaction(&mut snapshot.accounts, tx)?;
    }
    let miner = snapshot
        .accounts
        .entry(block.header.miner_address.clone())
        .or_insert(Account {
            balance: 0,
            nonce: 0,
        });
    miner.balance = miner
        .balance
        .checked_add(REWARD)
        .ok_or_else(|| anyhow!("miner balance overflow"))?;
    snapshot.height = block.header.height;
    snapshot.current_hash = block.hash.clone();
    snapshot.cumulative_work = block.cumulative_work;
    snapshot.headers.push(block.header.clone());
    if snapshot.headers.len().is_multiple_of(10) {
        snapshot.target_zero_bits = retarget(&snapshot.headers, snapshot.target_zero_bits);
    }
    Ok(())
}

fn append_archive_block(path: &Path, block: &Block) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .context("opening canonical block archive for append")?;
    serde_json::to_writer(&mut file, block).context("serializing canonical block")?;
    file.write_all(b"\n")
        .context("writing canonical block separator")?;
    file.sync_all().context("syncing canonical block archive")?;
    Ok(())
}

fn rewrite_archive(path: &Path, fork_height: u64, branch: &[Block]) -> Result<()> {
    let temp_path = path.with_extension("jsonl.tmp");
    let input = File::open(path).context("opening block archive for reorganization")?;
    let mut output = File::create(&temp_path).context("creating reorganized block archive")?;
    let mut copied_height = 0;
    for (index, line) in BufReader::new(input).lines().enumerate() {
        let height = index as u64 + 1;
        if height > fork_height {
            break;
        }
        let line = line.context("reading block archive during reorganization")?;
        output
            .write_all(line.as_bytes())
            .context("copying canonical block during reorganization")?;
        output
            .write_all(b"\n")
            .context("writing canonical block separator")?;
        copied_height = height;
    }
    if copied_height != fork_height {
        return Err(anyhow!(
            "archive does not contain the requested fork height {fork_height}"
        ));
    }
    for block in branch {
        serde_json::to_writer(&mut output, block)
            .context("serializing reorganized canonical block")?;
        output
            .write_all(b"\n")
            .context("writing canonical block separator")?;
    }
    output
        .sync_all()
        .context("syncing reorganized block archive")?;
    fs::rename(&temp_path, path).context("installing reorganized block archive")?;
    Ok(())
}

pub fn make_transaction(
    wallet: &Wallet,
    recipient: String,
    amount: u64,
    nonce: u64,
    memo: String,
) -> Result<Transaction> {
    let mut tx = Transaction {
        version: 2,
        chain_id: CHAIN_ID.to_owned(),
        public_key: wallet.public_key.clone(),
        sender: wallet.address.clone(),
        recipient,
        amount,
        nonce,
        memo,
        signature: String::new(),
    };
    tx.signature = crypto::sign(&wallet.secret_key, &tx.signing_bytes()?)?;
    validate_transaction(&tx)?;
    Ok(tx)
}

pub fn parse_amount(value: &str) -> Result<u64> {
    let mut parts = value.split('.');
    let whole = parts.next().unwrap_or_default();
    let fractional = parts.next().unwrap_or("0");
    if parts.next().is_some()
        || whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || fractional.len() > 6
        || !fractional.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(anyhow!("amount_orn must have at most 6 decimal places"));
    }
    let whole: u64 = whole.parse().context("amount out of range")?;
    let fractional: u64 = if fractional.is_empty() {
        0
    } else {
        fractional.parse()?
    };
    whole
        .checked_mul(REWARD)
        .and_then(|v| {
            v.checked_add(
                fractional * 10u64.pow((6 - value.split('.').nth(1).unwrap_or("0").len()) as u32),
            )
        })
        .ok_or_else(|| anyhow!("amount out of range"))
}

pub fn format_amount(value: u64) -> String {
    format!("{}.{:06}", value / REWARD, value % REWARD)
}

pub fn burn_for(memo: &str) -> u64 {
    if memo.is_empty() {
        1_000
    } else {
        10_000
    }
}

fn validate_pool_transaction(
    snapshot: &ChainSnapshot,
    mempool: &[Transaction],
    tx: &Transaction,
) -> Result<()> {
    validate_transaction(tx)?;
    let tx_id = tx.id()?;
    if mempool
        .iter()
        .any(|pending| pending.id().is_ok_and(|id| id == tx_id))
    {
        return Err(anyhow!("transaction is already in the pool"));
    }
    if mempool.len() >= MAX_TXS {
        return Err(anyhow!("transaction pool is full"));
    }
    let pending_for_sender: Vec<_> = mempool
        .iter()
        .filter(|pending| pending.sender == tx.sender)
        .collect();
    let base = snapshot.accounts.get(&tx.sender);
    let expected = base
        .map_or(0, |account| account.nonce)
        .checked_add(pending_for_sender.len() as u64)
        .ok_or_else(|| anyhow!("nonce overflow"))?;
    if tx.nonce != expected {
        return Err(anyhow!("invalid nonce: expected {expected}"));
    }
    let pending_spend = pending_for_sender
        .iter()
        .try_fold(0u64, |sum, pending| {
            sum.checked_add(pending.amount)
                .and_then(|value| value.checked_add(burn_for(&pending.memo)))
        })
        .ok_or_else(|| anyhow!("pending spend overflow"))?;
    let balance = base.map_or(0, |account| account.balance);
    let required = pending_spend
        .checked_add(tx.amount)
        .and_then(|value| value.checked_add(burn_for(&tx.memo)))
        .ok_or_else(|| anyhow!("transfer overflow"))?;
    if required > balance {
        return Err(anyhow!("insufficient balance"));
    }
    Ok(())
}

pub fn block_hash(header: &BlockHeader) -> Result<String> {
    let mut bytes = b"ORION-BLOCK-V2\0".to_vec();
    bytes.extend(serde_json::to_vec(header)?);
    Ok(hex::encode(blake3::hash(&bytes).as_bytes()))
}

fn work_for(difficulty: u16) -> Result<u128> {
    1u128
        .checked_shl(u32::from(difficulty))
        .ok_or_else(|| anyhow!("difficulty exceeds cumulative-work range"))
}

pub fn has_leading_zero_bits(hash: &str, bits: u16) -> bool {
    if bits > 256 {
        return false;
    }
    let Ok(bytes) = hex::decode(hash) else {
        return false;
    };
    if bytes.len() != 32 {
        return false;
    }
    let full = (bits / 8) as usize;
    let remainder = bits % 8;
    bytes[..full].iter().all(|byte| *byte == 0)
        && (remainder == 0 || bytes[full] >> (8 - remainder) == 0)
}

fn transaction_root(transactions: &[Transaction]) -> Result<String> {
    let mut hash = blake3::Hasher::new();
    hash.update(b"ORION-TX-ROOT-V2\0");
    for tx in transactions {
        hash.update(blake3::hash(&serde_json::to_vec(tx)?).as_bytes());
    }
    Ok(hex::encode(hash.finalize().as_bytes()))
}

fn validate_transaction(tx: &Transaction) -> Result<()> {
    if tx.version != 2 || tx.chain_id != CHAIN_ID || tx.amount == 0 {
        return Err(anyhow!("invalid transaction version, chain, or amount"));
    }
    if tx.memo.len() > MAX_MEMO_BYTES {
        return Err(anyhow!("memo exceeds {MAX_MEMO_BYTES} bytes"));
    }
    validate_address(&tx.recipient)?;
    let public_bytes = STANDARD
        .decode(&tx.public_key)
        .context("invalid public key")?;
    if crypto::address_from_public_key(&public_bytes) != tx.sender {
        return Err(anyhow!("sender does not match public key"));
    }
    crypto::verify(&tx.public_key, &tx.signing_bytes()?, &tx.signature)
}

fn apply_transaction(accounts: &mut BTreeMap<String, Account>, tx: &Transaction) -> Result<()> {
    validate_transaction(tx)?;
    let sender = accounts.entry(tx.sender.clone()).or_insert(Account {
        balance: 0,
        nonce: 0,
    });
    if sender.nonce != tx.nonce {
        return Err(anyhow!("invalid transaction nonce"));
    }
    let cost = tx
        .amount
        .checked_add(burn_for(&tx.memo))
        .ok_or_else(|| anyhow!("amount overflow"))?;
    if sender.balance < cost {
        return Err(anyhow!("insufficient balance"));
    }
    sender.balance -= cost;
    sender.nonce = sender
        .nonce
        .checked_add(1)
        .ok_or_else(|| anyhow!("nonce overflow"))?;
    let recipient = accounts.entry(tx.recipient.clone()).or_insert(Account {
        balance: 0,
        nonce: 0,
    });
    recipient.balance = recipient
        .balance
        .checked_add(tx.amount)
        .ok_or_else(|| anyhow!("balance overflow"))?;
    Ok(())
}

fn undo_block(accounts: &mut BTreeMap<String, Account>, block: &Block) -> Result<()> {
    let miner = accounts
        .get_mut(&block.header.miner_address)
        .ok_or_else(|| anyhow!("missing miner account while undoing block"))?;
    miner.balance = miner
        .balance
        .checked_sub(REWARD)
        .ok_or_else(|| anyhow!("invalid miner reward while undoing block"))?;
    for tx in block.transactions.iter().rev() {
        let recipient = accounts
            .get_mut(&tx.recipient)
            .ok_or_else(|| anyhow!("missing recipient while undoing transaction"))?;
        recipient.balance = recipient
            .balance
            .checked_sub(tx.amount)
            .ok_or_else(|| anyhow!("invalid recipient balance while undoing transaction"))?;
        let sender = accounts
            .get_mut(&tx.sender)
            .ok_or_else(|| anyhow!("missing sender while undoing transaction"))?;
        sender.balance = sender
            .balance
            .checked_add(
                tx.amount
                    .checked_add(burn_for(&tx.memo))
                    .ok_or_else(|| anyhow!("amount overflow"))?,
            )
            .ok_or_else(|| anyhow!("balance overflow while undoing transaction"))?;
        sender.nonce = sender
            .nonce
            .checked_sub(1)
            .ok_or_else(|| anyhow!("invalid nonce while undoing transaction"))?;
    }
    Ok(())
}

fn validate_address(address: &str) -> Result<()> {
    if address.len() != 68
        || !address.starts_with("orn1")
        || !address[4..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(anyhow!("invalid Orion address"));
    }
    Ok(())
}

fn validate_block_shape(snapshot: &ChainSnapshot, block: &Block) -> Result<()> {
    anyhow::ensure!(
        block.header.height == snapshot.height + 1,
        "invalid block height"
    );
    anyhow::ensure!(
        block.header.previous_hash == snapshot.current_hash,
        "invalid previous block hash"
    );
    anyhow::ensure!(
        block.header.target_zero_bits == snapshot.target_zero_bits,
        "invalid proof-of-work difficulty"
    );
    anyhow::ensure!(
        block.header.timestamp <= now()?.saturating_add(120),
        "block timestamp is too far in the future"
    );
    anyhow::ensure!(
        !snapshot
            .headers
            .last()
            .is_some_and(|header| block.header.timestamp < header.timestamp),
        "block timestamp precedes its parent"
    );
    anyhow::ensure!(
        block.header.target_zero_bits <= 127,
        "proof-of-work difficulty exceeds supported range"
    );
    anyhow::ensure!(
        block.transactions.len() <= MAX_TXS,
        "block exceeds transaction limit"
    );
    validate_address(&block.header.miner_address)?;
    if transaction_root(&block.transactions)? != block.header.transaction_root
        || block_hash(&block.header)? != block.hash
        || !has_leading_zero_bits(&block.hash, block.header.target_zero_bits)
    {
        return Err(anyhow!("invalid transaction root or proof of work"));
    }
    Ok(())
}

fn retarget(headers: &[BlockHeader], current: u16) -> u16 {
    let ten = &headers[headers.len() - 10..];
    let elapsed = ten[9].timestamp.saturating_sub(ten[0].timestamp);
    if elapsed < 45 {
        current.saturating_add(1).min(127)
    } else if elapsed > 180 {
        current.saturating_sub(1).max(1)
    } else {
        current
    }
}

fn target_after_headers(headers: &[BlockHeader], initial_bits: u16) -> u16 {
    let mut target = initial_bits;
    for end in (10..=headers.len()).step_by(10) {
        target = retarget(&headers[..end], target);
    }
    target
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn atomic_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let temp = path.with_extension("json.tmp");
    let mut file = File::create(&temp)?;
    file.write_all(&serde_json::to_vec_pretty(value)?)?;
    file.sync_all()?;
    fs::rename(temp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;

    #[test]
    fn amount_and_pow_boundaries() {
        assert_eq!(parse_amount("1.000001").unwrap(), 1_000_001);
        assert_eq!(parse_amount("0.001").unwrap(), 1_000);
        assert!(parse_amount("0.0000001").is_err());
        assert!(has_leading_zero_bits(&format!("{}ff", "00".repeat(31)), 8));
        assert!(!has_leading_zero_bits(&format!("01{}", "00".repeat(31)), 8));
        assert!(has_leading_zero_bits(&"00".repeat(32), 256));
    }

    #[test]
    fn mined_block_applies_burn_and_preserves_zero_balance_nonce() {
        let directory = std::env::temp_dir().join(format!(
            "orion-test-{}-{}",
            std::process::id(),
            now().unwrap()
        ));
        let chain = Blockchain::open(&directory).unwrap();
        let sender = crypto::new_wallet();
        let recipient = crypto::new_wallet();
        let miner = crypto::new_wallet();
        {
            let mut inner = chain.inner.lock().unwrap();
            inner.snapshot.target_zero_bits = 1;
            inner.snapshot.accounts.insert(
                sender.address.clone(),
                Account {
                    balance: 11_000,
                    nonce: 0,
                },
            );
        }
        let tx =
            make_transaction(&sender, recipient.address.clone(), 1_000, 0, "memo".into()).unwrap();
        assert_eq!(burn_for(""), 1_000);
        assert_eq!(burn_for("memo"), 10_000);
        chain.add_transaction(tx).unwrap();
        let duplicate_nonce =
            make_transaction(&sender, recipient.address.clone(), 1_000, 0, String::new()).unwrap();
        assert!(chain.add_transaction(duplicate_nonce).is_err());
        let work = chain.work().unwrap();
        let mut header = work.header.clone();
        header.miner_address = miner.address.clone();
        let nonce = (0..u64::MAX)
            .find(|nonce| {
                header.nonce = *nonce;
                let hash = block_hash(&header).unwrap();
                has_leading_zero_bits(&hash, header.target_zero_bits)
            })
            .unwrap();
        let block = chain
            .submit_work(&work.job_id, &miner.address, nonce, work.header.timestamp)
            .unwrap();

        assert_eq!(chain.balance(&sender.address).balance, 0);
        assert_eq!(chain.balance(&sender.address).nonce, 1);
        assert_eq!(chain.balance(&recipient.address).balance, 1_000);
        assert_eq!(chain.balance(&miner.address).balance, REWARD);
        assert_eq!(block.cumulative_work, 2);
        assert_eq!(chain.snapshot().cumulative_work, 2);
        let reused_nonce =
            make_transaction(&sender, recipient.address.clone(), 1_000, 0, String::new()).unwrap();
        assert!(chain.add_transaction(reused_nonce).is_err());
        drop(chain);
        fs::remove_dir_all(directory).unwrap();
    }

    fn mine_branch_block(snapshot: &mut ChainSnapshot, miner: &str) -> Block {
        let mut header = BlockHeader {
            height: snapshot.height + 1,
            previous_hash: snapshot.current_hash.clone(),
            transaction_root: transaction_root(&[]).unwrap(),
            timestamp: now().unwrap().max(
                snapshot
                    .headers
                    .last()
                    .map_or(0, |previous| previous.timestamp),
            ),
            target_zero_bits: snapshot.target_zero_bits,
            miner_address: miner.to_owned(),
            nonce: 0,
        };
        let nonce = (0..u64::MAX)
            .find(|nonce| {
                header.nonce = *nonce;
                let hash = block_hash(&header).unwrap();
                has_leading_zero_bits(&hash, header.target_zero_bits)
            })
            .unwrap();
        header.nonce = nonce;
        let hash = block_hash(&header).unwrap();
        let cumulative_work = snapshot.cumulative_work + work_for(header.target_zero_bits).unwrap();
        let block = Block {
            header: header.clone(),
            transactions: Vec::new(),
            hash: hash.clone(),
            cumulative_work,
        };
        let account = snapshot
            .accounts
            .entry(miner.to_owned())
            .or_insert(Account {
                balance: 0,
                nonce: 0,
            });
        account.balance += REWARD;
        snapshot.height = header.height;
        snapshot.current_hash = hash;
        snapshot.cumulative_work = cumulative_work;
        snapshot.headers.push(header);
        if snapshot.headers.len().is_multiple_of(10) {
            snapshot.target_zero_bits = retarget(&snapshot.headers, snapshot.target_zero_bits);
        }
        block
    }

    #[test]
    fn heavier_branch_reorganizes_and_recalculates_account_state() {
        let directory = std::env::temp_dir().join(format!(
            "orion-reorg-test-{}-{}",
            std::process::id(),
            now().unwrap()
        ));
        let chain = Blockchain::open_with_initial_bits(&directory, 1).unwrap();
        let canonical_miner = crypto::new_wallet();
        let fork_miner = crypto::new_wallet();
        for _ in 0..2 {
            let work = chain.work().unwrap();
            let block = mine_branch_block(
                &mut ChainSnapshot {
                    height: work.header.height - 1,
                    current_hash: work.header.previous_hash.clone(),
                    cumulative_work: chain.snapshot().cumulative_work,
                    target_zero_bits: chain.snapshot().target_zero_bits,
                    accounts: BTreeMap::new(),
                    headers: Vec::new(),
                },
                &canonical_miner.address,
            );
            chain.accept_block(block).unwrap();
        }
        assert_eq!(chain.snapshot().cumulative_work, 4);
        assert_eq!(chain.balance(&canonical_miner.address).balance, 2 * REWARD);

        let mut fork_snapshot = ChainSnapshot {
            height: 0,
            current_hash: hex::encode(blake3::hash(CHAIN_ID.as_bytes()).as_bytes()),
            cumulative_work: 0,
            target_zero_bits: chain.snapshot().target_zero_bits,
            accounts: BTreeMap::new(),
            headers: Vec::new(),
        };
        let branch: Vec<_> = (0..3)
            .map(|_| mine_branch_block(&mut fork_snapshot, &fork_miner.address))
            .collect();
        assert!(chain.accept_branch(branch.clone()).unwrap());
        assert_eq!(chain.snapshot().height, 3);
        assert_eq!(chain.snapshot().cumulative_work, 6);
        assert_eq!(chain.balance(&canonical_miner.address).balance, 0);
        assert_eq!(chain.balance(&fork_miner.address).balance, 3 * REWARD);
        assert!(!chain.accept_branch(branch[..2].to_vec()).unwrap());
        drop(chain);
        let reopened = Blockchain::open_with_initial_bits(&directory, 1).unwrap();
        assert_eq!(reopened.snapshot().height, 3);
        assert_eq!(reopened.snapshot().cumulative_work, 6);
        assert_eq!(reopened.balance(&fork_miner.address).balance, 3 * REWARD);
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn refuses_v1_state_without_a_v2_block_archive() {
        let directory = std::env::temp_dir().join(format!(
            "orion-v1-reject-test-{}-{}",
            std::process::id(),
            now().unwrap()
        ));
        fs::create_dir_all(&directory).unwrap();
        fs::write(
            directory.join("state.json"),
            br#"{"snapshot":{"height":0}}"#,
        )
        .unwrap();
        assert!(Blockchain::open(&directory).is_err());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn block_timestamp_must_not_precede_its_parent_or_exceed_future_drift() {
        let snapshot = ChainSnapshot {
            height: 1,
            current_hash: "parent".into(),
            cumulative_work: 2,
            target_zero_bits: 1,
            accounts: BTreeMap::new(),
            headers: vec![BlockHeader {
                height: 1,
                previous_hash: "genesis".into(),
                transaction_root: String::new(),
                timestamp: 100,
                target_zero_bits: 1,
                miner_address: "miner".into(),
                nonce: 0,
            }],
        };
        let mut block = Block {
            header: BlockHeader {
                height: 2,
                previous_hash: "parent".into(),
                transaction_root: transaction_root(&[]).unwrap(),
                timestamp: 99,
                target_zero_bits: 1,
                miner_address: "miner".into(),
                nonce: 0,
            },
            transactions: Vec::new(),
            hash: String::new(),
            cumulative_work: 4,
        };
        assert!(validate_block_shape(&snapshot, &block).is_err());

        block.header.timestamp = now().unwrap().saturating_add(121);
        assert!(validate_block_shape(&snapshot, &block).is_err());
    }
}
