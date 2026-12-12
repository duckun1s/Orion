use crate::crypto::{self, Wallet};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

pub const CHAIN_ID: &str = "ORION-EXPERIMENTAL-V3";
pub const REWARD: u64 = 1_000_000;
pub const MAX_MEMO_BYTES: usize = 1_024;
const MAX_TXS: usize = 128;
const MAX_MEMPOOL_TXS: usize = 1_024;
const WINDOW: usize = 50;
const PRUNE_WINDOW: usize = 100;
const INITIAL_BITS: u16 = 22;
const MAX_BLOCK_BYTES: usize = 2 * 1024 * 1024;
pub const SYNC_BATCH_MAX: usize = 4;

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

#[derive(Clone, Debug, Serialize)]
pub struct TransactionRecord {
    pub hash: String,
    pub transaction: Transaction,
    pub status: String,
    pub block_height: Option<u64>,
    pub confirmations: u64,
}

fn validate_state_snapshot(snapshot: &ChainSnapshot, initial_bits: u16) -> Result<()> {
    if snapshot.height == 0 {
        anyhow::ensure!(
            snapshot == &genesis_snapshot(initial_bits),
            "invalid genesis state snapshot"
        );
        return Ok(());
    }
    anyhow::ensure!(
        snapshot.headers.len() as u64 == snapshot.height,
        "snapshot header history does not match its height"
    );
    let mut validator = SyncHeaderValidator::with_initial_bits(initial_bits);
    let mut work = 0u128;
    let mut records = Vec::with_capacity(snapshot.headers.len());
    for header in &snapshot.headers {
        work = work
            .checked_add(work_for(header.target_zero_bits)?)
            .ok_or_else(|| anyhow!("cumulative work overflow"))?;
        records.push(SyncHeader {
            header: header.clone(),
            hash: block_hash(header)?,
            cumulative_work: work,
        });
    }
    validator.validate_page(1, &records)?;
    let expected = validator.snapshot_at(snapshot.height)?;
    anyhow::ensure!(
        snapshot.current_hash == expected.current_hash
            && snapshot.cumulative_work == expected.cumulative_work
            && snapshot.target_zero_bits == expected.target_zero_bits,
        "snapshot metadata does not match its header history"
    );
    let header = snapshot
        .headers
        .last()
        .ok_or_else(|| anyhow!("snapshot has no tip header"))?;
    anyhow::ensure!(
        accounts_root(&snapshot.accounts) == header.state_root,
        "snapshot accounts do not match the committed state root"
    );
    Ok(())
}

fn validate_checkpoint(checkpoint: &ChainSnapshot, initial_bits: u16) -> Result<()> {
    validate_state_snapshot(checkpoint, initial_bits)
}

fn next_target(headers: &[BlockHeader], initial_bits: u16) -> u16 {
    let mut target = initial_bits;
    for end in (10..=headers.len()).step_by(10) {
        target = retarget(&headers[..end], target);
    }
    target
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
        let mut bytes = b"ORION-TX-V3\0".to_vec();
        bytes.extend(serde_json::to_vec(&payload)?);
        Ok(bytes)
    }

    fn id(&self) -> Result<String> {
        Ok(hex::encode(
            blake3::hash(&serde_json::to_vec(self)?).as_bytes(),
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub previous_hash: String,
    pub transaction_root: String,
    pub state_root: String,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncHeader {
    pub header: BlockHeader,
    pub hash: String,
    pub cumulative_work: u128,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    checkpoint: ChainSnapshot,
    blocks: VecDeque<Block>,
    mempool: Vec<Transaction>,
    jobs: BTreeMap<String, Work>,
    initial_bits: u16,
    block_offsets: Vec<u64>,
    archive: bool,
}

pub struct Blockchain {
    data_dir: PathBuf,
    inner: Mutex<Inner>,
}

impl Blockchain {
    #[cfg(test)]
    pub fn open(data_dir: &Path) -> Result<Self> {
        Self::open_with_archive(data_dir, false)
    }

    pub fn open_with_archive(data_dir: &Path, archive: bool) -> Result<Self> {
        Self::open_with_initial_bits_and_archive(data_dir, INITIAL_BITS, archive)
    }

    #[cfg(test)]
    pub(crate) fn open_with_initial_bits(data_dir: &Path, initial_bits: u16) -> Result<Self> {
        Self::open_with_initial_bits_and_archive(data_dir, initial_bits, false)
    }

    pub(crate) fn open_with_initial_bits_and_archive(
        data_dir: &Path,
        initial_bits: u16,
        archive: bool,
    ) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        let state_path = data_dir.join("state.json");
        let archive_path = data_dir.join("blocks.jsonl");
        let checkpoint_path = data_dir.join("checkpoint.json");
        let reorg_path = data_dir.join("reorg_in_progress");
        let prune_path = data_dir.join("prune_in_progress");
        let fast_sync_path = data_dir.join("fast_sync_in_progress");
        if !archive_path.exists() && state_path.exists() {
            return Err(anyhow!(
                "V1 state cannot be migrated safely: back up and remove the old data directory to start Orion V2"
            ));
        }
        let persisted = if state_path.exists() {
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
            Some(persisted)
        } else {
            None
        };
        let checkpoint = load_checkpoint(
            data_dir,
            &checkpoint_path,
            &archive_path,
            initial_bits,
            prune_path.exists() || fast_sync_path.exists(),
        )?;
        if archive && checkpoint.height > 0 {
            return Err(anyhow!(
                "archive mode must be enabled before pruning begins"
            ));
        }
        let (snapshot, blocks, block_offsets) = if archive_path.exists() {
            replay_archive(
                &archive_path,
                initial_bits,
                &checkpoint,
                if reorg_path.exists() || prune_path.exists() || fast_sync_path.exists() {
                    None
                } else {
                    persisted.as_ref().map(|state| &state.snapshot)
                },
            )?
        } else {
            File::create(&archive_path).context("creating canonical block archive")?;
            if persisted
                .as_ref()
                .is_some_and(|state| state.snapshot.height > 0)
            {
                return Err(anyhow!(
                    "state snapshot is ahead of the empty canonical block archive"
                ));
            }
            if checkpoint.height > 0 {
                return Err(anyhow!("checkpoint is ahead of the empty block store"));
            }
            (checkpoint.clone(), VecDeque::new(), Vec::new())
        };
        if checkpoint_path.exists() || checkpoint.height > 0 {
            validate_checkpoint(&checkpoint, initial_bits)?;
        }
        let chain = Self {
            data_dir: data_dir.to_path_buf(),
            inner: Mutex::new(Inner {
                snapshot,
                checkpoint,
                blocks,
                mempool: Vec::new(),
                jobs: BTreeMap::new(),
                initial_bits,
                block_offsets,
                archive,
            }),
        };
        {
            let mut inner = chain.inner.lock().expect("chain mutex poisoned");
            chain.prune_locked(&mut inner)?;
        }
        chain.persist()?;
        if reorg_path.exists() {
            fs::remove_file(reorg_path).context("clearing recovered reorganization marker")?;
        }
        for marker in [prune_path, fast_sync_path] {
            if marker.exists() {
                fs::remove_file(marker).context("clearing recovered chain update marker")?;
            }
        }
        let pending_checkpoint = data_dir.join("checkpoint.pending.json");
        if pending_checkpoint.exists() {
            fs::remove_file(pending_checkpoint).context("clearing recovered pending checkpoint")?;
        }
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

    pub fn latest_block(&self) -> Result<Option<Block>> {
        let inner = self.inner.lock().expect("chain mutex poisoned");
        read_stored_block(
            &self.data_dir.join("blocks.jsonl"),
            &inner,
            inner.snapshot.height,
        )
    }

    pub fn block_by_height(&self, height: u64) -> Result<Option<Block>> {
        let inner = self.inner.lock().expect("chain mutex poisoned");
        read_stored_block(&self.data_dir.join("blocks.jsonl"), &inner, height)
    }

    pub fn block_by_hash(&self, hash: &str) -> Result<Option<Block>> {
        let inner = self.inner.lock().expect("chain mutex poisoned");
        let mut archive = File::open(self.data_dir.join("blocks.jsonl"))
            .context("opening block archive for hash lookup")?;
        for offset in inner.block_offsets.iter().rev() {
            let block = read_archived_block(&mut archive, *offset)?;
            if block.hash.eq_ignore_ascii_case(hash) {
                return Ok(Some(block));
            }
        }
        Ok(None)
    }

    pub fn transaction_by_hash(&self, hash: &str) -> Result<Option<TransactionRecord>> {
        let inner = self.inner.lock().expect("chain mutex poisoned");
        for transaction in &inner.mempool {
            if transaction_hash(transaction)?.eq_ignore_ascii_case(hash) {
                return Ok(Some(TransactionRecord {
                    hash: transaction_hash(transaction)?,
                    transaction: transaction.clone(),
                    status: "pending".to_owned(),
                    block_height: None,
                    confirmations: 0,
                }));
            }
        }
        let mut archive = File::open(self.data_dir.join("blocks.jsonl"))
            .context("opening block archive for transaction lookup")?;
        for (index, offset) in inner.block_offsets.iter().enumerate().rev() {
            let block = read_archived_block(&mut archive, *offset)?;
            for transaction in block.transactions.iter().rev() {
                let transaction_id = transaction_hash(transaction)?;
                if transaction_id.eq_ignore_ascii_case(hash) {
                    return Ok(Some(TransactionRecord {
                        hash: transaction_id,
                        transaction: transaction.clone(),
                        status: "confirmed".to_owned(),
                        block_height: Some(inner.checkpoint.height + index as u64 + 1),
                        confirmations: inner.snapshot.height
                            - (inner.checkpoint.height + index as u64 + 1)
                            + 1,
                    }));
                }
            }
        }
        Ok(None)
    }

    pub fn address_transactions(
        &self,
        address: &str,
        limit: usize,
    ) -> Result<Vec<TransactionRecord>> {
        validate_address(address)?;
        let limit = limit.min(1_000);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let inner = self.inner.lock().expect("chain mutex poisoned");
        let mut records = Vec::new();
        for transaction in inner
            .mempool
            .iter()
            .filter(|transaction| transaction.sender == address || transaction.recipient == address)
            .rev()
        {
            records.push(TransactionRecord {
                hash: transaction_hash(transaction)?,
                transaction: transaction.clone(),
                status: "pending".to_owned(),
                block_height: None,
                confirmations: 0,
            });
            if records.len() >= limit {
                return Ok(records);
            }
        }
        let mut archive = File::open(self.data_dir.join("blocks.jsonl"))
            .context("opening block archive for address history")?;
        for (index, offset) in inner.block_offsets.iter().enumerate().rev() {
            let block = read_archived_block(&mut archive, *offset)?;
            let height = inner.checkpoint.height + index as u64 + 1;
            for transaction in block.transactions.iter().rev().filter(|transaction| {
                transaction.sender == address || transaction.recipient == address
            }) {
                records.push(TransactionRecord {
                    hash: transaction_hash(transaction)?,
                    transaction: transaction.clone(),
                    status: "confirmed".to_owned(),
                    block_height: Some(height),
                    confirmations: inner.snapshot.height - height + 1,
                });
                if records.len() >= limit {
                    return Ok(records);
                }
            }
        }
        Ok(records)
    }

    pub fn export_sync_page(
        &self,
        start_height: u64,
        limit: usize,
    ) -> Result<(u64, u128, Vec<Block>)> {
        if start_height == 0 || limit == 0 || limit > SYNC_BATCH_MAX {
            return Err(anyhow!("invalid block export range"));
        }
        let inner = self.inner.lock().expect("chain mutex poisoned");
        if start_height > inner.snapshot.height {
            return Ok((
                inner.snapshot.height,
                inner.snapshot.cumulative_work,
                Vec::new(),
            ));
        }
        let checkpoint_height = inner.checkpoint.height;
        if start_height <= checkpoint_height {
            return Err(anyhow!("requested block was pruned"));
        }
        let start = usize::try_from(start_height - checkpoint_height - 1)
            .context("block height exceeds platform range")?;
        let end = start.saturating_add(limit).min(inner.block_offsets.len());
        let height = inner.snapshot.height;
        let cumulative_work = inner.snapshot.cumulative_work;
        let mut archive = File::open(self.data_dir.join("blocks.jsonl"))
            .context("opening canonical block archive for export")?;
        let mut blocks = Vec::with_capacity(end.saturating_sub(start));
        for offset in &inner.block_offsets[start..end] {
            archive.seek(SeekFrom::Start(*offset))?;
            let mut line = Vec::new();
            BufReader::new(&mut archive).read_until(b'\n', &mut line)?;
            let block = serde_json::from_slice(&line).context("decoding archived block")?;
            blocks.push(block);
        }
        Ok((height, cumulative_work, blocks))
    }

    pub fn export_header_page(
        &self,
        start_height: u64,
        limit: usize,
    ) -> Result<(u64, u128, Vec<SyncHeader>)> {
        if start_height == 0 || limit == 0 || limit > 256 {
            return Err(anyhow!("invalid header export range"));
        }
        let inner = self.inner.lock().expect("chain mutex poisoned");
        let tip = inner.snapshot.height;
        let start = usize::try_from(start_height - 1).context("header height exceeds range")?;
        if start_height > tip {
            return Ok((tip, inner.snapshot.cumulative_work, Vec::new()));
        }
        let end = start
            .saturating_add(limit)
            .min(inner.snapshot.headers.len());
        let mut work = 0u128;
        let mut records = Vec::with_capacity(end.saturating_sub(start));
        for (index, header) in inner.snapshot.headers.iter().take(end).enumerate() {
            work = work
                .checked_add(work_for(header.target_zero_bits)?)
                .ok_or_else(|| anyhow!("cumulative work overflow"))?;
            if index >= start {
                records.push(SyncHeader {
                    header: header.clone(),
                    hash: block_hash(header)?,
                    cumulative_work: work,
                });
            }
        }
        Ok((tip, inner.snapshot.cumulative_work, records))
    }

    pub fn export_state_snapshot(&self, height: u64) -> Result<ChainSnapshot> {
        let inner = self.inner.lock().expect("chain mutex poisoned");
        if height < inner.checkpoint.height || height > inner.snapshot.height {
            return Err(anyhow!(
                "requested state snapshot is outside retained history"
            ));
        }
        let mut snapshot = inner.checkpoint.clone();
        if height == snapshot.height {
            return Ok(snapshot);
        }
        let start = usize::try_from(snapshot.height + 1 - inner.checkpoint.height)
            .context("snapshot height exceeds platform range")?;
        let end = usize::try_from(height - inner.checkpoint.height)
            .context("snapshot height exceeds platform range")?;
        let mut archive = File::open(self.data_dir.join("blocks.jsonl"))?;
        for offset in &inner.block_offsets[start - 1..end] {
            archive.seek(SeekFrom::Start(*offset))?;
            let mut line = Vec::new();
            BufReader::new(&mut archive).read_until(b'\n', &mut line)?;
            let block: Block = serde_json::from_slice(&line)?;
            apply_block(&mut snapshot, &block)?;
        }
        Ok(snapshot)
    }

    pub fn install_fast_sync(
        &self,
        headers: &[SyncHeader],
        anchor_height: u64,
        anchor_accounts: BTreeMap<String, Account>,
        blocks: &[Block],
        expected_tip: u64,
        expected_work: u128,
    ) -> Result<bool> {
        let initial_bits = self
            .inner
            .lock()
            .expect("chain mutex poisoned")
            .initial_bits;
        let mut header_validator = SyncHeaderValidator::with_initial_bits(initial_bits);
        if !headers.is_empty() {
            header_validator.validate_page(1, headers)?;
        }
        if header_validator.tip() != (expected_tip, expected_work) {
            return Err(anyhow!("peer headers do not match advertised chain tip"));
        }
        anyhow::ensure!(
            anchor_height <= expected_tip,
            "snapshot anchor is beyond the advertised tip"
        );
        if !self.is_archive() {
            anyhow::ensure!(
                anchor_height == expected_tip.saturating_sub(WINDOW as u64),
                "fast-sync snapshot is not at the expected retained-window boundary"
            );
        }
        let mut checkpoint = header_validator.snapshot_at(anchor_height)?;
        checkpoint.accounts = anchor_accounts;
        if anchor_height == 0 {
            anyhow::ensure!(
                checkpoint.accounts.is_empty(),
                "genesis snapshot contains account data"
            );
        } else {
            let committed_root = checkpoint
                .headers
                .last()
                .ok_or_else(|| anyhow!("state snapshot anchor has no header"))?
                .state_root
                .clone();
            anyhow::ensure!(
                accounts_root(&checkpoint.accounts) == committed_root,
                "snapshot accounts do not match the committed state root"
            );
        }
        let mut validator = SyncValidator::from_snapshot(checkpoint.clone(), initial_bits)?;
        if blocks.len() as u64 != expected_tip.saturating_sub(anchor_height) {
            return Err(anyhow!("peer sent an incomplete fast-sync block window"));
        }
        if !blocks.is_empty() {
            validator.validate_page(anchor_height + 1, blocks)?;
        }
        if validator.tip() != (expected_tip, expected_work) {
            return Err(anyhow!(
                "fast-sync block window does not reach advertised tip"
            ));
        }
        if self.inner.lock().expect("chain mutex poisoned").archive && anchor_height > 0 {
            return Err(anyhow!(
                "archive mode requires a peer that can provide the full block history"
            ));
        }

        let candidate = validator.snapshot;
        let mut inner = self.inner.lock().expect("chain mutex poisoned");
        if candidate.cumulative_work <= inner.snapshot.cumulative_work {
            return Ok(false);
        }
        let fork_height = inner
            .snapshot
            .headers
            .iter()
            .zip(&candidate.headers)
            .take_while(|(left, right)| left == right)
            .count() as u64;
        if inner.snapshot.height.saturating_sub(fork_height) > WINDOW as u64 {
            return Err(anyhow!(
                "fast-sync fork point is outside the retained reorganization window"
            ));
        }

        let included: std::collections::BTreeSet<_> = blocks
            .iter()
            .flat_map(|block| block.transactions.iter())
            .filter_map(|tx| tx.id().ok())
            .collect();
        let mut pending = inner.mempool.clone();
        pending.extend(
            inner
                .blocks
                .iter()
                .filter(|block| block.header.height > fork_height)
                .flat_map(|block| block.transactions.iter().cloned()),
        );
        let mut mempool = Vec::new();
        for tx in pending {
            if !tx.id().is_ok_and(|id| included.contains(&id))
                && mempool.len() < MAX_MEMPOOL_TXS
                && validate_pool_transaction(&candidate, &mempool, &tx).is_ok()
            {
                mempool.push(tx);
            }
        }

        let canonical_path = self.data_dir.join("blocks.jsonl");
        let staged_path = self.data_dir.join("fast-sync-incoming.jsonl");
        let (block_offsets, retained_blocks) = write_fast_sync_archive(&staged_path, blocks)?;
        let pending_path = self.data_dir.join("checkpoint.pending.json");
        atomic_json(
            &pending_path,
            &PersistedState {
                chain_id: CHAIN_ID.to_owned(),
                initial_bits,
                snapshot: checkpoint.clone(),
            },
        )?;
        let marker_path = self.data_dir.join("fast_sync_in_progress");
        File::create(&marker_path)
            .context("creating fast-sync installation marker")?
            .sync_all()
            .context("syncing fast-sync installation marker")?;
        fs::rename(&staged_path, &canonical_path)
            .context("installing fast-synchronized block window")?;
        inner.snapshot = candidate;
        inner.checkpoint = checkpoint;
        inner.blocks = retained_blocks;
        inner.block_offsets = block_offsets;
        inner.mempool = mempool;
        inner.jobs.clear();
        self.persist_locked(&inner)?;
        fs::remove_file(marker_path).context("clearing fast-sync installation marker")?;
        fs::remove_file(pending_path).context("clearing pending fast-sync checkpoint")?;
        Ok(true)
    }

    pub fn is_archive(&self) -> bool {
        self.inner.lock().expect("chain mutex poisoned").archive
    }

    #[cfg(test)]
    pub fn replace_from_archive(
        &self,
        candidate_path: &Path,
        expected_tip: Option<(u64, u128)>,
    ) -> Result<bool> {
        if candidate_path == self.data_dir.join("blocks.jsonl") {
            return Err(anyhow!("candidate archive must be a separate file"));
        }
        let initial_bits = self
            .inner
            .lock()
            .expect("chain mutex poisoned")
            .initial_bits;
        let (candidate_snapshot, candidate_blocks, candidate_offsets) = replay_archive(
            candidate_path,
            initial_bits,
            &genesis_snapshot(initial_bits),
            None,
        )?;
        if expected_tip.is_some_and(|(height, work)| {
            candidate_snapshot.height != height || candidate_snapshot.cumulative_work != work
        }) {
            return Err(anyhow!(
                "candidate archive does not match the advertised chain tip"
            ));
        }
        let mut inner = self.inner.lock().expect("chain mutex poisoned");
        if candidate_snapshot.cumulative_work <= inner.snapshot.cumulative_work {
            return Ok(false);
        }

        let canonical_path = self.data_dir.join("blocks.jsonl");
        let fork_height = common_prefix_height(&canonical_path, candidate_path)?;
        let mut mempool = inner.mempool.clone();
        let mut old_archive = BufReader::new(File::open(&canonical_path)?);
        let mut old_height = 0u64;
        let mut old_line = Vec::new();
        loop {
            old_line.clear();
            if old_archive.read_until(b'\n', &mut old_line)? == 0 {
                break;
            }
            old_height += 1;
            if old_height <= fork_height {
                continue;
            }
            let block: Block = serde_json::from_slice(&old_line)
                .context("decoding old canonical block during reorganization")?;
            for tx in block.transactions {
                if mempool.len() >= MAX_MEMPOOL_TXS {
                    break;
                }
                if validate_pool_transaction(&candidate_snapshot, &mempool, &tx).is_ok() {
                    mempool.push(tx);
                }
            }
            if mempool.len() >= MAX_MEMPOOL_TXS {
                break;
            }
        }

        let marker_path = self.data_dir.join("reorg_in_progress");
        let marker = File::create(&marker_path).context("creating reorganization marker")?;
        marker.sync_all().context("syncing reorganization marker")?;
        fs::rename(candidate_path, &canonical_path)
            .context("installing validated synchronized archive")?;
        inner.snapshot = candidate_snapshot;
        inner.blocks = candidate_blocks;
        inner.block_offsets = candidate_offsets;
        inner.mempool = mempool;
        inner.jobs.clear();
        self.persist_locked(&inner)?;
        fs::remove_file(marker_path).context("clearing reorganization marker")?;
        Ok(true)
    }

    pub fn sync_header_validator(&self) -> SyncHeaderValidator {
        let initial_bits = self
            .inner
            .lock()
            .expect("chain mutex poisoned")
            .initial_bits;
        SyncHeaderValidator::with_initial_bits(initial_bits)
    }

    pub fn add_transaction(&self, tx: Transaction) -> Result<()> {
        let mut inner = self.inner.lock().expect("chain mutex poisoned");
        validate_pool_transaction(&inner.snapshot, &inner.mempool, &tx)?;
        inner.mempool.push(tx);
        Ok(())
    }

    pub fn create_and_add_transaction(
        &self,
        wallet: &Wallet,
        recipient: String,
        amount: u64,
        memo: String,
    ) -> Result<Transaction> {
        let mut inner = self.inner.lock().expect("chain mutex poisoned");
        let confirmed_nonce = inner
            .snapshot
            .accounts
            .get(&wallet.address)
            .map_or(0, |account| account.nonce);
        let pending_count = u64::try_from(
            inner
                .mempool
                .iter()
                .filter(|transaction| transaction.sender == wallet.address)
                .count(),
        )
        .context("pending transaction count exceeds nonce range")?;
        let nonce = confirmed_nonce
            .checked_add(pending_count)
            .ok_or_else(|| anyhow!("nonce overflow"))?;
        let transaction = make_transaction(wallet, recipient, amount, nonce, memo)?;
        validate_pool_transaction(&inner.snapshot, &inner.mempool, &transaction)?;
        inner.mempool.push(transaction.clone());
        Ok(transaction)
    }

    pub fn work(&self, miner_address: &str) -> Result<Work> {
        validate_address(miner_address)?;
        let mut inner = self.inner.lock().expect("chain mutex poisoned");
        let timestamp = now()?;
        let transactions: Vec<_> = inner.mempool.iter().take(MAX_TXS).cloned().collect();
        let resulting_accounts =
            execute_block_accounts(&inner.snapshot.accounts, &transactions, miner_address)?;
        let header = BlockHeader {
            height: inner.snapshot.height + 1,
            previous_hash: inner.snapshot.current_hash.clone(),
            transaction_root: transaction_root(&transactions)?,
            state_root: accounts_root(&resulting_accounts),
            timestamp,
            target_zero_bits: inner.snapshot.target_zero_bits,
            miner_address: miner_address.to_owned(),
            nonce: 0,
        };
        let mut bytes = b"ORION-WORK-V3\0".to_vec();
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
        if work.header.miner_address != miner_address {
            return Err(anyhow!("miner address does not match the work job"));
        }
        let mut header = work.header;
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
        let block_offset = append_archive_block(&self.data_dir.join("blocks.jsonl"), &block)?;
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
        inner.block_offsets.push(block_offset);
        while inner.blocks.len() > WINDOW {
            inner.blocks.pop_front();
        }
        self.prune_locked(&mut inner)?;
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

        let mut candidate = replay_archive_prefix(
            &self.data_dir.join("blocks.jsonl"),
            inner.initial_bits,
            &inner.checkpoint,
            fork_height,
        )?;
        if candidate.current_hash != *fork_hash {
            return Err(anyhow!("branch does not connect to the retained chain"));
        }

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
            let accounts = execute_block_accounts(
                &candidate.accounts,
                &block.transactions,
                &block.header.miner_address,
            )?;
            if accounts_root(&accounts) != block.header.state_root {
                return Err(anyhow!("invalid state root in branch"));
            }
            candidate.accounts = accounts;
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
        let marker_path = self.data_dir.join("reorg_in_progress");
        let marker = File::create(&marker_path).context("creating reorganization marker")?;
        marker.sync_all().context("syncing reorganization marker")?;
        let block_offsets = rewrite_archive(
            &self.data_dir.join("blocks.jsonl"),
            inner.checkpoint.height,
            fork_height,
            &branch,
        )?;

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
                && inner.mempool.len() < MAX_MEMPOOL_TXS
                && validate_pool_transaction(&candidate, &inner.mempool, &tx).is_ok()
            {
                inner.mempool.push(tx);
            }
        }
        inner.snapshot = candidate;
        inner.blocks = replacement_blocks;
        inner.block_offsets = block_offsets;
        inner.jobs.clear();
        self.prune_locked(&mut inner)?;
        self.persist_locked(&inner)?;
        fs::remove_file(marker_path).context("clearing reorganization marker")?;
        Ok(true)
    }

    fn persist(&self) -> Result<()> {
        let inner = self.inner.lock().expect("chain mutex poisoned");
        self.persist_locked(&inner)
    }

    fn prune_locked(&self, inner: &mut Inner) -> Result<()> {
        if inner.archive || inner.block_offsets.len() <= PRUNE_WINDOW {
            return Ok(());
        }
        let remove_count = inner.block_offsets.len() - PRUNE_WINDOW;
        let archive_path = self.data_dir.join("blocks.jsonl");
        let mut archive = File::open(&archive_path)?;
        let mut checkpoint = inner.checkpoint.clone();
        for offset in inner.block_offsets.iter().take(remove_count) {
            archive.seek(SeekFrom::Start(*offset))?;
            let mut line = Vec::new();
            BufReader::new(&mut archive).read_until(b'\n', &mut line)?;
            let block: Block = serde_json::from_slice(&line)
                .context("decoding block while advancing pruning checkpoint")?;
            apply_block(&mut checkpoint, &block)?;
        }
        let retained_offset = inner.block_offsets[remove_count];
        let pending_path = self.data_dir.join("checkpoint.pending.json");
        atomic_json(
            &pending_path,
            &PersistedState {
                chain_id: CHAIN_ID.to_owned(),
                initial_bits: inner.initial_bits,
                snapshot: checkpoint.clone(),
            },
        )?;
        let marker_path = self.data_dir.join("prune_in_progress");
        File::create(&marker_path)
            .context("creating pruning marker")?
            .sync_all()
            .context("syncing pruning marker")?;
        rewrite_archive_suffix(&archive_path, retained_offset)?;
        inner.checkpoint = checkpoint;
        inner.block_offsets = inner.block_offsets[remove_count..]
            .iter()
            .map(|offset| offset - retained_offset)
            .collect();
        self.persist_locked(inner)?;
        fs::remove_file(marker_path).context("clearing pruning marker")?;
        fs::remove_file(pending_path).context("clearing pending checkpoint")?;
        Ok(())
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
            &self.data_dir.join("checkpoint.json"),
            &PersistedState {
                chain_id: CHAIN_ID.to_owned(),
                initial_bits: inner.initial_bits,
                snapshot: inner.checkpoint.clone(),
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

fn load_checkpoint(
    data_dir: &Path,
    checkpoint_path: &Path,
    archive_path: &Path,
    initial_bits: u16,
    update_in_progress: bool,
) -> Result<ChainSnapshot> {
    let pending_path = data_dir.join("checkpoint.pending.json");
    let pending = if update_in_progress && pending_path.exists() {
        let value: PersistedState =
            serde_json::from_slice(&fs::read(&pending_path).context("reading pending checkpoint")?)
                .context("invalid pending checkpoint")?;
        Some(value)
    } else {
        None
    };
    if let Some(pending) = pending {
        if pending.chain_id != CHAIN_ID || pending.initial_bits != initial_bits {
            return Err(anyhow!("pending checkpoint belongs to another chain"));
        }
        let first_height = read_first_archive_height(archive_path)?;
        if first_height == Some(pending.snapshot.height.saturating_add(1)) {
            return Ok(pending.snapshot);
        }
    }
    if checkpoint_path.exists() {
        let persisted: PersistedState =
            serde_json::from_slice(&fs::read(checkpoint_path).context("reading checkpoint.json")?)
                .context("invalid checkpoint.json")?;
        if persisted.chain_id != CHAIN_ID || persisted.initial_bits != initial_bits {
            return Err(anyhow!("checkpoint belongs to another chain configuration"));
        }
        Ok(persisted.snapshot)
    } else {
        Ok(genesis_snapshot(initial_bits))
    }
}

fn read_first_archive_height(path: &Path) -> Result<Option<u64>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut line = Vec::new();
    BufReader::new(file).read_until(b'\n', &mut line)?;
    if line.is_empty() {
        return Ok(None);
    }
    let block: Block =
        serde_json::from_slice(&line).context("decoding first stored block header")?;
    Ok(Some(block.header.height))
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

pub struct SyncValidator {
    snapshot: ChainSnapshot,
}

pub struct SyncHeaderValidator {
    snapshot: ChainSnapshot,
    initial_bits: u16,
}

impl SyncHeaderValidator {
    fn with_initial_bits(initial_bits: u16) -> Self {
        Self {
            snapshot: genesis_snapshot(initial_bits),
            initial_bits,
        }
    }

    pub fn validate_page(&mut self, start_height: u64, headers: &[SyncHeader]) -> Result<()> {
        if headers.is_empty() || start_height != self.snapshot.height.saturating_add(1) {
            return Err(anyhow!("non-contiguous header synchronization page"));
        }
        for record in headers {
            apply_header(&mut self.snapshot, record)?;
        }
        Ok(())
    }

    pub fn snapshot_at(&self, height: u64) -> Result<ChainSnapshot> {
        if height > self.snapshot.height {
            return Err(anyhow!("requested header height is unavailable"));
        }
        let mut snapshot = self.snapshot.clone();
        snapshot
            .headers
            .truncate(usize::try_from(height).context("header height exceeds platform range")?);
        if let Some(record) = snapshot.headers.last() {
            snapshot.height = height;
            snapshot.current_hash = block_hash(record)?;
            snapshot.cumulative_work =
                snapshot.headers.iter().try_fold(0u128, |work, header| {
                    work.checked_add(work_for(header.target_zero_bits)?)
                        .ok_or_else(|| anyhow!("cumulative work overflow"))
                })?;
            snapshot.target_zero_bits = next_target(&snapshot.headers, self.initial_bits);
        } else {
            snapshot = genesis_snapshot(self.initial_bits);
        }
        Ok(snapshot)
    }

    pub fn tip(&self) -> (u64, u128) {
        (self.snapshot.height, self.snapshot.cumulative_work)
    }
}

impl SyncValidator {
    pub fn from_snapshot(snapshot: ChainSnapshot, initial_bits: u16) -> Result<Self> {
        validate_state_snapshot(&snapshot, initial_bits)?;
        Ok(Self { snapshot })
    }

    pub fn validate_page(&mut self, start_height: u64, blocks: &[Block]) -> Result<()> {
        if blocks.is_empty() || start_height != self.snapshot.height.saturating_add(1) {
            return Err(anyhow!("non-contiguous chain synchronization page"));
        }
        let mut candidate = self.snapshot.clone();
        for block in blocks {
            apply_block(&mut candidate, block).with_context(|| {
                format!("invalid synchronized block at {}", block.header.height)
            })?;
        }
        self.snapshot = candidate;
        Ok(())
    }

    pub fn tip(&self) -> (u64, u128) {
        (self.snapshot.height, self.snapshot.cumulative_work)
    }
}

fn replay_archive(
    path: &Path,
    initial_bits: u16,
    checkpoint: &ChainSnapshot,
    cached_snapshot: Option<&ChainSnapshot>,
) -> Result<(ChainSnapshot, VecDeque<Block>, Vec<u64>)> {
    let file = File::open(path).context("opening canonical block archive")?;
    let mut snapshot = checkpoint.clone();
    if checkpoint.height == 0 && checkpoint != &genesis_snapshot(initial_bits) {
        return Err(anyhow!("invalid genesis checkpoint"));
    }
    let mut window = VecDeque::new();
    let mut offsets = Vec::new();
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut index = checkpoint.height;
    loop {
        let offset = reader
            .stream_position()
            .context("locating block in canonical archive")?;
        line.clear();
        if reader
            .read_until(b'\n', &mut line)
            .context("reading canonical block archive")?
            == 0
        {
            break;
        }
        offsets.push(offset);
        let line = std::str::from_utf8(&line).context("block archive is not UTF-8")?;
        let line = line.trim_end_matches('\n');
        if line.is_empty() {
            return Err(anyhow!("empty line in canonical block archive"));
        }
        let block: Block = serde_json::from_str(line)
            .with_context(|| format!("invalid archived block at height {}", index + 1))?;
        apply_block(&mut snapshot, &block)
            .with_context(|| format!("invalid archived block at height {}", index + 1))?;
        if cached_snapshot
            .is_some_and(|cached| cached.height == snapshot.height && cached != &snapshot)
        {
            return Err(anyhow!(
                "cached state does not match the canonical archive at height {}",
                snapshot.height
            ));
        }
        window.push_back(block);
        if window.len() > WINDOW {
            window.pop_front();
        }
        index += 1;
    }
    if cached_snapshot.is_some_and(|cached| cached.height > snapshot.height) {
        return Err(anyhow!(
            "cached state is ahead of the canonical block archive"
        ));
    }
    Ok((snapshot, window, offsets))
}

fn replay_archive_prefix(
    path: &Path,
    initial_bits: u16,
    checkpoint: &ChainSnapshot,
    height: u64,
) -> Result<ChainSnapshot> {
    let mut snapshot = checkpoint.clone();
    if checkpoint.height == 0 && checkpoint != &genesis_snapshot(initial_bits) {
        return Err(anyhow!("invalid genesis checkpoint"));
    }
    if height < checkpoint.height {
        return Err(anyhow!("fork point is below the retained checkpoint"));
    }
    if height == 0 {
        return Ok(snapshot);
    }
    let file = File::open(path).context("opening block archive for fork replay")?;
    for (index, line) in BufReader::new(file).lines().enumerate() {
        if snapshot.height == height {
            break;
        }
        let line = line.context("reading block archive for fork replay")?;
        let block: Block = serde_json::from_str(&line).with_context(|| {
            format!(
                "invalid archived block at height {}",
                checkpoint.height + index as u64 + 1
            )
        })?;
        apply_block(&mut snapshot, &block)
            .with_context(|| format!("invalid archived block at height {}", index + 1))?;
    }
    if snapshot.height != height {
        return Err(anyhow!(
            "canonical archive does not contain fork height {height}"
        ));
    }
    Ok(snapshot)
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
    let accounts = execute_block_accounts(
        &snapshot.accounts,
        &block.transactions,
        &block.header.miner_address,
    )?;
    if accounts_root(&accounts) != block.header.state_root {
        return Err(anyhow!("invalid block state root"));
    }
    snapshot.accounts = accounts;
    snapshot.height = block.header.height;
    snapshot.current_hash = block.hash.clone();
    snapshot.cumulative_work = block.cumulative_work;
    snapshot.headers.push(block.header.clone());
    if snapshot.headers.len().is_multiple_of(10) {
        snapshot.target_zero_bits = retarget(&snapshot.headers, snapshot.target_zero_bits);
    }
    Ok(())
}

fn apply_header(snapshot: &mut ChainSnapshot, record: &SyncHeader) -> Result<()> {
    let header = &record.header;
    anyhow::ensure!(
        header.height == snapshot.height + 1,
        "invalid synchronized header height"
    );
    anyhow::ensure!(
        header.previous_hash == snapshot.current_hash,
        "invalid synchronized header parent"
    );
    anyhow::ensure!(
        header.target_zero_bits == snapshot.target_zero_bits && header.target_zero_bits <= 127,
        "invalid synchronized header difficulty"
    );
    anyhow::ensure!(
        header.timestamp <= now()?.saturating_add(120),
        "block timestamp is too far in the future"
    );
    anyhow::ensure!(
        !snapshot
            .headers
            .last()
            .is_some_and(|parent| header.timestamp < parent.timestamp),
        "block timestamp precedes its parent"
    );
    anyhow::ensure!(
        hex::decode(&header.transaction_root).is_ok_and(|bytes| bytes.len() == 32)
            && hex::decode(&header.state_root).is_ok_and(|bytes| bytes.len() == 32),
        "invalid synchronized header commitment"
    );
    validate_address(&header.miner_address)?;
    let hash = block_hash(header)?;
    anyhow::ensure!(
        record.hash == hash && has_leading_zero_bits(&hash, header.target_zero_bits),
        "invalid synchronized header proof of work"
    );
    let expected_work = snapshot
        .cumulative_work
        .checked_add(work_for(header.target_zero_bits)?)
        .ok_or_else(|| anyhow!("cumulative work overflow"))?;
    anyhow::ensure!(
        record.cumulative_work == expected_work,
        "invalid synchronized header cumulative work"
    );
    snapshot.height = header.height;
    snapshot.current_hash = hash;
    snapshot.cumulative_work = expected_work;
    snapshot.headers.push(header.clone());
    if snapshot.headers.len().is_multiple_of(10) {
        snapshot.target_zero_bits = retarget(&snapshot.headers, snapshot.target_zero_bits);
    }
    Ok(())
}

fn execute_block_accounts(
    accounts: &BTreeMap<String, Account>,
    transactions: &[Transaction],
    miner_address: &str,
) -> Result<BTreeMap<String, Account>> {
    let mut resulting_accounts = accounts.clone();
    for tx in transactions {
        apply_transaction(&mut resulting_accounts, tx)?;
    }
    let miner = resulting_accounts
        .entry(miner_address.to_owned())
        .or_insert(Account {
            balance: 0,
            nonce: 0,
        });
    miner.balance = miner
        .balance
        .checked_add(REWARD)
        .ok_or_else(|| anyhow!("miner balance overflow"))?;
    Ok(resulting_accounts)
}

fn accounts_root(accounts: &BTreeMap<String, Account>) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(b"ORION-STATE-ROOT-V1\0");
    for (address, account) in accounts {
        hash.update(&(address.len() as u64).to_le_bytes());
        hash.update(address.as_bytes());
        hash.update(&account.balance.to_le_bytes());
        hash.update(&account.nonce.to_le_bytes());
    }
    hex::encode(hash.finalize().as_bytes())
}

fn append_archive_block(path: &Path, block: &Block) -> Result<u64> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .context("opening canonical block archive for append")?;
    let offset = file.metadata()?.len();
    serde_json::to_writer(&mut file, block).context("serializing canonical block")?;
    file.write_all(b"\n")
        .context("writing canonical block separator")?;
    file.sync_all().context("syncing canonical block archive")?;
    Ok(offset)
}

fn read_stored_block(path: &Path, inner: &Inner, height: u64) -> Result<Option<Block>> {
    if height <= inner.checkpoint.height || height > inner.snapshot.height {
        return Ok(None);
    }
    let index = usize::try_from(height - inner.checkpoint.height - 1)
        .context("block height exceeds platform range")?;
    let offset = inner
        .block_offsets
        .get(index)
        .ok_or_else(|| anyhow!("stored block index does not cover the requested height"))?;
    let mut archive = File::open(path).context("opening block archive for height lookup")?;
    read_archived_block(&mut archive, *offset).map(Some)
}

fn read_archived_block(archive: &mut File, offset: u64) -> Result<Block> {
    archive.seek(SeekFrom::Start(offset))?;
    let mut line = Vec::new();
    if BufReader::new(archive).read_until(b'\n', &mut line)? == 0 {
        return Err(anyhow!("block archive ended before the requested offset"));
    }
    serde_json::from_slice(&line).context("decoding block from archive")
}

fn write_fast_sync_archive(path: &Path, blocks: &[Block]) -> Result<(Vec<u64>, VecDeque<Block>)> {
    let mut file = File::create(path).context("creating fast-sync block archive")?;
    let mut offsets = Vec::with_capacity(blocks.len());
    let mut retained = VecDeque::new();
    for block in blocks {
        offsets.push(file.stream_position()?);
        serde_json::to_writer(&mut file, block).context("serializing fast-sync block")?;
        file.write_all(b"\n")
            .context("writing fast-sync block separator")?;
        retained.push_back(block.clone());
    }
    file.sync_all().context("syncing fast-sync block archive")?;
    while retained.len() > WINDOW {
        retained.pop_front();
    }
    Ok((offsets, retained))
}

fn rewrite_archive(
    path: &Path,
    base_height: u64,
    fork_height: u64,
    branch: &[Block],
) -> Result<Vec<u64>> {
    let temp_path = path.with_extension("jsonl.tmp");
    let input = File::open(path).context("opening block archive for reorganization")?;
    let mut output = File::create(&temp_path).context("creating reorganized block archive")?;
    let mut copied_height = base_height;
    let mut block_offsets = Vec::new();
    for (index, line) in BufReader::new(input).lines().enumerate() {
        let height = base_height + index as u64 + 1;
        if height > fork_height {
            break;
        }
        let line = line.context("reading block archive during reorganization")?;
        block_offsets.push(output.stream_position()?);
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
        block_offsets.push(output.stream_position()?);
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
    Ok(block_offsets)
}

fn rewrite_archive_suffix(path: &Path, start_offset: u64) -> Result<()> {
    let temp_path = path.with_extension("jsonl.tmp");
    let mut input = File::open(path).context("opening block archive for pruning")?;
    input.seek(SeekFrom::Start(start_offset))?;
    let mut output = File::create(&temp_path).context("creating pruned block archive")?;
    std::io::copy(&mut input, &mut output).context("copying retained block archive")?;
    output.sync_all().context("syncing pruned block archive")?;
    fs::rename(&temp_path, path).context("installing pruned block archive")?;
    Ok(())
}

#[cfg(test)]
fn common_prefix_height(left_path: &Path, right_path: &Path) -> Result<u64> {
    let mut left = BufReader::new(File::open(left_path)?);
    let mut right = BufReader::new(File::open(right_path)?);
    let mut left_line = Vec::new();
    let mut right_line = Vec::new();
    let mut common = 0u64;
    loop {
        left_line.clear();
        right_line.clear();
        let left_read = left.read_until(b'\n', &mut left_line)?;
        let right_read = right.read_until(b'\n', &mut right_line)?;
        if left_read == 0 || right_read == 0 {
            break;
        }
        let left_block: Block = serde_json::from_slice(&left_line)
            .context("decoding current chain while comparing archives")?;
        let right_block: Block = serde_json::from_slice(&right_line)
            .context("decoding candidate chain while comparing archives")?;
        if left_block.hash != right_block.hash {
            break;
        }
        common += 1;
    }
    Ok(common)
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
    if mempool.len() >= MAX_MEMPOOL_TXS {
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
    let mut bytes = b"ORION-BLOCK-V3\0".to_vec();
    bytes.extend(serde_json::to_vec(header)?);
    Ok(hex::encode(blake3::hash(&bytes).as_bytes()))
}

pub fn transaction_hash(transaction: &Transaction) -> Result<String> {
    transaction.id()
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
    hash.update(b"ORION-TX-ROOT-V3\0");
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
        serde_json::to_vec(block)?.len() <= MAX_BLOCK_BYTES,
        "block exceeds maximum serialized size"
    );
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
        let work = chain.work(&miner.address).unwrap();
        let mut header = work.header.clone();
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
        assert_eq!(
            block.header.state_root,
            accounts_root(&chain.snapshot().accounts)
        );
        assert_eq!(block.cumulative_work, 2);
        assert_eq!(chain.snapshot().cumulative_work, 2);
        let reused_nonce =
            make_transaction(&sender, recipient.address.clone(), 1_000, 0, String::new()).unwrap();
        assert!(chain.add_transaction(reused_nonce).is_err());
        drop(chain);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_a_burst_of_signed_double_spends_with_the_same_nonce() {
        let directory = std::env::temp_dir().join(format!(
            "orion-double-spend-test-{}-{}",
            std::process::id(),
            now().unwrap()
        ));
        let chain = Blockchain::open_with_initial_bits(&directory, 1).unwrap();
        let sender = crypto::new_wallet();
        let recipient = format!("orn1{}", "1".repeat(64));
        chain.inner.lock().unwrap().snapshot.accounts.insert(
            sender.address.clone(),
            Account {
                balance: 1_000_000,
                nonce: 0,
            },
        );
        chain
            .add_transaction(make_transaction(&sender, recipient, 1_000, 0, String::new()).unwrap())
            .unwrap();

        for index in 1..=100 {
            let competing_recipient = format!("orn1{index:064x}");
            let competing = make_transaction(
                &sender,
                competing_recipient,
                1_000,
                0,
                format!("competing-{index}"),
            )
            .unwrap();
            assert!(chain.add_transaction(competing).is_err());
        }
        assert_eq!(chain.inner.lock().unwrap().mempool.len(), 1);
        drop(chain);
        fs::remove_dir_all(directory).unwrap();
    }

    fn mine_branch_block(snapshot: &mut ChainSnapshot, miner: &str) -> Block {
        let resulting_accounts = execute_block_accounts(&snapshot.accounts, &[], miner).unwrap();
        let mut header = BlockHeader {
            height: snapshot.height + 1,
            previous_hash: snapshot.current_hash.clone(),
            transaction_root: transaction_root(&[]).unwrap(),
            state_root: accounts_root(&resulting_accounts),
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
        snapshot.accounts = resulting_accounts;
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
            let mut candidate = chain.snapshot();
            let block = mine_branch_block(&mut candidate, &canonical_miner.address);
            chain.accept_block(block).unwrap();
        }
        assert_eq!(chain.snapshot().cumulative_work, 4);
        assert_eq!(chain.balance(&canonical_miner.address).balance, 2 * REWARD);
        let old_cache = fs::read(directory.join("state.json")).unwrap();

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
        fs::write(directory.join("state.json"), old_cache).unwrap();
        File::create(directory.join("reorg_in_progress")).unwrap();
        drop(chain);
        let reopened = Blockchain::open_with_initial_bits(&directory, 1).unwrap();
        assert_eq!(reopened.snapshot().height, 3);
        assert_eq!(reopened.snapshot().cumulative_work, 6);
        assert_eq!(reopened.balance(&fork_miner.address).balance, 3 * REWARD);
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reorganization_requeues_transactions_missing_from_the_new_branch() {
        let directory = std::env::temp_dir().join(format!(
            "orion-mempool-reorg-test-{}-{}",
            std::process::id(),
            now().unwrap()
        ));
        let chain = Blockchain::open_with_initial_bits(&directory, 1).unwrap();
        let sender = crypto::new_wallet();
        let recipient = crypto::new_wallet();
        let old_miner = crypto::new_wallet();
        let fork_miner = crypto::new_wallet();

        let first_block = mine_branch_block(&mut genesis_snapshot(1), &sender.address);
        chain.accept_block(first_block.clone()).unwrap();

        let tx = make_transaction(
            &sender,
            recipient.address.clone(),
            900_000,
            0,
            String::new(),
        )
        .unwrap();
        chain.add_transaction(tx.clone()).unwrap();
        let work = chain.work(&old_miner.address).unwrap();
        let mut header = work.header.clone();
        let nonce = (0..u64::MAX)
            .find(|nonce| {
                header.nonce = *nonce;
                let hash = block_hash(&header).unwrap();
                has_leading_zero_bits(&hash, header.target_zero_bits)
            })
            .unwrap();
        chain
            .submit_work(
                &work.job_id,
                &old_miner.address,
                nonce,
                work.header.timestamp,
            )
            .unwrap();
        let (_, _, exported) = chain.export_sync_page(2, 1).unwrap();
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].header.height, 2);

        let mut fork_snapshot =
            replay_archive_prefix(&directory.join("blocks.jsonl"), 1, &genesis_snapshot(1), 1)
                .unwrap();
        let fork: Vec<_> = (0..2)
            .map(|_| mine_branch_block(&mut fork_snapshot, &fork_miner.address))
            .collect();
        let candidate_path = directory.join("candidate.jsonl");
        let mut candidate = File::create(&candidate_path).unwrap();
        for block in std::iter::once(&first_block).chain(fork.iter()) {
            serde_json::to_writer(&mut candidate, block).unwrap();
            candidate.write_all(b"\n").unwrap();
        }
        candidate.sync_all().unwrap();
        assert!(chain
            .replace_from_archive(&candidate_path, Some((3, 6)))
            .unwrap());
        let requeued = chain.work(&fork_miner.address).unwrap().transactions;
        assert_eq!(requeued.len(), 1);
        assert_eq!(requeued[0].id().unwrap(), tx.id().unwrap());

        drop(chain);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn sync_validator_rejects_bad_pages_without_advancing() {
        let mut validator = SyncValidator {
            snapshot: genesis_snapshot(1),
        };
        let mut snapshot = genesis_snapshot(1);
        let miner = crypto::new_wallet();
        let first = mine_branch_block(&mut snapshot, &miner.address);
        let mut invalid = first.clone();
        invalid.cumulative_work += 1;
        assert!(validator.validate_page(1, &[invalid]).is_err());
        assert_eq!(validator.tip(), (0, 0));
        validator.validate_page(1, &[first]).unwrap();
        assert_eq!(validator.tip(), (1, 2));
    }

    #[test]
    fn default_pruning_advances_a_verified_checkpoint_and_reopens() {
        let directory = std::env::temp_dir().join(format!(
            "orion-prune-{}-{}",
            std::process::id(),
            now().unwrap()
        ));
        let chain = Blockchain::open_with_initial_bits(&directory, 1).unwrap();
        let miner = format!("orn1{}", "f".repeat(64));
        let mut mining_snapshot = genesis_snapshot(1);
        for _ in 0..101 {
            let block = mine_branch_block(&mut mining_snapshot, &miner);
            chain.accept_block(block).unwrap();
        }
        assert_eq!(chain.snapshot().height, 101);
        assert_eq!(
            fs::read_to_string(directory.join("blocks.jsonl"))
                .unwrap()
                .lines()
                .count(),
            PRUNE_WINDOW
        );
        let checkpoint: PersistedState =
            serde_json::from_slice(&fs::read(directory.join("checkpoint.json")).unwrap()).unwrap();
        assert_eq!(checkpoint.snapshot.height, 1);
        drop(chain);

        let reopened = Blockchain::open_with_initial_bits(&directory, 1).unwrap();
        assert_eq!(reopened.snapshot().height, 101);
        assert_eq!(
            reopened.snapshot().cumulative_work,
            mining_snapshot.cumulative_work
        );
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn fast_sync_rejects_a_snapshot_that_disagrees_with_its_header_root() {
        let directory = std::env::temp_dir().join(format!(
            "orion-fast-sync-{}-{}",
            std::process::id(),
            now().unwrap()
        ));
        let chain = Blockchain::open_with_initial_bits(&directory, 1).unwrap();
        let miner = format!("orn1{}", "f".repeat(64));
        let mut remote = genesis_snapshot(1);
        let mut anchor_accounts = BTreeMap::new();
        let mut blocks = Vec::new();
        for _ in 0..51 {
            let block = mine_branch_block(&mut remote, &miner);
            if block.header.height == 1 {
                anchor_accounts = remote.accounts.clone();
            }
            blocks.push(block);
        }
        let mut work = 0u128;
        let headers: Vec<_> = remote
            .headers
            .iter()
            .map(|header| {
                work += work_for(header.target_zero_bits).unwrap();
                SyncHeader {
                    header: header.clone(),
                    hash: block_hash(header).unwrap(),
                    cumulative_work: work,
                }
            })
            .collect();
        let account = anchor_accounts.get_mut(&miner).unwrap();
        account.balance += 1;
        assert!(chain
            .install_fast_sync(
                &headers,
                1,
                anchor_accounts,
                &blocks[1..],
                remote.height,
                remote.cumulative_work,
            )
            .is_err());
        assert_eq!(chain.snapshot().height, 0);
        drop(chain);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn block_with_a_forged_state_root_is_rejected_after_valid_proof_of_work() {
        let initial = genesis_snapshot(1);
        let mut mining_snapshot = initial.clone();
        let miner = crypto::new_wallet();
        let mut block = mine_branch_block(&mut mining_snapshot, &miner.address);
        block.header.state_root = "00".repeat(32);
        block.header.nonce = (0..u64::MAX)
            .find(|nonce| {
                block.header.nonce = *nonce;
                let hash = block_hash(&block.header).unwrap();
                has_leading_zero_bits(&hash, block.header.target_zero_bits)
            })
            .unwrap();
        block.hash = block_hash(&block.header).unwrap();

        let mut validation_snapshot = initial;
        let error = apply_block(&mut validation_snapshot, &block).unwrap_err();
        assert!(error.to_string().contains("invalid block state root"));
    }

    #[test]
    fn accounts_root_commits_to_zero_balance_accounts_and_nonces() {
        let address = crypto::new_wallet().address;
        let empty_root = accounts_root(&BTreeMap::new());
        let mut accounts = BTreeMap::from([(
            address.clone(),
            Account {
                balance: 0,
                nonce: 0,
            },
        )]);
        let zero_account_root = accounts_root(&accounts);
        assert_ne!(empty_root, zero_account_root);

        accounts.get_mut(&address).unwrap().nonce = 1;
        let nonce_root = accounts_root(&accounts);
        assert_ne!(zero_account_root, nonce_root);

        accounts.get_mut(&address).unwrap().balance = 1;
        assert_ne!(nonce_root, accounts_root(&accounts));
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
                state_root: String::new(),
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
                state_root: String::new(),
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
