mod api;
mod blockchain;
mod crypto;
mod network;

use anyhow::{Context, Result};
use api::{AppState, MinerStatus};
use blockchain::{block_hash, Blockchain};
use clap::Parser;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

#[derive(Debug, Parser)]
#[command(
    name = "orion-node",
    version,
    about = "Orion experimental cryptocurrency node"
)]
struct Args {
    #[arg(long)]
    no_mine: bool,
    #[arg(long, default_value_t = default_threads())]
    threads: usize,
    #[arg(long = "peer")]
    peers: Vec<String>,
    #[arg(
        long,
        help = "Only connect to explicitly supplied or previously trusted peers"
    )]
    manual_peers_only: bool,
    #[arg(long, help = "Disable local mDNS peer discovery")]
    no_mdns: bool,
    #[arg(long, help = "Disable global Mainline DHT peer discovery")]
    no_dht: bool,
    #[arg(long, default_value_t = default_api_address())]
    api_address: SocketAddr,
    #[arg(long, default_value = "orion-data")]
    data_dir: PathBuf,
    #[arg(long)]
    wallet_path: Option<PathBuf>,
    #[arg(long, help = "Retain the complete block history from genesis")]
    archive: bool,
    #[arg(
        long,
        help = "Allow an empty wallet password (unsafe; for automated tests only)"
    )]
    insecure_empty_pass: bool,
}

fn default_api_address() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)
}

fn default_threads() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let exe = std::env::current_exe().context("locating executable")?;
    let wallet_path = args.wallet_path.unwrap_or(
        exe.parent()
            .context("executable has no parent directory")?
            .join("wallet.json"),
    );
    let (wallet, wallet_password) =
        crypto::load_or_create_wallet(&wallet_path, args.insecure_empty_pass)?;
    println!("Wallet: {}", wallet.address);

    let chain = Arc::new(open_blockchain(&args.data_dir, args.archive)?);
    let api_token = api::create_api_token(&args.data_dir)?;
    let net = network::start(
        chain.clone(),
        &args.data_dir,
        &args.peers,
        args.manual_peers_only,
        args.no_mdns,
        args.no_dht,
    )
    .await?;
    println!("Iroh NodeID: {}", net.node_id);
    let do_mine = !args.no_mine && args.threads > 0;
    let miner = MinerStatus {
        running: Arc::new(AtomicBool::new(do_mine)),
        hashes_per_second: Arc::new(AtomicU64::new(0)),
    };
    if do_mine {
        start_mining(
            chain.clone(),
            net.clone(),
            wallet.address.clone(),
            args.threads,
            miner.clone(),
        );
        println!("Mining with {} worker threads", args.threads);
    } else {
        println!("Mining disabled");
    }

    let state = AppState {
        chain,
        network: net.clone(),
        miner: miner.clone(),
        wallet,
        wallet_directory: args.data_dir.join("wallets"),
        wallet_password: Arc::new(wallet_password),
        insecure_empty_pass: args.insecure_empty_pass,
        api_token: Arc::new(api_token),
    };
    let mut api = tokio::spawn(api::serve(state, args.api_address));
    let outcome = tokio::select! {
        result = &mut api => result.context("API task failed").and_then(|result| result),
        signal = tokio::signal::ctrl_c() => signal.context("waiting for shutdown signal"),
    };
    miner.running.store(false, Ordering::Relaxed);
    net.shutdown().await?;
    api.abort();
    outcome?;
    Ok(())
}

fn open_blockchain(data_dir: &std::path::Path, archive: bool) -> Result<Blockchain> {
    #[cfg(debug_assertions)]
    if let Ok(value) = std::env::var("ORION_TEST_INITIAL_BITS") {
        let bits: u16 = value
            .parse()
            .context("parsing test-only initial difficulty")?;
        return Blockchain::open_with_initial_bits_and_archive(data_dir, bits, archive);
    }
    Blockchain::open_with_archive(data_dir, archive)
}

fn start_mining(
    chain: Arc<Blockchain>,
    network: network::Network,
    miner_address: String,
    threads: usize,
    status: MinerStatus,
) {
    let total_hashes = Arc::new(AtomicU64::new(0));
    let running = status.running.clone();
    for worker_id in 0..threads {
        let chain = chain.clone();
        let network = network.clone();
        let miner_address = miner_address.clone();
        let total_hashes = total_hashes.clone();
        let running = running.clone();
        tokio::task::spawn_blocking(move || {
            let mut nonce = worker_id as u64;
            while running.load(Ordering::Relaxed) {
                let work = match chain.work(&miner_address) {
                    Ok(work) => work,
                    Err(_) => {
                        eprintln!("Mining work unavailable");
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                };
                let mut header = work.header.clone();
                let mut found = None;
                let mut hashes = 0u64;
                for _ in 0..50_000 {
                    if !running.load(Ordering::Relaxed) {
                        break;
                    }
                    header.nonce = nonce;
                    nonce = nonce.wrapping_add(threads as u64);
                    let hash = match block_hash(&header) {
                        Ok(hash) => hash,
                        Err(_) => {
                            eprintln!("Block hashing failed");
                            break;
                        }
                    };
                    hashes += 1;
                    if blockchain::has_leading_zero_bits(&hash, header.target_zero_bits) {
                        found = Some((header.nonce, work.timestamp()));
                        break;
                    }
                }
                total_hashes.fetch_add(hashes, Ordering::Relaxed);
                if let Some((nonce, timestamp)) = found {
                    match chain.submit_work(&work.job_id, &miner_address, nonce, timestamp) {
                        Ok(block) => {
                            let publish = network.clone();
                            tokio::spawn(async move {
                                if publish.publish_block(block).await.is_err() {
                                    eprintln!("Block broadcast failed");
                                }
                            });
                        }
                        Err(_) => eprintln!("Found work was stale or invalid"),
                    }
                }
            }
        });
    }

    let running = status.running.clone();
    let hashrate = status.hashes_per_second.clone();
    tokio::spawn(async move {
        let mut previous = total_hashes.load(Ordering::Relaxed);
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let current = total_hashes.load(Ordering::Relaxed);
            hashrate.store(current.saturating_sub(previous), Ordering::Relaxed);
            previous = current;
            println!(
                "Hashrate: {:.2} MH/s",
                hashrate.load(Ordering::Relaxed) as f64 / 1_000_000.0
            );
            if !running.load(Ordering::Relaxed) {
                break;
            }
        }
    });
}

trait WorkTimestamp {
    fn timestamp(&self) -> u64;
}

impl WorkTimestamp for blockchain::Work {
    fn timestamp(&self) -> u64 {
        self.header.timestamp
    }
}
