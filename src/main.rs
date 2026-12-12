mod api;
mod blockchain;
mod crypto;
mod network;
mod storage;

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
use storage::restrict_path_permissions;

#[derive(Debug, Parser)]
#[command(
    name = "orion-node",
    version,
    about = "Démarre un nœud Orion",
    long_about = "Crée ou déverrouille le portefeuille, rejoint le réseau automatiquement et lance le minage. L'API reste accessible uniquement depuis cet ordinateur.",
    after_help = "Lancement normal : ./orion-linux ou .\\orion.exe\nDonnées locales : ./orion-data\nAide sur une option : --help"
)]
struct Args {
    #[arg(long, help = "Désactive le minage")]
    no_mine: bool,
    #[arg(
        long,
        default_value_t = default_threads(),
        help = "Nombre de threads utilisés pour miner"
    )]
    threads: usize,
    #[arg(long = "peer", help = "Identifiant d'un pair initial (répétable)")]
    peers: Vec<String>,
    #[arg(long, help = "Limite les connexions aux pairs connus")]
    manual_peers_only: bool,
    #[arg(long, help = "Désactive la découverte sur le réseau local")]
    no_mdns: bool,
    #[arg(long, help = "Désactive la découverte Internet")]
    no_dht: bool,
    #[arg(
        long,
        default_value_t = 8080,
        help = "Port de l'API locale (0 = automatique)"
    )]
    api_port: u16,
    #[arg(
        long,
        default_value = "orion-data",
        help = "Répertoire des données locales"
    )]
    data_dir: PathBuf,
    #[arg(long, help = "Conserve tous les blocs")]
    archive: bool,
    #[arg(
        long,
        help = "Autorise un mot de passe vide (tests uniquement, dangereux)",
        help_heading = "Tests uniquement"
    )]
    insecure_empty_pass: bool,
}

fn default_threads() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if args.api_port != 0 && args.api_port < 1024 {
        anyhow::bail!("--api-port doit être 0 ou supérieur ou égal à 1024");
    }
    std::fs::create_dir_all(&args.data_dir).context("création du répertoire de données")?;
    restrict_path_permissions(&args.data_dir, 0o700, "data directory");
    let wallet_path = args.data_dir.join("wallet.json");
    let (wallet, wallet_password) =
        crypto::load_or_create_wallet(&wallet_path, args.insecure_empty_pass)?;
    println!("Adresse Orion : {}", wallet.address);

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
    println!("Identifiant de connexion : {}", net.node_id);
    println!(
        "Solde : {} ORN",
        blockchain::format_amount(chain.balance(&wallet.address).balance)
    );
    println!(
        "Réseau : recherche automatique en cours ({} connexion(s))",
        net.active_count()
    );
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
        println!("Minage : actif ({} threads)", args.threads);
    } else {
        println!("Minage : désactivé");
    }

    start_console_status(
        chain.clone(),
        net.clone(),
        wallet.address.clone(),
        miner.clone(),
    );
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
    let api_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), args.api_port);
    let mut api = tokio::spawn(api::serve(state, api_address));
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

fn start_console_status(
    chain: Arc<Blockchain>,
    network: network::Network,
    wallet_address: String,
    miner: MinerStatus,
) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            let snapshot = chain.snapshot();
            let mining = if miner.running.load(Ordering::Relaxed) {
                format!(
                    "actif ({:.2} MH/s)",
                    miner.hashes_per_second.load(Ordering::Relaxed) as f64 / 1_000_000.0
                )
            } else {
                "désactivé".to_owned()
            };
            println!(
                "État : bloc {}, solde {} ORN, {} connexion(s), minage {}",
                snapshot.height,
                blockchain::format_amount(chain.balance(&wallet_address).balance),
                network.active_count(),
                mining
            );
        }
    });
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
