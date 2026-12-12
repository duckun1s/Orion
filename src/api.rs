use crate::{
    blockchain::{self, Block, Blockchain, Transaction},
    crypto::{self, Wallet},
    network::Network,
    storage::restrict_file_permissions,
};
use axum::{
    extract::{Path, Query, Request, State},
    http::{header::AUTHORIZATION, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::Path as FsPath,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
};
use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};

#[derive(Clone)]
pub struct MinerStatus {
    pub running: Arc<AtomicBool>,
    pub hashes_per_second: Arc<AtomicU64>,
}

#[derive(Clone)]
pub struct AppState {
    pub chain: Arc<Blockchain>,
    pub network: Network,
    pub miner: MinerStatus,
    pub wallet: Wallet,
    pub wallet_directory: std::path::PathBuf,
    pub wallet_password: Arc<String>,
    pub insecure_empty_pass: bool,
    pub api_token: Arc<String>,
}

#[derive(Deserialize)]
pub struct SendRequest {
    pub recipient: String,
    pub amount_orn: String,
    #[serde(default)]
    pub memo: String,
}

#[derive(Deserialize)]
pub struct WorkQuery {
    pub miner_address: Option<String>,
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    pub limit: Option<usize>,
}

#[derive(Deserialize)]
pub struct SubmitWorkRequest {
    pub job_id: String,
    pub miner_address: String,
    pub nonce: u64,
    pub timestamp: u64,
}

#[derive(Serialize)]
struct BalanceResponse {
    address: String,
    balance_orn: String,
    balance_micro: u64,
    nonce: u64,
}

#[derive(Serialize)]
struct StatusResponse {
    height: u64,
    current_hash: String,
    cumulative_work: u128,
    difficulty_bits: u16,
    peers: usize,
    miner_running: bool,
    hashrate: u64,
}

#[derive(Serialize)]
struct WalletCreatedResponse {
    address: String,
}

pub fn create_api_token(data_dir: &FsPath) -> anyhow::Result<String> {
    fs::create_dir_all(data_dir)?;
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(|error| anyhow::anyhow!("{error}"))?;
    let token = hex::encode(random);
    let mut temporary_id = [0u8; 8];
    getrandom::fill(&mut temporary_id).map_err(|error| anyhow::anyhow!("{error}"))?;
    let temporary_path = data_dir.join(format!(".api-token-{}.tmp", hex::encode(temporary_id)));
    let token_path = data_dir.join("api.token");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary_path)?;
    restrict_file_permissions(&file, 0o600, "API token");
    let write_result = (|| {
        file.write_all(token.as_bytes())?;
        file.sync_all()?;
        drop(file);
        #[cfg(windows)]
        if token_path.exists() {
            fs::remove_file(&token_path)?;
        }
        fs::rename(&temporary_path, token_path)?;
        Ok::<_, anyhow::Error>(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(temporary_path);
    }
    write_result?;
    Ok(token)
}

pub async fn serve(state: AppState, address: SocketAddr) -> anyhow::Result<()> {
    if !address.ip().is_loopback() {
        anyhow::bail!("the Orion API may only bind to a loopback address");
    }
    let api_token = state.api_token.clone();
    let app = Router::new()
        .route("/wallet/new", post(create_wallet))
        .route("/balance/{address}", get(balance))
        .route("/block/latest", get(latest_block))
        .route("/block/hash/{hash}", get(block_by_hash))
        .route("/block/{height}", get(block_by_height))
        .route("/tx/{hash}", get(transaction_by_hash))
        .route("/address/{address}/txs", get(address_transactions))
        .route("/transaction/send", post(send_transaction))
        .route("/status", get(status))
        .route("/peers", get(peers))
        .route("/feed", get(feed))
        .route("/work", get(work))
        .route("/work/submit", post(submit_work))
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(1_048_576))
        .layer(middleware::from_fn_with_state(
            api_token,
            require_bearer_token,
        ))
        .layer(TraceLayer::new_for_http());
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("Orion API listening on http://{}", listener.local_addr()?);
    std::io::stdout().flush()?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn require_bearer_token(
    State(expected): State<Arc<String>>,
    request: Request,
    next: Next,
) -> Response {
    let public_read = request.method() == Method::GET
        && (matches!(request.uri().path(), "/status" | "/peers" | "/feed")
            || request.uri().path().starts_with("/balance/")
            || request.uri().path().starts_with("/block/")
            || request.uri().path().starts_with("/tx/")
            || request.uri().path().starts_with("/address/"));
    let authorized = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .is_some_and(|(scheme, token)| {
            scheme.eq_ignore_ascii_case("Bearer") && token_matches(token, expected.as_str())
        });
    if public_read || authorized {
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Bearer token required" })),
        )
            .into_response()
    }
}

fn token_matches(provided: &str, expected: &str) -> bool {
    let provided = provided.as_bytes();
    let expected = expected.as_bytes();
    provided.len() == expected.len()
        && provided
            .iter()
            .zip(expected)
            .fold(0u8, |difference, (left, right)| difference | (left ^ right))
            == 0
}

async fn create_wallet(
    State(state): State<AppState>,
) -> Result<Json<WalletCreatedResponse>, ApiError> {
    let wallet = crypto::create_encrypted_wallet(
        &state.wallet_directory,
        &state.wallet_password,
        state.insecure_empty_pass,
    )
    .map_err(ApiError::internal)?;
    Ok(Json(WalletCreatedResponse {
        address: wallet.address,
    }))
}

async fn balance(
    State(state): State<AppState>,
    Path(address): Path<String>,
) -> Result<Json<BalanceResponse>, ApiError> {
    let account = state.chain.balance(&address);
    Ok(Json(BalanceResponse {
        address,
        balance_orn: blockchain::format_amount(account.balance),
        balance_micro: account.balance,
        nonce: account.nonce,
    }))
}

async fn send_transaction(
    State(state): State<AppState>,
    Json(request): Json<SendRequest>,
) -> Result<Json<Transaction>, ApiError> {
    let account = state.chain.balance(&state.wallet.address);
    let amount = blockchain::parse_amount(&request.amount_orn)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    let tx = blockchain::make_transaction(
        &state.wallet,
        request.recipient,
        amount,
        account.nonce,
        request.memo,
    )
    .map_err(|error| ApiError::bad_request(error.to_string()))?;
    state
        .chain
        .add_transaction(tx.clone())
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    state
        .network
        .publish_transaction(tx.clone())
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(tx))
}

async fn status(State(state): State<AppState>) -> Json<StatusResponse> {
    let snapshot = state.chain.snapshot();
    Json(StatusResponse {
        height: snapshot.height,
        current_hash: snapshot.current_hash,
        cumulative_work: snapshot.cumulative_work,
        difficulty_bits: snapshot.target_zero_bits,
        peers: state.network.active_count(),
        miner_running: state.miner.running.load(Ordering::Relaxed),
        hashrate: state.miner.hashes_per_second.load(Ordering::Relaxed),
    })
}

async fn peers(State(state): State<AppState>) -> Json<Vec<String>> {
    Json(state.network.known_peers().await)
}

async fn feed(State(state): State<AppState>) -> Json<Vec<Transaction>> {
    Json(state.chain.feed(100))
}

async fn latest_block(State(state): State<AppState>) -> Result<Json<Block>, ApiError> {
    state
        .chain
        .latest_block()
        .map_err(ApiError::internal)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found("no complete block is available".into()))
}

async fn block_by_height(
    State(state): State<AppState>,
    Path(height): Path<u64>,
) -> Result<Json<Block>, ApiError> {
    state
        .chain
        .block_by_height(height)
        .map_err(ApiError::internal)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found("block is outside the retained history".into()))
}

async fn block_by_hash(
    State(state): State<AppState>,
    Path(hash): Path<String>,
) -> Result<Json<Block>, ApiError> {
    validate_hash(&hash)?;
    state
        .chain
        .block_by_hash(&hash)
        .map_err(ApiError::internal)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found("block hash was not found".into()))
}

async fn transaction_by_hash(
    State(state): State<AppState>,
    Path(hash): Path<String>,
) -> Result<Json<blockchain::TransactionRecord>, ApiError> {
    validate_hash(&hash)?;
    state
        .chain
        .transaction_by_hash(&hash)
        .map_err(ApiError::internal)?
        .map(Json)
        .ok_or_else(|| ApiError::not_found("transaction hash was not found".into()))
}

async fn address_transactions(
    State(state): State<AppState>,
    Path(address): Path<String>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<Vec<blockchain::TransactionRecord>>, ApiError> {
    state
        .chain
        .address_transactions(&address, query.limit.unwrap_or(100))
        .map(Json)
        .map_err(|error| ApiError::bad_request(error.to_string()))
}

fn validate_hash(hash: &str) -> Result<(), ApiError> {
    if hash.len() != 64 || hex::decode(hash).is_err() {
        return Err(ApiError::bad_request("invalid hash".into()));
    }
    Ok(())
}

async fn work(
    State(state): State<AppState>,
    Query(query): Query<WorkQuery>,
) -> Result<Json<blockchain::Work>, ApiError> {
    if let Some(address) = &query.miner_address {
        if address.len() != 68 || !address.starts_with("orn1") {
            return Err(ApiError::bad_request("invalid miner address".into()));
        }
    }
    let miner_address = query
        .miner_address
        .as_deref()
        .unwrap_or(&state.wallet.address);
    state
        .chain
        .work(miner_address)
        .map(Json)
        .map_err(ApiError::internal)
}

async fn submit_work(
    State(state): State<AppState>,
    Json(request): Json<SubmitWorkRequest>,
) -> Result<Json<Block>, ApiError> {
    let block = state
        .chain
        .submit_work(
            &request.job_id,
            &request.miner_address,
            request.nonce,
            request.timestamp,
        )
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    state
        .network
        .publish_block(block.clone())
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(block))
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: String) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message,
        }
    }

    fn internal(error: impl std::fmt::Display) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: error.to_string(),
        }
    }

    fn not_found(message: String) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}
