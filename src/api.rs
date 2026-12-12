use crate::{
    blockchain::{self, Block, Blockchain, Transaction},
    crypto::{self, Wallet},
    network::Network,
};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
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

pub async fn serve(state: AppState, address: SocketAddr) -> anyhow::Result<()> {
    if !address.ip().is_loopback() {
        anyhow::bail!("the Orion API may only bind to a loopback address");
    }
    let app = Router::new()
        .route("/wallet/new", post(create_wallet))
        .route("/balance/{address}", get(balance))
        .route("/transaction/send", post(send_transaction))
        .route("/status", get(status))
        .route("/peers", get(peers))
        .route("/feed", get(feed))
        .route("/work", get(work))
        .route("/work/submit", post(submit_work))
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(1_048_576))
        .layer(TraceLayer::new_for_http());
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("Orion API listening on http://{address}");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn create_wallet() -> Json<Wallet> {
    Json(crypto::new_wallet())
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
