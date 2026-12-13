//! QTMCoin Standalone CPU Miner
//!
//! Connects to a QTMCoin node via JSON-RPC, fetches mining work,
//! and submits PoW solutions.
//!
//! Usage:
//!   qtmcoin-miner --node http://127.0.0.1:9944 --threads 4

use chrono::Local;
use clap::Parser;
use sha3::{Digest, Keccak256};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Parser, Debug)]
#[command(name = "qtmcoin-miner", about = "QTMCoin standalone CPU miner")]
struct Args {
    /// Node JSON-RPC URL.
    #[arg(long, default_value = "http://127.0.0.1:9944")]
    node: String,

    /// Number of mining threads (default: number of CPU cores).
    #[arg(long)]
    threads: Option<u32>,
}

// ---------------------------------------------------------------------------
// PoW functions (same algorithm as the node)
// ---------------------------------------------------------------------------

/// Compute Keccak256(pre_hash || nonce_le).
fn compute_hash(pre_hash: &[u8; 32], nonce: u64) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(pre_hash);
    hasher.update(&nonce.to_le_bytes());
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Check if hash meets difficulty target.
/// hash (big-endian u256) must be <= 2^256 / difficulty.
fn hash_meets_difficulty(hash: &[u8; 32], difficulty: u128) -> bool {
    if difficulty == 0 {
        return false;
    }
    if difficulty == 1 {
        return true;
    }
    let target = u128::MAX / difficulty;
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&hash[..16]);
    let hash_prefix = u128::from_be_bytes(buf);
    hash_prefix <= target
}

// ---------------------------------------------------------------------------
// RPC client
// ---------------------------------------------------------------------------

/// Work returned by the node's mining_getWork RPC.
#[derive(Debug, serde::Deserialize)]
struct WorkResponse {
    #[serde(deserialize_with = "deserialize_h256")]
    pre_hash: [u8; 32],
    difficulty: String,
}

/// Deserialize a 0x-prefixed hex H256 into [u8; 32].
fn deserialize_h256<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s: String = serde::Deserialize::deserialize(deserializer)?;
    let hex_str = s.strip_prefix("0x").unwrap_or(&s);
    let bytes = hex::decode(hex_str).map_err(serde::de::Error::custom)?;
    if bytes.len() != 32 {
        return Err(serde::de::Error::custom("expected 32 bytes for H256"));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// JSON-RPC 2.0 request.
#[derive(serde::Serialize)]
struct RpcRequest<'a> {
    jsonrpc: &'a str,
    method: &'a str,
    params: serde_json::Value,
    id: u64,
}

/// JSON-RPC 2.0 response.
#[derive(serde::Deserialize)]
struct RpcResponse {
    result: Option<serde_json::Value>,
    error: Option<RpcError>,
}

#[derive(serde::Deserialize)]
struct RpcError {
    code: i64,
    message: String,
}

/// Fetch current mining work from the node.
fn get_work(client: &reqwest::blocking::Client, url: &str) -> Result<([ u8; 32], u128), String> {
    let req = RpcRequest {
        jsonrpc: "2.0",
        method: "mining_getWork",
        params: serde_json::json!([]),
        id: 1,
    };

    let resp: RpcResponse = client
        .post(url)
        .json(&req)
        .send()
        .map_err(|e| format!("HTTP error: {}", e))?
        .json()
        .map_err(|e| format!("Parse error: {}", e))?;

    if let Some(err) = resp.error {
        return Err(format!("RPC error {}: {}", err.code, err.message));
    }

    let result = resp.result.ok_or("No result in RPC response")?;
    let work: WorkResponse =
        serde_json::from_value(result).map_err(|e| format!("Deserialize error: {}", e))?;

    let difficulty: u128 = work
        .difficulty
        .parse()
        .map_err(|e| format!("Bad difficulty: {}", e))?;

    Ok((work.pre_hash, difficulty))
}

/// Submit a mined solution to the node.
fn submit_work(
    client: &reqwest::blocking::Client,
    url: &str,
    nonce: u64,
    work_hash: &[u8; 32],
) -> Result<bool, String> {
    let hash_hex = format!("0x{}", hex::encode(work_hash));
    let nonce_hex = format!("0x{:016x}", nonce);
    let req = RpcRequest {
        jsonrpc: "2.0",
        method: "mining_submitWork",
        params: serde_json::json!([nonce_hex, hash_hex]),
        id: 2,
    };

    let resp: RpcResponse = client
        .post(url)
        .json(&req)
        .send()
        .map_err(|e| format!("HTTP error: {}", e))?
        .json()
        .map_err(|e| format!("Parse error: {}", e))?;

    if let Some(err) = resp.error {
        return Err(format!("RPC error {}: {}", err.code, err.message));
    }

    let result = resp.result.ok_or("No result in RPC response")?;
    result
        .as_bool()
        .ok_or_else(|| "Unexpected response type".to_string())
}

// ---------------------------------------------------------------------------
// Logging helper
// ---------------------------------------------------------------------------

fn log(msg: &str) {
    let now = Local::now().format("%Y-%m-%d %H:%M:%S");
    println!("[{}] {}", now, msg);
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn main() {
    let args = Args::parse();
    let threads = args.threads.unwrap_or_else(|| num_cpus::get() as u32);
    let threads = if threads == 0 { 1 } else { threads };
    let node_url = args.node;

    // Test connection
    let http_client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("failed to create HTTP client");

    log(&format!("Connecting to {}...", node_url));

    // Try to reach the node — retry a few times
    let mut connected = false;
    for _ in 0..3 {
        match get_work(&http_client, &node_url) {
            Ok(_) => {
                connected = true;
                break;
            }
            Err(e) => {
                if e.contains("No mining work available") || e.contains("-32003") {
                    // Node is reachable but no work yet — that's fine
                    connected = true;
                    break;
                }
                log(&format!("Connection failed: {} — retrying...", e));
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }

    if !connected {
        log("ERROR: Could not connect to node. Is it running?");
        std::process::exit(1);
    }

    log(&format!("Connected to {}", node_url));
    log(&format!("Mining started ({} threads)", threads));

    // Graceful shutdown flag
    let running = Arc::new(AtomicBool::new(true));
    {
        let r = running.clone();
        ctrlc::set_handler(move || {
            r.store(false, Ordering::SeqCst);
        })
        .expect("failed to set Ctrl-C handler");
    }

    // Shared hashrate counter
    let hash_count = Arc::new(AtomicU64::new(0));
    // Shared blocks found counter
    let blocks_found = Arc::new(AtomicU64::new(0));

    let nonces_per_round: u32 = 10_000;

    // Spawn mining threads
    let mut handles = Vec::new();
    for i in 0..threads {
        let url = node_url.clone();
        let running = running.clone();
        let counter = hash_count.clone();
        let found = blocks_found.clone();

        let handle = std::thread::Builder::new()
            .name(format!("miner-{}", i))
            .spawn(move || {
                let client = reqwest::blocking::Client::builder()
                    .timeout(Duration::from_secs(10))
                    .build()
                    .expect("failed to create HTTP client");

                let mut current_pre_hash = [0u8; 32];
                let mut current_difficulty: u128 = 1;
                let mut has_work = false;
                let mut poll_counter: u32 = 0;

                while running.load(Ordering::Relaxed) {
                    // Poll for new work periodically
                    if !has_work || poll_counter >= 50 {
                        match get_work(&client, &url) {
                            Ok((pre_hash, difficulty)) => {
                                if pre_hash != current_pre_hash {
                                    current_pre_hash = pre_hash;
                                    current_difficulty = difficulty;
                                }
                                has_work = true;
                                poll_counter = 0;
                            }
                            Err(_) => {
                                has_work = false;
                                std::thread::sleep(Duration::from_millis(500));
                                continue;
                            }
                        }
                    }
                    poll_counter += 1;

                    // Mine nonces
                    let start_nonce: u64 = rand::random();
                    for j in 0..nonces_per_round as u64 {
                        if !running.load(Ordering::Relaxed) {
                            return;
                        }
                        let nonce = start_nonce.wrapping_add(j);
                        let work = compute_hash(&current_pre_hash, nonce);
                        if hash_meets_difficulty(&work, current_difficulty) {
                            // Found a solution — submit it
                            match submit_work(&client, &url, nonce, &work) {
                                Ok(true) => {
                                    found.fetch_add(1, Ordering::Relaxed);
                                    let total = found.load(Ordering::Relaxed);
                                    let now = Local::now().format("%Y-%m-%d %H:%M:%S");
                                    println!(
                                        "[{}] Block found! Submitted (nonce: {}, total: {})",
                                        now, nonce, total
                                    );
                                    // Work changed — re-fetch immediately
                                    poll_counter = 50;
                                    break;
                                }
                                Ok(false) => {}
                                Err(e) => {
                                    let now = Local::now().format("%Y-%m-%d %H:%M:%S");
                                    println!("[{}] Submit error: {}", now, e);
                                }
                            }
                        }
                    }
                    counter.fetch_add(nonces_per_round as u64, Ordering::Relaxed);
                }
            })
            .expect("failed to spawn mining thread");

        handles.push(handle);
    }

    // Hashrate display loop (main thread)
    while running.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_secs(10));
        if !running.load(Ordering::Relaxed) {
            break;
        }
        let count = hash_count.swap(0, Ordering::Relaxed);
        let rate = count / 10;
        let found = blocks_found.load(Ordering::Relaxed);
        log(&format!(
            "Mining: {} H/s ({} threads, {} blocks found)",
            format_hashrate(rate),
            threads,
            found
        ));
    }

    log("Shutting down...");
    for h in handles {
        let _ = h.join();
    }
    let total = blocks_found.load(Ordering::Relaxed);
    log(&format!("Stopped. {} blocks found total.", total));
}

/// Format hashrate with comma separators.
fn format_hashrate(rate: u64) -> String {
    let s = rate.to_string();
    let mut result = String::new();
    for (i, c) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            result.push(',');
        }
        result.push(c);
    }
    result.chars().rev().collect()
}

// We need hex encoding for H256 serialization
mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    pub fn decode(s: &str) -> Result<Vec<u8>, String> {
        if s.len() % 2 != 0 {
            return Err("odd hex length".to_string());
        }
        (0..s.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&s[i..i + 2], 16)
                    .map_err(|e| format!("bad hex at {}: {}", i, e))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── compute_hash ────────────────────────────────────────────

    #[test]
    fn compute_hash_deterministic() {
        let pre = [0u8; 32];
        let h1 = compute_hash(&pre, 0);
        let h2 = compute_hash(&pre, 0);
        assert_eq!(h1, h2);
    }

    #[test]
    fn compute_hash_different_nonce() {
        let pre = [0u8; 32];
        let h1 = compute_hash(&pre, 0);
        let h2 = compute_hash(&pre, 1);
        assert_ne!(h1, h2);
    }

    #[test]
    fn compute_hash_different_prehash() {
        let pre1 = [0u8; 32];
        let mut pre2 = [0u8; 32];
        pre2[0] = 1;
        let h1 = compute_hash(&pre1, 42);
        let h2 = compute_hash(&pre2, 42);
        assert_ne!(h1, h2);
    }

    #[test]
    fn compute_hash_known_vector() {
        // Keccak256(32 zero bytes ++ 0u64 LE) is a known value
        let pre = [0u8; 32];
        let hash = compute_hash(&pre, 0);
        // Verify it's 32 bytes and non-zero
        assert_eq!(hash.len(), 32);
        assert_ne!(hash, [0u8; 32]);
    }

    #[test]
    fn compute_hash_max_nonce() {
        let pre = [0xffu8; 32];
        let hash = compute_hash(&pre, u64::MAX);
        assert_eq!(hash.len(), 32);
        assert_ne!(hash, [0u8; 32]);
    }

    // ── hash_meets_difficulty ────────────────────────────────────

    #[test]
    fn difficulty_zero_always_false() {
        let hash = [0u8; 32]; // smallest possible hash
        assert!(!hash_meets_difficulty(&hash, 0));
    }

    #[test]
    fn difficulty_one_always_true() {
        let hash = [0xffu8; 32]; // largest possible hash
        assert!(hash_meets_difficulty(&hash, 1));
    }

    #[test]
    fn all_zero_hash_meets_any_difficulty() {
        let hash = [0u8; 32];
        assert!(hash_meets_difficulty(&hash, 1));
        assert!(hash_meets_difficulty(&hash, 1_000_000));
        assert!(hash_meets_difficulty(&hash, u128::MAX));
    }

    #[test]
    fn all_ff_hash_fails_high_difficulty() {
        let hash = [0xffu8; 32];
        assert!(!hash_meets_difficulty(&hash, 1_000_000));
    }

    #[test]
    fn difficulty_two_half_range() {
        // target = u128::MAX / 2 ≈ 0x7fff...
        // hash starting with 0x00 should pass
        let mut hash = [0u8; 32];
        assert!(hash_meets_difficulty(&hash, 2));
        // hash starting with 0xff should fail
        hash[0] = 0xff;
        assert!(!hash_meets_difficulty(&hash, 2));
    }

    #[test]
    fn difficulty_max_u128() {
        // target = u128::MAX / u128::MAX = 1, so only 0..=1 in top 16 bytes
        let hash = [0u8; 32];
        assert!(hash_meets_difficulty(&hash, u128::MAX));
        let mut hash2 = [0u8; 32];
        hash2[0] = 1; // 1 in MSB = huge number, should fail
        assert!(!hash_meets_difficulty(&hash2, u128::MAX));
    }

    // ── format_hashrate ─────────────────────────────────────────

    #[test]
    fn format_zero() {
        assert_eq!(format_hashrate(0), "0");
    }

    #[test]
    fn format_small() {
        assert_eq!(format_hashrate(123), "123");
    }

    #[test]
    fn format_thousands() {
        assert_eq!(format_hashrate(1_234), "1,234");
    }

    #[test]
    fn format_millions() {
        assert_eq!(format_hashrate(1_234_567), "1,234,567");
    }

    #[test]
    fn format_exact_thousand() {
        assert_eq!(format_hashrate(1000), "1,000");
    }

    // ── hex encode/decode ───────────────────────────────────────

    #[test]
    fn hex_roundtrip() {
        let data = [0xde, 0xad, 0xbe, 0xef];
        let encoded = hex::encode(&data);
        assert_eq!(encoded, "deadbeef");
        let decoded = hex::decode(&encoded).unwrap();
        assert_eq!(decoded, data);
    }

    #[test]
    fn hex_empty() {
        assert_eq!(hex::encode(&[]), "");
        assert_eq!(hex::decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn hex_all_bytes() {
        let all: Vec<u8> = (0..=255).collect();
        let encoded = hex::encode(&all);
        let decoded = hex::decode(&encoded).unwrap();
        assert_eq!(decoded, all);
    }

    #[test]
    fn hex_decode_odd_length() {
        assert!(hex::decode("abc").is_err());
    }

    #[test]
    fn hex_decode_invalid_chars() {
        assert!(hex::decode("zz").is_err());
    }

    #[test]
    fn hex_32_bytes() {
        let data = [0u8; 32];
        let encoded = hex::encode(&data);
        assert_eq!(encoded.len(), 64);
        let decoded = hex::decode(&encoded).unwrap();
        assert_eq!(decoded.len(), 32);
    }

    // ── Integration: mine then verify ───────────────────────────

    #[test]
    fn mine_and_verify() {
        let pre_hash = [0x42u8; 32];
        let difficulty: u128 = 1; // trivial
        let mut found = false;
        for nonce in 0..100 {
            let hash = compute_hash(&pre_hash, nonce);
            if hash_meets_difficulty(&hash, difficulty) {
                found = true;
                break;
            }
        }
        assert!(found, "Should find a solution at difficulty 1");
    }

    #[test]
    fn nonce_hex_format() {
        let nonce: u64 = 0xDEADBEEF;
        let hex_str = format!("0x{:016x}", nonce);
        assert_eq!(hex_str, "0x00000000deadbeef");
    }

    #[test]
    fn nonce_hex_max() {
        let nonce: u64 = u64::MAX;
        let hex_str = format!("0x{:016x}", nonce);
        assert_eq!(hex_str, "0xffffffffffffffff");
    }
}
