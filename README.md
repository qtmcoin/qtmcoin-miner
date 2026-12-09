# QTMCoin Miner

Standalone CPU miner for the QTMCoin network. Connects to a QTMCoin node via JSON-RPC and mines blocks using SHA3 (Keccak-256) proof-of-work.

## Quick Start

```bash
# Build
cargo build --release -p qtmcoin-miner

# Run (connects to local node, uses all CPU cores)
qtmcoin-miner

# Specify node and thread count
qtmcoin-miner --node http://127.0.0.1:9944 --threads 4
```

## Requirements

A running QTMCoin node with mining enabled:

```bash
qtmcoin-node --dev --base-path ./qtmcoin-data --mine
```

The miner fetches work from the node's `mining_getWork` RPC and submits solutions via `mining_submitWork`.

## Options

```
--node <URL>       Node JSON-RPC endpoint (default: http://127.0.0.1:9944)
--threads <N>      Number of mining threads (default: all CPU cores)
```

## Output

```
[2026-12-06 14:32:00] Connected to http://127.0.0.1:9944
[2026-12-06 14:32:00] Mining started (4 threads)
[2026-12-06 14:32:10] Mining: 48,230 H/s (4 threads, 0 blocks found)
[2026-12-06 14:32:20] Mining: 47,891 H/s (4 threads, 0 blocks found)
[2026-12-06 14:32:25] Block found! Submitted (nonce: 8392741, total: 1)
[2026-12-06 14:32:30] Mining: 49,102 H/s (4 threads, 1 blocks found)
```

Press `Ctrl-C` to stop.

## How It Works

1. Polls node for current block template (`pre_hash` + `difficulty`)
2. Each thread tries random nonces: `Keccak256(pre_hash || nonce)`
3. If hash meets difficulty target, submits solution to node
4. Node verifies and produces the block

## License

GPL-3.0-or-later
