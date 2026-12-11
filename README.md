# ABEX Trading Engine — Multi-Exchange Execution Gateway (C++23)

A low-latency, deterministic C++23 multi-process trading gateway unifying order entry, lifecycle state management, pre-trade risk, persistence, and client streaming across **Deribit Testnet** and **Binance Spot Demo**.

> **Reference Design**: See [docs/DESIGN_API.md](docs/DESIGN_API.md) for the full wire-level protocol specification and [docs/TRACKER.md](docs/TRACKER.md) for module milestone history.

---

## 1. Architecture Overview

The system separates client-facing control/routing, exchange-specific protocol translation, and disk/remote logging into four role binaries compiled from a single unified runtime entrypoint (`core/abex_main.cpp`):

```text
  REST / WebSocket Clients
            │  HTTP/1.1 + WS (:8080 / :8081)
            ▼
  ┌──────────────────────────────────────────────────────┐
  │ abex_gw (Gateway)                                    │
  │  ├─ Control Reactor : RestApi + WsApi                │
  │  ├─ Core Reactor (Single-Writer)                     │
  │  │    ├─ OrderManager (OMS, ObjectPool, Fingerprints)│
  │  │    ├─ Deterministic State Machine & exec_key Dedup│
  │  │    ├─ RiskEngine (Hot-Reload + /admin/reload_risk)│
  │  │    ├─ WalWriter (SYNC_FSYNC / SHM_ASYNC)          │
  │  │    ├─ Reconciler (4-Step Startup & Reconnect)     │
  │  │    └─ OeRouter (SoupBinTCP Primary/Standby)       │
  │  └─ POSIX SHM SPSC Producer (/abex_log)              │
  └──────────┬─────────────────────────────┬─────────────┘
             │ SoupBinTCP (internal)       │ POSIX SHM
             ▼                             ▼
  ┌─────────────────────┐      ┌─────────────────────────┐
  │ abex_oe_binance     │      │ abex_logd (Audit & WAL) │
  │ Binance Spot Demo   │      │ Consumes SHM rings ->   │
  │ WS API v3 (Ed25519) │      │ spdlog files + JSONL WAL│
  └─────────────────────┘      └─────────────────────────┘
             ▲
  ┌──────────┴──────────┐
  │ abex_oe_deribit     │
  │ Deribit Testnet     │
  │ REST + WS JSON-RPC2 │
  └─────────────────────┘
```

### Key Engineering Properties
- **Unified Single-Writer Core**: All OMS mutations, risk accounting, WAL emission, and order state transitions execute on a single dedicated Core reactor thread (`Reactor`), eliminating lock contention on the hot path while marshaling network I/O cleanly from Control and OE threads.
- **Pluggable Cross-Platform Reactor**: `epoll` on Linux and `kqueue` on macOS behind a uniform non-blocking `Reactor` + OpenSSL 3 TLS + `llhttp` + `wslay` stack.
- **Strict Venue-Agnostic Gateway**: `abex_gw` holds zero exchange-specific schemas; `abex_oe_binance` and `abex_oe_deribit` are stateless adapters connected over versioned **SoupBinTCP** (`CodecRegistry`) with Primary/Standby automatic failover and heartbeat eviction.
- **Exact Financial Arithmetic**: Prices, quantities, notionals, and fills use fixed-point `FixedDecimal` (scale $10^{-8}$ backed by `__int128` arithmetic) with zero floating-point rounding drift.
- **Client-Side & Server-Side Backpressure**: Outbound WebSocket pushes enqueue into per-session `BoundedRing` buffers and evict slow consumers cleanly with WebSocket close `1013 Try Again Later`.

---

## 2. Repository Layout

```text
abex_trading_engine/
├── CMakeLists.txt
├── README.md
├── config/
│   ├── gateway.json             # Gateway HTTP/WS ports, WAL mode, OE endpoints
│   └── risk_limits.json         # Hot-reloadable per-(venue, symbol) risk thresholds
├── core/
│   └── abex_main.cpp            # Unified role entrypoint (abex_gw, abex_oe_*, abex_logd)
├── common/
│   ├── buffer/                  # ByteBuffer, ObjectPool, BoundedRing, InplaceTask
│   ├── config/                  # GatewayConfig, RiskLimitsConfig, hot-reload helpers
│   ├── containers/              # HashMap, Set aliases
│   ├── crypto/                  # OpenSSL Ed25519 signing/key loading, SHA-256
│   ├── decimal/                 # FixedDecimal exact scale-8 arithmetic & JSON codec
│   ├── errors/                  # Unified ErrorCode enum & HTTP status mappings
│   ├── logging/                 # Lock-free POSIX SHM SPSC log producer & consumer
│   ├── models/                  # OrderView, NormalizedEvent, Send/Modify/Cancel cmds
│   ├── protocol/                # SoupBinTCP framing + CodecRegistry
│   └── time/                    # Monotonic/wall clocks, ClockOffsetTracker, ISO-8601
├── net/                         # Reactor (kqueue/epoll), TcpServer/Client, TLS, Http, Ws
├── logd/                        # Independent log & SHM_ASYNC WAL writer daemon
├── gateway/
│   ├── api/                     # RestApi (:8080), WsApi (:8081 /ws)
│   ├── oms/                     # OrderManager, deterministic state machine & reducer
│   ├── persistence/             # WalWriter & torn-line crash-safe WalReplay
│   ├── reconciler/              # 4-step bidirectional startup & reconnect reconciler
│   ├── risk/                    # RiskEngine (open orders + net filled exposure)
│   ├── router/                  # OeRouter (SoupBinTCP client, health, failover)
│   └── gateway_app.{h,cpp}      # GatewayApp lifecycle orchestration
├── order_entry/
│   ├── common/                  # OeServer, TokenBucket RateLimiter
│   ├── binance/                 # BinanceOe adapter (WS API v3 + Ed25519)
│   └── deribit/                 # DeribitOe adapter (REST v2 + WS v2 + Ed25519)
├── scripts/
│   ├── decode_qr.py             # Extract QR credentials from PDF page 7 into local JSON
│   ├── run_all.sh               # Launch abex_oe_binance, abex_oe_deribit, abex_logd, abex_gw
│   ├── examples.sh              # End-to-end curl walkthrough
│   └── demo_testnet.py          # Automated 7-stage live testnet E2E verification script
├── docs/
│   ├── DESIGN_API.md
│   └── TRACKER.md
├── tests/                       # 22 GoogleTest / CTest executables (incl. property tests)
└── third_party/                 # Vendored glaze, spdlog, wslay, llhttp, googletest
```

---

## 3. Build Instructions

All dependencies except OpenSSL 3 (`libssl`, `libcrypto`) and POSIX Threads are vendored offline under `third_party/`. Requires a C++23 compiler (`AppleClang >= 15` or `GCC >= 13`) and CMake $\ge 3.24$.

### macOS (`kqueue`)
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j
```
*(If Homebrew OpenSSL 3 is installed at `/opt/homebrew/opt/openssl@3`, `CMakeLists.txt` detects it automatically.)*

### Linux (`epoll`)
```bash
sudo apt-get install -y build-essential cmake ninja-build libssl-dev
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j
```

Built binaries in `build/`:
- `abex_gw` — Core REST/WS gateway & OMS
- `abex_oe_binance` — Binance Spot Demo order-entry daemon
- `abex_oe_deribit` — Deribit Testnet order-entry daemon
- `abex_logd` — Shared-memory audit & async WAL writer daemon

---

## 4. Decoding Testnet Credentials & Running the Stack

### Step 1: Decode QR Credentials (Local Only, Git-Ignored)
If you hold the assignment PDF containing the page-7 Testnet QR codes, extract both Ed25519 credential payloads into `config/credentials.local.json` (`0600` permissions, excluded by `.gitignore`):

```bash
python3 scripts/decode_qr.py \
  --pdf "/path/to/ABEX Take-Home V5.pdf" \
  --out config/credentials.local.json
```

> **Security**: Never commit `config/credentials.local.json`, `*.pem`, or `*.key`. `scripts/decode_qr.py` validates output paths and sets restrictive `0600` file permissions.

### Step 2: Launch All Four Processes
```bash
./scripts/run_all.sh
```
This launches `abex_oe_binance` (`:9101`), `abex_oe_deribit` (`:9102`), `abex_logd` (`/abex_log` -> `data/gateway_wal.jsonl`), and `abex_gw` (`http://127.0.0.1:8080`, `ws://127.0.0.1:8081/ws`), waiting until `GET /health` reports `"ready": true`.

### Step 3: Run Quick `curl` Examples or Full Live Testnet E2E
```bash
# Quick REST walkthrough
./scripts/examples.sh

# Self-managed 7-stage live Testnet E2E suite (stdlib-only Python)
python3 scripts/demo_testnet.py --spawn \
  --build-dir ./build \
  --credentials ./config/credentials.local.json
```

---

## 5. Client API Reference

### 5.1 Unified Order Schema (`OrderView`)
All numeric prices and quantities are serialized as decimal strings (never IEEE-754 floats):

```json
{
  "clientOrderId": "ord-2026-001",
  "exchangeOrderId": "130298841029",
  "venue": "DERIBIT",
  "symbol": "BTC-PERPETUAL",
  "side": "BUY",
  "type": "LIMIT",
  "price": "37100",
  "quantity": "10",
  "timeInForce": "GTC",
  "status": "LIVE",
  "filledQuantity": "0",
  "remainingQuantity": "10",
  "avgFillPrice": null,
  "rejectCode": null,
  "rejectReason": null,
  "version": 2,
  "createdAt": "2026-12-11T15:50:10.123Z",
  "updatedAt": "2026-12-11T15:50:10.245Z"
}
```

### 5.2 REST Endpoints (HTTP/1.1 `:8080`)

| Endpoint | Method | Purpose | Semantics |
| :--- | :--- | :--- | :--- |
| `/send_order` | `POST` | Submit `LIMIT` / `MARKET` order | Validates payload + pre-trade risk, persists `ORDER_CREATED` to WAL, routes to OE. Exact retries return `200` (`idempotentReplay: true`); conflicting reuse returns `409`. |
| `/modify_order` | `POST` | Modify open order by `clientOrderId` | Updates price and/or quantity. See Section 7 for Deribit vs Binance (`DG-1` atomic `order.amend.keepPriority`) rules. |
| `/cancel_order` | `POST` | Cancel open order by `clientOrderId` | Routes cancel by `exchangeOrderId` (or `clientOrderId` / label fallback while `NEW`). Idempotent if already `CANCELED`. |
| `/order` | `GET` | Query single order | `?clientOrderId=<cid>` (or JSON body fallback `{"clientOrderId":"..."}`). Returns `{ "order": ... }`. |
| `/live_orders` | `GET` | List all active non-terminal orders | Optional `?venue=BINANCE\|DERIBIT` and `&symbol=...` filters. |
| `/health` | `GET` | Gateway & per-venue readiness | Reports `ready`, `status` (`READY` / `DEGRADED`), `riskConfigVersion`, OE connectivity, WS auth, clock offset, and rate-limit usage. |
| `/admin/reload_risk` | `POST` | Hot-reload `risk_limits.json` | Atomically swaps risk limits without dropping active connections; increments `riskConfigVersion`. |

Example request payloads:
```json
// POST /send_order
{
  "clientOrderId": "ord-db-1",
  "venue": "DERIBIT",
  "symbol": "BTC-PERPETUAL",
  "side": "BUY",
  "type": "LIMIT",
  "price": "37100",
  "quantity": "10",
  "timeInForce": "GTC"
}

// POST /modify_order
{
  "clientOrderId": "ord-db-1",
  "price": "37200",
  "quantity": "20"
}

// POST /cancel_order
{
  "clientOrderId": "ord-db-1"
}
```

### 5.3 WebSocket Endpoint (`ws://127.0.0.1:8081/ws`)

- **On Connect**: Immediately pushes a `SNAPSHOT` frame containing all active non-terminal orders (`seq`, `ts`, `orders`).
- **Real-Time Broadcasts**: Emits `ORDER_UPDATE` (`type`, `seq`, `ts`, `order`) on every OMS order state transition.
- **Inbound Commands**: Supports bidirectional commands over the same socket, returning `CMD_ACK` (`reqId`, `ok`, `status`, `code`, `order`/`orders`/`error`) or `PONG`:
  - `{"reqId": "p1", "type": "ping"}`
  - `{"reqId": "s1", "op": "send_order", "params": { ... }}`
  - `{"reqId": "m1", "op": "modify_order", "params": { ... }}`
  - `{"reqId": "c1", "op": "cancel_order", "params": { ... }}`
  - `{"reqId": "q1", "op": "get_order", "params": {"clientOrderId": "..."}}`
  - `{"reqId": "l1", "op": "get_live_orders", "params": {"venue": "BINANCE"}}`

---

## 6. Unified Error Catalog (`ErrorCode`)

| Error Code | HTTP | Retryable | Trigger / Exchange Mapping |
| :--- | :---: | :---: | :--- |
| `VALIDATION_ERROR` | `400` | No | Malformed JSON, missing/invalid fields, unknown `(venue, symbol)` risk entry, invalid Binance price/non-decreasing amend, Deribit `11050`/`10020`, Binance `-1102`/`-1104`. |
| `ORDER_NOT_FOUND` | `404` | No | Unknown `clientOrderId`, Deribit `10004`/`11044`, Binance `-2013` / `-2011` (`Unknown order sent`). |
| `CLIENT_ORDER_ID_CONFLICT` | `409` | No | Same `clientOrderId` reused with a different request fingerprint (venue/symbol/side/type/price/quantity/tif). |
| `INVALID_ORDER_STATE` | `409` | No | Cancel/modify attempted on terminal order or conflicting in-flight modify, Deribit `10040`, Binance `-2011`/`-2010` state conflicts. |
| `RISK_MAX_ORDER_SIZE` | `422` | No | Order `quantity` breaches `[min_order_size, max_order_size]`. |
| `RISK_MAX_NOTIONAL` | `422` | No | Order `price * quantity` breaches `[min_notional, max_notional]`. |
| `RISK_POSITION_LIMIT` | `422` | No | Filled + open working quantity exceeds `max_position`. |
| `EXCHANGE_REJECTED` | `422` | No | Upstream business/filter rejection (Binance `-1121` invalid symbol, `-1013` `LOT_SIZE`/`NOTIONAL`, `-2010` insufficient balance; Deribit `10009`, etc.). |
| `RATE_LIMIT_EXCEEDED` | `429` | Yes | Local OE token bucket or exchange rate limit (`Deribit 10028`, `Binance -1015` / HTTP `429` with `retryAfterMs`). |
| `VENUE_DISCONNECTED` | `503` | Yes | Upstream SoupBinTCP or exchange session disconnected. |
| `VENUE_NOT_READY` | `503` | Yes | Venue authentication, WS subscription, or startup reconciliation still completing (`Deribit 10002`/`13004`/`13009`, `Binance -2015`). |
| `EXCHANGE_ACK_TIMEOUT` | `202` | Yes | Dispatch succeeded, but no synchronous ack within `ack_timeout_ms`; async WS/reconcile resolves final status. |

---

## 7. State Machine, Idempotency, WAL & Reconciliation

### 7.1 Deterministic State Machine & `exec_key` Deduplication
- **States**: `NEW` $\rightarrow$ `LIVE` $\rightarrow$ `PARTIALLY_FILLED` $\rightarrow$ `FILLED` / `CANCELED` / `REJECTED`.
- **Monotonic Convergence**: Non-terminal and terminal transitions follow strict monotonic invariants (`status` rank, non-decreasing cumulative fills, immutable `exchangeOrderId`, terminal absorption). Late/out-of-order REST vs WS packets cannot regress state.
- **Deterministic `exec_key`**: Generated solely from authoritative exchange event fields (order ID, exec/state, trade ID, filled/total qty, timestamp) using 64-bit FNV-1a (guaranteed nonzero), so duplicate REST acks, WS pushes, and reconciler snapshots converge idempotently.

### 7.2 Persistence & 4-Step Reconciliation
- **WAL Modes**:
  - `SYNC_FSYNC`: Synchronous write + `fsync` before order transmission.
  - `SHM_ASYNC`: Lock-free write to `/abex_log` POSIX SHM ring drained by `abex_logd` to disk (`gateway_wal.jsonl`) + optional remote TCP log sink (`--remote-host`).
- **Torn-Line Recovery**: `wal.cpp` verifies line framing during startup replay, safely truncating incomplete trailing lines left by power loss while failing fast on mid-file corruption.
- **4-Step Bidirectional Reconcile**:
  1. Replay WAL (`ORDER_CREATED`, `ORDER_EVENT`, `RECONCILE_MARK`) to rebuild OMS state and `RiskEngine` working + net filled exposures.
  2. Enter per-venue buffering mode (`oms.set_venue_ready(venue, false)`).
  3. Query exchange open orders (`private/get_open_orders` / `openOrders.status`), adopt matching `adopt_prefix` orphans, and individually resolve local missing orders (`query_order_status` -> `FILLED`/`CANCELED`/`LOST_BEFORE_SUBMISSION`).
  4. Drain buffered WS events through the idempotent reducer, emit `RECONCILE_MARK`, and mark the venue ready (`oms.set_venue_ready(venue, true)`).

---

## 8. Exchange Integration & Atomic Modify Design (`DG-1`)

| Capability | Deribit Testnet (`abex_oe_deribit`) | Binance Spot Demo (`abex_oe_binance`) |
| :--- | :--- | :--- |
| **Order Transport** | REST JSON-RPC v2 (`https://test.deribit.com`) | WebSocket API v3 (`wss://demo-ws-api.binance.com/ws-api/v3`) |
| **Private Push Stream** | WS JSON-RPC v2 (`wss://test.deribit.com/ws/api/v2`, `user.orders.any.any.raw`, `user.trades.any.any.raw`) | Same WS API v3 connection (`userDataStream.subscribe`, split session supported by `OeServer` interface) |
| **Authentication** | Ed25519 `public/auth` (`client_signature`) + `public/set_heartbeat` | Ed25519 `session.logon` |
| **Send Order** | `private/buy`, `private/sell` (`label = clientOrderId`) | `order.place` (`newClientOrderId`) |
| **Modify Order (`DG-1`)** | `private/edit` (supports price and/or amount in place; `order_id` invariant) | **`order.amend.keepPriority` ONLY** (atomic in-place quantity reduction preserving `orderId` and book priority; price edits & non-decreasing quantities are rejected locally inside `BinanceOe` with `400 VALIDATION_ERROR`) |
| **Cancel Order** | `private/cancel` (by `order_id`) / `private/cancel_by_label` (`NEW` fallback) | `order.cancel` (by `orderId` or `origClientOrderId`) |
| **Open Orders Query** | `private/get_open_orders` / `private/get_open_orders_by_instrument` | `openOrders.status` |
| **Single Order Query** | `private/get_order_state` / `private/get_order_state_by_label` | `order.status` |

> **Why `order.amend.keepPriority` without `order.cancelReplace` (`DG-1`)**: On Binance Spot, `order.cancelReplace` creates a brand-new `orderId` and introduces partial-failure states where the old order cancels while the replacement fails. Restricting `BinanceOe` to `order.amend.keepPriority` preserves strict single-leg `exchangeOrderId` immutability across both venues and keeps `abex_gw` venue-agnostic.

---

## 9. Verification Results

### Unit & Integration Suites (`ctest`, 22/22 Executables, 242+ Cases)
All **22 test executables** pass cleanly with `-Wall -Wextra -Wpedantic` across both supported platforms:
- **macOS (`kqueue`, AppleClang)**: 22/22 passed (`smoke`, `buffers`, `containers`, `decimal_models`, `crypto_auth`, `soupbintcp`, `config`, `shm_log`, `state_machine`, `state_machine_prop`, `net_tcp`, `logd`, `risk`, `wal`, `net_http_ws`, `rate_limiter`, `oe_server`, `oms_integration`, `reconciler`, `oe_deribit`, `oe_binance`, `gw_api`).
- **Linux (`epoll`, GCC 15.2.0)**: 22/22 passed (`1.53s` total).
- **Sanitizers (Linux ASan + UBSan + LeakSanitizer)**: `test_net_http_ws` (`--gtest_repeat=10`) and `test_net_tcp` (`--gtest_repeat=5`) passed all repetitions with **0 ASan errors, 0 UAF, and 0 memory leaks**.

### Live Testnet E2E Verification (`scripts/demo_testnet.py --spawn`)
Verified end-to-end against live **Deribit Testnet** (`BTC-PERPETUAL`) and **Binance Spot Demo** (`BTCUSDT`) on Linux:
1. `/health` upstream authentication, WS subscription, clock offset measurement, and startup reconciliation (`ready=True`).
2. Live public reference price fetch (`demo-api.binance.com` & `test.deribit.com`) for safe off-market resting limits.
3. Deribit `BTC-PERPETUAL`: `POST /send_order` -> `LIVE` -> idempotent retry (`idempotentReplay=True`) -> `409 CLIENT_ORDER_ID_CONFLICT` -> `private/edit` (`exchangeOrderId` preserved) -> `CANCELED`.
4. Binance Spot Demo `BTCUSDT`: `POST /send_order` -> `LIVE` -> local price-edit rejection (`exchangeOrderId` & price unchanged) -> live `order.amend.keepPriority` quantity reduction (`0.002` -> `0.001`, `exchangeOrderId` preserved) -> `CANCELED`.
5. Pre-trade `RISK_MAX_ORDER_SIZE` rejection (`422`), unconfigured-symbol pre-trade block (`400 VALIDATION_ERROR`), live `POST /admin/reload_risk` hot-reload (`riskConfigVersion` 1 $\rightarrow$ 2), and native Binance `-1121` / `-1013` `EXCHANGE_REJECTED` mapping.
6. Bidirectional `WS /ws`: initial `SNAPSHOT`, `ping`/`PONG`, WS `send_order` (`CMD_ACK` + `ORDER_UPDATE` `LIVE`), and clean cancellation.
7. Process restart (`abex_gw` + `abex_logd`) while resting an open Binance order, verifying WAL replay + exchange reconciliation recovery (`LIVE` + identical `exchangeOrderId`), followed by clean cancellation (`0` `demo-*` orders remaining).

---

## 10. Engineering Trade-Offs & Future Work
- **Single-Writer Core vs Sharded OMS**: A single-writer Core reactor keeps OMS, WAL, and risk accounting lock-free and strictly ordered for typical gateway workloads; scaling to tens of venues or ultra-high symbol counts can shard OMS/Risk by `(venue, symbol)` with zero cross-shard state.
- **Process Separation (`abex_gw` / `abex_oe_*` / `abex_logd`)**: Isolating exchange TLS/JSON parsing and disk I/O into separate daemons prevents exchange parser spikes or slow disks from stalling order routing, at the cost of a ~sub-millisecond local SoupBinTCP / SHM hop.
- **Optional Future Extension (`DG-2`)**: Adding `POST /cancel_and_replace` (explicit opt-in two-leg replacement) or `order_leg_replaced` state tracking if a strategy specifically requires price edits on Binance Spot without manual cancel + re-send.
