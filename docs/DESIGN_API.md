# ABEX Exchange Gateway — C++23 Architecture & API Design Specification (Draft v3)

> **Status**: Draft v3 (C++23 direct architecture specification; ready for final review before Phase 1 implementation)
> **Toolchain & Stack**: **C++23** + CMake >= 3.24 (`abex_common` + `abex_net` + unified `core/abex_main.cpp`), vendored `third_party/{glaze,wslay,llhttp,spdlog}`, OpenSSL (non-blocking TLS + Ed25519 `EVP_PKEY`), GoogleTest (`gtest`) + `ctest`. Python is used only for lightweight operational scripts (`scripts/decode_qr.py`, `scripts/demo_testnet.py`).
> **Language Policy**: All repository artifacts — documentation, source code, comments, logs, error messages, tests, and `README.md` — are strictly written in **English**. (`DESIGN_API_CN.md` is maintained strictly as a local Chinese reading copy.)
> **Reference Specification**: [ABEX Take-Home V5.pdf](../../ABEX%20Take-Home%20V5.pdf)

---

## 1. Overview & Scope

This document defines the architecture, internal/external wire protocols, error catalog, deterministic order state machine, pre-trade risk controls, and crash-recovery model for a **C++23 Exchange Gateway**. The gateway exposes a **single, exchange-agnostic API** (REST + bidirectional WebSocket) to upstream clients while routing orders over an internal **5-byte SoupBinTCP** bus to stateless Order Entry (OE) processes for **Deribit Testnet** and **Binance Spot Demo Mode**.

### 1.1 Core Scope (Confirmed)
- **Single-Entrypoint 4-Binary Topology (`core/abex_main.cpp`)**: One unified entrypoint initializes common network/runtime infrastructure and dispatches at compile time into 4 clean binaries:
  - `abex_gw` (`-DABEX_ROLE_GATEWAY`): Stateful Gateway / OMS / Risk / WAL / Reconciler / Router
  - `abex_oe_binance` (`-DABEX_ROLE_OE_BINANCE`): Stateless Binance Spot WS API v3 OE
  - `abex_oe_deribit` (`-DABEX_ROLE_OE_DERIBIT`): Stateless Deribit Testnet REST + WS OE
  - `abex_logd` (`-DABEX_ROLE_LOGD`): Independent POSIX SHM Log & WAL persistence daemon (the sole binary linking `spdlog`)
- **Unified Client API**:
  - **REST (`llhttp`, supporting GET & POST JSON bodies)**: `POST /send_order`, `POST /modify_order`, `POST /cancel_order`, `GET /order`, `GET /live_orders`, `GET /health`, and `POST /admin/reload_risk`. Explicitly **no** `batch_*` and **no** `/cancel_all_orders`.
  - **Bidirectional WebSocket (`WS /ws`)**: Accepts client order/query commands (`send_order`, `modify_order`, `cancel_order`, `get_order`, `get_live_orders` correlated by `reqId`) sharing the exact OMS pipeline as REST, and pushes `SNAPSHOT` / `ORDER_UPDATE` frames with **no-drop bounded backpressure**.
- **Deterministic Order State Machine**: 6 normalized states (`NEW`, `LIVE`, `PARTIALLY_FILLED`, `FILLED`, `CANCELED`, `REJECTED`), bidirectional `clientOrderId <-> exchangeOrderId` mapping, multi-leg `cancelReplace` accounting, client retry idempotency, and append-only WAL persistence.
- **Gateway-Side Pre-Trade Risk with Hot-Reload**: Max order size, max notional, and worst-case per-instrument position limit in `config/risk_limits.json` with atomic Hot-Reload and rollback on validation failure.
- **Recovery & Resilience**: WS disconnect/reconnect handling, OE Primary/Standby failover, SHM WAL persistence surviving `kill -9`, startup WAL replay (with truncated tail tolerance), and bidirectional exchange reconciliation.

### 1.2 Included Stretch Goals
1. **Bidirectional Client WebSocket (`WS /ws`)** with no-drop bounded-ring backpressure (`1013` disconnect for slow consumers rather than dropping order/fill events).
2. **Rate-Limit Awareness per Exchange** (`rateLimits` parser on Binance; dual token bucket + `10028` backoff on Deribit; emergency cancel quota reservation).
3. **Deterministic Property-Based Tests** inside C++ `gtest` (fixed-seed PRNG generating 10,000+ adversarial event permutations with automatic minimal shrinking).

### 1.3 Explicit Trade-Offs & Non-Goals
| Item | Decision | Rationale |
|---|---|---|
| **Symbology Normalization** | **Omitted**; pass through native venue symbols (`BTC-PERPETUAL`, `BTCUSDT`) | Explicitly out of scope per specification. |
| **Generic Batch Endpoints (`batch_*`)** | **Omitted** | Neither Deribit REST v2 (standard orders) nor Binance Spot WS API v3 supports native array batch order entry. |
| **Fake-Exchange Python E2E** | **Omitted** | Offline robustness is covered by C++ `gtest` + `MockOrderEntry` fault injection + property fuzzer; end-to-end validation runs directly against live **Deribit Testnet** and **Binance Spot Demo**. |
| **Direct C++23 Build (No Python Prototype)** | **Adopted** | Avoids throwaway prototype translation; modular `common/buffer/` and `common/containers/` start clean and benchmark-ready from day one. |
| **Production KMS / Vault** | **Omitted**; `.gitignore`d `config/credentials.local.json` | Exercise scope; production HSM/KMS practices are documented in Section 11. |

---

## 2. Multi-Process Topology, Threading Model & Tech Stack

### 2.1 System Architecture

```mermaid
flowchart TD
    Client["Client (curl / Trading Client / WS /ws)"]

    subgraph GW["Process 1: abex_gw (ABEX_ROLE_GATEWAY, Stateful)"]
        Control["Control & Ingress Thread<br/>(llhttp REST + wslay WS /ws + Hot-Reload Watcher)"]
        Core["Core Trading Thread (Single-Writer Event Loop)<br/>OMS + HashMap + Slab Pool + Pre-Trade Risk + Reconciler + Router"]
        Control <-->|"SPSC Command / Event Queues"| Core
    end

    subgraph SHM["POSIX Shared Memory (Zero-Blocking Hot Path)"]
        WalRing["SHM WAL & Log SPSC Rings<br/>(common/shm + common/buffer/spsc_ring.h)"]
    end

    subgraph LOGD["Process 4: abex_logd (ABEX_ROLE_LOGD)"]
        LocalSink["Sink 1: LocalFileSink<br/>(spdlog + data/gateway_wal.jsonl)"]
        RemoteSink["Sink 2: RemoteWalSink (Reserved)<br/>(SoupBinTCP streaming mirror + wal_seq catch-up)"]
    end

    subgraph OES["Stateless Order Entry Processes (SoupBinTCP 5B Header)"]
        OE_BN1["Process 2: abex_oe_binance (Primary)<br/>Single WS API v3 (session.logon + userDataStream)<br/>+ Clock Sync + rateLimits + Ed25519"]
        OE_BN2["abex_oe_binance (Standby HA)"]
        OE_DB1["Process 3: abex_oe_deribit (Primary)<br/>REST (buy/sell/edit/cancel)<br/>WS (user.orders + user.trades)<br/>+ Clock Sync + Token Bucket + Ed25519"]
    end

    Client <--> Control
    Core -->|"~20ns lock-free write"| WalRing
    WalRing --> LocalSink
    WalRing --> RemoteSink
    RemoteSink -.->|"TCP Catch-Up (Optional)"| StandbyGW["Standby GW / Remote WAL Server"]
    Core <-->|"SoupBinTCP (5B Header)"| OE_BN1
    Core <-.->|"Failover / Dual-Feed"| OE_BN2
    Core <-->|"SoupBinTCP (5B Header)"| OE_DB1
    OE_BN1 <-->|"wss://demo-ws-api.binance.com/ws-api/v3"| BN["Binance Spot Demo"]
    OE_DB1 <-->|"https://test.deribit.com + wss://test.deribit.com/ws/api/v2"| DB["Deribit Testnet"]
```

### 2.2 Threading Architecture (GW & OE)
- **Gateway (`abex_gw`)**:
  1. **Core / Trading Thread (Single-Writer)**: Exclusively owns `orders` hash maps, Slab `ObjectPool<OrderRecord>`, idempotency table, pre-trade risk exposures, reconciler state, and SoupBinTCP router connections. Zero mutexes on the trading state machine.
  2. **Control / Ingress Thread**: Runs `llhttp` REST server, `wslay` client `WS /ws` server, `/health` metrics, and `config/risk_limits.json` Hot-Reload file watcher; exchanges parsed commands/events with Core via SPSC queues.
  3. **Logging & WAL Offload**: Core writes structured log/WAL frames into **POSIX SHM SPSC RingBuffers** (`~20–50ns`, zero disk syscalls); `abex_logd` drains them out-of-process.
- **Order Entry (`abex_oe_binance` / `abex_oe_deribit`)**:
  1. **Core I/O Thread (Single Reactor Loop)**: Drives both the inbound SoupBinTCP server socket from `abex_gw` and the outbound exchange connection(s) (Binance single WS API v3 socket; Deribit async REST + WS), Ed25519 signing, clock sync, and rate limiting.
  2. **SHM Raw-Wire Audit Logging**: Non-blocking writes raw exchange inbound/outbound frames to SHM consumed by `abex_logd`.

### 2.3 High Availability (HA) Design
- **Why NOT Active-Active Multi-GW**: Running two independent Active-Active `abex_gw` processes with separate in-memory OMS states and local WALs would cause split-brain idempotency (`clientOrderId` routed to different GWs), double position-limit breaches, and inconsistent client views.
  - **GW HA Model**: **Active-Standby** (single Primary GW handles traffic while `abex_logd`'s `RemoteWalSink` mirrors WAL events to Standby; on failover, Standby replays WAL + reconciles open orders) or **Strict Account/Symbol Sharding** (disjoint state partitions).
- **Stateless Multi-Instance OE**: `abex_oe_binance` and `abex_oe_deribit` hold **zero persistent order ledger**. Multiple instances can connect concurrently (within exchange rate limits):
  - **Primary / Standby Failover**: `gateway/router` monitors SoupBinTCP heartbeats (1s idle / 3s timeout) and fails over instantaneously to Standby OE without restarting `abex_gw`.
  - **Optional Dual-Feed Arbitration (A/B Feed)**: Two OE instances can stream exchange execution reports simultaneously; OMS deduplicates identically via exchange-authoritative `seen_event_keys` (Section 5.3). *(Note: Each individual `oe_binance` instance still strictly uses a single authenticated WS API v3 socket for both order entry and `userDataStream` execution reports as required by PDF pp. 2 & 7.)*

---

## 3. Client-Facing API Design (REST + Bidirectional WS)

### 3.1 REST Endpoints (`llhttp`, GET & POST JSON Bodies)

`net/http_server.{h,cpp}` parses full `GET` and `POST` JSON request bodies via `llhttp` with strict body-size caps and timeouts.

| Method & Path | Purpose | `venue` Required? |
|---|---|---|
| `POST /send_order` | Submit a new order (`LIMIT` / `MARKET`) | **Yes** |
| `POST /modify_order` | Amend an open limit order (`price` and/or `quantity`) | No (routed by `clientOrderId`) |
| `POST /cancel_order` | Cancel an open order (incl. `NEW` via client ID fallback) | No (routed by `clientOrderId`) |
| `GET /order?clientOrderId=...` | Fetch a single normalized order | No |
| `GET /live_orders` | Fetch all active non-terminal orders (`NEW`, `LIVE`, `PARTIALLY_FILLED`) | Optional filter `?venue=&symbol=` |
| `GET /health` | Gateway readiness, venue/OE status, clock offset, rate-limit metrics | — |
| `POST /admin/reload_risk` | Trigger immediate validation & Hot-Reload of `config/risk_limits.json` | — |

> **Constraint**: Clients must never send exchange-specific parameters. Only `symbol` passes through native instrument names (`BTC-PERPETUAL`, `BTCUSDT`).

### 3.2 Unified Order Schema

```json
{
  "clientOrderId": "order-123",
  "exchangeOrderId": "987654321",
  "venue": "BINANCE",
  "symbol": "BTCUSDT",
  "side": "BUY",
  "type": "LIMIT",
  "price": "60000.00",
  "quantity": "0.001",
  "timeInForce": "GTC",
  "status": "LIVE",
  "filledQuantity": "0",
  "remainingQuantity": "0.001",
  "avgFillPrice": null,
  "rejectCode": null,
  "rejectReason": null,
  "version": 2,
  "createdAt": "2026-12-10T04:00:00.123Z",
  "updatedAt": "2026-12-10T04:00:00.245Z"
}
```

- `status`: `NEW` | `LIVE` | `PARTIALLY_FILLED` | `FILLED` | `CANCELED` | `REJECTED`
- `quantity`: Logical total client quantity (preserved across Binance `cancelReplace` legs).
- `filledQuantity`: Cumulative filled quantity across all legs (`prior_legs_filled_qty + active_leg_filled_qty`).
- `remainingQuantity`: `quantity - filledQuantity` while active; `"0"` in terminal states.
- `avgFillPrice`: Weighted average fill price across all legs, or `null` if unfilled.

### 3.3 REST Request Details
- **`POST /send_order`**: `clientOrderId`, `venue`, `symbol`, `side`, `type`, `quantity` (positive fixed-point decimal string), `price` (required for `LIMIT`, omitted/`null` for `MARKET`), `timeInForce` (optional, default `"GTC"` for `LIMIT`). Returns `200 OK`, `202 Accepted` (`NEW` on ACK timeout), or `422` on risk/exchange reject.
- **`POST /modify_order`**: `clientOrderId`, plus at least one of `price` or `quantity` (`> 0`). Allowed only on `LIMIT` orders in `LIVE` or `PARTIALLY_FILLED`. New `quantity` must exceed `filledQuantity`. Always re-checks full pre-trade risk (including `max_notional` on price-only increases). Identical `(price, quantity)` replays return `200 OK` idempotently. Binance partial failure (`cancelResult=SUCCESS, newOrderResult=FAILURE`) transitions order to `CANCELED`, releases risk, and returns `422`.
- **`POST /cancel_order`**: `clientOrderId`. Idempotent `200 OK` if already `CANCELED`; `409` if `FILLED`/`REJECTED`; cancels `NEW` orders (without `exchangeOrderId` yet) via `origClientOrderId` (Binance) or `private/cancel_by_label` (Deribit).

### 3.4 Bidirectional Client WebSocket (`WS /ws`)

Clients can connect to `ws://<host>:<port>/ws?venue=&symbol=&snapshot=true` for **both command submission and real-time order updates**:

1. **Client -> Gateway Commands** (correlated via `reqId`, parsed into the exact same OMS command structs as REST):
   ```json
   { "reqId": "r-101", "op": "send_order", "params": { "clientOrderId": "order-123", "venue": "BINANCE", "symbol": "BTCUSDT", "side": "BUY", "type": "LIMIT", "price": "60000", "quantity": "0.001", "timeInForce": "GTC" } }
   ```
   Supported `op`: `send_order`, `modify_order`, `cancel_order`, `get_order`, `get_live_orders`, `ping`.
2. **Gateway -> Client Command ACK (`CMD_ACK`)**:
   ```json
   { "type": "CMD_ACK", "reqId": "r-101", "ok": true, "status": 200, "order": { "...Order..." }, "error": null }
   ```
3. **Gateway -> Client Streaming Updates** (`SNAPSHOT` on connect when `snapshot=true`; `ORDER_UPDATE` on every `version` bump):
   ```json
   { "type": "ORDER_UPDATE", "seq": 43, "ts": "2026-12-10T04:00:01.120Z", "source": "EXCHANGE_WS", "order": { "...Order..." } }
   ```
4. **No-Drop Bounded Backpressure (`common/buffer/bounded_ring.h`)**:
   - **Never `drop_oldest`** on order/execution streams! Each client WS session holds a bounded outbound ring (default 1024 frames) with a `Reject` overflow policy.
   - If a slow consumer fills its outbound ring, the gateway logs a warning and closes that client socket with WS close code `1013` (Try Again Later), forcing a clean reconnect + `SNAPSHOT` resync without ever silently dropping a fill report or blocking the Core thread.

---

## 4. Error Catalog (Prototype Specification)

### 4.1 Unified Error Payload

```json
{
  "error": {
    "code": "RISK_MAX_NOTIONAL",
    "message": "Order notional 150000.00 USDT exceeds max_notional 50000.00 USDT for BINANCE:BTCUSDT",
    "retryable": false,
    "venue": "BINANCE",
    "venueErrorCode": null,
    "retryAfterMs": null
  },
  "order": {
    "clientOrderId": "order-124",
    "status": "REJECTED",
    "rejectCode": "RISK_MAX_NOTIONAL",
    "rejectReason": "Order notional 150000.00 USDT exceeds max_notional 50000.00 USDT for BINANCE:BTCUSDT"
  }
}
```

### 4.2 Gateway Error Codes & HTTP Statuses

| `error.code` | HTTP | Trigger Condition | `retryable` | Order State Impact |
|---|---:|---|---|---|
| `VALIDATION_ERROR` | 400 | Schema error, non-positive price/qty, amend `qty <= filledQuantity` | `false` | Unchanged / not created |
| `ORDER_NOT_FOUND` | 404 | Unknown `clientOrderId` | `false` | None |
| `CLIENT_ORDER_ID_CONFLICT` | 409 | Reused `clientOrderId` with mismatched request fingerprint | `false` | Existing order untouched |
| `INVALID_ORDER_STATE` | 409 | Cancel on `FILLED`/`REJECTED`; modify on `NEW`/`MARKET`/terminal | `false` | Existing order untouched |
| `RISK_MAX_ORDER_SIZE` | 422 | `quantity > max_order_size` (or `< min_order_size` if configured) | `false` | Send -> `REJECTED`; Modify -> untouched |
| `RISK_MAX_NOTIONAL` | 422 | `notional > max_notional` (or `< min_notional` if configured / no ref price) | `false` | Send -> `REJECTED`; Modify -> untouched |
| `RISK_POSITION_LIMIT` | 422 | Worst-case exposure exceeds `max_position` | `false` | Send -> `REJECTED`; Modify -> untouched |
| `EXCHANGE_REJECTED` | 422 | Exchange rejected order (insufficient funds, filter breach, unknown symbol) | `false` | Send -> `REJECTED`; `cancelReplace` partial failure -> `CANCELED` |
| `RATE_LIMIT_EXCEEDED` | 429 | Local limiter or exchange `429`/`-1015`/`10028` | `true` | Rejected pre-send (ID reusable) or `REJECTED` if venue rejected |
| `VENUE_DISCONNECTED` | 503 | Venue OE or exchange WS disconnected / unauthenticated | `true` | ID not locked as `REJECTED`; retryable |
| `VENUE_NOT_READY` | 503 | Startup WAL replay / reconciliation still running | `true` | Same as above |
| `EXCHANGE_ACK_TIMEOUT` | 202 | Sent to OE/exchange, ACK timed out | `true` | Remains `NEW`; converged by WS / reconciler |

### 4.3 Exchange Native Error Mapping
- **Binance Spot Demo**: `-2010` (`NEW_ORDER_REJECTED` / duplicate ID) -> `EXCHANGE_REJECTED` (422); `-1013` (`FILTER_FAILURE`) -> `EXCHANGE_REJECTED` (422); `-1121` (`BAD_SYMBOL`) -> `EXCHANGE_REJECTED` (422); `-2011` (`UNKNOWN_ORDER`) -> `INVALID_ORDER_STATE` (409) + status query; `-1021` (`INVALID_TIMESTAMP`) -> clock resync + single retry; `-1022` (`INVALID_SIGNATURE`) -> `EXCHANGE_REJECTED` + alert; `-2015` (`INVALID_API_KEY`) -> `VENUE_DISCONNECTED` (503) + alert (verify `demo-ws-api.binance.com`, not `testnet.binance.vision`); `-1015`/`429`/`418` -> `RATE_LIMIT_EXCEEDED` (429).
- **Deribit Testnet**: `10028` (`too_many_requests`) -> `RATE_LIMIT_EXCEEDED` (429); `10004` (`order_not_found`) -> `ORDER_NOT_FOUND` (404) / status query; `10009` (`not_enough_funds`) / `10020` (`invalid_params`) -> `EXCHANGE_REJECTED` (422); `11044` (`not_open_order`) -> `INVALID_ORDER_STATE` (409) + status sync; `13009` (`unauthorized`) -> auto re-auth & retry once / `503`.

---

## 5. Unified Order State Machine, HashMaps & Concurrency

### 5.1 State Transition Diagram

```mermaid
stateDiagram-v2
    [*] --> NEW : "POST /send_order or WS persisted to WAL"
    NEW --> REJECTED : "Pre-trade risk reject / Sync exchange reject"
    NEW --> LIVE : "Exchange ACK or WS open confirmation"
    NEW --> PARTIALLY_FILLED : "WS/ACK reports partial fill before open ACK"
    NEW --> FILLED : "Immediate fill (IOC/MARKET or WS-first race)"
    NEW --> CANCELED : "IOC/FOK unfilled cancel or cancel-while-NEW"

    LIVE --> PARTIALLY_FILLED : "Partial execution"
    LIVE --> FILLED : "Full execution"
    LIVE --> CANCELED : "User cancel / expiry / STP / cancelReplace partial failure"

    PARTIALLY_FILLED --> PARTIALLY_FILLED : "Additional fill / successful amend"
    PARTIALLY_FILLED --> FILLED : "Remaining quantity filled"
    PARTIALLY_FILLED --> CANCELED : "Remaining quantity canceled / cancelReplace partial failure"

    FILLED --> [*]
    CANCELED --> [*]
    REJECTED --> [*]
```

### 5.2 Exchange-Authoritative `seen_event_keys` Generation
Dedup keys are **never** computed by hashing internal SoupBinTCP envelopes or local timestamps (since the same exchange event can arrive via REST ACK + WS push, or Primary OE + Standby OE). Each OE constructs a deterministic 64-bit key (plus exact string comparison guard if needed) strictly from authoritative exchange payload fields:
- **Binance (`executionReport` & RPC ACK)**:
  - Fill event (`x == "TRADE"` and `t != -1`): `(venue, exchangeOrderId = i, tradeId = t)` — globally unique per fill.
  - Non-fill state event (`NEW`, `CANCELED`, `REJECTED`, `EXPIRED`): `(venue, exchangeOrderId = i, status = X, cumFilledQty = z)` — guarantees `order.place` ACK and WS `executionReport` produce the **exact same key**.
- **Deribit (`user.orders`, `user.trades`, & REST ACK)**:
  - `user.trades`: native `trade_id` (stored in `trades_by_id`, never double-counted into `filledQuantity`).
  - `user.orders` & REST order object: `(venue, order_id, order_state, filled_amount, amount, price, last_update_timestamp)` — identical schema across REST and WS.

### 5.3 Deterministic Reducer & Multi-Leg Rules (`apply_event`)
Running single-threaded inside `abex_gw`'s Core thread using `common/containers/{hash_map.h, set.h, object_pool.h}`:
1. **Duplicate Suppression**: Skip immediately if `exec_key` is already in `order->seen_event_keys` (`Set`).
2. **Superseded Leg Isolation (Binance `cancelReplace`)**:
   - Add old `exchangeOrderId` to `superseded_exchange_order_ids` **only when `newOrderResult == "SUCCESS"`**.
   - Incoming `CANCELED` reports for IDs in `superseded_exchange_order_ids` are ignored so they never cancel the logical order; any pre-cancel fill on the old leg is preserved in `prior_legs_filled_qty`.
   - If `cancelResult == "SUCCESS"` and `newOrderResult == "FAILURE"`, the old ID is **not** marked superseded — the logical order deterministically transitions to `CANCELED` and releases risk exposure (preventing phantom `LIVE` orders).
3. **Terminal Immutability & Monotonic Rank**: `NEW (0) < LIVE (1) < PARTIALLY_FILLED (2) < TERMINAL (3)`. Terminal states `{FILLED, CANCELED, REJECTED}` cannot regress.
4. **Per-Leg Monotonic Fill Quantity**: Within the same `exchangeOrderId`, ignore events where `leg_cum_filled_qty < active_leg_filled_qty`. Logical `filledQuantity = prior_legs_filled_qty + active_leg_filled_qty` stays monotonic across leg changes.
5. **Amend Timestamp Ordering**: On the same leg, update `price` / `quantity` only when `event.exchange_ts >= order.last_exchange_ts`.
6. **REST vs WS Race Convergence**: `OrderRecord` is created as `NEW` and written to SHM WAL *before* routing to OE, so an early WS report binds `exchangeOrderId` and advances to `LIVE`/`FILLED` immediately; a late ACK is harmlessly ignored by monotonic rules.

### 5.4 Client Retry Idempotency
- `send_order`: `sha256` fingerprint over `(venue, symbol, side, type, price, quantity, timeInForce)` -> matching fingerprint returns `200 OK` existing order (crucial because Deribit `label` is non-unique); mismatched fingerprint returns `409 CLIENT_ORDER_ID_CONFLICT`.
- `cancel_order`: `200 OK` if already `CANCELED`.
- `modify_order`: `200 OK` if target `(price, quantity)` equals active `(price, quantity)`.

---

## 6. Internal Protocol: Minimalist 5-Byte SoupBinTCP (`common/protocol/`)

Used on both `abex_gw <-> abex_oe_*` and the reserved `abex_logd RemoteWalSink <-> Standby GW`.

### 6.1 Genuine 5-Byte Wire Frame Header

```text
Byte Offset:
 0        1        2        3        4
+--------+--------+--------+--------+--------+----------------------------------+
|    Packet Length (uint32 BE)      | Type   |   Payload (Length - 1 bytes)     |
|    (= 1 + len(Payload))           | (1B)   |   (Inner business protocol)      |
+--------+--------+--------+--------+--------+----------------------------------+
```

Why this minimalist layout (no `Magic`, no `Codec`, no `Flags`, no per-frame `Seq`):
- **4B `Packet Length`**: TCP stream framing (extended from Nasdaq's 2B `uint16` to `uint32` so large reconciliation open-order snapshots > 64KB never hit frame limits).
- **1B `Type`** (standard SoupBinTCP packet types):
  - `'L'` `LOGIN_REQ` / `'A'` `LOGIN_ACCEPT` / `'J'` `LOGIN_REJECT`: Exchanged once on connect to negotiate **`proto_ver`**, `venue`, `instance_id`, and `next_expected_seq`.
  - `'S'` `SEQUENCED_DATA`: Ordered commands and execution events (`seq` increments implicitly by +1 per `'S'` frame over TCP — zero wasted header bytes).
  - `'U'` `UNSEQUENCED_DATA`: Unsequenced queries/admin/health frames.
  - `'R'` `CLIENT_HEARTBEAT` / `'H'` `SERVER_HEARTBEAT`: Empty payload (`Packet Length = 1`, total 5 bytes on wire; 1s idle send, 3s timeout failover).
  - `'O'` `LOGOUT_REQ` / `'Z'` `END_OF_SESSION`: Graceful close.

### 6.2 `codec_registry.{h,cpp}`
Maps negotiated `proto_ver` -> `IProtocolCodec*` (`encode_cmd`, `decode_cmd`, `encode_event`, `decode_event`).
- `proto_ver = 1`: `JsonCodecV1` backed by `third_party/glaze` (fast reflection-based JSON, easy wire inspection).
- `proto_ver = 2+`: Reserved for future schema evolution or fixed binary struct / SBE codecs without touching the 5-byte SoupBinTCP transport framing.

---

## 7. Exchange Adapters (`order_entry/binance/` & `order_entry/deribit/`)

### 7.1 Deribit OE (`abex_oe_deribit`)
- **Endpoints**: REST `https://test.deribit.com` + WS `wss://test.deribit.com/ws/api/v2`.
- **Clock Sync & Auth**: `public/get_time` offset sync; Ed25519 `public/auth` (`grant_type=client_signature`, signing `timestamp\nnonce\ndata`, base64url no `=` padding); auto-refresh Bearer token before `expires_in`.
- **Operations**: `private/buy|sell` (`label=clientOrderId`), `private/edit` (in-place, `order_id` preserved), `private/cancel` (fallback `private/cancel_by_label` for `NEW` orders), `private/get_open_orders`, `private/get_order_state[_by_label]`.
- **Dual WS Subscriptions**: Subscribes to **both** `user.orders.any.any.raw` (authoritative order state) and `user.trades.any.any.raw` (per-fill audit & fee details, never double-counted) + `public/set_heartbeat` / `public/test`.
- **Contract Unit**: Inverse perpetual `amount` is denominated in **USD** (10 USD step on `BTC-PERPETUAL`).

### 7.2 Binance OE (`abex_oe_binance`)
- **Endpoints**: WS API v3 `wss://demo-ws-api.binance.com/ws-api/v3` (**never** `testnet.binance.vision`); optional public REST `https://demo-api.binance.com/api/v3/ticker/price` for market-order reference prices (if signed REST is ever used, sign exact transmitted query string bytes, base64 + percent-encode trailing `signature=`, `X-MBX-APIKEY` header).
- **Clock Sync & Single-Socket Auth**: Call `time` for `clock_offset_ms` (preventing `-1021`); send `session.logon` (alphabetically sorted params, Ed25519 base64 signature); send `userDataStream.subscribe` (`executionReport`) on the **same socket** (no `listenKey`).
- **Operations**: `order.place`, `order.cancel` (`orderId` or `origClientOrderId` fallback for `NEW`), `order.amend.keepPriority` (atomic in-place quantity reduction preserving queue priority and `orderId`; Binance-specific constraints — same price and strictly smaller quantity — are validated inside `abex_oe_binance` rather than `abex_gw`; `order.cancelReplace` is intentionally NOT used per `DG-1`), `openOrders.status`, `order.status`. *(OMS retains multi-leg `cancelReplace` state-machine support for defense in depth.)*
- **Wire Pitfalls**: On cancel reports, original ID is in `C` (`origClientOrderId`), not `c`; 36-char regex limit `^[a-zA-Z0-9-_]{1,36}$` handled via `{short_hash}_r{rev}` mapping; fixed-point decimal serialization prevents `"1E-7"` rejections.

---

## 8. Pre-Trade Risk Engine & Rate-Limit Awareness

### 8.1 Pre-Trade Risk (`gateway/risk/`, Hot-Reloadable)
Configured per `(venue, symbol)` in `config/risk_limits.json`:
- **Max/Min Order Size**: `quantity <= max_order_size` (and `>= min_order_size` when configured > 0; default `0` so exchange `-1013` filter tests can still be exercised).
- **Max/Min Notional**: Binance Spot = `price * quantity` (or `ref_price * quantity` for `MARKET` via 5s TTL cache); Deribit Inverse Perp = `quantity` (USD). Re-checked on **every** `send_order` and `modify_order` (including price-only increases).
- **Position Limit (Worst-Case Exposure)**: `abs(net_filled_qty + open_buy_qty + delta) <= max_position` and `abs(net_filled_qty - open_sell_qty - delta) <= max_position`. Startup baseline defaults to WAL-replayed fills (with optional `seed_positions_from_exchange` flag).
- **Hot-Reload**: Background file watcher + `POST /admin/reload_risk` parses and validates new `risk_limits.json` on the Control thread, then atomically swaps the immutable snapshot into Core; invalid configs are rejected and rolled back cleanly.

### 8.2 Rate-Limit Awareness (`order_entry/common/rate_limiter.{h,cpp}`)
- **Binance**: Parses `rateLimits` (`REQUEST_WEIGHT`, `ORDERS`) from every WS API response; warns & paces at `>= 85%` while reserving emergency headroom for cancels; sets `cooldown_until` on `429`/`-1015`/`418`.
- **Deribit**: Dual token bucket (matching vs read queries) + exponential cooldown (1s to 30s) on `10028 (too_many_requests)`.

---

## 9. WAL Durability Analysis, `abex_logd` & Reconciliation

### 9.1 Dual-Write & Crash Analysis (Process Crash vs Power Loss vs Network WAL)
| Failure Scenario | `SHM_ASYNC` (Default: GW -> SHM -> `abex_logd`) | `SYNC_FSYNC` (Local Sync `fdatasync`) | Sync Remote WAL Server (`WAL_ACK` before send) |
|---|---|---|---|
| **GW Process Crash (`kill -9` / segfault)** | **0 data loss**: POSIX SHM survives process death; `abex_logd` drains remaining WAL records to `gateway_wal.jsonl`. | **0 data loss** | **0 data loss** |
| **Whole-Machine Power Loss** | Tiny sub-millisecond window on last unsent record; recovered via **Startup `Adopt` reconciliation** on gateway-prefixed open orders. | **0 data loss** (at ~200–1000µs disk latency cost) | **0 data loss** + instant Standby failover (~50–100µs intra-DC TCP RTT) |
| **Hot-Path Latency** | **~20–50ns** (lock-free SHM write) | High / jittery | Moderate deterministic network RTT |

### 9.2 `abex_logd` Fan-Out Sinks (`logd/`)
`abex_logd` links `spdlog` and consumes per-thread POSIX SHM SPSC rings (with `epoch_ns`, `pid`, 64B cache-line alignment, and `PAD` wrap records):
- **Sink 1 (`LocalFileSink`)**: Writes operational logs via `spdlog` and appends WAL records (`wal_seq` + `crc32`) sequentially to `data/gateway_wal.jsonl`.
- **Sink 2 (`RemoteWalSink`, reserved/optional)**: Streams `wal_seq`-numbered WAL records over SoupBinTCP to a remote WAL server or Standby GW. On reconnect, Standby sends `next_expected_seq` in `'L'` and `RemoteWalSink` catches up from local `gateway_wal.jsonl` before resuming the live stream — **completely decoupled so remote network stalls never block local disk writes or GW Core**.

### 9.3 Startup Recovery & Reconciliation
1. **WAL Replay**: Replay `data/gateway_wal.jsonl`, safely ignoring/truncating a single incomplete trailing JSON line caused by a hard crash while failing fast on mid-file corruption.
2. **Subscribe First, Snapshot Second**: OEs sync clocks, authenticate, and subscribe to WS (`user.orders` + `user.trades` / `userDataStream.subscribe`), buffering new events before fetching open-order snapshots.
3. **Bidirectional Reconcile**: Match local non-terminal orders against `open_orders`; missing orders are queried individually (`get_order_state` / `order.status`) to capture fills/cancels (or mark stuck pre-send `NEW` orders `REJECTED` `"LOST_BEFORE_SUBMISSION"`); unknown exchange orders with gateway ID prefix can be optionally `Adopt`ed if power-loss WAL tail occurred.
4. **Drain Buffered WS Events -> Mark `/health` `ready = true`**.

---

## 10. Core Data Structures & Testing Strategy

### 10.1 Benchmark-Ready Buffers & Containers (`common/buffer/` & `common/containers/`)
All performance-critical structures sit behind clean C++23 abstractions so v1 delivers rock-solid correctness and later iterations can benchmark drop-in replacements without touching OMS or `net/`:
- `common/buffer/byte_buffer.h`: v1 linear compact buffer (zero steady-state alloc) -> benchmark target: `mmap` mirrored ring buffer (zero `memmove`).
- `common/buffer/bounded_ring.h`: **No-drop `Reject` overflow policy** (never `drop_oldest`) for client WS backpressure and internal queues.
- `common/buffer/spsc_ring.h`: Lock-free SPSC byte ring shared by heap queues and `common/shm/shm_layout.h` -> benchmark target: cached head/tail indices.
- `common/containers/hash_map.h`: v1 `std::unordered_map` wrapper -> benchmark target: open-addressing flat hash map.
- `common/containers/set.h`: v1 `std::unordered_set<uint64_t>` wrapper for `seen_event_keys` and `trade_id` dedup -> benchmark target: inline `SmallFlatSet<uint64_t, 16>`.
- `common/containers/object_pool.h`: **Slab / intrusive freelist allocator from v1** providing O(1) allocation/deallocation, stable `OrderRecord*` pointers across all hash maps, and immediate slot reuse.
- `common/containers/timer_queue.h`: v1 min-heap -> benchmark target: hierarchical timing wheel.

### 10.2 Testing (`gtest` + `ctest` + Live Testnet)
- **Unit Tests (`gtest`)**: Data structures (`hash_map`, `set`, Slab `object_pool`, `bounded_ring`, `spsc_ring`, `byte_buffer`), `FixedDecimal` non-scientific formatting, 5-byte SoupBinTCP framing/partial-read/handshake, SHM + `abex_logd` crash recovery, OpenSSL Ed25519 signature vectors, `test_oe_binance` (incl. `C` vs `c`, `cancelReplace` partial-failure & multi-leg), `test_oe_deribit` (`user.orders` + `user.trades`), pre-trade risk + Hot-Reload rollback, WAL torn-line replay, and reconciler + C++ in-process `MockOrderEntry`.
- **Deterministic C++ Property Fuzzer (`test_state_machine_prop.cpp`)**: Uses `std::mt19937_64` with fixed seed across 10,000+ randomized out-of-order, duplicate, multi-leg, and race-condition sequences (with minimal counterexample shrinking) verifying: terminal immutability, bounded monotonic fills, duplicate idempotence, permutation convergence, and WAL replay equivalence.
- **Live Testnet Verification**: `scripts/examples.sh` (`curl`) + `scripts/demo_testnet.py` directly against **Deribit Testnet** (`BTC-PERPETUAL`) and **Binance Spot Demo** (`BTCUSDT`), exercising limit/market orders, amends, cancels, startup reconciliation, risk rejections, and Binance `-2010`, `-1013`, `-1121`.

---

## 11. C++23 Repository Layout & Confidentiality

```text
abex_trading_engine/
├── CMakeLists.txt                       # C++23 top-level build: 4 role binaries + gtest/ctest
├── README.md                            # English documentation: architecture, build/run, trade-offs
├── .gitignore                           # Ignores build/, data/, config/credentials.local.json
├── docs/
│   ├── DESIGN_API.md                    # Authoritative English design spec (Draft v3)
│   └── DESIGN_API_CN.md                 # Synchronized Chinese reading copy (local reference)
├── third_party/                         # Offline vendored: glaze, wslay, llhttp, spdlog (+ gtest)
├── core/
│   ├── abex_main.cpp                    # Single entrypoint (#ifndef ABEX_NO_MAIN, #ifdef ABEX_ROLE_*)
│   └── app_role.h                       # Role init/shutdown hooks
├── common/
│   ├── buffer/                          # byte_buffer.h, bounded_ring.h, spsc_ring.h
│   ├── containers/                      # hash_map.h, set.h, object_pool.h (Slab), timer_queue.h
│   ├── util/                            # inplace_task.h
│   ├── shm/                             # shm_layout.h
│   ├── logging/                         # log_layout.h, log.{h,cpp}, log_consumer.{h,cpp}
│   ├── protocol/                        # soupbintcp.{h,cpp} (5B header), codec_registry.{h,cpp}
│   ├── models/                          # order.h, commands.h, events.h
│   ├── errors/                          # error_codes.h
│   ├── decimal/                         # fixed_decimal.{h,cpp}
│   ├── time/                            # clock.h
│   ├── crypto/                          # ed25519.{h,cpp}
│   ├── config/                          # config_loader.{h,cpp} (glaze JSON + Hot-Reload)
│   └── metrics/                         # metrics.h
├── net/                                 # Pure reactor network layer (poller, reactor, tls, tcp, http, ws)
├── gateway/                             # ABEX_ROLE_GATEWAY: api/, oms/, risk/, persistence/, reconciler/, router/
├── order_entry/                         # ABEX_ROLE_OE_BINANCE / ABEX_ROLE_OE_DERIBIT: common/, binance/, deribit/
├── logd/                                # ABEX_ROLE_LOGD: logd_app, local_file_sink, remote_wal_sink
├── config/                              # risk_limits.json, gateway.json, credentials.example.json
├── tests/                               # All C++ gtest unit, property-fuzzer, and MockOE integration tests
└── scripts/                             # run_all.sh, decode_qr.py, demo_testnet.py, examples.sh
```

- **Confidentiality**: QR-decoded Ed25519 keys live strictly in `.gitignore`d `config/credentials.local.json`. Keep the Git repository private; remove or `.gitignore` `docs/DESIGN_API_CN.md` prior to final submission.

---

## 12. Deferred Deep-Dive Decisions (To Finalize Before Specific Modules)

1. **[DECIDED] Binance Atomic Amend (`order_entry/binance/`)**: Decided to support **only** atomic in-place `order.amend.keepPriority` (no `order.cancelReplace`), preserving queue priority and keeping `exchangeOrderId` invariant across both venues. Venue-specific modify checks (rejecting price edits or non-decreasing quantity) live strictly inside stateless `abex_oe_binance`, keeping `abex_gw` venue-agnostic.
2. **Advanced GW Protocol Hot-Reload**: Beyond multi-version `CodecRegistry` + rolling OE failover + Hot-Reloadable JSON configs (zero GW downtime), discuss whether dynamic codec plugins (`dlopen` / ABI versioning / delayed `.so` unload) are worthwhile in C++ or unnecessarily risky.
