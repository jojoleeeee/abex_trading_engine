# ABEX Exchange Gateway — Project Execution Tracker

> **Design Reference**: [DESIGN_API.md](./DESIGN_API.md) (Draft v3 — C++23 Architecture)
> **Language Policy**: Strict **English-only** across all code, headers, comments, tests, commit messages, and documentation.
> **Workflow**: `1. Doc (module spec & invariants)` -> `2. Tests (gtest unit/property tests first)` -> `3. Implementation (build & ctest green)` -> `4. Leader Review & Merge to main`

---

## 1. Execution Model & Status Legend

- **Leader (`main` branch in `abex_trading_engine/`)**: Initializes the standalone Git repository (`M0`), manages `TRACKER.md`, spawns isolated subagents per module in `git worktree` checkouts under `../worktrees/<module>` (outside the repo, inside the `ABEX` workspace) so every subagent commits cleanly to its own `feat/*` branch in `abex_trading_engine/.git`, enforces the Merge Gate Checklist, resolves integration conflicts, runs full `ctest --output-on-failure` after each merge, and opens deferred Decision Gates before blocked milestones.
- **Module Subagents (isolated branch/worktree)**: Own a single well-scoped module (`ID` below). Each subagent MUST follow the 3-step TDD order:
  1. **Doc**: Document public header contracts, invariants, and edge cases in English comments/module notes.
  2. **Tests**: Write failing `gtest` unit tests (and property tests where applicable) *before* core implementation.
  3. **Impl**: Implement the module cleanly in C++23, build, run targeted + full `ctest`, and report exact test output back to the Leader.

| Status | Meaning |
|---|---|
| `TODO` | Not started |
| `IN_PROGRESS` | Assigned to a subagent worktree or active on `main` |
| `IN_REVIEW` | Subagent completed 1–3; Leader reviewing diff & running `ctest` |
| `DONE` | Merged into `main`, `ctest` green, `TRACKER.md` updated |
| `BLOCKED` | Waiting on dependency or user Decision Gate |

---

## 2. Milestone & Module Tracking

### M0 — Repository & Build Bootstrap (Leader on `main`)

| ID | Module / Scope | Branch | 1. Doc | 2. Tests | 3. Impl | Merged | Status |
|---|---|---|---|---|---|---|---|
| `M0.1` | Standalone `abex_trading_engine/` Git root + `.gitignore` (ignoring `build/`, `data/`, `config/credentials.local.json`, `*.pdf`, `docs/DESIGN_API_CN.md`) + `git init` on `main` | `main` | `[x]` | `N/A` | `[x]` | `[x]` | `DONE` |
| `M0.2` | Vendor `third_party/{glaze,wslay,llhttp,spdlog}` + `googletest`, root `CMakeLists.txt` (C++23, `/opt/homebrew/bin/cmake`), `core/abex_main.cpp` + `core/app_role.h` skeleton + `gtest` smoke test | `main` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |

---

### M1 — `common/` Foundation (Parallelizable Subagent Worktrees after `M0`)

| ID | Module / Scope | Branch | 1. Doc | 2. Tests | 3. Impl | Merged | Status |
|---|---|---|---|---|---|---|---|
| `M1.1` | `common/buffer/{byte_buffer.h, bounded_ring.h, spsc_ring.h}`, `common/shm/shm_layout.h`, `common/util/inplace_task.h` + `tests/test_buffers.cpp` | `feat/common-buffers` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |
| `M1.2` | `common/containers/{hash_map.h, set.h, object_pool.h (Slab), timer_queue.h}` + `tests/test_containers.cpp` | `feat/common-containers` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |
| `M1.3` | `common/decimal/fixed_decimal.{h,cpp}`, `common/errors/error_codes.h`, `common/models/{order.h, commands.h, events.h}`, `common/time/clock.h`, `common/metrics/metrics.h` + `tests/test_decimal_models.cpp` | `feat/common-models-decimal` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |
| `M1.4` | `common/crypto/ed25519.{h,cpp}`, `common/protocol/{soupbintcp.{h,cpp}, codec_registry.{h,cpp}}` + `tests/test_crypto_auth.cpp`, `tests/test_soupbintcp.cpp` | `feat/common-crypto-protocol` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |
| `M1.5` | `common/config/config_loader.{h,cpp}`, `common/logging/{log_layout.h, log.{h,cpp}, log_consumer.{h,cpp}}` + `tests/test_config.cpp`, `tests/test_shm_log.cpp` | `feat/common-config-logging` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |

---

### M2 — `logd/` Independent SHM Log & WAL Daemon (Depends on `M1.1`, `M1.4`, `M1.5`)

| ID | Module / Scope | Branch | 1. Doc | 2. Tests | 3. Impl | Merged | Status |
|---|---|---|---|---|---|---|---|
| `M2.1` | `logd/{logd_app, local_file_sink, remote_wal_sink}.{h,cpp}` + `abex_logd` binary (`ABEX_ROLE_LOGD`) + `tests/test_logd.cpp` | `feat/logd` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |

---

### M3 — `gateway/` Core OMS, Risk, WAL & Reconciler (Parallelizable Subagent Worktrees after `M1`)

| ID | Module / Scope | Branch | 1. Doc | 2. Tests | 3. Impl | Merged | Status |
|---|---|---|---|---|---|---|---|
| `M3.1` | `gateway/oms/state_machine.{h,cpp}` (multi-leg `cancelReplace`, monotonic reducer, `seen_event_keys`) + `tests/test_state_machine.cpp` + `tests/test_state_machine_prop.cpp` | `feat/gw-state-machine` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |
| `M3.2` | `gateway/risk/risk_engine.{h,cpp}` (size, notional, worst-case position, Hot-Reload rollback) + `tests/test_risk.cpp` | `feat/gw-risk` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |
| `M3.3` | `gateway/persistence/wal.{h,cpp}` (`SHM_ASYNC` & `SYNC_FSYNC`, torn-line crash recovery) + `tests/test_wal.cpp` | `feat/gw-wal` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |
| `M3.4` | `gateway/oms/order_manager.{h,cpp}`, `gateway/reconciler/reconciler.{h,cpp}` + in-process `MockOrderEntry` tests (`tests/test_reconciler.cpp`, `tests/test_oms_integration.cpp`) | `feat/gw-oms-reconciler` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |

---

### M4 — `net/` Pure Reactor Network Layer (Depends on `M1.1`, `M1.2`)

| ID | Module / Scope | Branch | 1. Doc | 2. Tests | 3. Impl | Merged | Status |
|---|---|---|---|---|---|---|---|
| `M4.1` | `net/{poller, poller_epoll, poller_kqueue, reactor, net_runtime, tls, url, tcp_server, tcp_client}` + `tests/test_net_tcp.cpp` | `feat/net-core` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |
| `M4.2` | `net/{http_server, http_client, ws_peer, ws_assembler, ws_client, ws_server}` (`llhttp` GET + POST JSON body, `wslay` no-drop bounded backpressure) + `tests/test_net_http_ws.cpp` | `feat/net-http-ws` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |

---

### M5 — `order_entry/` Stateless Venue OEs (Depends on `M1`, `M4`)

| ID | Module / Scope | Branch | 1. Doc | 2. Tests | 3. Impl | Merged | Status |
|---|---|---|---|---|---|---|---|
| `M5.1` | `order_entry/common/{oe_server, rate_limiter}.{h,cpp}` + `tests/test_rate_limiter.cpp`, `tests/test_oe_server.cpp` | `feat/oe-common` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |
| `M5.2` | `order_entry/deribit/{deribit_oe, deribit_app}.{h,cpp}` (`abex_oe_deribit`) + `tests/test_oe_deribit.cpp` | `feat/oe-deribit` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |
| `M5.3` | `order_entry/binance/{binance_oe, binance_app}.{h,cpp}` (`abex_oe_binance`, atomic `order.amend.keepPriority` only) + `tests/test_oe_binance.cpp` | `feat/oe-binance` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |

---

### M6 — `gateway/` API, Router, Live Testnet Verification & Deliverables (Depends on `M2`, `M3`, `M4`, `M5`)

| ID | Module / Scope | Branch | 1. Doc | 2. Tests | 3. Impl | Merged | Status |
|---|---|---|---|---|---|---|---|
| `M6.1` | `gateway/router/oe_router.{h,cpp}`, `gateway/api/{rest_api, ws_api}.{h,cpp}`, `gateway/gateway_app.{h,cpp}` (`abex_gw`) + `tests/test_gw_api.cpp` | `feat/gw-api-router` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |
| `M6.2` | `scripts/{decode_qr.py, run_all.sh, examples.sh, demo_testnet.py}`, live Deribit Testnet & Binance Spot Demo end-to-end verification, final English `README.md` | `feat/testnet-docs` | `[x]` | `[x]` | `[x]` | `[x]` | `DONE` |

---

## 3. Definition of Done & Leader Merge Gate Checklist

Before the Leader merges any subagent branch into `main`:
1. **English-only verified**: No non-English text in code, headers, comments, logs, or tests.
2. **3-step TDD completed**: Doc/interface notes, failing-then-passing `gtest` tests, and clean implementation all present.
3. **Warning-clean build**: Compiles cleanly under C++23 (`-Wall -Wextra`) using `/opt/homebrew/bin/cmake` (macOS) without new warnings.
4. **Tests pass on merged tree**: `ctest --output-on-failure` passes 100% after integrating the subagent branch onto `main` (no skipped or relaxed assertions).
5. **No secrets or artifacts committed**: Verified `git status` / `git diff` contains no keys, PDFs, `build/`, or `data/` files.
6. **Tracker updated**: Milestone table checkboxes and Activity Log updated in `docs/TRACKER.md`.

---

## 4. Pre-Merge Decision Gates

| Gate ID | Blocking Milestone | Topic (from [DESIGN_API.md §12](./DESIGN_API.md#12-deferred-deep-dive-decisions-to-finalize-before-specific-modules)) | Status |
|---|---|---|---|
| `DG-1` | `M5.3` (`feat/oe-binance`) | Binance Spot atomic modify uses `order.amend.keepPriority` ONLY (no `order.cancelReplace`); Binance-specific price/qty checks live in stateless `abex_oe_binance`, keeping `abex_gw` venue-agnostic and `exchangeOrderId` invariant | `DECIDED` |
| `DG-2` | Post-`M6.1` (Optional) | Advanced GW protocol hot-reload: whether to keep multi-version `CodecRegistry` + rolling OE failover + config Hot-Reload, or add dynamic `dlopen` codec plugins | `OPEN` |

---

## 5. Activity Log

- **2026-12-11**: Finalized C++23 architecture specification in [DESIGN_API.md](./DESIGN_API.md) (Draft v3) and created `docs/TRACKER.md` establishing the 3-step TDD (`Doc -> Tests -> Impl`) + Leader/Subagent-Worktree execution model.
- **2026-12-11 (`M0.1`)**: Created standalone repository root `abex_trading_engine/`, added `.gitignore` (excluding secrets, PDFs, build/runtime artifacts, and `docs/DESIGN_API_CN.md`), and initialized Git on `main`.
- **2026-12-11 (`M0.2`)**: Vendored offline `glaze`, `spdlog`, `wslay`, `llhttp`, and `googletest` (`v1.15.2`); configured C++23 `CMakeLists.txt` and unified `core/abex_main.cpp` role binaries (`abex_gw`, `abex_oe_binance`, `abex_oe_deribit`, `abex_logd`); verified zero-warning build and `ctest` (`test_smoke` 3/3 passed via `/opt/homebrew/bin/ctest`). Ready to launch `M1.1`–`M1.5`.
- **2026-12-11 (`M1.1`–`M1.4`)**: Completed and merged `feat/common-buffers` (18 tests), `feat/common-containers` (17 tests), `feat/common-models-decimal` (20 tests), and `feat/common-crypto-protocol` (18 tests) into `main`. Full `ctest` 6/6 suites (76 GoogleTest cases) passed with zero warnings and zero CJK/external leaks. Launching `M1.5`, `M3.1`, and `M4.1` in parallel.
- **2026-12-11 (`M1.5`, `M3.1`, `M4.1`)**: Completed and merged `feat/common-config-logging` (16 tests), `feat/gw-state-machine` (24 tests incl. 14,000-trial property fuzzer), and `feat/net-core` (10 tests) into `main`. All 11/11 test executables (126 GoogleTest cases) pass with zero warnings and zero CJK/external leaks (`test_net_tcp` loopback socket tests verified outside seatbelt sandbox). Launching Wave 3 (`M2.1`, `M3.2`, `M3.3`, `M4.2`) in parallel.
- **2026-12-11 (`M2.1`, `M3.2`, `M3.3`, `M4.2`)**: Completed and merged `feat/logd` (11 tests), `feat/gw-risk` (9 tests), `feat/gw-wal` (13 tests), and `feat/net-http-ws` (9 tests) into `main`. All 15/15 test executables (168 GoogleTest cases) pass with zero warnings and zero CJK/external leaks (`test_net_tcp` and `test_net_http_ws` verified outside seatbelt sandbox). Wave 4 (`M3.4`, `M5.1`) running in parallel.
- **2026-12-11 (`M5.1`)**: Completed and merged `feat/oe-common` (`rate_limiter` 11 tests + `oe_server` 10 tests) into `main`. All 17/17 test executables (189 GoogleTest cases) pass with zero warnings and zero CJK/external leaks. Launching `M5.2` (`feat/oe-deribit`) while `M3.4` completes.
- **2026-12-11 (`M3.4`)**: Completed and merged `feat/gw-oms-reconciler` (`oms_integration` 11 tests + `reconciler` 4 tests) into `main`. All 19/19 test executables (204 GoogleTest cases) pass with zero warnings and zero CJK/external leaks. Launching `M6.1` (`feat/gw-api-router`) in parallel with `M5.2`.
- **2026-12-11 (`M5.2`)**: Completed and merged `feat/oe-deribit` (`abex_oe_deribit` + 9 unit/loopback tests) into `main`. All 20/20 test executables (213 GoogleTest cases) pass with zero warnings and zero CJK/external leaks. `M6.1` (`feat/gw-api-router`) running; waiting on `DG-1` decision before `M5.3`.
- **2026-12-11 (`M6.1`)**: Completed and merged `feat/gw-api-router` (`oe_router`, `rest_api`, `ws_api`, `abex_gw` Control+Core wiring + 14 unit/loopback tests) into `main`. All 21/21 test executables (227 GoogleTest cases) pass with zero warnings and zero CJK/external leaks. Remaining: `M5.3` (`abex_oe_binance`, gated on `DG-1`) and `M6.2` (QR credentials decode, live testnet scripts, and final `README.md`).
- **2026-12-11 (`DG-1` -> `M5.3`)**: Finalized `DG-1`: Binance Spot modify uses atomic `order.amend.keepPriority` only (no `order.cancelReplace`), with Binance-specific price/qty checks isolated inside `abex_oe_binance` and neutral `current_price`/`current_quantity` context fields added to `ModifyOrderCmd`. Launching `M5.3` (`feat/oe-binance`).
- **2026-12-11 (`M5.3`)**: Completed and merged `feat/oe-binance` (`abex_oe_binance` + 14 unit/loopback tests covering `order.amend.keepPriority` only, `time` sync, `session.logon`, `userDataStream.subscribe`, `rateLimits`, `C` vs `c`, and native errors) into `main`. All 22/22 test executables (241 GoogleTest cases) pass with zero warnings and zero CJK/external leaks. Starting final milestone `M6.2` (QR credentials decode, live testnet E2E verification, operational scripts, and `README.md`).
- **2026-12-11 (`M6.2`)**: Completed and merged `feat/testnet-docs` (`scripts/{decode_qr.py, run_all.sh, examples.sh, demo_testnet.py}`, Linux/GCC 15 & ASan/LSan reactor/server teardown fixes, `OeRouter` extra-metadata snapshot regression test, and final English `README.md`) into `main`. Verified 22/22 `ctest` executables (242 GoogleTest cases) on both macOS (`kqueue`, zero compiler warnings) and Linux (`epoll`, GCC 15.2.0), ASan+UBSan+LSan stress runs (`test_net_http_ws` x10, `test_net_tcp` x5) with 0 errors/0 leaks, and live 7-stage dual-exchange E2E (`scripts/demo_testnet.py --spawn`) against Deribit Testnet and Binance Spot Demo with 0 stray `demo-*` orders. All milestones `M0`–`M6.2` are `DONE`.
