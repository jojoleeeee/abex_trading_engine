#!/usr/bin/env python3
"""End-to-end live testnet verification suite for the ABEX Exchange Gateway.

Requires a running stack (e.g. `scripts/run_all.sh` or live binaries started by
`--spawn`) connected to Deribit Testnet and Binance Spot Demo Mode.

Uses Python standard library only (zero external pip dependencies), including
a minimal RFC 6455 WebSocket client to verify bidirectional `WS /ws`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


def http_json(
    base_url: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}", data=data, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        return err.code, json.loads(raw) if raw else {}


def fetch_public_mid_price(url: str, key: str) -> float:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=10.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if key == "binance":
        return float(data["price"])
    if key == "deribit":
        return float(data["result"]["index_price"])
    raise ValueError(key)


class MinimalWsClient:
    """Zero-dependency RFC 6455 text WebSocket client for `/ws` tests."""

    def __init__(self, host: str, port: int, path: str = "/ws") -> None:
        self.sock = socket.create_connection((host, port), timeout=10.0)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WebSocket handshake EOF")
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        if b"101 " not in head:
            raise RuntimeError(f"WebSocket handshake failed: {head!r}")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode("ascii")
        if expected_accept.encode("ascii") not in head:
            raise RuntimeError("Sec-WebSocket-Accept mismatch")
        self._buf = bytearray(rest)

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("WebSocket connection closed")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask_key = os.urandom(4)
        header = bytearray([0x81])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n <= 0xFFFF:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_json(self, timeout: float = 5.0) -> dict[str, Any]:
        self.sock.settimeout(timeout)
        while True:
            b0, b1 = self._read_exact(2)
            opcode = b0 & 0x0F
            length = b1 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            if b1 & 0x80:
                mask = self._read_exact(4)
                raw = bytes(b ^ mask[i % 4] for i, b in enumerate(self._read_exact(length)))
            else:
                raw = self._read_exact(length)
            if opcode == 0x8:
                raise EOFError("Received WS close frame")
            if opcode == 0x9:
                # Pong reply
                continue
            if opcode in (0x1, 0x2):
                return json.loads(raw.decode("utf-8"))

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def assert_eq(actual: Any, expected: Any, msg: str) -> None:
    if actual != expected:
        raise AssertionError(f"{msg}: expected {expected!r}, got {actual!r}")


def wait_for_health(base_url: str, deadline_sec: float = 25.0) -> dict[str, Any]:
    deadline = time.monotonic() + deadline_sec
    last_body: dict[str, Any] = {}
    while time.monotonic() < deadline:
        try:
            code, body = http_json(base_url, "GET", "/health", timeout=3.0)
            last_body = body
            if code == 200 and body.get("ready") is True:
                return body
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError(f"Gateway did not become ready within {deadline_sec}s: {last_body}")


def wait_for_order(
    base_url: str,
    cid: str,
    predicate: Any,
    desc: str,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last_code = 0
    last_body: dict[str, Any] = {}
    while time.monotonic() < deadline:
        try:
            last_code, last_body = http_json(
                base_url, "GET", f"/order?clientOrderId={urllib.parse.quote(cid)}", timeout=5.0
            )
            order = last_body.get("order")
            if last_code == 200 and isinstance(order, dict) and predicate(order):
                return order
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(
        f"Timeout waiting for {desc} ({cid}): last_code={last_code} last_body={last_body}"
    )


def cancel_and_wait(base_url: str, cid: str, timeout_sec: float = 8.0) -> dict[str, Any] | None:
    try:
        http_json(base_url, "POST", "/cancel_order", {"clientOrderId": cid}, timeout=5.0)
        return wait_for_order(
            base_url,
            cid,
            lambda o: o.get("status") in ("CANCELED", "FILLED", "REJECTED"),
            f"terminal state during cleanup",
            timeout_sec=timeout_sec,
        )
    except Exception:
        return None


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def terminate_proc(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3.0)


def run_live_suite(
    base_url: str,
    ws_host: str,
    ws_port: int,
    restart_gw_fn: Any = None,
    risk_config_path: Path | None = None,
) -> None:
    run_id = str(int(time.time()))
    created_open_cids: list[str] = []

    try:
        print("[1/7] Checking /health and upstream connectivity...")
        health = wait_for_health(base_url, deadline_sec=25.0)
        assert_eq(health.get("ready"), True, "health.ready")
        venues = {v["venue"]: v for v in health.get("venues", [])}
        assert_eq(venues["BINANCE"]["authenticated"], True, "binance authenticated")
        assert_eq(venues["DERIBIT"]["authenticated"], True, "deribit authenticated")
        print(f"      ready=True riskConfigVersion={health.get('riskConfigVersion')}")
        code, pre_live = http_json(base_url, "GET", "/live_orders", timeout=5.0)
        if code == 200:
            for stale in pre_live.get("orders", []):
                scid = stale.get("clientOrderId", "")
                if scid.startswith("demo-"):
                    print(f"      cleaning stale order {scid} ({stale.get('venue')})...")
                    cancel_and_wait(base_url, scid)

        print("[2/7] Fetching live reference prices for safe off-market resting prices...")
        bn_spot = fetch_public_mid_price(
            "https://demo-api.binance.com/api/v3/ticker/price?symbol=BTCUSDT", "binance"
        )
        db_idx = fetch_public_mid_price(
            "https://test.deribit.com/api/v2/public/get_index_price?index_name=btc_usd", "deribit"
        )
        # Round nicely to valid tick sizes (Binance BTCUSDT 0.01, Deribit BTC-PERPETUAL 0.5/1 USD)
        bn_limit_px = str(int((bn_spot * 0.85) // 10 * 10))
        db_limit_px_1 = str(int((db_idx * 0.80) // 10 * 10))
        db_limit_px_2 = str(int((db_idx * 0.82) // 10 * 10))
        print(f"      Binance spot={bn_spot:.2f} safe_bid={bn_limit_px}; Deribit idx={db_idx:.2f} safe_bid={db_limit_px_1}")

        print("[3/7] Deribit BTC-PERPETUAL: send -> retry idempotency -> 409 conflict -> edit -> cancel...")
        db_cid = f"demo-db-{run_id}"
        db_payload = {
            "clientOrderId": db_cid,
            "venue": "DERIBIT",
            "symbol": "BTC-PERPETUAL",
            "side": "BUY",
            "type": "LIMIT",
            "price": db_limit_px_1,
            "quantity": "10",
            "timeInForce": "GTC",
        }
        code, res = http_json(base_url, "POST", "/send_order", db_payload)
        assert_eq(code, 200, f"deribit send_order: {res}")
        created_open_cids.append(db_cid)
        db_live = wait_for_order(
            base_url,
            db_cid,
            lambda o: o.get("status") == "LIVE" and bool(o.get("exchangeOrderId")),
            "deribit order LIVE",
        )
        db_oid = db_live["exchangeOrderId"]

        # Retry exact same order
        code, retry_res = http_json(base_url, "POST", "/send_order", db_payload)
        assert_eq(code, 200, "deribit idempotent retry")
        assert_eq(retry_res.get("idempotentReplay"), True, "idempotentReplay flag")
        assert_eq(retry_res["order"]["exchangeOrderId"], db_oid, "idempotent oid")

        # 409 conflict on reused CID with different quantity
        conflict_payload = dict(db_payload, quantity="20")
        code, conf_res = http_json(base_url, "POST", "/send_order", conflict_payload)
        assert_eq(code, 409, f"409 conflict expected: {conf_res}")
        assert_eq(conf_res["error"]["code"], "CLIENT_ORDER_ID_CONFLICT", "conflict code")

        # Modify price + quantity in-place (private/edit preserves OID)
        code, mod_res = http_json(
            base_url,
            "POST",
            "/modify_order",
            {"clientOrderId": db_cid, "price": db_limit_px_2, "quantity": "20"},
        )
        assert_eq(code, 200, f"deribit modify_order: {mod_res}")
        db_mod = wait_for_order(
            base_url,
            db_cid,
            lambda o: (
                o.get("status") == "LIVE"
                and abs(float(o.get("price", 0)) - float(db_limit_px_2)) < 1e-6
                and abs(float(o.get("quantity", 0)) - 20.0) < 1e-6
            ),
            "deribit modified LIVE",
        )
        assert_eq(db_mod["exchangeOrderId"], db_oid, "deribit oid unchanged after edit")

        # Cancel Deribit order
        code, can_res = http_json(base_url, "POST", "/cancel_order", {"clientOrderId": db_cid})
        assert_eq(code, 200, f"deribit cancel_order: {can_res}")
        wait_for_order(
            base_url,
            db_cid,
            lambda o: o.get("status") == "CANCELED",
            "deribit order CANCELED",
        )
        created_open_cids.remove(db_cid)

        print("[4/7] Binance Spot Demo BTCUSDT: send -> price-edit reject -> atomic keepPriority reduce -> cancel...")
        bn_cid = f"demo-bn-{run_id}"
        bn_payload = {
            "clientOrderId": bn_cid,
            "venue": "BINANCE",
            "symbol": "BTCUSDT",
            "side": "BUY",
            "type": "LIMIT",
            "price": bn_limit_px,
            "quantity": "0.002",
            "timeInForce": "GTC",
        }
        code, res = http_json(base_url, "POST", "/send_order", bn_payload)
        assert_eq(code, 200, f"binance send_order: {res}")
        created_open_cids.append(bn_cid)
        bn_live = wait_for_order(
            base_url,
            bn_cid,
            lambda o: o.get("status") == "LIVE" and bool(o.get("exchangeOrderId")),
            "binance order LIVE",
        )
        bn_oid = bn_live["exchangeOrderId"]

        # Reject price edit locally inside BinanceOe (DG-1)
        code, rej_mod = http_json(
            base_url,
            "POST",
            "/modify_order",
            {"clientOrderId": bn_cid, "price": str(int(bn_limit_px) + 10)},
        )
        if code == 400:
            assert_eq(rej_mod["error"]["code"], "VALIDATION_ERROR", "price edit validation code")
        else:
            assert_eq(code, 200, f"binance price edit async dispatch: {rej_mod}")
            time.sleep(0.8)
        code, after_rej = http_json(base_url, "GET", f"/order?clientOrderId={bn_cid}")
        assert_eq(code, 200, f"GET /order after rejected price edit: {after_rej}")
        assert_eq(after_rej["order"]["status"], "LIVE", "binance still LIVE after rejected price edit")
        assert_eq(float(after_rej["order"]["price"]), float(bn_limit_px), "binance price unchanged")
        assert_eq(float(after_rej["order"]["quantity"]), 0.002, "binance qty unchanged")
        assert_eq(after_rej["order"]["exchangeOrderId"], bn_oid, "binance oid unchanged")

        # Atomic quantity reduction via order.amend.keepPriority (same OID!)
        code, mod_res = http_json(
            base_url,
            "POST",
            "/modify_order",
            {"clientOrderId": bn_cid, "quantity": "0.001"},
        )
        assert_eq(code, 200, f"binance amend.keepPriority: {mod_res}")
        bn_mod = wait_for_order(
            base_url,
            bn_cid,
            lambda o: (
                o.get("status") == "LIVE"
                and abs(float(o.get("quantity", 0)) - 0.001) < 1e-8
            ),
            "binance keepPriority reduced qty",
        )
        assert_eq(bn_mod["exchangeOrderId"], bn_oid, "binance oid preserved by keepPriority")

        # Cancel Binance order
        code, can_res = http_json(base_url, "POST", "/cancel_order", {"clientOrderId": bn_cid})
        assert_eq(code, 200, f"binance cancel_order: {can_res}")
        wait_for_order(
            base_url,
            bn_cid,
            lambda o: o.get("status") == "CANCELED",
            "binance order CANCELED",
        )
        created_open_cids.remove(bn_cid)

        print("[5/7] Risk limit rejections, exchange native errors (-1121 / -1013), and admin risk reload...")
        risk_cid = f"demo-risk-{run_id}"
        code, risk_res = http_json(
            base_url,
            "POST",
            "/send_order",
            {
                "clientOrderId": risk_cid,
                "venue": "BINANCE",
                "symbol": "BTCUSDT",
                "side": "BUY",
                "type": "LIMIT",
                "price": bn_limit_px,
                "quantity": "1.0",
            },
        )
        assert_eq(code, 422, f"risk reject status: {risk_res}")
        assert_eq(risk_res["error"]["code"], "RISK_MAX_ORDER_SIZE", "risk error code")
        assert_eq(risk_res["order"]["status"], "REJECTED", "risk rejected order persisted")
        code, q_res = http_json(base_url, "GET", f"/order?clientOrderId={risk_cid}")
        assert_eq(code, 200, "risk rejected order queryable via GET /order")
        assert_eq(q_res["order"]["status"], "REJECTED", "GET /order status REJECTED")

        # Unconfigured symbol must reject pre-trade with 400 VALIDATION_ERROR
        unconf_cid = f"demo-unconf-{run_id}"
        code, unconf_res = http_json(
            base_url,
            "POST",
            "/send_order",
            {
                "clientOrderId": unconf_cid,
                "venue": "BINANCE",
                "symbol": "INVALIDPAIRXYZ",
                "side": "BUY",
                "type": "LIMIT",
                "price": "100",
                "quantity": "0.01",
            },
        )
        assert_eq(code, 400, f"unconfigured symbol should reject 400: {unconf_res}")
        assert_eq(unconf_res["error"]["code"], "VALIDATION_ERROR", "unconfigured symbol code")

        # Hot-reload risk limits adding INVALIDPAIRXYZ to verify /admin/reload_risk + live -1121
        if risk_config_path is not None:
            rcfg = json.loads(risk_config_path.read_text(encoding="utf-8"))
            rcfg["limits"].append(
                {
                    "venue": "BINANCE",
                    "symbol": "INVALIDPAIRXYZ",
                    "max_order_size": "1",
                    "min_order_size": "0",
                    "max_notional": "1000",
                    "min_notional": "0",
                    "max_position": "1",
                }
            )
            risk_config_path.write_text(json.dumps(rcfg, indent=2), encoding="utf-8")
            code, reload_res = http_json(base_url, "POST", "/admin/reload_risk", {})
            assert_eq(code, 200, f"reload_risk: {reload_res}")
            assert_eq(reload_res.get("riskConfigVersion"), 2, f"riskConfigVersion incremented: {reload_res}")

            bad_sym_cid = f"demo-1121-{run_id}"
            code, bad_sym_res = http_json(
                base_url,
                "POST",
                "/send_order",
                {
                    "clientOrderId": bad_sym_cid,
                    "venue": "BINANCE",
                    "symbol": "INVALIDPAIRXYZ",
                    "side": "BUY",
                    "type": "LIMIT",
                    "price": "100",
                    "quantity": "0.01",
                },
            )
            if code == 422:
                assert_eq(bad_sym_res["error"]["code"], "EXCHANGE_REJECTED", "binance -1121 code")
            else:
                assert_eq(code, 200, f"-1121 async dispatch: {bad_sym_res}")
                rej_1121 = wait_for_order(
                    base_url,
                    bad_sym_cid,
                    lambda o: o.get("status") == "REJECTED",
                    "binance -1121 REJECTED",
                )
                assert_eq(rej_1121.get("rejectCode"), "EXCHANGE_REJECTED", "binance -1121 rejectCode")
        else:
            code, reload_res = http_json(base_url, "POST", "/admin/reload_risk", {})
            assert_eq(code, 200, f"reload_risk: {reload_res}")

        # Native Binance -1013 LOT_SIZE/NOTIONAL filter violation (tiny qty)
        bad_flt_cid = f"demo-1013-{run_id}"
        code, bad_flt_res = http_json(
            base_url,
            "POST",
            "/send_order",
            {
                "clientOrderId": bad_flt_cid,
                "venue": "BINANCE",
                "symbol": "BTCUSDT",
                "side": "BUY",
                "type": "LIMIT",
                "price": bn_limit_px,
                "quantity": "0.00000001",
            },
        )
        if code == 422:
            assert_eq(bad_flt_res["error"]["code"], "EXCHANGE_REJECTED", "binance -1013 code")
        else:
            assert_eq(code, 200, f"-1013 async dispatch: {bad_flt_res}")
            rej_1013 = wait_for_order(
                base_url,
                bad_flt_cid,
                lambda o: o.get("status") == "REJECTED",
                "binance -1013 REJECTED",
            )
            assert_eq(rej_1013.get("rejectCode"), "EXCHANGE_REJECTED", "binance -1013 rejectCode")

        print("[6/7] Bidirectional WS /ws: SNAPSHOT -> ping/PONG -> send_order/ORDER_UPDATE -> cancel...")
        ws = MinimalWsClient(ws_host, ws_port, "/ws")
        try:
            snap = ws.recv_json()
            assert_eq(snap.get("type"), "SNAPSHOT", "initial WS SNAPSHOT")

            ws.send_text(json.dumps({"reqId": "ws-ping-1", "type": "ping"}))
            while True:
                msg = ws.recv_json()
                if msg.get("type") == "PONG":
                    assert_eq(msg.get("reqId"), "ws-ping-1", "PONG reqId")
                    break

            ws_cid = f"demo-ws-{run_id}"
            ws.send_text(
                json.dumps(
                    {
                        "reqId": "ws-send-1",
                        "op": "send_order",
                        "params": {
                            "clientOrderId": ws_cid,
                            "venue": "DERIBIT",
                            "symbol": "BTC-PERPETUAL",
                            "side": "BUY",
                            "type": "LIMIT",
                            "price": db_limit_px_1,
                            "quantity": "10",
                        },
                    }
                )
            )
            created_open_cids.append(ws_cid)
            saw_ack = False
            saw_live_update = False
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and not (saw_ack and saw_live_update):
                msg = ws.recv_json(timeout=5.0)
                if msg.get("type") == "CMD_ACK" and msg.get("reqId") == "ws-send-1":
                    assert_eq(msg.get("ok"), True, f"ws send CMD_ACK: {msg}")
                    saw_ack = True
                elif (
                    msg.get("type") == "ORDER_UPDATE"
                    and msg.get("order", {}).get("clientOrderId") == ws_cid
                ):
                    ord_obj = msg.get("order", {})
                    if ord_obj.get("status") == "LIVE" and ord_obj.get("exchangeOrderId"):
                        saw_live_update = True
            assert_eq(saw_ack and saw_live_update, True, "received WS CMD_ACK and LIVE ORDER_UPDATE")
        finally:
            ws.close()

        code, can_ws_res = http_json(base_url, "POST", "/cancel_order", {"clientOrderId": ws_cid})
        assert_eq(code, 200, "cancel WS order")
        wait_for_order(
            base_url,
            ws_cid,
            lambda o: o.get("status") == "CANCELED",
            "WS order CANCELED",
        )
        created_open_cids.remove(ws_cid)

        if restart_gw_fn is not None:
            print("[7/7] Gateway restart + WAL replay + live reconciliation check...")
            rec_cid = f"demo-rec-{run_id}"
            code, rec_send = http_json(
                base_url,
                "POST",
                "/send_order",
                {
                    "clientOrderId": rec_cid,
                    "venue": "BINANCE",
                    "symbol": "BTCUSDT",
                    "side": "BUY",
                    "type": "LIMIT",
                    "price": bn_limit_px,
                    "quantity": "0.001",
                },
            )
            assert_eq(code, 200, f"send order prior to restart: {rec_send}")
            created_open_cids.append(rec_cid)
            rec_live = wait_for_order(
                base_url,
                rec_cid,
                lambda o: o.get("status") == "LIVE" and bool(o.get("exchangeOrderId")),
                "pre-restart order LIVE",
            )
            oid_before = rec_live["exchangeOrderId"]
            time.sleep(0.3)  # Allow SHM_ASYNC logd flush to WAL before clean restart

            restart_gw_fn()
            wait_for_health(base_url, deadline_sec=25.0)

            code, rec_get = http_json(base_url, "GET", f"/order?clientOrderId={rec_cid}")
            assert_eq(code, 200, f"GET /order after GW restart: {rec_get}")
            assert_eq(rec_get["order"]["status"], "LIVE", "recovered LIVE status")
            assert_eq(rec_get["order"]["exchangeOrderId"], oid_before, "recovered OID")

            code, rec_cancel = http_json(base_url, "POST", "/cancel_order", {"clientOrderId": rec_cid})
            assert_eq(code, 200, f"cancel recovered order: {rec_cancel}")
            wait_for_order(
                base_url,
                rec_cid,
                lambda o: o.get("status") == "CANCELED",
                "recovered order CANCELED",
            )
            created_open_cids.remove(rec_cid)
        else:
            print("[7/7] Skipping restart test (use --spawn to run self-managed restart check).")

        code, final_live = http_json(base_url, "GET", "/live_orders", timeout=5.0)
        assert_eq(code, 200, f"final /live_orders check: {final_live}")
        stray_demo = [
            o for o in final_live.get("orders", []) if o.get("clientOrderId", "").startswith("demo-")
        ]
        assert_eq(len(stray_demo), 0, f"stray demo-* open orders remain: {stray_demo}")
        other_open = len(final_live.get("orders", []))
        if other_open:
            print(f"      note: {other_open} pre-existing shared testnet orders untouched (0 demo-* remaining)")
        print("ALL LIVE TESTNET E2E CHECKS PASSED!")
    finally:
        # Always clean up any stray resting orders on live testnets
        for cid in list(created_open_cids):
            cancel_and_wait(base_url, cid, timeout_sec=5.0)


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="ABEX live testnet E2E verification")
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--ws-host", default="127.0.0.1")
    parser.add_argument("--ws-port", type=int, default=8081)
    parser.add_argument("--spawn", action="store_true", help="Spawn temporary stack in isolated ports/dirs and run restart test")
    parser.add_argument("--build-dir", type=Path, default=repo_root / "build")
    parser.add_argument("--credentials", type=Path, default=repo_root / "config" / "credentials.local.json")
    args = parser.parse_args()

    if not args.spawn:
        run_live_suite(args.base_url, args.ws_host, args.ws_port, restart_gw_fn=None)
        return 0

    if not args.credentials.exists():
        print(f"ERROR: Credentials missing at {args.credentials}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="abex_live_e2e_") as tmp:
        tmp_dir = Path(tmp)
        http_port = pick_free_port()
        ws_port = pick_free_port()
        bn_port = pick_free_port()
        db_port = pick_free_port()
        shm_name = f"/abex_e2e_{os.getpid()}"
        wal_path = tmp_dir / "gateway_wal.jsonl"
        risk_path = tmp_dir / "risk_limits.json"
        shutil.copyfile(repo_root / "config" / "risk_limits.json", risk_path)

        gw_cfg = {
            "http_bind_addr": "127.0.0.1",
            "http_port": http_port,
            "ws_port": ws_port,
            "wal_mode": "SHM_ASYNC",
            "wal_path": str(wal_path),
            "ack_timeout_ms": 8000,
            "risk_config_path": str(risk_path),
            "binance_oes": [{"instance_id": "oe-bn-1", "host": "127.0.0.1", "port": bn_port, "role": "PRIMARY"}],
            "deribit_oes": [{"instance_id": "oe-db-1", "host": "127.0.0.1", "port": db_port, "role": "PRIMARY"}],
        }
        gw_cfg_path = tmp_dir / "gateway.json"
        gw_cfg_path.write_text(json.dumps(gw_cfg, indent=2), encoding="utf-8")

        bn_log = open(tmp_dir / "oe_binance.log", "w", encoding="utf-8")
        db_log = open(tmp_dir / "oe_deribit.log", "w", encoding="utf-8")
        procs: dict[str, subprocess.Popen[str]] = {}

        def start_logd_and_gw() -> None:
            logd_out = open(tmp_dir / "logd.log", "a", encoding="utf-8")
            gw_out = open(tmp_dir / "gw.log", "a", encoding="utf-8")
            procs["logd"] = subprocess.Popen(
                [
                    str(args.build_dir / "abex_logd"),
                    "--shm-name",
                    shm_name,
                    "--wal-file",
                    str(wal_path),
                    "--log-file",
                    str(tmp_dir / "abex_logd.log"),
                ],
                stdout=logd_out,
                stderr=subprocess.STDOUT,
                text=True,
            )
            procs["gw"] = subprocess.Popen(
                [
                    str(args.build_dir / "abex_gw"),
                    "--config",
                    str(gw_cfg_path),
                    "--risk-config",
                    str(risk_path),
                    "--http-port",
                    str(http_port),
                    "--ws-port",
                    str(ws_port),
                    "--wal-path",
                    str(wal_path),
                    "--wal-mode",
                    "SHM_ASYNC",
                    "--shm-log",
                    shm_name,
                ],
                stdout=gw_out,
                stderr=subprocess.STDOUT,
                text=True,
            )

        def restart_gw_fn() -> None:
            terminate_proc(procs["gw"])
            time.sleep(0.2)
            terminate_proc(procs["logd"])
            start_logd_and_gw()

        try:
            procs["oe_bn"] = subprocess.Popen(
                [
                    str(args.build_dir / "abex_oe_binance"),
                    "--credentials",
                    str(args.credentials),
                    "--listen-host",
                    "127.0.0.1",
                    "--listen-port",
                    str(bn_port),
                    "--instance-id",
                    "oe-bn-1",
                ],
                stdout=bn_log,
                stderr=subprocess.STDOUT,
                text=True,
            )
            procs["oe_db"] = subprocess.Popen(
                [
                    str(args.build_dir / "abex_oe_deribit"),
                    "--credentials",
                    str(args.credentials),
                    "--listen-host",
                    "127.0.0.1",
                    "--listen-port",
                    str(db_port),
                    "--instance-id",
                    "oe-db-1",
                ],
                stdout=db_log,
                stderr=subprocess.STDOUT,
                text=True,
            )
            start_logd_and_gw()
            run_live_suite(
                f"http://127.0.0.1:{http_port}",
                "127.0.0.1",
                ws_port,
                restart_gw_fn=restart_gw_fn,
                risk_config_path=risk_path,
            )
            return 0
        except Exception as exc:
            print(f"LIVE E2E FAILED: {exc}", file=sys.stderr)
            for name in ("oe_bn", "oe_db", "gw", "logd"):
                p = procs.get(name)
                rc = p.poll() if p else None
                print(f"  proc[{name}] rc={rc}", file=sys.stderr)
            for log_name in ("oe_binance.log", "oe_deribit.log", "gw.log", "logd.log", "abex_logd.log"):
                lp = tmp_dir / log_name
                if lp.exists():
                    print(f"--- tail {log_name} ---", file=sys.stderr)
                    print(lp.read_text(encoding="utf-8", errors="replace")[-1500:], file=sys.stderr)
            return 1
        finally:
            for name in ("gw", "logd", "oe_bn", "oe_db"):
                if name in procs:
                    terminate_proc(procs[name])
            bn_log.close()
            db_log.close()


if __name__ == "__main__":
    raise SystemExit(main())
