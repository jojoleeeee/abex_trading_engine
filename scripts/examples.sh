#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${ABEX_BASE_URL:-http://127.0.0.1:8080}"
TS="$(date +%s)"
DERIBIT_CID="ex-deribit-${TS}"
BINANCE_CID="ex-binance-${TS}"

echo "=== 1. GET /health ==="
curl -fsS "${BASE_URL}/health"
echo ""

echo "=== 2. Deribit BTC-PERPETUAL: POST /send_order ==="
curl -fsS -X POST "${BASE_URL}/send_order" \
  -H "Content-Type: application/json" \
  -d "{\"clientOrderId\":\"${DERIBIT_CID}\",\"venue\":\"DERIBIT\",\"symbol\":\"BTC-PERPETUAL\",\"side\":\"BUY\",\"type\":\"LIMIT\",\"price\":\"40000\",\"quantity\":\"10\",\"timeInForce\":\"GTC\"}"
echo ""

echo "=== 3. Deribit: POST /modify_order ==="
curl -fsS -X POST "${BASE_URL}/modify_order" \
  -H "Content-Type: application/json" \
  -d "{\"clientOrderId\":\"${DERIBIT_CID}\",\"price\":\"41000\",\"quantity\":\"20\"}"
echo ""

echo "=== 4. Deribit: POST /cancel_order ==="
curl -fsS -X POST "${BASE_URL}/cancel_order" \
  -H "Content-Type: application/json" \
  -d "{\"clientOrderId\":\"${DERIBIT_CID}\"}"
echo ""

echo "=== 5. Binance Spot Demo BTCUSDT: POST /send_order ==="
curl -fsS -X POST "${BASE_URL}/send_order" \
  -H "Content-Type: application/json" \
  -d "{\"clientOrderId\":\"${BINANCE_CID}\",\"venue\":\"BINANCE\",\"symbol\":\"BTCUSDT\",\"side\":\"BUY\",\"type\":\"LIMIT\",\"price\":\"50000\",\"quantity\":\"0.002\",\"timeInForce\":\"GTC\"}"
echo ""

echo "=== 6. Binance: Atomic Quantity Reduction (order.amend.keepPriority) ==="
curl -fsS -X POST "${BASE_URL}/modify_order" \
  -H "Content-Type: application/json" \
  -d "{\"clientOrderId\":\"${BINANCE_CID}\",\"quantity\":\"0.001\"}"
echo ""

echo "=== 7. Binance: POST /cancel_order ==="
curl -fsS -X POST "${BASE_URL}/cancel_order" \
  -H "Content-Type: application/json" \
  -d "{\"clientOrderId\":\"${BINANCE_CID}\"}"
echo ""

echo "=== 8. GET /order & GET /live_orders ==="
curl -fsS "${BASE_URL}/order?clientOrderId=${DERIBIT_CID}"
echo ""
curl -fsS "${BASE_URL}/live_orders"
echo ""

echo "=== 9. POST /admin/reload_risk ==="
curl -fsS -X POST "${BASE_URL}/admin/reload_risk" -d "{}"
echo ""
