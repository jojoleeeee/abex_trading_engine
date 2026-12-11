#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${ABEX_BUILD_DIR:-${ROOT_DIR}/build}"
CONFIG_PATH="${ABEX_GATEWAY_CONFIG:-${ROOT_DIR}/config/gateway.json}"
RISK_PATH="${ABEX_RISK_CONFIG:-${ROOT_DIR}/config/risk_limits.json}"
CREDS_PATH="${ABEX_CREDENTIALS:-${ROOT_DIR}/config/credentials.local.json}"
WAL_PATH="${ABEX_WAL_PATH:-${ROOT_DIR}/data/gateway_wal.jsonl}"
WAL_MODE="${ABEX_WAL_MODE:-SHM_ASYNC}"
SHM_NAME="${ABEX_SHM_LOG:-/abex_log}"
LOG_DIR="${ABEX_LOG_DIR:-${ROOT_DIR}/logs}"
HTTP_PORT="${ABEX_HTTP_PORT:-8080}"
WS_PORT="${ABEX_WS_PORT:-8081}"

for bin in abex_logd abex_oe_binance abex_oe_deribit abex_gw; do
  if [[ ! -x "${BUILD_DIR}/${bin}" ]]; then
    echo "ERROR: Missing binary ${BUILD_DIR}/${bin}. Build first with /opt/homebrew/bin/cmake --build ${BUILD_DIR} -j" >&2
    exit 1
  fi
done

if [[ ! -f "${CREDS_PATH}" ]]; then
  echo "ERROR: Missing credentials file ${CREDS_PATH}. Run scripts/decode_qr.py first." >&2
  exit 1
fi

mkdir -p "${ROOT_DIR}/data" "${LOG_DIR}"
cd "${ROOT_DIR}"

PIDS=()
cleanup() {
  local rc=$?
  for ((idx=${#PIDS[@]}-1; idx>=0; idx--)); do
    local pid="${PIDS[$idx]}"
    if kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null || true
    fi
  done
  for pid in "${PIDS[@]}"; do
    wait "${pid}" 2>/dev/null || true
  done
  exit "${rc}"
}
trap cleanup INT TERM EXIT

"${BUILD_DIR}/abex_oe_binance" \
  --config "${CONFIG_PATH}" \
  --credentials "${CREDS_PATH}" \
  >"${LOG_DIR}/oe_binance.log" 2>&1 &
PIDS+=($!)

"${BUILD_DIR}/abex_oe_deribit" \
  --config "${CONFIG_PATH}" \
  --credentials "${CREDS_PATH}" \
  >"${LOG_DIR}/oe_deribit.log" 2>&1 &
PIDS+=($!)

"${BUILD_DIR}/abex_logd" \
  --shm-name "${SHM_NAME}" \
  --wal-file "${WAL_PATH}" \
  --log-file "${LOG_DIR}/abex_logd.log" \
  >"${LOG_DIR}/logd_console.log" 2>&1 &
PIDS+=($!)

sleep 0.5

"${BUILD_DIR}/abex_gw" \
  --config "${CONFIG_PATH}" \
  --risk-config "${RISK_PATH}" \
  --http-port "${HTTP_PORT}" \
  --ws-port "${WS_PORT}" \
  --wal-path "${WAL_PATH}" \
  --wal-mode "${WAL_MODE}" \
  --shm-log "${SHM_NAME}" \
  >"${LOG_DIR}/gw.log" 2>&1 &
PIDS+=($!)

echo "Started ABEX stack: gw=http://127.0.0.1:${HTTP_PORT} ws=ws://127.0.0.1:${WS_PORT}/ws"
echo "Logs: ${LOG_DIR}"

for _ in $(seq 1 40); do
  if curl -fsS "http://127.0.0.1:${HTTP_PORT}/health" 2>/dev/null | grep -q '"ready":true'; then
    echo "Gateway ready."
    break
  fi
  sleep 0.5
done

curl -fsS "http://127.0.0.1:${HTTP_PORT}/health" || true
echo ""
wait
