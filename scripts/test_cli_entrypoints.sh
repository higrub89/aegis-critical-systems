#!/usr/bin/env bash
# ==============================================================================
# AEGIS Critical Systems - CLI Entrypoint Coverage & WCET Regression Gate
# ==============================================================================
set -euo pipefail

BUILD_DIR="${1:-build}"
PORT=19101
SHM_NAME="/aegis_cli_cov_$$"
DB_PATH="${BUILD_DIR}/cli_cov_mission.db"
KEY_PATH="${BUILD_DIR}/cli_cov_key_$$.bin"
BAD_KEY_PATH="${BUILD_DIR}/cli_cov_bad_key_$$.bin"

for bin in aegis_gateway_node aegis_hil_sim aegis_hums_daemon aegis_tmtc_daemon aegis_hums_bench; do
    "${BUILD_DIR}/${bin}" --help >/dev/null
    if "${BUILD_DIR}/${bin}" --unknown-flag >/dev/null 2>&1; then
        echo "[AEGIS-CLI] FAIL: ${bin} accepted --unknown-flag"
        exit 1
    fi
done

printf "0123456789ABCDEF0123456789ABCDEF" > "${KEY_PATH}"
chmod 0600 "${KEY_PATH}"
printf "0123456789ABCDEF0123456789ABCDEF" > "${BAD_KEY_PATH}"
chmod 0644 "${BAD_KEY_PATH}"

if "${BUILD_DIR}/aegis_gateway_node" --cycles bad >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_gateway_node" --cycles -1 >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_gateway_node" --cpu bad >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_gateway_node" --cpu 99999 >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_gateway_node" --strict-key >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_gateway_node" --key-file "${BAD_KEY_PATH}" >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_gateway_node" --key-file "${KEY_PATH}" --strict-key --iface no_can0 >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_gateway_node" --shm /aegis_cli_probe --cycles 1 --cpu 0 --iface nonexistent_can0 >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hil_sim" --cycles bad >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hil_sim" --cycles -5 >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hil_sim" --fault bogus >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hil_sim" --fault-at bad >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hil_sim" --strict-key >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hil_sim" --key-file "${BAD_KEY_PATH}" >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hil_sim" --key-file "${KEY_PATH}" --strict-key --iface no_can0 >/dev/null 2>&1; then exit 1; fi
for fault_mode in none thermal surge emi auth; do
    if "${BUILD_DIR}/aegis_hil_sim" --cycles 5 --fault "${fault_mode}" --fault-at 2 --iface nonexistent_can0 >/dev/null 2>&1; then exit 1; fi
done
if "${BUILD_DIR}/aegis_hums_daemon" --cycles bad >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hums_daemon" --cycles -1 >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hums_daemon" --period-ms 0 >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hums_daemon" --shm /aegis_missing_shm_$$ >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_tmtc_daemon" --port 0 >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_tmtc_daemon" --port 99999 >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_tmtc_daemon" --port -1 >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_tmtc_daemon" --shm invalid_shm_name >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hums_bench" --max-p50-ns bad >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hums_bench" --max-p99-ns bad >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hums_bench" --max-p50-ns 1 >/dev/null 2>&1; then exit 1; fi
if "${BUILD_DIR}/aegis_hums_bench" --max-p99-ns 1 >/dev/null 2>&1; then exit 1; fi
java -cp build/java com.aegis.gcs.TacticalGcsApp --help >/dev/null

# WCET latency regression gate
"${BUILD_DIR}/aegis_hums_bench" --max-p50-ns 2000 --max-p99-ns 5000

# Exercise daemon + HUMS daemon + closed-loop driver + Java GCS under this build directory (incl. build-cov)
rm -f "${DB_PATH}" "/dev/shm${SHM_NAME}"
"${BUILD_DIR}/aegis_tmtc_daemon" --port "${PORT}" --shm "${SHM_NAME}" >/dev/null &
TMTC_PID=$!
HUMS_PID=""
DRV_PID=""

cleanup() {
    if [[ -n "${DRV_PID}" ]]; then
        kill -TERM "${DRV_PID}" 2>/dev/null || true
        wait "${DRV_PID}" 2>/dev/null || true
    fi
    if [[ -n "${HUMS_PID}" ]]; then
        kill -TERM "${HUMS_PID}" 2>/dev/null || true
        wait "${HUMS_PID}" 2>/dev/null || true
    fi
    kill -TERM "${TMTC_PID}" 2>/dev/null || true
    wait "${TMTC_PID}" 2>/dev/null || true
    rm -f "${DB_PATH}" "${KEY_PATH}" "${BAD_KEY_PATH}" "/dev/shm${SHM_NAME}"
}
trap cleanup EXIT

sleep 0.15
"${BUILD_DIR}/aegis_hums_daemon" --shm "${SHM_NAME}" --period-ms 2 >/dev/null &
HUMS_PID=$!

"${BUILD_DIR}/aegis_e2e_hil_gw_driver" \
    --shm "${SHM_NAME}" \
    --ticks 250 \
    --fault-at 25 \
    --period-ms 20 \
    --wait-reset >/dev/null &
DRV_PID=$!

sleep 0.05
java -cp build/java com.aegis.gcs.TacticalGcsApp \
    --host 127.0.0.1 \
    --port "${PORT}" \
    --db "${DB_PATH}" \
    --count 25 >/dev/null

java -cp build/java com.aegis.gcs.TacticalGcsApp \
    --host 127.0.0.1 \
    --port "${PORT}" \
    --send-reset \
    --reset-seq 50 >/dev/null

wait "${DRV_PID}"
DRV_PID=""
kill -TERM "${HUMS_PID}" 2>/dev/null || true
wait "${HUMS_PID}" 2>/dev/null || true
HUMS_PID=""
kill -TERM "${TMTC_PID}" 2>/dev/null || true
wait "${TMTC_PID}" 2>/dev/null || true
TMTC_PID=""

echo "[PASS] CLI entrypoints, WCET latency budgets, and closed-loop daemon coverage verified (${BUILD_DIR})."
