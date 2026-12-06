# Changelog

All notable engineering milestones for **AEGIS Critical Systems** are documented in this file.

## [1.2.1] - 2026-12-06

### Live SocketCAN (`vcan0`) HUMS & GCS Stability Fix
- Gated `aegis_hums_daemon` baseline arming in `03-lockfree-hums/src/main_hums_daemon.cpp` on active propulsion load (`contactor_state == 2 && pack_current_ma != 0`) so the `HvBmsPlant` `Precharge -> Operational` transition tick (`I=0, V=420000 -> 417750 mV`) cannot trigger a false-positive `DTC-0x302`.
- Made `TC_SAFE_STATE` dispatch edge-triggered per hazard episode in `GcsTelemetryService.ingestSession` (`04-tactical-gcs/gcs-console/src/com/aegis/gcs/service/GcsTelemetryService.java`) to eliminate redundant TCP `EPOLLIN` wakeups during latched hazards.
- Updated `requirements/trace.lock` and synchronized release metadata to `1.2.1`.

## [1.2.0] - 2026-12-06

### Live HUMS Daemon, Closed-Loop TC_RESET & DO-326A Key Provisioning (Phase 9)
- Added standalone zero-heap `aegis_hums_daemon` (`03-lockfree-hums/src/main_hums_daemon.cpp`) reading tear-free POSIX SHM seqlock snapshots through an `.bss` SPSC ring buffer and Q15 EKF under an armed `--wrap={malloc,calloc,realloc}` allocation trap (`SRS-HUMS-003`).
- Wired end-to-end `DTC-0x302` propagation from HUMS SHM through `aegis_tmtc_epoll.c` (`AEGIS_FAULT_BIT_HUMS_ANOMALY` / `0x04`) into `SqliteCliAuditDao` multi-DTC audit persistence, plus full `aegis_hums_daemon` integration in `test_e2e_pipeline.sh` and `test_vcan_daemons.sh`.
- Completed bidirectional ground recovery (`SRS-GCS-004`): added `GcsTelemetryService.sendResetCommand`, `TacticalGcsApp --send-reset`, and `--wait-reset` verification in `e2e_closed_loop_driver.cpp` (`SAFE_STATE` -> `TC_RESET` -> `OPERATIONAL`).
- Added DO-326A external HMAC key file provisioning `aegis_load_hmac_key_file` (`SRS-GW-009`, `O_NOFOLLOW`, `0600` permission check, `16..64` B validation, deterministic `aegis_zeroize`) with `--key-file` and `--strict-key` flags in `aegis_gateway_node` and `aegis_hil_sim`.
- Updated `requirements/trace.lock` to **21/21 requirements across 23 source links**, added `aegis_hums_daemon` ELF footprint gate, raised `gcov` production line coverage gate from `72%` to **`80%`**, and aligned `t_aegis_tmtc_shm` layout documentation in `README.md`.

## [1.1.0] - 2026-12-05

### Security Hardening, Polling Quota & DO-330 Determinism
- Hardened 128-byte cache-aligned FFI contract (`t_aegis_frame_ctx`) and zeroized ephemeral HMAC key buffers in `01-hybrid-can-gateway/rust_parser` (`1299af0`).
- Added `SRS-GW-008` bounded polling quota (`aegis_gw_poll_cycle`) in `01-hybrid-can-gateway/src/aegis_rt_exec.c` and epoll SHM resynchronization in `04-tactical-gcs/tmtc-daemon/src/aegis_tmtc_epoll.c`, with expanded unit tests (`test_abi_contract.c`, `test_gateway_exec.c`, `test_tmtc_daemon.c`).
- Tracked `Cargo.lock` in repository for deterministic DO-330 workspace builds (`45552d3`).
- Updated `requirements/trace.lock` to **18/18 requirements across 20 source links** and verified `77.10%` (`1185/1537` lines) `gcov` production line coverage.
- Synchronized package metadata to `1.1.0` across `Cargo.toml`, `Cargo.lock`, and `CMakeLists.txt`.

## [1.0.1] - 2026-11-23

### Maintenance & Release Alignment
- Resolved `clippy::assert_is_empty` pedantic lint in `05-trace-s1000d-cli/tests/trace_tests.rs` (`85bedf1`).
- Synchronized package metadata to `1.0.1` across `Cargo.toml` and `CMakeLists.txt`.
- Aligned `README.md`, GitHub Project #4 (`AEGIS Critical Systems Roadmap`), and annotated release tag `v1.0.1` with current `main` HEAD.

## [1.0.0] - 2026-11-18

### Phase 7: DO-330 Tool Qualification, Coverage Thresholds & Static Gates
- Added DO-330 low-level specification `requirements/SRS-TRACE-001.yaml` (`DAL-B`, `DMC-AEGIS-A-24-30-05-00A-420A-A`) tracing `verify_traceability`, `verify_trace_lock`, and `verify_s1000d_brex` in `05-trace-s1000d-cli/src/s1000d.rs`.
- Hardened `05-trace-s1000d-cli/src/scanner.rs` to parse `@req`/`@fault`/`@hazard` annotations exclusively from comments with valid ID prefixes and exclude `build*` and `05-trace-s1000d-cli/tests`.
- Updated `requirements/trace.lock` to cover **17/17 requirements across 19 source links** and all **5/5 S1000D Issue 5.0 XML Data Modules**.
- Added `scripts/check_static_quality.sh` (`make static-check`) enforcing `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `javac --release 21 -Xlint:all -Werror`, and Git artifact hygiene.
- Added `scripts/check_coverage.sh` (`make coverage`) enforcing `>= 72%` aggregate `gcov` line coverage across production C17/C++23 sources (`76.78%` verified).
- Expanded negative-contract and CLI boundary tests in `test_gateway_exec.c`, `test_tmtc_daemon.c`, `trace_tests.rs`, and `scripts/test_cli_entrypoints.sh`.
- Synchronized package metadata to `1.0.0` across `CMakeLists.txt` and `Cargo.toml`.

### Phases 0–6: Foundation, Subsystems & Live SocketCAN Integration
- **01-hybrid-can-gateway:** C17 `PREEMPT_RT` cyclic executive (`mlockall`, `SCHED_FIFO`, CPU affinity, `CAN_RAW_FILTER`, DO-326A anti-replay) + `#![forbid(unsafe_code)]` Rust `no_std` RFC 4231 HMAC-SHA256 parser (`libaegis_parser.a`, 0 panic symbols).
- **02-hil-hvbms-sim:** C++23 1 kHz HV-BMS physics digital twin, MIL-STD-882E fault injector, and O(1) 2D `constexpr` safety FSM (`< 500 us` trip).
- **03-lockfree-hums:** Wait-free `alignas(64)` SPSC ring buffer, Q15 fixed-point EKF (`p50=50 ns`), and `--wrap={malloc,calloc,realloc}` `SIGABRT` allocation trap.
- **04-tactical-gcs:** C17 `epoll` TM/TC daemon with hardware SSE4.2 CRC-32C + Java 21 Tactical GCS console (Virtual Threads, DAO/DTO, SQLite).
- **05-trace-s1000d-cli:** Standalone DO-178C/S1000D Issue 5.0 XML compiler with `trace.lock` SHA-256 verification and XSD/BREX schema validation.
- **CI/CD:** GitHub Actions pipeline running `make audit`, `make sanitizers` (ASan/UBSan/TSan), and `make coverage`, plus live `vcan0` multi-daemon harness (`make test-vcan`).
