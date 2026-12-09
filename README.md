# AEGIS Critical Systems (`aegis-critical-systems`)

> **Deterministic Mixed-Language Systems Architecture (C17 / C++23 / Rust `no_std` / Java 21) for High-Integrity Aerospace Propulsion Telemetry, Hardware-in-the-Loop (HIL) Fault Injection, and DO-178C $\leftrightarrow$ S1000D Traceability**

[![CI Workflow](https://github.com/higrub89/aegis-critical-systems/actions/workflows/ci.yml/badge.svg)](https://github.com/higrub89/aegis-critical-systems/actions/workflows/ci.yml)
[![Standard: DO-178C DAL-A/B](https://img.shields.io/badge/DO--178C-DAL--A%2FB-critical.svg)](#)
[![Standard: MIL-STD-882E](https://img.shields.io/badge/MIL--STD--882E-System_Safety-orange.svg)](#)
[![Standard: S1000D Issue 5.0](https://img.shields.io/badge/S1000D-Issue_5.0_BREX-blue.svg)](#)
[![Coding: MISRA C:2012 / C++:2023](https://img.shields.io/badge/MISRA-C%3A2012_%7C_C%2B%2B%3A2023-success.svg)](#)
[![Rust: no_std + Zero Heap](https://img.shields.io/badge/Rust-no__std_%7C_Zero_Heap-DEA584.svg)](#)
[![Java: 21 LTS](https://img.shields.io/badge/Java-21_LTS-red.svg)](#)
[![Valgrind: 0 Leaks / 0 FD](https://img.shields.io/badge/Valgrind-0_Leaks_%7C_0_FDs-brightgreen.svg)](#)

---

## 1. Executive Summary & Architectural Thesis

In mission-critical aerospace, defense, and high-voltage propulsion systems, software must deliver uncompromising determinism: bounded worst-case execution time ($\text{WCET}$), zero dynamic memory allocation after initialization, provable absence of race conditions, and complete bidirectional traceability from system requirements to object code.

**AEGIS Critical Systems** is a vertically integrated, production-grade Hardware-in-the-Loop (HIL) and telemetry platform composed of **5 cooperating subsystems**:

1. **`01-hybrid-can-gateway` (C17 + Rust `no_std`):** Hard real-time 1 kHz cyclic executive on Linux `PREEMPT_RT` with locked memory pages, CPU affinity, kernel-level `SocketCAN` filtering, and zero-heap RFC 4231 HMAC-SHA256 authentication.
2. **`02-hil-hvbms-sim` (C++23):** Real-time High-Voltage Battery Management System (HV-BMS) digital twin with thermal runaway simulation, contactor arc dynamics, and $\mathcal{O}(1)$ 2D `constexpr` safety FSM transitioning to `SAFE_STATE` in $< 500\ \mu\text{s}$.
3. **`03-lockfree-hums` (C++23):** Wait-free Single-Producer Single-Consumer (SPSC) ring buffer with cache-line isolation (`alignas(64)`), POSIX shared memory transport, and a zero-heap Q15 fixed-point Extended Kalman Filter (EKF) protected by dynamic memory abort traps (`--wrap=malloc`).
4. **`04-tactical-gcs` (C17 + Java 21 LTS):** High-throughput telemetry distribution node pairing a non-blocking C17 `epoll` daemon (hardware SSE4.2 CRC-32C) with an enterprise Java 21 Ground Control Station (GCS) utilizing Virtual Threads, DAO/DTO separation, and ACID SQLite persistence.
5. **`05-trace-s1000d-cli` (Rust):** Static verification engine providing 100% bidirectional traceability between Low-Level Requirements (DO-178C DAL-A/B), source code implementations via FIPS 180-4 SHA-256 AST hashing (`trace.lock`), and automated S1000D Issue 5.0 XML Data Module compilation.

```mermaid
flowchart TD
    subgraph HIL["02 - HIL HV-BMS Simulator (C++23)"]
        SIM["1 kHz Discrete Plant Model<br/>Voltage Sag & Thermal Derivatives"]
        FAULT["MIL-STD-882E Fault Injector<br/>OverCurrent, Bit-Flips, Auth Corruption"]
        SIM --> FAULT
    end

    subgraph GW["01 - Hybrid Safety Gateway (C17 + Rust no_std)"]
        KFILTER["Kernel SocketCAN Filter<br/>CAN_RAW_FILTER in AF_CAN"]
        SCHED["PREEMPT_RT Cyclic Executive<br/>mlockall() + SCHED_FIFO + CPU Pin"]
        ABI["128-Byte Cache-Aligned ABI<br/>#[repr(C, align(64))] t_aegis_frame_ctx"]
        RUST["Zero-Heap RFC 4231 HMAC<br/>Rust no_std | #![forbid(unsafe_code)]"]
        REPLAY["DO-326A Monotonic Counter<br/>Anti-Replay Gate (DTC-0x106)"]
        KFILTER --> SCHED
        SCHED <--> ABI <--> RUST
        SCHED --> REPLAY
    end

    subgraph HUMS["03 - Lock-Free HUMS & Edge Inference (C++23)"]
        SPSC["Wait-Free SPSC Ring Buffer<br/>alignas(64) + Acquire/Release"]
        Q15["Q15 Fixed-Point EKF<br/>Zero Heap Anomaly Detector (DTC-0x302)"]
        GUARD["Allocation Trap Gate<br/>-Wl,--wrap=malloc -> SIGABRT"]
        SPSC --> Q15 --> GUARD
    end

    subgraph GCS["04 - Tactical Ground Control Station (Java 21 + C17 TM/TC)"]
        TMTC["C17 epoll TM/TC Daemon<br/>Hardware CRC-32C (SSE4.2) + POSIX SHM"]
        GCS_SRV["Tactical Console Service<br/>Virtual Threads + AutoCloseable"]
        SQL[("ACID Audit Store<br/>SQLite Telemetry Table")]
        TMTC -->|32B Binary Framing| GCS_SRV --> SQL
    end

    subgraph TRACE["05 - Traceability & S1000D Compiler (Rust)"]
        SRS["Low-Level Requirements<br/>DO-178C DAL-A/B YAML Specifications"]
        AST["AST Source Tag Scanner<br/>@req, @fault, @hazard + SHA-256 Fingerprint"]
        LOCK["Cryptographic Lockfile<br/>requirements/trace.lock"]
        XML["S1000D Issue 5.0 Publisher<br/>BREX-Compliant Fault Isolation (FIP)"]
        SRS --> AST --> LOCK --> XML
    end

    FAULT ==>|CAN-FD Wire Frames<br/>48 Bytes @ 1 kHz| KFILTER
    SCHED ==>|POSIX Shared Memory<br/>192-Byte 3-Cache-Line Bus| SPSC
    SCHED ==>|POSIX Shared Memory<br/>192-Byte 3-Cache-Line Bus| TMTC
    Q15 -.->|hums_last_dtc 0x0302<br/>Epoch-Matched Bit 0x04| TMTC
    GCS_SRV -.->|TC_SAFE_STATE / TC_RESET<br/>32B CRC-32C + TM_ACK| TMTC
    TMTC -.->|tc_safe_state_req / tc_reset_req<br/>SHM Recovery Latch| SCHED
    TRACE -.->|Verification Gate| GW
    TRACE -.->|Verification Gate| HIL
    TRACE -.->|Verification Gate| HUMS
    TRACE -.->|Verification Gate| GCS
```

---

## 2. In-Depth Subsystem Specifications

### Subsystem 01: Critical Bus Gateway (`01-hybrid-can-gateway`)
* **Role:** Real-time CAN-FD authentication gateway with DO-326A cybersecurity protection.
* **Deterministic Execution:** Configured with `mlockall(MCL_CURRENT | MCL_FUTURE)`, `SCHED_FIFO` priority, and dedicated CPU core affinity.
* **Kernel SocketCAN Filtering:** Features `aegis_can_set_filter` to configure `SOL_CAN_RAW` hardware/protocol acceptance masks (`CAN_RAW_FILTER`), dropping non-propulsion frames inside the kernel network stack before waking user space.
* **Zero-Heap Rust FFI:** Exports static archive `libaegis_parser.a` compiled under `no_std` with `#![forbid(unsafe_code)]`. Audited via `nm -u` to guarantee **zero panicking or allocation symbols** (`memcpy` being the sole external symbol).
* **Anti-Replay & Key Provisioning:** Enforces strict monotonic sequence checks (`SRS-GW-007`) latching `AEGIS_GW_SAFE_STATE` after 3 consecutive auth/replay failures, and supports DO-326A external HMAC key provisioning (`--key-file` / `--strict-key`, `O_NOFOLLOW`, `0600`, `aegis_zeroize`, `SRS-GW-009`).

### Subsystem 02: HV-BMS & Propulsion HIL Digital Twin (`02-hil-hvbms-sim`)
* **Role:** High-Voltage Battery Management System and plant simulator executing at 1 kHz.
* **Physical Plant Modeling:** Models internal cell resistance, load-dependent voltage sag ($V_{\text{pack}} = V_{\text{ocv}} - I \cdot R_{\text{internal}}$), and thermal runaway differential equations ($dT/dt = k_1 I^2 R - k_2 (T - T_{\text{ambient}})$).
* **Zero-Indirection $\mathcal{O}(1)$ 2D Safety FSM:** Implements a direct 2D matrix (`[State][Event]`) evaluated via `-fno-exceptions -fno-rtti -Wswitch-enum`. Guarantees contactor trip to `SAFE_STATE` in $< 500\ \mu\text{s}$ without virtual tables, function pointers, or `std::visit` indirection.
* **MIL-STD-882E Fault Injection:** Injects catastrophic overcurrent, thermal runaway, EMI bit-flips, and HMAC tag corruption over 48-byte CAN-FD wire frames.

### Subsystem 03: Lock-Free HUMS & Edge Inference (`03-lockfree-hums`)
* **Role:** Health and Usage Monitoring System with sub-microsecond anomaly detection.
* **Wait-Free SPSC Ring Buffer:** Circular queue parameterized on power-of-two capacity. Utilizes `alignas(64)` cache-line separation on head and tail atomic cursors and `std::memory_order_acquire` / `std::memory_order_release` barriers. Contains zero locks and zero system calls on the push/pop hot path.
* **Q15 Fixed-Point Extended Kalman Filter:** Operates completely in integer fixed-point arithmetic (`int16_t` with $1.0 = 32767$), eliminating floating-point rounding divergence and non-deterministic FPU exceptions across architectures.
* **Live Daemon & Dynamic Allocation Trap:** Standalone `aegis_hums_daemon` (`SRS-HUMS-003`) consumes SHM snapshots into the static `.bss` SPSC ring and Q15 EKF, publishing `DTC-0x302` back to SHM. Both `aegis_hums_daemon` and `aegis_hums_bench` wrap `malloc`, `calloc`, and `realloc` (`-Wl,--wrap=malloc`), raising `SIGABRT` on any post-init heap allocation.

### Subsystem 04: Tactical Ground Control Station & TM/TC Node (`04-tactical-gcs`)
* **Role:** High-reliability telemetry distribution and ground station command terminal.
* **Embedded TM/TC Daemon:** C17 `epoll` multiplexer reading atomic 64-byte snapshots from POSIX shared memory (`/aegis_tmtc_shm`). Frames telemetry into 32-byte binary datagrams protected by Castagnoli CRC-32C with hardware SSE4.2 acceleration (`__builtin_ia32_crc32di`) and table fallback.
* **Tactical GCS Console (Java 21 LTS):** Clean architecture leveraging Java Record DTOs (`TelemetryFrameDto`), DAO persistence layer (`SqliteCliAuditDao`), and Virtual Thread concurrency (`Executors.newVirtualThreadPerTaskExecutor()`). On detection of hazardous telemetry flags (`0x01` Over-Temperature `DTC-0x202`, `0x02` Over-Current `DTC-0x201`, `0x04` HUMS Q15 Anomaly `DTC-0x302`), it auto-dispatches edge-triggered `TC_SAFE_STATE` commands and supports ground recovery via `--send-reset` (`TC_RESET`, `SRS-GCS-004`).

### Subsystem 05: DO-178C $\leftrightarrow$ S1000D Traceability Compiler (`05-trace-s1000d-cli`)
* **Role:** Static analysis toolchain enforcing bidirectional requirement verification and technical documentation emission.
* **Zero-Dependency Rust CLI:** Implements standalone FIPS 180-4 SHA-256 and scans source files (`.c`, `.h`, `.cpp`, `.hpp`, `.rs`, `.java`) for `@req`, `@fault`, and `@hazard` annotations.
* **Cryptographic Lockfile Gate:** Maintains `requirements/trace.lock`, storing cryptographic fingerprints of all safety-critical function bodies. Prevents silent logic drift during pull requests.
* **S1000D Issue 5.0 XML Generation:** Automatically compiles verified low-level requirements into valid S1000D Issue 5.0 Fault Isolation Procedure (FIP) Data Modules conforming to the `fault.xsd` schema.

---

## 3. Cache-Line & Wire Framing Memory Layouts

### 128-Byte Cache-Aligned FFI Contract (`t_aegis_frame_ctx`)
The FFI boundary between C17 and Rust `no_std` is aligned to 64 bytes and sized to exactly 128 bytes (two complete CPU cache lines), verified at compile time by `AEGIS_STATIC_ASSERT`.

```text
+---------------------------------------------------------------------------------+
| Offset 0x00 - 0x3F (64 Bytes): Cache Line 0 (Raw CAN-FD Ingestion)              |
| [0x00..0x03] can_id (uint32_t standard/extended CAN identifier)                 |
| [0x04]       len (uint8_t payload length, 0..64)                                |
| [0x05]       flags (uint8_t CAN-FD bit flags: BRS, ESI)                         |
| [0x06..0x07] __res0 / __res1 (uint8_t[2] kernel alignment padding)              |
| [0x08..0x3F] data[0..55] (CAN-FD payload segment 0)                             |
+---------------------------------------------------------------------------------+
| Offset 0x40 - 0x7F (64 Bytes): Cache Line 1 (Payload Tail + Timestamps & HMAC)  |
| [0x40..0x47] data[56..63] (CAN-FD payload segment 1)                            |
| [0x48..0x4F] rx_timestamp_ns (uint64_t monotonic reception timestamp)           |
| [0x50..0x57] auth_timestamp_ns (uint64_t post-authentication timestamp)         |
| [0x58..0x5B] seq_counter (uint32_t monotonic sequence index)                    |
| [0x5C..0x5D] status_flags (uint16_t verification bitmask: VALID_LEN, AUTH, ...) |
| [0x5E..0x5F] dtc_code (uint16_t diagnostic trouble code)                        |
| [0x60..0x7F] hmac_tag[32] (256-bit RFC 4231 HMAC-SHA256 authentication tag)     |
+---------------------------------------------------------------------------------+
```

### 192-Byte 3-Cache-Line POSIX Shared Memory Bus (`t_aegis_tmtc_shm`)
Multi-writer, zero-false-sharing inter-process bridge linking the C17 cyclic executive (Line 0), lock-free HUMS daemon (Line 1), and TM/TC epoll daemon (Line 2) across three dedicated `alignas(64)` cache lines.

```text
+---------------------------------------------------------------------------------+
| Offset 0x00 - 0x3F (64 Bytes): Cache Line 0 — Gateway Single-Writer Seqlock     |
| [0x00..0x03] seq_lock (uint32_t even/odd seqlock; odd = writer update active)   |
| [0x04..0x05] gw_mode (uint16_t: 0=INIT, 1=OPERATIONAL, 2=SAFE_STATE)            |
| [0x06..0x07] last_dtc (uint16_t active diagnostic trouble code)                 |
| [0x08..0x0B] tc_ack (uint32_t atomic command acknowledgment counter)            |
| [0x0C..0x0F] init_magic (0xAE615B05 creator readiness release fence)            |
| [0x10..0x17] timestamp_ns (uint64_t monotonic nanoseconds)                      |
| [0x18..0x1B] telemetry.pack_voltage_mv (uint32_t battery pack millivolts)       |
| [0x1C..0x1F] telemetry.pack_current_ma (int32_t battery pack milliamperes)      |
| [0x20..0x21] telemetry.max_cell_temp_dc (int16_t decidegrees Celsius, 0.1 C)    |
| [0x22]       telemetry.contactor_state (uint8_t: 0=OPEN, 1=PRECHARGE, 2=CLOSED) |
| [0x23]       telemetry.fault_mask (uint8_t bitfield: 0x01 OT, 0x02 OC, 0x04 HUMS)|
| [0x24..0x3F] gw_pad[28] (28 bytes padding to alignas(64))                       |
+---------------------------------------------------------------------------------+
| Offset 0x40 - 0x7F (64 Bytes): Cache Line 1 — HUMS Single-Writer Seqlock        |
| [0x40..0x43] hums_seq_lock (uint32_t HUMS seqlock)                              |
| [0x44..0x47] hums_anomalies (uint32_t cumulative Q15 EKF anomaly counter)       |
| [0x48..0x4B] hums_reset_epoch (uint32_t matched against tc_reset_req)           |
| [0x4C..0x4D] hums_last_dtc (uint16_t active HUMS DTC: 0x0301 / 0x0302)          |
| [0x4E..0x4F] hums_filtered_temp_q15 (int16_t Q15 filtered cell temperature)     |
| [0x50..0x51] hums_filtered_volt_q15 (int16_t Q15 filtered pack voltage)         |
| [0x52..0x7F] hums_pad[46] (46 bytes padding to alignas(64))                     |
+---------------------------------------------------------------------------------+
| Offset 0x80 - 0xBF (64 Bytes): Cache Line 2 — TM/TC Ground Command Latches      |
| [0x80..0x83] tc_safe_state_req (uint32_t atomic ground command latch)           |
| [0x84..0x87] tc_reset_req (uint32_t monotonic ground recovery epoch counter)    |
| [0x88..0xBF] tc_pad[56] (56 bytes padding to alignas(64))                       |
+---------------------------------------------------------------------------------+
```

### 32-Byte Ground Station Wire Frame (TM/TC Binary Datagram)
Compact, little-endian network datagram exchanged over TCP between the C17 epoll daemon and Java 21 GCS console.

```text
+---------------------------------------------------------------------------------+
| Offset 0x00 - 0x1F (32 Bytes): Little-Endian TM/TC Datagram                     |
| [0x00..0x03] magic (0xAE615001 little-endian sync preamble)                     |
| [0x04]       version (uint8_t protocol version = 1)                             |
| [0x05]       msg_type (uint8_t: 1=TM_TELEMETRY, 2=TC_SAFE_STATE, 3=TC_RESET, 4=TM_ACK)|
| [0x06]       gw_mode (uint8_t: 0=INIT, 1=OPERATIONAL, 2=SAFE_STATE)             |
| [0x07]       reserved (uint8_t alignment field = 0)                             |
| [0x08..0x0B] seq (uint32_t monotonic datagram sequence index)                   |
| [0x0C..0x0F] pack_voltage_mv (uint32_t propulsion pack millivolts)              |
| [0x10..0x13] pack_current_ma (int32_t propulsion pack milliamperes)             |
| [0x14..0x15] max_cell_temp_dc (int16_t maximum cell temperature, decidegrees C) |
| [0x16]       contactor_state (uint8_t contactor switch status)                  |
| [0x17]       fault_mask (uint8_t active MIL-STD-882E hazard bitfield)           |
| [0x18..0x1B] timestamp_ms (uint32_t monotonic timestamp in milliseconds)        |
| [0x1C..0x1F] crc32c (Castagnoli polynomial 0x82F63B78 checksum over [0..27])    |
+---------------------------------------------------------------------------------+
```

---

## 4. Mathematical & Algorithmic Foundations

### Fixed-Point Q15 Extended Kalman Filter
Floating-point arithmetic introduces architecture-dependent rounding and non-deterministic FPU pipeline latency. AEGIS uses a fixed-point Extended Kalman Filter mapped to the $Q15$ integer domain ($1.0 \equiv 32767$, with saturation arithmetic):

$$\hat{x}_{k|k-1} = \hat{x}_{k-1|k-1}$$

$$y_k = z_k - \hat{x}_{k|k-1} \quad \text{(Innovation)}$$

$$\hat{x}_{k|k} = \text{clamp}_{i16}\left(\hat{x}_{k|k-1} + \left\lfloor \frac{K \cdot y_k}{32768} \right\rfloor\right)$$

If $|y_k| > y_{\text{threshold}}$, the filter identifies a physical plant anomaly (sensor degradation, short-circuit, or thermal runaway onset) and asserts `DTC-0x302` in $\mathcal{O}(1)$ time.

### Constant-Time Cryptographic MAC Verification
To prevent side-channel timing attacks on the CAN-FD gateway, the Rust authentication engine evaluates HMAC-SHA256 digests in strict constant time:

$$\Delta = \bigvee_{i=0}^{31} \left(a_i \oplus b_i\right)$$

The comparison executes in identical CPU cycle counts regardless of byte match position, satisfying `RTCA DO-326A` airworthiness security criteria.

---

## 5. Verification Matrix & Empirical Metrics

| Verification Gate | Target Requirement | Measured Result | Status |
| :--- | :--- | :--- | :---: |
| **C17 / C++23 CTest Suite** | Unit & Integration Verification | **7/7 passed** (`abi_contract`, `rust_nostd_ffi`, `gateway_cyclic_exec`, `hil_fsm_closed_loop`, `hums_lockfree`, `hums_malloc_trap`, `tmtc_epoll_crc32c`) | **PASS** |
| **Rust Workspace Tests** | `aegis-parser` & `aegis-trace` | **12/12 passed** (RFC 4231 cases 1/2/6/7, FIPS 180-4 SHA-256, state-machine AST scanner, per-FIP S1000D & BREX gate) | **PASS** |
| **Java 21 Tactical GCS** | DAO/DTO, Virtual Threads, SQLite | **Passed** (`CRC-32C 0xE3069283`, CRC fault resilience, `TM_ACK`, emergency safe-state trip) | **PASS** |
| **Memory Leak Audit (`Valgrind`)** | Zero Memory Leaks | **0 errors, 0 bytes leaked** across all 6 C/C++ test suites | **PASS** |
| **Descriptor Audit (`Valgrind`)** | Zero Leaked File Descriptors | **0 leaked file descriptors** upon clean exit | **PASS** |
| **Dynamic Allocation Trap** | Zero Heap Allocation in Hot Path | **Passed** (`--wrap={malloc,calloc,realloc,posix_memalign,aligned_alloc}` SIGABRT trap verified empirically) | **PASS** |
| **Sanitizers (`ASan` + `UBSan`)** | Memory Bounds & UB Freedom | **0 violations** detected across C17 and C++23 suites | **PASS** |
| **ThreadSanitizer (`TSan`)** | Zero Data Races in Lock-Free SPSC | **0 data races** detected in multithreaded stress testing | **PASS** |
| **Rust Panic-Free Gate (`nm -u`)** | `no_std` Determinism | **0 `core::panicking`/alloc symbols** in `libaegis_parser.a` (enforced failing gate) | **PASS** |
| **ELF Footprint Budget Gate** | Static `.text`/`.data`/`.bss` Limits | **`aegis_parser`: 4626 B `.text`, 0 B `.data`/`.bss`**; all 9 targets within budget | **PASS** |
| **HUMS Latency / WCET Gate** | Sub-Microsecond Edge Execution | **$p50 = 49\ \text{ns}$, $p99 = 59\ \text{ns}$** ($N = 10,000$; CI gate $\le 2/5\ \mu\text{s}$) | **PASS** |
| **S1000D Issue 5.0 XML Validation** | XSD Schema & BREX Compliance | **5/5 XML Data Modules validated** via `xmllint --nonet --schema` + per-FIP `verify_s1000d_brex` | **PASS** |
| **DO-178C / DO-330 Traceability Lockfile** | Cryptographic Integrity | **21/21 requirements verified** across 27 named symbol links (`trace.lock`) | **PASS** |
| **Production Line & Branch Coverage (`gcov`)** | DO-178C Coverage Threshold Gate | **80.39% lines** (`1722/2142`) & **87.56% branches** (`1098/1254`; CI gate $\ge 80\%$) | **PASS** |
| **Static Quality & Format Gate** | `rustfmt`, `clippy`, GCC `-fanalyzer`, `javac -Werror` | **0 warnings / 0 analyzer violations / clean Git index** | **PASS** |
| **Live SocketCAN `vcan0` Harness** | Multi-Daemon Closed Loop | **Passed** (`aegis_hil_sim`, `aegis_gateway_node`, `aegis_hums_daemon`, `aegis_tmtc_daemon`, `TacticalGcsApp` with kernel `CAN_RAW_FILTER`) | **PASS** |

---

## 6. Build, Audit & Execution Guide

### Prerequisites
* **C/C++ Compiler:** GCC $\ge 13.0$ or Clang $\ge 17.0$ (supporting `-std=c17` and `-std=c++23`)
* **Rust Toolchain:** Rust $\ge 1.80$ (`stable`, with `clippy`)
* **Java Development Kit:** OpenJDK $\ge 21$ (LTS)
* **Verification Tools:** GNU Make, CMake $\ge 3.20$, Valgrind $\ge 3.20$, `libxml2-utils` (`xmllint`)

### Quick Start
```bash
# 1. Clone repository
git clone https://github.com/higrub89/aegis-critical-systems.git
cd aegis-critical-systems

# 2. Execute full qualification audit
# (Compiles C17, C++23, Rust no_std, Java 21, runs CTest, Cargo test, Valgrind,
#  nm -u panic-free symbol gate, trace.lock verification, static checks, and S1000D XML check)
make audit

# 3. Run static formatting, Clippy, Java -Werror, and Git hygiene checks
make static-check

# 4. Run AddressSanitizer, UndefinedBehaviorSanitizer & ThreadSanitizer
make sanitizers

# 5. Generate gcov code coverage metrics and verify threshold (>= 80%)
make coverage

# 6. Run end-to-end multi-process verification pipeline
# (Starts C17 epoll + HUMS daemons, feeds HIL/Gateway telemetry, verifies Java GCS, TC_RESET & SQLite DTCs)
./scripts/test_e2e_pipeline.sh

# 7. Run live SocketCAN vcan0 multi-daemon integration harness
make test-vcan
```

---

## 7. Repository Layout

```text
aegis-critical-systems/
├── .clang-format                    # Embedded systems C17/C++23 formatting rules
├── .editorconfig                    # Universal whitespace and indentation standards
├── .github/workflows/ci.yml         # GitHub Actions CI (audit, sanitizers, coverage)
├── Makefile                         # Master orchestration build and audit script
├── CMakeLists.txt                   # Strict C17 & C++23 build configuration
├── Cargo.toml                       # Cargo monorepo workspace manifest
├── requirements/
│   ├── schemas/s1000d-5.0-fault-profile.xsd # Offline S1000D Issue 5.0 XSD schema
│   ├── SRS-GW-001.yaml              # Hybrid Gateway low-level requirements (DAL-A)
│   ├── SRS-HIL-001.yaml             # HIL HV-BMS simulator requirements (DAL-A)
│   ├── SRS-HUMS-001.yaml            # Lock-free HUMS requirements (DAL-B)
│   ├── SRS-GCS-001.yaml             # Tactical GCS requirements (DAL-C)
│   ├── SRS-TRACE-001.yaml           # DO-330 verifier tool requirements (DAL-B)
│   └── trace.lock                   # Cryptographic SHA-256 fingerprint lockfile
├── scripts/
│   ├── check_coverage.sh            # DO-178C gcov coverage threshold gate
│   ├── check_elf_budgets.sh         # ELF .text/.data/.bss budget verification gate
│   ├── check_static_quality.sh      # rustfmt, clippy, javac -Werror & Git hygiene gate
│   ├── setup_vcan.sh                # Linux SocketCAN vcan0 configuration script
│   ├── test_cli_entrypoints.sh      # CLI entrypoint & WCET regression gate
│   ├── test_e2e_pipeline.sh         # Multi-process E2E integration test script
│   └── test_vcan_daemons.sh         # Live SocketCAN vcan0 multi-daemon test harness
├── 01-hybrid-can-gateway/
│   ├── include/aegis_gateway.h      # Gateway cyclic executive and filter API
│   ├── include/aegis_frame_abi.h    # 128-byte cache-aligned FFI ABI context
│   ├── include/aegis_shm_bus.h      # 64-byte POSIX SHM snapshot contract
│   ├── rust_parser/                 # Zero-heap Rust no_std RFC 4231 HMAC parser
│   └── src/                         # C17 PREEMPT_RT cyclic executive implementation
├── 02-hil-hvbms-sim/
│   ├── include/hvbms_safety_fsm.hpp # O(1) 2D constexpr safety FSM (< 500 us trip)
│   ├── include/hvbms_plant.hpp      # 1 kHz battery physics and fault injection
│   └── src/                         # HIL plant simulation and test drivers
├── 03-lockfree-hums/
│   ├── include/spsc_ring.hpp        # Wait-free SPSC circular queue with alignas(64)
│   ├── include/q15_ekf.hpp          # Zero-heap Q15 fixed-point Kalman filter
│   └── src/                         # HUMS anomaly detection and malloc trap guard
├── 04-tactical-gcs/
│   ├── tmtc-daemon/                 # Non-blocking C17 epoll TM/TC server
│   └── gcs-console/                 # Java 21 Tactical GCS (DAO/DTO, SQLite)
└── 05-trace-s1000d-cli/
    └── src/                         # Rust CLI scanner and S1000D XML generator
```

---

## 8. Engineering Roadmap

| Phase | Scope | Status |
| :--- | :--- | :---: |
| **Phase 0** | Monorepo layout, strict C17/C++23/Rust toolchain, `vcan0` setup | **DONE** |
| **Phase 1** | DO-178C `aegis-trace` CLI & 128-byte FFI ABI contract | **DONE** |
| **Phase 2** | Rust `no_std` HMAC parser, `PREEMPT_RT` gateway, C++23 HIL HV-BMS FSM | **DONE** |
| **Phase 3** | Wait-free SPSC HUMS, Q15 EKF, C17 `epoll` TM/TC daemon, Java 21 GCS | **DONE** |
| **Phase 4** | Anti-replay DO-326A, ASan/UBSan/TSan, `trace.lock` gate, GitHub Actions CI | **DONE** |
| **Phase 5** | Lock-free Seqlock SHM, TCP fragment reassembly, `SIGABRT` trap test, full multi-process E2E | **DONE** |
| **Phase 6** | Live `vcan0` multi-daemon harness, full S1000D XSD/BREX validation, ELF size & WCET CI gates | **DONE** |
| **Phase 7** | DO-330 `aegis-trace` qualification (`SRS-TRACE-001`), `gcov` coverage threshold gate, static format/hygiene gates (`v1.0.1`) | **DONE** |
| **Phase 8** | FFI alignment & HMAC key zeroization, `SRS-GW-008` polling quota, `epoll` SHM resync, deterministic `Cargo.lock` (`v1.1.0`) | **DONE** |
| **Phase 9** | Live `aegis_hums_daemon` + `DTC-0x302`, bidirectional `TC_RESET`, `--key-file` DO-326A provisioning, `>= 80%` `gcov` gate (`v1.2.1`) | **DONE** |
| **Phases 10–12** | 3-cache-line 192B SHM & HUMS epoch, FSM precharge safety, `q15_ekf` 64-bit clamping, `TM_ACK`, `aegis-trace` state-machine lexer/BREX, `-fanalyzer` & strict `nm -u` gates (`v1.3.0`) | **DONE** |
