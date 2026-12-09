/* ========================================================================== *
 * AEGIS Critical Systems - Shared Memory Telemetry & Command Bus Contract
 * File: 01-hybrid-can-gateway/include/aegis_shm_bus.h
 * Description: POSIX Shared Memory Snapshot Contract bridging Gateway (01)
 *              and Tactical TM/TC Daemon (04).
 * Standard: ISO/IEC 9899:2018 (C17) | ISO C++23 | POSIX.1-2017
 * ========================================================================== */

#ifndef AEGIS_SHM_BUS_H
#define AEGIS_SHM_BUS_H

#include "aegis_frame_abi.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AEGIS_DEFAULT_SHM_NAME "/aegis_tmtc_shm"
#define AEGIS_SHM_READ_RETRIES 64U
#define AEGIS_SHM_INIT_MAGIC   0xAE615B05U
#define AEGIS_SHM_GW_INIT      0U
#define AEGIS_SHM_GW_OPERATIONAL 1U
#define AEGIS_SHM_GW_SAFE_STATE  2U

typedef struct s_aegis_tmtc_shm
{
    /* Cache Line 0 (0..63): Gateway single-writer seqlock telemetry & status */
    AEGIS_ALIGNAS(AEGIS_CACHELINE_SIZE) uint32_t seq_lock;
    uint16_t               gw_mode;
    uint16_t               last_dtc;
    uint32_t               tc_ack;
    uint32_t               init_magic;
    uint64_t               timestamp_ns;
    t_aegis_telemetry_data telemetry;
    uint8_t                gw_pad[28];

    /* Cache Line 1 (64..127): HUMS single-writer seqlock edge-inference state */
    AEGIS_ALIGNAS(AEGIS_CACHELINE_SIZE) uint32_t hums_seq_lock;
    uint32_t               hums_anomalies;
    uint32_t               hums_reset_epoch;
    uint16_t               hums_last_dtc;
    int16_t                hums_filtered_temp_q15;
    int16_t                hums_filtered_volt_q15;
    uint8_t                hums_pad[46];

    /* Cache Line 2 (128..191): TM/TC ground command latches */
    AEGIS_ALIGNAS(AEGIS_CACHELINE_SIZE) uint32_t tc_safe_state_req;
    uint32_t               tc_reset_req;
    uint8_t                tc_pad[56];
} t_aegis_tmtc_shm;

AEGIS_STATIC_ASSERT(sizeof(t_aegis_tmtc_shm) == 192U,
                    "POSIX SHM bus must occupy three 64B cache lines");
AEGIS_STATIC_ASSERT(offsetof(t_aegis_tmtc_shm, hums_seq_lock) == 64U,
                    "HUMS writer line must start on cache line 1");
AEGIS_STATIC_ASSERT(offsetof(t_aegis_tmtc_shm, tc_safe_state_req) == 128U,
                    "TC command line must start on cache line 2");
#if defined(__GCC_ATOMIC_LLONG_LOCK_FREE)
AEGIS_STATIC_ASSERT(__GCC_ATOMIC_LLONG_LOCK_FREE == 2,
                    "64-bit timestamps must be lock-free across MAP_SHARED");
#endif

static inline void aegis_shm_mark_ready(t_aegis_tmtc_shm *shm)
{
    if (shm != NULL)
        __atomic_store_n(&shm->init_magic, AEGIS_SHM_INIT_MAGIC, __ATOMIC_RELEASE);
}

static inline int aegis_shm_is_ready(const t_aegis_tmtc_shm *shm)
{
    if (shm == NULL)
        return (0);
    return (__atomic_load_n(&shm->init_magic, __ATOMIC_ACQUIRE) == AEGIS_SHM_INIT_MAGIC) ? 1 : 0;
}

/**
 * Publishes a consistent telemetry snapshot to POSIX shared memory using an
 * ISO C11/C++23 seqlock protocol with explicit Store-Store release fence
 * preventing upward reordering of relaxed payload stores before odd seq_lock.
 */
static inline void aegis_shm_publish(t_aegis_tmtc_shm             *shm,
                                     const t_aegis_telemetry_data *telemetry,
                                     uint16_t                      gw_mode,
                                     uint16_t                      last_dtc,
                                     uint64_t                      timestamp_ns)
{
    uint32_t seq;

    if (shm == NULL || telemetry == NULL)
        return;

    seq = __atomic_load_n(&shm->seq_lock, __ATOMIC_RELAXED);
    if ((seq & 1U) != 0U)
        seq += 1U;

#if defined(__SANITIZE_THREAD__)
    __atomic_store_n(&shm->seq_lock, seq + 1U, __ATOMIC_SEQ_CST);
#else
    __atomic_store_n(&shm->seq_lock, seq + 1U, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
#endif
    __atomic_store_n(&shm->gw_mode, gw_mode, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->last_dtc, last_dtc, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->timestamp_ns, timestamp_ns, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->telemetry.pack_voltage_mv, telemetry->pack_voltage_mv, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->telemetry.pack_current_ma, telemetry->pack_current_ma, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->telemetry.max_cell_temp_dc, telemetry->max_cell_temp_dc, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->telemetry.contactor_state, telemetry->contactor_state, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->telemetry.fault_mask, telemetry->fault_mask, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->seq_lock, seq + 2U, __ATOMIC_RELEASE);
}

/**
 * Publishes live edge-inference HUMS metrics atomically on Cache Line 1 using
 * its own seqlock and monotonic reset epoch so HUMS remains the sole writer.
 */
static inline void aegis_shm_publish_hums_epoch(t_aegis_tmtc_shm *shm,
                                                int16_t           filtered_volt_q15,
                                                int16_t           filtered_temp_q15,
                                                uint16_t          hums_dtc,
                                                uint32_t          anomaly_inc,
                                                uint32_t          reset_epoch)
{
    uint32_t seq;

    if (shm == NULL)
        return;

    seq = __atomic_load_n(&shm->hums_seq_lock, __ATOMIC_RELAXED);
    if ((seq & 1U) != 0U)
        seq += 1U;

#if defined(__SANITIZE_THREAD__)
    __atomic_store_n(&shm->hums_seq_lock, seq + 1U, __ATOMIC_SEQ_CST);
#else
    __atomic_store_n(&shm->hums_seq_lock, seq + 1U, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
#endif
    __atomic_store_n(&shm->hums_filtered_volt_q15, filtered_volt_q15, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->hums_filtered_temp_q15, filtered_temp_q15, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->hums_last_dtc, hums_dtc, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->hums_reset_epoch, reset_epoch, __ATOMIC_RELAXED);
    if (anomaly_inc != 0U)
    {
        uint32_t cur_anom = __atomic_load_n(&shm->hums_anomalies, __ATOMIC_RELAXED);
        __atomic_store_n(&shm->hums_anomalies, cur_anom + anomaly_inc, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&shm->hums_seq_lock, seq + 2U, __ATOMIC_RELEASE);
}

static inline void aegis_shm_publish_hums(t_aegis_tmtc_shm *shm,
                                          int16_t           filtered_volt_q15,
                                          int16_t           filtered_temp_q15,
                                          uint16_t          hums_dtc,
                                          uint32_t          anomaly_inc)
{
    uint32_t epoch;

    if (shm == NULL)
        return;
    epoch = __atomic_load_n(&shm->tc_reset_req, __ATOMIC_ACQUIRE);
    aegis_shm_publish_hums_epoch(
        shm, filtered_volt_q15, filtered_temp_q15, hums_dtc, anomaly_inc, epoch);
}

static inline int aegis_shm_read_hums_snapshot(const t_aegis_tmtc_shm *shm,
                                               uint16_t               *out_dtc,
                                               uint32_t               *out_reset_epoch,
                                               int16_t                *out_volt_q15,
                                               int16_t                *out_temp_q15,
                                               uint32_t               *out_anomalies)
{
    uint32_t attempt;

    if (shm == NULL)
        return (EINVAL);

    for (attempt = 0U; attempt < AEGIS_SHM_READ_RETRIES; ++attempt)
    {
        uint32_t seq_before;
        uint32_t seq_after;
        uint16_t dtc_snap;
        uint32_t epoch_snap;
        int16_t  volt_snap;
        int16_t  temp_snap;
        uint32_t anom_snap;

        seq_before = __atomic_load_n(&shm->hums_seq_lock, __ATOMIC_ACQUIRE);
        if ((seq_before & 1U) != 0U)
            continue;

        dtc_snap = __atomic_load_n(&shm->hums_last_dtc, __ATOMIC_RELAXED);
        epoch_snap = __atomic_load_n(&shm->hums_reset_epoch, __ATOMIC_RELAXED);
        volt_snap = __atomic_load_n(&shm->hums_filtered_volt_q15, __ATOMIC_RELAXED);
        temp_snap = __atomic_load_n(&shm->hums_filtered_temp_q15, __ATOMIC_RELAXED);
        anom_snap = __atomic_load_n(&shm->hums_anomalies, __ATOMIC_RELAXED);

#if defined(__SANITIZE_THREAD__)
        seq_after = __atomic_load_n(&shm->hums_seq_lock, __ATOMIC_SEQ_CST);
#else
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        seq_after = __atomic_load_n(&shm->hums_seq_lock, __ATOMIC_RELAXED);
#endif
        if (seq_before == seq_after)
        {
            if (out_dtc != NULL)
                *out_dtc = dtc_snap;
            if (out_reset_epoch != NULL)
                *out_reset_epoch = epoch_snap;
            if (out_volt_q15 != NULL)
                *out_volt_q15 = volt_snap;
            if (out_temp_q15 != NULL)
                *out_temp_q15 = temp_snap;
            if (out_anomalies != NULL)
                *out_anomalies = anom_snap;
            return (0);
        }
    }

    return (EAGAIN);
}

/**
 * Reads a tear-free telemetry snapshot from POSIX shared memory with bounded retries.
 * Returns 0 on success, EINVAL on null args, or EAGAIN if writer kept mutating.
 */
static inline int aegis_shm_read_snapshot(const t_aegis_tmtc_shm *shm,
                                          t_aegis_telemetry_data *out_telemetry,
                                          uint16_t               *out_gw_mode,
                                          uint16_t               *out_last_dtc,
                                          uint64_t               *out_timestamp_ns)
{
    uint32_t attempt;

    if (shm == NULL || out_telemetry == NULL)
        return (EINVAL);

    for (attempt = 0U; attempt < AEGIS_SHM_READ_RETRIES; ++attempt)
    {
        uint32_t               seq_before;
        uint32_t               seq_after;
        uint16_t               mode_snap;
        uint16_t               dtc_snap;
        uint64_t               ts_snap;
        t_aegis_telemetry_data tel_snap;

        seq_before = __atomic_load_n(&shm->seq_lock, __ATOMIC_ACQUIRE);
        if ((seq_before & 1U) != 0U)
            continue;

        mode_snap = __atomic_load_n(&shm->gw_mode, __ATOMIC_RELAXED);
        dtc_snap = __atomic_load_n(&shm->last_dtc, __ATOMIC_RELAXED);
        ts_snap = __atomic_load_n(&shm->timestamp_ns, __ATOMIC_RELAXED);
        tel_snap.pack_voltage_mv = __atomic_load_n(&shm->telemetry.pack_voltage_mv, __ATOMIC_RELAXED);
        tel_snap.pack_current_ma = __atomic_load_n(&shm->telemetry.pack_current_ma, __ATOMIC_RELAXED);
        tel_snap.max_cell_temp_dc =
            __atomic_load_n(&shm->telemetry.max_cell_temp_dc, __ATOMIC_RELAXED);
        tel_snap.contactor_state = __atomic_load_n(&shm->telemetry.contactor_state, __ATOMIC_RELAXED);
        tel_snap.fault_mask = __atomic_load_n(&shm->telemetry.fault_mask, __ATOMIC_RELAXED);

#if defined(__SANITIZE_THREAD__)
        seq_after = __atomic_load_n(&shm->seq_lock, __ATOMIC_SEQ_CST);
#else
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        seq_after = __atomic_load_n(&shm->seq_lock, __ATOMIC_RELAXED);
#endif
        if (seq_before == seq_after)
        {
            *out_telemetry = tel_snap;
            if (out_gw_mode != NULL)
                *out_gw_mode = mode_snap;
            if (out_last_dtc != NULL)
                *out_last_dtc = dtc_snap;
            if (out_timestamp_ns != NULL)
                *out_timestamp_ns = ts_snap;
            return (0);
        }
    }

    return (EAGAIN);
}

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_SHM_BUS_H */
