/* ========================================================================== *
 * AEGIS Critical Systems - Subsystem 03: Lock-Free HUMS & Edge Inference
 * File: 03-lockfree-hums/src/main_hums_daemon.cpp
 * Description: Standalone Zero-Heap HUMS Daemon reading POSIX SHM Seqlock
 *              Snapshots into a Lock-Free SPSC Ring & Q15 EKF Engine.
 * Standard: ISO C++23 | POSIX.1b | -fno-exceptions -fno-rtti
 * ========================================================================== */

#include "aegis_shm_bus.h"
#include "q15_ekf.hpp"
#include "spsc_ring.hpp"
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

extern "C" {
void aegis_hums_arm_alloc_trap(void);
void aegis_hums_disarm_alloc_trap(void);
}

namespace
{

volatile std::sig_atomic_t g_hums_stop = 0;

void handle_sig(int /*signum*/) noexcept
{
    g_hums_stop = 1;
}

bool parse_u32_arg(const char *arg, std::uint32_t &out) noexcept
{
    if (arg == nullptr || arg[0] < '0' || arg[0] > '9')
    {
        return false;
    }
    errno = 0;
    char               *endptr = nullptr;
    const unsigned long val = std::strtoul(arg, &endptr, 10);
    if (errno == ERANGE || endptr == arg || *endptr != '\0'
        || val > static_cast<unsigned long>(std::numeric_limits<std::uint32_t>::max()))
    {
        return false;
    }
    out = static_cast<std::uint32_t>(val);
    return true;
}

void sleep_ms(std::uint32_t ms) noexcept
{
    struct timespec req {};
    req.tv_sec = static_cast<time_t>(ms / 1000U);
    req.tv_nsec = static_cast<long>((ms % 1000U) * 1000000ULL);
    while (clock_nanosleep(CLOCK_MONOTONIC, 0, &req, &req) == EINTR && g_hums_stop == 0)
    {
    }
}

t_aegis_tmtc_shm *attach_shm_bus(const char *shm_name) noexcept
{
    if (shm_name == nullptr || shm_name[0] != '/')
    {
        return nullptr;
    }
    const int fd = shm_open(shm_name, O_RDWR, S_IRUSR | S_IWUSR);
    if (fd < 0)
    {
        return nullptr;
    }
    struct stat st {};
    if (fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(sizeof(t_aegis_tmtc_shm)))
    {
        (void)close(fd);
        return nullptr;
    }
    void *mapped =
        mmap(nullptr, sizeof(t_aegis_tmtc_shm), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    (void)close(fd);
    if (mapped == MAP_FAILED)
    {
        return nullptr;
    }
    return static_cast<t_aegis_tmtc_shm *>(mapped);
}

alignas(64) aegis::hums::SpscRingBuffer<t_aegis_telemetry_data, 32U> g_hums_ring;

struct HumsDaemonStats
{
    std::uint64_t cycles;
    std::uint64_t samples;
    std::uint64_t anomalies;
    std::uint64_t overruns;
};

/*
 * @req SRS-HUMS-003
 * @fault DTC-0x302
 * @hazard MIL-882E-CAT-II
 */
HumsDaemonStats run_hums_loop(t_aegis_tmtc_shm             *shm,
                              aegis::hums::Q15AnomalyFilter &filter,
                              std::uint32_t                 max_cycles,
                              std::uint32_t                 period_ms) noexcept
{
    HumsDaemonStats stats {};
    std::uint64_t   last_ts_ns = 0ULL;
    std::uint32_t   seen_reset = __atomic_load_n(&shm->tc_reset_req, __ATOMIC_ACQUIRE);
    std::uint16_t   latched_dtc = 0U;
    bool            baseline_armed = false;

    while (g_hums_stop == 0 && (max_cycles == 0U || stats.cycles < max_cycles))
    {
        const std::uint32_t cur_reset = __atomic_load_n(&shm->tc_reset_req, __ATOMIC_ACQUIRE);
        if (cur_reset != seen_reset)
        {
            seen_reset = cur_reset;
            filter.reset();
            baseline_armed = false;
            latched_dtc = 0U;
            aegis_shm_publish_hums_epoch(shm, 0, 0, 0U, 0U, seen_reset);
        }

        t_aegis_telemetry_data tel {};
        std::uint16_t          gw_mode = 0U;
        std::uint64_t          ts_ns = 0ULL;
        if (aegis_shm_read_snapshot(shm, &tel, &gw_mode, nullptr, &ts_ns) == 0 && ts_ns != 0ULL
            && ts_ns != last_ts_ns && gw_mode != AEGIS_SHM_GW_INIT)
        {
            last_ts_ns = ts_ns;
            if (!baseline_armed && tel.pack_voltage_mv > 0U
                && ((tel.contactor_state == 2U && tel.pack_current_ma != 0)
                    || tel.fault_mask != 0U))
            {
                baseline_armed = true;
            }
            if (baseline_armed)
            {
                if (!g_hums_ring.try_push(tel))
                {
                    stats.overruns = g_hums_ring.dropped_count();
                    if (latched_dtc == 0U)
                    {
                        latched_dtc = aegis::hums::kDtcHumsRingOverrun;
                    }
                    aegis_shm_publish_hums_epoch(shm, 0, 0, latched_dtc, 0U, seen_reset);
                }
                t_aegis_telemetry_data popped {};
                while (g_hums_ring.try_pop(popped))
                {
                    const auto out = filter.step(popped);
                    stats.samples += 1ULL;
                    if (out.anomaly_detected != 0U)
                    {
                        stats.anomalies += 1ULL;
                        latched_dtc = aegis::hums::kDtcHumsAnomaly;
                    }
                    aegis_shm_publish_hums_epoch(shm,
                                                 out.filtered_voltage_q15,
                                                 out.filtered_temp_q15,
                                                 latched_dtc,
                                                 out.anomaly_detected,
                                                 seen_reset);
                }
            }
        }

        stats.cycles += 1ULL;
        if (max_cycles != 0U && stats.cycles >= max_cycles)
        {
            break;
        }
        sleep_ms(period_ms);
    }

    return stats;
}

} // namespace

int main(int argc, char **argv)
{
    const char   *shm_name = AEGIS_DEFAULT_SHM_NAME;
    std::uint32_t max_cycles = 0U;
    std::uint32_t period_ms = 2U;

    for (int i = 1; i < argc; ++i)
    {
        if (std::strcmp(argv[i], "--shm") == 0 && (i + 1) < argc)
        {
            shm_name = argv[++i];
        }
        else if (std::strcmp(argv[i], "--cycles") == 0 && (i + 1) < argc)
        {
            if (!parse_u32_arg(argv[++i], max_cycles))
            {
                std::fprintf(stderr, "[AEGIS-HUMS] Invalid --cycles value\n");
                return 1;
            }
        }
        else if (std::strcmp(argv[i], "--period-ms") == 0 && (i + 1) < argc)
        {
            if (!parse_u32_arg(argv[++i], period_ms) || period_ms == 0U || period_ms > 1000U)
            {
                std::fprintf(stderr, "[AEGIS-HUMS] Invalid --period-ms value (1..1000)\n");
                return 1;
            }
        }
        else if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0)
        {
            std::printf("Usage: %s [--shm NAME] [--cycles N] [--period-ms MS]\n", argv[0]);
            return 0;
        }
        else
        {
            std::fprintf(stderr, "[AEGIS-HUMS] Unknown or incomplete argument: %s\n", argv[i]);
            return 1;
        }
    }

    struct sigaction sa {};
    sa.sa_handler = handle_sig;
    (void)sigaction(SIGINT, &sa, nullptr);
    (void)sigaction(SIGTERM, &sa, nullptr);

    t_aegis_tmtc_shm *shm = attach_shm_bus(shm_name);
    if (shm == nullptr)
    {
        std::fprintf(stderr, "[AEGIS-HUMS] Cannot attach to POSIX SHM '%s'\n", shm_name);
        return 1;
    }
    for (int wait_i = 0; wait_i < 50 && aegis_shm_is_ready(shm) == 0 && g_hums_stop == 0; ++wait_i)
    {
        sleep_ms(1U);
    }

    const aegis::hums::Q15FilterConfig cfg {
        3277,   /* K = 0.10 in Q15 */
        150,    /* ~0.23 V / ~0.18 C rapid-slope innovation threshold */
        417750, /* nominal loaded pack voltage (mV) */
        50000,  /* +/-50.0 V full scale */
        250,    /* 25.0 C nominal */
        400     /* +/-40.0 C full scale */
    };
    aegis::hums::Q15AnomalyFilter filter(cfg);

    std::printf("[AEGIS-HUMS] Edge Inference STARTED (shm=%s, period=%u ms)\n",
                shm_name,
                period_ms);
    (void)std::fflush(stdout);

    aegis_hums_arm_alloc_trap();
    const HumsDaemonStats stats = run_hums_loop(shm, filter, max_cycles, period_ms);
    aegis_hums_disarm_alloc_trap();

    (void)munmap(shm, sizeof(t_aegis_tmtc_shm));
    std::printf(
        "[AEGIS-HUMS] Shutdown: cycles=%llu samples=%llu anomalies=%llu overruns=%llu\n",
        static_cast<unsigned long long>(stats.cycles),
        static_cast<unsigned long long>(stats.samples),
        static_cast<unsigned long long>(stats.anomalies),
        static_cast<unsigned long long>(stats.overruns));
    return 0;
}
