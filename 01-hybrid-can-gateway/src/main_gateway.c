/* ========================================================================== *
 * AEGIS Critical Systems - Subsystem 01: Hybrid Safety Gateway
 * File: 01-hybrid-can-gateway/src/main_gateway.c
 * Description: Standalone PREEMPT_RT Cyclic Executive Node over SocketCAN
 *              and POSIX Shared Memory Telemetry Bus.
 * Standard: ISO/IEC 9899:2018 (C17) | POSIX.1-2008
 * ========================================================================== */

#define _POSIX_C_SOURCE 200809L
#include "aegis_gateway.h"
#include "aegis_shm_bus.h"
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop_requested = 0;

static void handle_sigint(int signum)
{
    (void)signum;
    g_stop_requested = 1;
}

static int parse_u32_arg(const char *arg, uint32_t *out)
{
    char         *endptr;
    unsigned long val;

    if (arg == NULL || out == NULL || arg[0] == '\0')
        return (-1);
    val = strtoul(arg, &endptr, 10);
    if (*endptr != '\0')
        return (-1);
    *out = (uint32_t)val;
    return (0);
}

static t_aegis_tmtc_shm *open_shm_bus(const char *shm_name, int *out_created)
{
    int               fd;
    int               created;
    t_aegis_tmtc_shm *ptr;

    if (out_created != NULL)
        *out_created = 0;
    if (shm_name == NULL || shm_name[0] != '/')
        return (NULL);

    created = 1;
    fd = shm_open(shm_name, O_CREAT | O_EXCL | O_RDWR, S_IRUSR | S_IWUSR);
    if (fd < 0)
    {
        created = 0;
        fd = shm_open(shm_name, O_RDWR, S_IRUSR | S_IWUSR);
    }
    if (fd < 0)
        return (NULL);
    if (created != 0 && ftruncate(fd, (off_t)sizeof(t_aegis_tmtc_shm)) != 0)
    {
        (void)close(fd);
        (void)shm_unlink(shm_name);
        return (NULL);
    }
    ptr = (t_aegis_tmtc_shm *)mmap(
        NULL, sizeof(t_aegis_tmtc_shm), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    (void)close(fd);
    if (ptr == MAP_FAILED)
        return (NULL);
    if (created != 0)
        (void)memset(ptr, 0, sizeof(t_aegis_tmtc_shm));
    if (out_created != NULL)
        *out_created = created;
    return (ptr);
}

int main(int argc, char **argv)
{
    _Alignas(AEGIS_CACHELINE_SIZE) static t_aegis_gw_state g_state;
    const uint8_t     default_key[] = "AEGIS_HV_BMS_SHARED_SECRET_2026";
    t_aegis_gw_config cfg;
    struct sigaction  sa;
    const char       *iface;
    const char       *shm_name;
    const char       *key_file;
    t_aegis_tmtc_shm *shm_bus;
    uint32_t          max_cycles;
    int32_t           rt_active;
    int               strict_key;
    int               shm_created;
    int               can_fd;
    uint32_t          seen_reset_cnt;
    int               i;

    iface = "vcan0";
    shm_name = AEGIS_DEFAULT_SHM_NAME;
    key_file = NULL;
    strict_key = 0;
    max_cycles = 0U;
    (void)memset(&cfg, 0, sizeof(cfg));
    cfg.period_ns = AEGIS_DEFAULT_PERIOD_NS;
    cfg.cpu_core = 0;
    cfg.rt_priority = 80;

    for (i = 1; i < argc; ++i)
    {
        if (strcmp(argv[i], "--iface") == 0 && (i + 1) < argc)
        {
            iface = argv[++i];
        }
        else if (strcmp(argv[i], "--shm") == 0 && (i + 1) < argc)
        {
            shm_name = argv[++i];
        }
        else if (strcmp(argv[i], "--cycles") == 0 && (i + 1) < argc)
        {
            if (parse_u32_arg(argv[++i], &max_cycles) != 0)
            {
                (void)fprintf(stderr, "[AEGIS-GW] Invalid --cycles value\n");
                return (1);
            }
        }
        else if (strcmp(argv[i], "--cpu") == 0 && (i + 1) < argc)
        {
            uint32_t tmp_cpu = 0U;
            if (parse_u32_arg(argv[++i], &tmp_cpu) != 0)
            {
                (void)fprintf(stderr, "[AEGIS-GW] Invalid --cpu value\n");
                return (1);
            }
            cfg.cpu_core = (int32_t)tmp_cpu;
        }
        else if (strcmp(argv[i], "--key-file") == 0 && (i + 1) < argc)
        {
            key_file = argv[++i];
        }
        else if (strcmp(argv[i], "--strict-key") == 0)
        {
            strict_key = 1;
        }
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0)
        {
            (void)printf("Usage: %s [--iface IFACE] [--shm NAME] [--cycles N] [--cpu CORE] "
                         "[--key-file PATH] [--strict-key]\n",
                         argv[0]);
            return (0);
        }
        else
        {
            (void)fprintf(stderr, "[AEGIS-GW] Unknown or incomplete argument: %s\n", argv[i]);
            return (1);
        }
    }

    if (key_file != NULL)
    {
        int key_rc = aegis_load_hmac_key_file(
            key_file, cfg.hmac_key, sizeof(cfg.hmac_key), &cfg.hmac_key_len);
        if (key_rc != 0)
        {
            (void)fprintf(stderr,
                          "[AEGIS-GW] Failed to load HMAC key '%s' (err=%d, DTC-0x%04X)\n",
                          key_file,
                          key_rc,
                          (unsigned)AEGIS_DTC_KEY_PROVISION);
            aegis_zeroize(&cfg, sizeof(cfg));
            return (1);
        }
    }
    else if (strict_key != 0)
    {
        (void)fprintf(stderr, "[AEGIS-GW] --strict-key requires --key-file <PATH>\n");
        aegis_zeroize(&cfg, sizeof(cfg));
        return (1);
    }
    else
    {
        cfg.hmac_key_len = sizeof(default_key) - 1U;
        (void)memcpy(cfg.hmac_key, default_key, cfg.hmac_key_len);
    }

    (void)memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sigint;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);

    if (aegis_gw_init(&g_state, &cfg) != 0)
    {
        (void)fprintf(stderr, "[AEGIS-GW] Failed to initialize gateway state\n");
        aegis_zeroize(&cfg, sizeof(cfg));
        return (1);
    }

    rt_active = 0;
    (void)aegis_rt_lock_and_pin(cfg.cpu_core, cfg.rt_priority, &rt_active);
    g_state.rt_locked = rt_active;

    can_fd = aegis_can_open_fd(iface, 1);
    if (can_fd < 0)
    {
        (void)fprintf(stderr,
                      "[AEGIS-GW] Cannot open SocketCAN '%s' (err=%d). Run scripts/setup_vcan.sh first.\n",
                      iface,
                      -can_fd);
        aegis_gw_scrub_keys(&g_state);
        aegis_zeroize(&cfg, sizeof(cfg));
        return (1);
    }
    if (aegis_can_set_filter(can_fd, 0x120U, CAN_SFF_MASK) != 0)
    {
        (void)fprintf(stderr, "[AEGIS-GW] Failed to configure kernel SocketCAN acceptance filter\n");
        (void)close(can_fd);
        aegis_gw_scrub_keys(&g_state);
        aegis_zeroize(&cfg, sizeof(cfg));
        return (1);
    }

    shm_created = 0;
    shm_bus = open_shm_bus(shm_name, &shm_created);
    if (shm_bus != NULL)
    {
        aegis_shm_publish(shm_bus,
                          &g_state.last_telemetry,
                          (uint16_t)g_state.mode,
                          g_state.last_dtc,
                          aegis_monotonic_ns());
    }
    (void)printf("[AEGIS-GW] Cyclic Executive STARTED on '%s' (1 kHz, rt_locked=%d, shm=%s)\n",
                 iface,
                 g_state.rt_locked,
                 shm_bus != NULL ? shm_name : "disabled");
    (void)fflush(stdout);

    {
        struct timespec next_wakeup;
        (void)clock_gettime(CLOCK_MONOTONIC, &next_wakeup);
        seen_reset_cnt = (shm_bus != NULL)
                             ? __atomic_load_n(&shm_bus->tc_reset_req, __ATOMIC_ACQUIRE)
                             : 0U;
        while (g_stop_requested == 0)
        {
            uint64_t total_ns;

            if (g_state.mode != AEGIS_GW_SAFE_STATE)
            {
                (void)aegis_gw_poll_cycle(&g_state, can_fd);
            }
            else
            {
                g_state.cycles_executed += 1ULL;
            }

            if (shm_bus != NULL)
            {
                uint32_t cur_reset = __atomic_load_n(&shm_bus->tc_reset_req, __ATOMIC_ACQUIRE);
                if (cur_reset != seen_reset_cnt)
                {
                    seen_reset_cnt = cur_reset;
                    (void)aegis_gw_reset(&g_state);
                    (void)__atomic_fetch_add(&shm_bus->tc_ack, 1U, __ATOMIC_RELEASE);
                }
                else if (__atomic_load_n(&shm_bus->tc_safe_state_req, __ATOMIC_ACQUIRE) != 0U
                         && g_state.mode != AEGIS_GW_SAFE_STATE)
                {
                    g_state.mode = AEGIS_GW_SAFE_STATE;
                    g_state.last_dtc = AEGIS_DTC_TC_SAFE_CMD;
                    (void)__atomic_fetch_add(&shm_bus->tc_ack, 1U, __ATOMIC_RELEASE);
                }
                aegis_shm_publish(shm_bus,
                                  &g_state.last_telemetry,
                                  (uint16_t)g_state.mode,
                                  g_state.last_dtc,
                                  aegis_monotonic_ns());
                /*
                 * Exit only on a latched fault with no pending ground command.
                 * The TM/TC daemon publishes reset++ BEFORE clearing the safe
                 * latch, so observing safe_req==0 (acquire) guarantees that any
                 * concurrent reset increment is visible on the re-read below.
                 */
                if (g_state.mode == AEGIS_GW_SAFE_STATE
                    && __atomic_load_n(&shm_bus->tc_safe_state_req, __ATOMIC_ACQUIRE) == 0U
                    && __atomic_load_n(&shm_bus->tc_reset_req, __ATOMIC_ACQUIRE)
                           == seen_reset_cnt)
                {
                    break;
                }
            }
            else if (g_state.mode == AEGIS_GW_SAFE_STATE)
            {
                break;
            }

            if (max_cycles != 0U && g_state.cycles_executed >= max_cycles)
                break;

            total_ns = (uint64_t)next_wakeup.tv_nsec + cfg.period_ns;
            next_wakeup.tv_sec += (time_t)(total_ns / 1000000000ULL);
            next_wakeup.tv_nsec = (long)(total_ns % 1000000000ULL);
            (void)clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next_wakeup, NULL);
        }
    }

    aegis_gw_scrub_keys(&g_state);
    aegis_zeroize(&cfg, sizeof(cfg));

    if (shm_bus != NULL)
    {
        (void)munmap(shm_bus, sizeof(t_aegis_tmtc_shm));
        if (shm_created != 0)
            (void)shm_unlink(shm_name);
    }
    (void)close(can_fd);
    (void)printf("[AEGIS-GW] Shutdown: mode=%d cycles=%llu ok=%llu rejected=%llu max_lat_ns=%llu\n",
                 (int)g_state.mode,
                 (unsigned long long)g_state.cycles_executed,
                 (unsigned long long)g_state.frames_ok,
                 (unsigned long long)g_state.frames_rejected,
                 (unsigned long long)g_state.max_step_latency_ns);
    return (0);
}
