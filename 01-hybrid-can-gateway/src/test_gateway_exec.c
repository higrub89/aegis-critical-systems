/* ========================================================================== *
 * AEGIS Critical Systems - Subsystem 01: Hybrid Safety Gateway
 * File: 01-hybrid-can-gateway/src/test_gateway_exec.c
 * Description: Deterministic Verification for Cyclic Executive, 48B CAN-FD Wire
 *              Frames, Socket Ingestion, and 3-Strike Safe-State Latch.
 * Standard: ISO/IEC 9899:2018 (C17)
 * ========================================================================== */

#define _POSIX_C_SOURCE 200809L
#include "aegis_gateway.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static void encode_u32_le(uint8_t *dst, uint32_t val)
{
    dst[0] = (uint8_t)(val & 0xFFU);
    dst[1] = (uint8_t)((val >> 8U) & 0xFFU);
    dst[2] = (uint8_t)((val >> 16U) & 0xFFU);
    dst[3] = (uint8_t)((val >> 24U) & 0xFFU);
}

static void encode_i16_le(uint8_t *dst, int16_t val)
{
    uint16_t u = (uint16_t)val;

    dst[0] = (uint8_t)(u & 0xFFU);
    dst[1] = (uint8_t)((u >> 8U) & 0xFFU);
}

static int build_wire_frame(struct canfd_frame *out,
                            const uint8_t      *key,
                            size_t              key_len,
                            uint32_t            seq,
                            uint32_t            voltage_mv)
{
    _Alignas(AEGIS_CACHELINE_SIZE) t_aegis_frame_ctx tmp_ctx;

    if (aegis_frame_ctx_init(&tmp_ctx) != 0)
        return (-1);
    tmp_ctx.raw_frame.can_id = 0x120U;
    tmp_ctx.raw_frame.len = AEGIS_TELEMETRY_LEN;
    tmp_ctx.seq_counter = seq;
    encode_u32_le(&tmp_ctx.raw_frame.data[0], voltage_mv);
    encode_u32_le(&tmp_ctx.raw_frame.data[4], (uint32_t)(-5000));
    encode_i16_le(&tmp_ctx.raw_frame.data[8], 295);
    tmp_ctx.raw_frame.data[10] = 2U;
    tmp_ctx.raw_frame.data[11] = 0U;

    if (aegis_rust_compute_hmac(&tmp_ctx, key, key_len) != 0)
        return (-1);

    (void)memset(out, 0, sizeof(*out));
    out->can_id = tmp_ctx.raw_frame.can_id;
    out->len = AEGIS_WIRE_FRAME_LEN;
    (void)memcpy(&out->data[0], &tmp_ctx.raw_frame.data[0], AEGIS_TELEMETRY_LEN);
    encode_u32_le(&out->data[12], seq);
    (void)memcpy(&out->data[16], tmp_ctx.hmac_tag, AEGIS_HMAC_TAG_LEN);
    return (0);
}

static int test_socket_loop_and_safe_state(void)
{
    _Alignas(AEGIS_CACHELINE_SIZE) static t_aegis_gw_state state;
    const uint8_t      key[] = "AEGIS_HV_BMS_SHARED_SECRET_2026";
    t_aegis_gw_config  cfg;
    struct canfd_frame frame;
    int                sv[2];
    int                flags;
    int                stop_flag;
    int32_t            rt_active;

    (void)memset(&cfg, 0, sizeof(cfg));
    cfg.period_ns = 100000ULL; /* 100 us fast deterministic test period */
    cfg.cpu_core = 0;
    cfg.rt_priority = 0;
    cfg.hmac_key_len = sizeof(key) - 1U;
    (void)memcpy(cfg.hmac_key, key, cfg.hmac_key_len);

    if (aegis_gw_init(&state, &cfg) != 0)
        return (1);

    rt_active = 0;
    if (aegis_rt_lock_and_pin(0, 0, &rt_active) != 0)
        return (2);

    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
        return (3);
    flags = fcntl(sv[0], F_GETFL, 0);
    if (flags < 0 || fcntl(sv[0], F_SETFL, flags | O_NONBLOCK) < 0)
    {
        (void)close(sv[0]);
        (void)close(sv[1]);
        return (4);
    }

    /* Send 2 valid frames over datagram socket */
    if (build_wire_frame(&frame, key, cfg.hmac_key_len, 1U, 405000U) != 0)
        return (5);
    if (write(sv[1], &frame, sizeof(frame)) != (ssize_t)sizeof(frame))
        return (6);

    if (build_wire_frame(&frame, key, cfg.hmac_key_len, 2U, 406200U) != 0)
        return (7);
    if (write(sv[1], &frame, sizeof(frame)) != (ssize_t)sizeof(frame))
        return (8);

    stop_flag = 0;
    if (aegis_gw_run_loop(&state, sv[0], 3U, &stop_flag) != 0)
        return (9);

    if (state.mode != AEGIS_GW_OPERATIONAL || state.frames_ok != 2ULL
        || state.last_telemetry.pack_voltage_mv != 406200U)
    {
        (void)close(sv[0]);
        (void)close(sv[1]);
        return (10);
    }

    /* Inject 3 consecutive tampered frames -> must latch AEGIS_GW_SAFE_STATE */
    frame.data[0] ^= 0x01U;
    for (int i = 0; i < 3; ++i)
    {
        if (write(sv[1], &frame, sizeof(frame)) != (ssize_t)sizeof(frame))
            return (11);
    }
    if (aegis_gw_run_loop(&state, sv[0], 3U, &stop_flag) != 0)
        return (12);

    (void)close(sv[0]);
    (void)close(sv[1]);

    if (state.mode != AEGIS_GW_SAFE_STATE || state.frames_rejected != 3ULL
        || state.last_dtc != AEGIS_DTC_AUTH_FAILURE)
    {
        return (13);
    }

    return (0);
}

static int test_antireplay_protection(void)
{
    _Alignas(AEGIS_CACHELINE_SIZE) static t_aegis_gw_state state;
    const uint8_t      key[] = "AEGIS_HV_BMS_SHARED_SECRET_2026";
    t_aegis_gw_config  cfg;
    struct canfd_frame frame;

    (void)memset(&cfg, 0, sizeof(cfg));
    cfg.period_ns = 100000ULL;
    cfg.hmac_key_len = sizeof(key) - 1U;
    (void)memcpy(cfg.hmac_key, key, cfg.hmac_key_len);

    if (aegis_gw_init(&state, &cfg) != 0)
        return (1);

    if (build_wire_frame(&frame, key, cfg.hmac_key_len, 10U, 401000U) != 0)
        return (2);
    if (aegis_gw_step_frame(&state, &frame, 1000ULL) != 0)
        return (3);

    if (build_wire_frame(&frame, key, cfg.hmac_key_len, 11U, 402000U) != 0)
        return (4);
    if (aegis_gw_step_frame(&state, &frame, 2000ULL) != 0)
        return (5);

    /* Replay seq=11 three times -> must reject with EALREADY + DTC-0x106 and latch SAFE_STATE */
    for (uint64_t i = 0ULL; i < 3ULL; ++i)
    {
        if (aegis_gw_step_frame(&state, &frame, 3000ULL + i) != EALREADY)
            return (6);
    }
    if (state.mode != AEGIS_GW_SAFE_STATE || state.last_dtc != AEGIS_DTC_REPLAY_ATTACK)
        return (7);
    return (0);
}

static int test_can_filter_contract(void)
{
    /* Negative check: invalid socket descriptor must return -EINVAL */
    if (aegis_can_set_filter(-1, 0x120U, 0x7FFU) != -EINVAL)
        return (1);
    return (0);
}

static int test_gateway_negative_contracts(void)
{
    _Alignas(AEGIS_CACHELINE_SIZE) static t_aegis_gw_state state;
    const uint8_t      key[] = "AEGIS_HV_BMS_SHARED_SECRET_2026";
    t_aegis_gw_config  cfg;
    struct canfd_frame frame;
    int                stop_flag;

    if (aegis_rt_lock_and_pin(0, 0, NULL) != EINVAL)
        return (1);
    if (aegis_can_open_fd(NULL, 1) != -EINVAL)
        return (2);
    if (aegis_can_open_fd("", 1) != -EINVAL)
        return (3);
    if (aegis_can_open_fd("invalid_can_interface_name_over_ifnamsiz", 1) != -EINVAL)
        return (4);

    (void)memset(&cfg, 0, sizeof(cfg));
    if (aegis_gw_init(NULL, &cfg) != EINVAL)
        return (5);
    if (aegis_gw_init(&state, NULL) != EINVAL)
        return (6);
    if (aegis_gw_init(&state, &cfg) != EINVAL)
        return (7);
    cfg.hmac_key_len = sizeof(key) - 1U;
    (void)memcpy(cfg.hmac_key, key, cfg.hmac_key_len);
    if (aegis_gw_init(&state, &cfg) != EINVAL)
        return (8);
    cfg.period_ns = 100000ULL;
    if (aegis_gw_init(&state, &cfg) != 0)
        return (9);

    if (aegis_gw_check_antireplay(NULL, 1U) != EINVAL)
        return (10);
    if (aegis_gw_step_frame(NULL, &frame, 100ULL) != EINVAL)
        return (11);
    if (aegis_gw_step_frame(&state, NULL, 100ULL) != EINVAL)
        return (12);

    (void)memset(&frame, 0, sizeof(frame));
    state.mode = AEGIS_GW_SAFE_STATE;
    if (aegis_gw_step_frame(&state, &frame, 200ULL) != EOWNERDEAD)
        return (13);

    if (aegis_gw_run_loop(NULL, 0, 1U, NULL) != EINVAL)
        return (14);
    if (aegis_gw_run_loop(&state, -1, 1U, NULL) != EINVAL)
        return (15);

    state.mode = AEGIS_GW_OPERATIONAL;
    stop_flag = 1;
    if (aegis_gw_run_loop(&state, 0, 1U, &stop_flag) != 0)
        return (16);

    return (0);
}

static int test_babbling_idiot_quota(void)
{
    _Alignas(AEGIS_CACHELINE_SIZE) static t_aegis_gw_state state;
    const uint8_t      key[] = "AEGIS_HV_BMS_SHARED_SECRET_2026";
    t_aegis_gw_config  cfg;
    struct canfd_frame frame;
    int                sv[2];
    int                flags;
    uint32_t           seq;
    int                rc;

    (void)memset(&cfg, 0, sizeof(cfg));
    cfg.period_ns = 1000000ULL;
    cfg.hmac_key_len = sizeof(key) - 1U;
    (void)memcpy(cfg.hmac_key, key, cfg.hmac_key_len);
    if (aegis_gw_init(&state, &cfg) != 0)
        return (1);
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
        return (2);
    flags = fcntl(sv[0], F_GETFL, 0);
    if (flags < 0 || fcntl(sv[0], F_SETFL, flags | O_NONBLOCK) < 0)
    {
        (void)close(sv[0]);
        (void)close(sv[1]);
        return (3);
    }

    rc = 0;
    for (seq = 1U; seq <= AEGIS_MAX_FRAMES_PER_TICK + 4U; ++seq)
    {
        if (build_wire_frame(&frame, key, cfg.hmac_key_len, seq, 400000U + seq) != 0
            || write(sv[1], &frame, sizeof(frame)) != (ssize_t)sizeof(frame))
        {
            rc = 4;
            break;
        }
    }
    if (rc == 0 && aegis_gw_poll_cycle(&state, sv[0]) != 0)
        rc = 5;
    if (rc == 0
        && (state.frames_ok != AEGIS_MAX_FRAMES_PER_TICK || state.babbling_drops != 1ULL
            || state.last_dtc != AEGIS_DTC_WCET_OVERRUN))
        rc = 6;
    if (rc == 0 && aegis_gw_poll_cycle(&state, sv[0]) != 0)
        rc = 7;
    if (rc == 0
        && (state.frames_ok != AEGIS_MAX_FRAMES_PER_TICK + 4U || state.babbling_drops != 1ULL
            || state.cycles_executed != 2ULL))
        rc = 8;
    if (rc == 0 && (aegis_gw_poll_cycle(NULL, sv[0]) != EINVAL
                    || aegis_gw_poll_cycle(&state, -1) != EINVAL))
        rc = 9;

    /* Period = 1 ns forces deterministic WCET overrun detection on poll cycle */
    if (rc == 0)
    {
        state.config.period_ns = 1ULL;
        if (build_wire_frame(&frame, key, cfg.hmac_key_len, 100U, 412000U) != 0)
            rc = 10;
        else if (write(sv[1], &frame, sizeof(frame)) != (ssize_t)sizeof(frame))
            rc = 11;
        else if (aegis_gw_poll_cycle(&state, sv[0]) != 0 || state.wcet_overruns == 0ULL)
            rc = 12;
    }
    (void)close(sv[0]);
    (void)close(sv[1]);
    return (rc);
}

static int test_reset_preserves_antireplay_and_scrub(void)
{
    _Alignas(AEGIS_CACHELINE_SIZE) static t_aegis_gw_state state;
    const uint8_t      key[] = "AEGIS_HV_BMS_SHARED_SECRET_2026";
    t_aegis_gw_config  cfg;
    struct canfd_frame frame;
    size_t             i;

    (void)memset(&cfg, 0, sizeof(cfg));
    cfg.period_ns = 100000ULL;
    cfg.hmac_key_len = sizeof(key) - 1U;
    (void)memcpy(cfg.hmac_key, key, cfg.hmac_key_len);
    if (aegis_gw_init(&state, &cfg) != 0)
        return (1);
    if (build_wire_frame(&frame, key, cfg.hmac_key_len, 50U, 401000U) != 0)
        return (2);
    if (aegis_gw_step_frame(&state, &frame, 1ULL) != 0)
        return (3);
    for (i = 0U; i < 3U; ++i)
        (void)aegis_gw_step_frame(&state, &frame, 2ULL);
    if (state.mode != AEGIS_GW_SAFE_STATE)
        return (4);

    if (aegis_gw_reset(NULL) != EINVAL || aegis_gw_reset(&state) != 0)
        return (5);
    if (state.mode != AEGIS_GW_OPERATIONAL || state.consec_auth_failures != 0U)
        return (6);
    /* Captured pre-reset frame must STILL be rejected after recovery */
    if (aegis_gw_step_frame(&state, &frame, 3ULL) != EALREADY)
        return (7);
    if (build_wire_frame(&frame, key, cfg.hmac_key_len, 51U, 402000U) != 0)
        return (8);
    if (aegis_gw_step_frame(&state, &frame, 4ULL) != 0)
        return (9);

    aegis_gw_scrub_keys(NULL);
    aegis_gw_scrub_keys(&state);
    if (state.config.hmac_key_len != 0U)
        return (10);
    for (i = 0U; i < AEGIS_KEY_MAX_LEN; ++i)
    {
        if (state.config.hmac_key[i] != 0U)
            return (11);
    }
    return (0);
}

static int write_temp_key(const char *path, const uint8_t *data, size_t len, mode_t mode)
{
    int     fd;
    ssize_t wr;

    (void)unlink(path);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    if (fd < 0)
        return (-1);
    wr = write(fd, data, len);
    if (wr != (ssize_t)len || fchmod(fd, mode) != 0)
    {
        (void)close(fd);
        (void)unlink(path);
        return (-1);
    }
    (void)close(fd);
    return (0);
}

static int buffer_all_zero(const uint8_t *buf, size_t len)
{
    size_t i;

    for (i = 0U; i < len; ++i)
    {
        if (buf[i] != 0U)
            return (0);
    }
    return (1);
}

static int test_hmac_key_file_provisioning(void)
{
    const uint8_t valid_key[32] = "0123456789ABCDEF0123456789ABCDEF";
    const uint8_t short_key[8] = "tooshort";
    uint8_t       long_key[65];
    uint8_t       out_key[AEGIS_KEY_MAX_LEN];
    size_t        out_len;
    char          key_path[96];
    char          link_path[96];
    int           rc;

    (void)memset(long_key, 0x41, sizeof(long_key));
    (void)snprintf(key_path, sizeof(key_path), "/tmp/aegis_key_test_%ld.bin", (long)getpid());
    (void)snprintf(link_path, sizeof(link_path), "/tmp/aegis_key_link_%ld.bin", (long)getpid());
    (void)unlink(link_path);

    if (aegis_load_hmac_key_file(NULL, out_key, sizeof(out_key), &out_len) != EINVAL
        || aegis_load_hmac_key_file("", out_key, sizeof(out_key), &out_len) != EINVAL
        || aegis_load_hmac_key_file(key_path, NULL, sizeof(out_key), &out_len) != EINVAL
        || aegis_load_hmac_key_file(key_path, out_key, 8U, &out_len) != EINVAL)
        return (1);

    if (write_temp_key(key_path, valid_key, sizeof(valid_key), S_IRUSR | S_IWUSR) != 0)
        return (2);
    rc = aegis_load_hmac_key_file(key_path, out_key, sizeof(out_key), &out_len);
    if (rc != 0 || out_len != sizeof(valid_key)
        || memcmp(out_key, valid_key, sizeof(valid_key)) != 0)
    {
        (void)unlink(key_path);
        return (3);
    }

    /* Symlink must be rejected via O_NOFOLLOW (ELOOP) with buffer zeroized */
    if (symlink(key_path, link_path) == 0)
    {
        rc = aegis_load_hmac_key_file(link_path, out_key, sizeof(out_key), &out_len);
        (void)unlink(link_path);
        if (rc != ELOOP || out_len != 0U || buffer_all_zero(out_key, sizeof(out_key)) == 0)
        {
            (void)unlink(key_path);
            return (4);
        }
    }

    /* Group/other permissions (0644) must fail with EACCES */
    if (chmod(key_path, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH) != 0)
    {
        (void)unlink(key_path);
        return (5);
    }
    (void)memset(out_key, 0x55, sizeof(out_key));
    rc = aegis_load_hmac_key_file(key_path, out_key, sizeof(out_key), &out_len);
    if (rc != EACCES || out_len != 0U || buffer_all_zero(out_key, sizeof(out_key)) == 0)
    {
        (void)unlink(key_path);
        return (6);
    }

    /* Short key (<16B) must fail with EINVAL */
    if (write_temp_key(key_path, short_key, sizeof(short_key), S_IRUSR | S_IWUSR) != 0)
        return (7);
    rc = aegis_load_hmac_key_file(key_path, out_key, sizeof(out_key), &out_len);
    if (rc != EINVAL || out_len != 0U || buffer_all_zero(out_key, sizeof(out_key)) == 0)
    {
        (void)unlink(key_path);
        return (8);
    }

    /* Oversized key (>64B) must fail with EMSGSIZE */
    if (write_temp_key(key_path, long_key, sizeof(long_key), S_IRUSR | S_IWUSR) != 0)
        return (9);
    rc = aegis_load_hmac_key_file(key_path, out_key, sizeof(out_key), &out_len);
    if (rc != EMSGSIZE || out_len != 0U || buffer_all_zero(out_key, sizeof(out_key)) == 0)
    {
        (void)unlink(key_path);
        return (10);
    }

    /* Directory path must fail with EINVAL (not S_ISREG) */
    if (aegis_load_hmac_key_file("/tmp", out_key, sizeof(out_key), &out_len) != EINVAL)
    {
        (void)unlink(key_path);
        return (11);
    }

    (void)unlink(key_path);
    return (0);
}

static int test_bounds_and_classic_can_rejection(void)
{
    _Alignas(AEGIS_CACHELINE_SIZE) static t_aegis_gw_state state;
    const uint8_t      key[] = "AEGIS_HV_BMS_SHARED_SECRET_2026";
    t_aegis_gw_config  cfg;
    struct canfd_frame frame;
    struct can_frame   classic;
    int                sv[2];
    int                flags;

    (void)memset(&cfg, 0, sizeof(cfg));
    cfg.period_ns = 100000ULL;
    cfg.hmac_key_len = sizeof(key) - 1U;
    (void)memcpy(cfg.hmac_key, key, cfg.hmac_key_len);
    if (aegis_gw_init(&state, &cfg) != 0)
        return (1);

    /* Non-48-byte wire frame (len=16) must return EMSGSIZE with DTC-0x102 */
    (void)memset(&frame, 0, sizeof(frame));
    frame.can_id = 0x120U;
    frame.len = 16U;
    if (aegis_gw_step_frame(&state, &frame, 100ULL) != EMSGSIZE
        || state.last_dtc != AEGIS_DTC_PAYLOAD_BOUNDS || state.mode != AEGIS_GW_OPERATIONAL)
        return (2);

    /* Oversized CAN-FD payload (len=65 > 64) must trip SAFE_STATE immediately (SRS-GW-002) */
    frame.len = 65U;
    if (aegis_gw_step_frame(&state, &frame, 200ULL) != EMSGSIZE
        || state.last_dtc != AEGIS_DTC_PAYLOAD_BOUNDS || state.mode != AEGIS_GW_SAFE_STATE)
        return (3);

    /* Classic 16B can_frame on socket must be rejected without blocking queued 72B CAN-FD frame */
    if (aegis_gw_reset(&state) != 0)
        return (4);
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
        return (5);
    flags = fcntl(sv[0], F_GETFL, 0);
    if (flags < 0 || fcntl(sv[0], F_SETFL, flags | O_NONBLOCK) < 0)
    {
        (void)close(sv[0]);
        (void)close(sv[1]);
        return (6);
    }
    (void)memset(&classic, 0, sizeof(classic));
    classic.can_id = 0x120U;
    classic.can_dlc = 8U;
    if (write(sv[1], &classic, sizeof(classic)) != (ssize_t)sizeof(classic)
        || build_wire_frame(&frame, key, cfg.hmac_key_len, 1U, 410000U) != 0
        || write(sv[1], &frame, sizeof(frame)) != (ssize_t)sizeof(frame))
    {
        (void)close(sv[0]);
        (void)close(sv[1]);
        return (7);
    }
    if (aegis_gw_poll_cycle(&state, sv[0]) != 0 || state.frames_ok != 1ULL
        || state.frames_rejected < 3ULL)
    {
        (void)close(sv[0]);
        (void)close(sv[1]);
        return (8);
    }
    (void)close(sv[0]);
    (void)close(sv[1]);
    return (0);
}

int main(void)
{
    int rc;

    rc = test_bounds_and_classic_can_rejection();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_bounds_and_classic_can_rejection: %d\n", rc);
        return (1);
    }

    rc = test_hmac_key_file_provisioning();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_hmac_key_file_provisioning: %d\n", rc);
        return (1);
    }

    rc = test_babbling_idiot_quota();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_babbling_idiot_quota: %d\n", rc);
        return (1);
    }
    rc = test_reset_preserves_antireplay_and_scrub();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_reset_preserves_antireplay_and_scrub: %d\n", rc);
        return (1);
    }
    rc = test_can_filter_contract();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_can_filter_contract: %d\n", rc);
        return (1);
    }
    rc = test_gateway_negative_contracts();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_gateway_negative_contracts: %d\n", rc);
        return (1);
    }
    rc = test_socket_loop_and_safe_state();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_socket_loop_and_safe_state: %d\n", rc);
        return (1);
    }
    rc = test_antireplay_protection();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_antireplay_protection: %d\n", rc);
        return (1);
    }
    (void)printf("[PASS] C17 Cyclic Executive, Anti-Replay (DO-326A) & Safe-State Latch verified.\n");
    return (0);
}
