/* ========================================================================== *
 * AEGIS Critical Systems - Subsystem 04: Tactical Ground Control Station
 * File: 04-tactical-gcs/tmtc-daemon/src/test_tmtc_daemon.c
 * Description: Deterministic Verification for Hardware CRC-32C, 32B TM/TC
 *              Framing, POSIX SHM Bridge & Non-Blocking epoll TCP Loopback.
 * Standard: ISO/IEC 9899:2018 (C17) | POSIX.1-2017
 * ========================================================================== */

#define _POSIX_C_SOURCE 200809L
#include "aegis_tmtc.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int test_crc32c_standard_vector(void)
{
    const char *vec = "123456789";
    uint32_t    crc = aegis_crc32c(vec, 9U);

    if (crc != 0xE3069283U)
    {
        (void)fprintf(stderr, "Expected 0xE3069283, got 0x%08X\n", crc);
        return (1);
    }
    if (aegis_crc32c(NULL, 4U) != 0U || aegis_crc32c(vec, 0U) != 0U)
    {
        (void)fprintf(stderr, "Expected 0 for NULL/empty CRC-32C input\n");
        return (2);
    }
    if (aegis_crc32c("123", 3U) == 0U || aegis_crc32c("AEGIS_CASTAGNOLI_28_BYTE_TEST", 28U) == 0U)
    {
        (void)fprintf(stderr, "Unexpected zero CRC-32C for valid byte buffers\n");
        return (3);
    }
    return (0);
}

static int test_packet_framing_and_corruption(void)
{
    uint8_t                buf[AEGIS_TMTC_PKT_SIZE];
    t_aegis_telemetry_data tel;
    t_aegis_tmtc_packet    pkt;

    tel.pack_voltage_mv = 415200U;
    tel.pack_current_ma = -12400;
    tel.max_cell_temp_dc = 312;
    tel.contactor_state = 2U;
    tel.fault_mask = 0x01U;

    if (aegis_tmtc_encode(buf, (uint8_t)AEGIS_MSG_TM_TELEMETRY, 99U, 12345U, &tel) != 0)
        return (1);

    (void)memset(&pkt, 0, sizeof(pkt));
    if (aegis_tmtc_decode_verify(buf, &pkt) != 0)
        return (2);

    if (pkt.seq != 99U || pkt.telemetry.pack_voltage_mv != 415200U
        || pkt.telemetry.pack_current_ma != -12400 || pkt.telemetry.max_cell_temp_dc != 312)
    {
        return (3);
    }

    /* Flip 1 bit in payload -> CRC-32C must reject with EBADMSG */
    buf[14] ^= 0x08U;
    if (aegis_tmtc_decode_verify(buf, &pkt) != EBADMSG)
        return (4);

    return (0);
}

static int test_epoll_shm_tcp_loopback(void)
{
    char                   shm_name[64];
    int                    shm_fd = -1;
    t_aegis_tmtc_shm      *shm_ptr = NULL;
    uint16_t               bound_port = 0U;
    int                    listen_fd = -1;
    int                    epoll_fd = -1;
    int                    client_sock = -1;
    int                    client_fds[AEGIS_TMTC_MAX_CLIENTS];
    struct epoll_event     ev;
    struct sockaddr_in     dst;
    uint32_t               seq = 0U;
    uint32_t               tc_count = 0U;
    uint8_t                last_tc = 0U;
    uint8_t                rx_buf[AEGIS_TMTC_PKT_SIZE];
    uint8_t                tc_buf[AEGIS_TMTC_PKT_SIZE];
    t_aegis_tmtc_packet    rx_pkt;
    t_aegis_telemetry_data tc_payload;
    t_aegis_telemetry_data init_tel;
    ssize_t                n;
    size_t                 i;
    int                    rc = 0;

    for (i = 0U; i < AEGIS_TMTC_MAX_CLIENTS; ++i)
        client_fds[i] = -1;
    (void)snprintf(shm_name, sizeof(shm_name), "/aegis_tmtc_test_%ld", (long)getpid());
    shm_fd = shm_open(shm_name, O_CREAT | O_RDWR, S_IRUSR | S_IWUSR);
    if (shm_fd < 0 || ftruncate(shm_fd, (off_t)sizeof(t_aegis_tmtc_shm)) != 0)
    {
        rc = 1;
        goto cleanup;
    }

    {
        void *mapped = mmap(
            NULL, sizeof(t_aegis_tmtc_shm), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
        (void)close(shm_fd);
        shm_fd = -1;
        if (mapped == MAP_FAILED)
        {
            rc = 2;
            goto cleanup;
        }
        shm_ptr = (t_aegis_tmtc_shm *)mapped;
    }

    (void)memset(shm_ptr, 0, sizeof(t_aegis_tmtc_shm));
    init_tel.pack_voltage_mv = 399500U;
    init_tel.pack_current_ma = 48000;
    init_tel.max_cell_temp_dc = 285;
    init_tel.contactor_state = 2U;
    init_tel.fault_mask = 0U;
    aegis_shm_publish(shm_ptr, &init_tel, 1U, 0U, 500000000ULL);

    listen_fd = aegis_tmtc_server_open_tcp(0U, &bound_port);
    epoll_fd = epoll_create1(0);
    if (listen_fd < 0 || epoll_fd < 0)
    {
        rc = 3;
        goto cleanup;
    }

    (void)memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = listen_fd;
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, listen_fd, &ev) != 0)
    {
        rc = 4;
        goto cleanup;
    }

    client_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (client_sock < 0)
    {
        rc = 5;
        goto cleanup;
    }
    (void)memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(bound_port);
    if (connect(client_sock, (struct sockaddr *)&dst, sizeof(dst)) != 0)
    {
        rc = 6;
        goto cleanup;
    }

    if (aegis_tmtc_epoll_poll_once(epoll_fd,
                                   listen_fd,
                                   client_fds,
                                   AEGIS_TMTC_MAX_CLIENTS,
                                   shm_ptr,
                                   &seq,
                                   &tc_count,
                                   &last_tc,
                                   10)
        != 0)
    {
        rc = 7;
        goto cleanup;
    }

    n = recv(client_sock, rx_buf, AEGIS_TMTC_PKT_SIZE, MSG_WAITALL);
    if (n != (ssize_t)AEGIS_TMTC_PKT_SIZE)
    {
        rc = 8;
        goto cleanup;
    }
    if (aegis_tmtc_decode_verify(rx_buf, &rx_pkt) != 0
        || rx_pkt.telemetry.pack_voltage_mv != 399500U)
    {
        rc = 9;
        goto cleanup;
    }

    (void)memset(&tc_payload, 0, sizeof(tc_payload));
    if (aegis_tmtc_encode(tc_buf, (uint8_t)AEGIS_MSG_TC_SAFE_STATE, 1U, 501U, &tc_payload) != 0)
    {
        rc = 10;
        goto cleanup;
    }
    if (send(client_sock, tc_buf, AEGIS_TMTC_PKT_SIZE, 0) != (ssize_t)AEGIS_TMTC_PKT_SIZE)
    {
        rc = 11;
        goto cleanup;
    }

    if (aegis_tmtc_epoll_poll_once(epoll_fd,
                                   listen_fd,
                                   client_fds,
                                   AEGIS_TMTC_MAX_CLIENTS,
                                   shm_ptr,
                                   &seq,
                                   &tc_count,
                                   &last_tc,
                                   10)
        != 0)
    {
        rc = 12;
        goto cleanup;
    }

    if (tc_count != 1U || last_tc != (uint8_t)AEGIS_MSG_TC_SAFE_STATE
        || __atomic_load_n(&shm_ptr->tc_safe_state_req, __ATOMIC_ACQUIRE) != 1U)
        rc = 13;

cleanup:
    if (shm_fd >= 0)
        (void)close(shm_fd);
    if (client_sock >= 0)
        (void)close(client_sock);
    for (i = 0U; i < AEGIS_TMTC_MAX_CLIENTS; ++i)
    {
        if (client_fds[i] >= 0)
            (void)close(client_fds[i]);
    }
    if (epoll_fd >= 0)
        (void)close(epoll_fd);
    if (listen_fd >= 0)
        (void)close(listen_fd);
    if (shm_ptr != NULL)
        (void)munmap(shm_ptr, sizeof(t_aegis_tmtc_shm));
    (void)shm_unlink(shm_name);
    return (rc);
}

static int test_epoll_tcp_fragmentation_and_crc_reject(void)
{
    char                   shm_name[64];
    int                    shm_fd = -1;
    t_aegis_tmtc_shm      *shm_ptr = NULL;
    uint16_t               bound_port = 0U;
    int                    listen_fd = -1;
    int                    epoll_fd = -1;
    int                    client_sock = -1;
    int                    client_fds[AEGIS_TMTC_MAX_CLIENTS];
    t_aegis_tmtc_rx_slot   rx_slots[AEGIS_TMTC_MAX_CLIENTS];
    struct epoll_event     ev;
    struct sockaddr_in     dst;
    uint32_t               seq = 0U;
    uint32_t               tc_count = 0U;
    uint32_t               crc_errors = 0U;
    uint8_t                last_tc = 0U;
    uint8_t                bad_buf[AEGIS_TMTC_PKT_SIZE];
    uint8_t                tc_buf[AEGIS_TMTC_PKT_SIZE];
    t_aegis_telemetry_data tel;
    size_t                 i;
    int                    rc = 0;

    (void)memset(rx_slots, 0, sizeof(rx_slots));
    for (i = 0U; i < AEGIS_TMTC_MAX_CLIENTS; ++i)
        client_fds[i] = -1;
    (void)snprintf(shm_name, sizeof(shm_name), "/aegis_tmtc_frag_%ld", (long)getpid());
    shm_fd = shm_open(shm_name, O_CREAT | O_RDWR, S_IRUSR | S_IWUSR);
    if (shm_fd < 0 || ftruncate(shm_fd, (off_t)sizeof(t_aegis_tmtc_shm)) != 0)
    {
        rc = 1;
        goto cleanup;
    }
    {
        void *mapped = mmap(
            NULL, sizeof(t_aegis_tmtc_shm), PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
        (void)close(shm_fd);
        shm_fd = -1;
        if (mapped == MAP_FAILED)
        {
            rc = 2;
            goto cleanup;
        }
        shm_ptr = (t_aegis_tmtc_shm *)mapped;
    }

    (void)memset(shm_ptr, 0, sizeof(t_aegis_tmtc_shm));
    (void)memset(&tel, 0, sizeof(tel));
    tel.pack_voltage_mv = 401000U;
    aegis_shm_publish(shm_ptr, &tel, 1U, 0U, 900000000ULL);

    listen_fd = aegis_tmtc_server_open_tcp(0U, &bound_port);
    epoll_fd = epoll_create1(0);
    if (listen_fd < 0 || epoll_fd < 0)
    {
        rc = 3;
        goto cleanup;
    }

    (void)memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = listen_fd;
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, listen_fd, &ev) != 0)
    {
        rc = 4;
        goto cleanup;
    }

    client_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (client_sock < 0)
    {
        rc = 5;
        goto cleanup;
    }
    (void)memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(bound_port);
    if (connect(client_sock, (struct sockaddr *)&dst, sizeof(dst)) != 0)
    {
        rc = 6;
        goto cleanup;
    }

    if (aegis_tmtc_epoll_poll_ex(epoll_fd,
                                 listen_fd,
                                 client_fds,
                                 rx_slots,
                                 AEGIS_TMTC_MAX_CLIENTS,
                                 shm_ptr,
                                 &seq,
                                 &tc_count,
                                 &last_tc,
                                 &crc_errors,
                                 10)
        != 0)
    {
        rc = 7;
        goto cleanup;
    }

    if (aegis_tmtc_encode(bad_buf, (uint8_t)AEGIS_MSG_TC_SAFE_STATE, 1U, 100U, &tel) != 0)
    {
        rc = 8;
        goto cleanup;
    }
    bad_buf[12] ^= 0x20U;
    if (send(client_sock, bad_buf, AEGIS_TMTC_PKT_SIZE, 0) != (ssize_t)AEGIS_TMTC_PKT_SIZE)
    {
        rc = 9;
        goto cleanup;
    }

    if (aegis_tmtc_epoll_poll_ex(epoll_fd,
                                 listen_fd,
                                 client_fds,
                                 rx_slots,
                                 AEGIS_TMTC_MAX_CLIENTS,
                                 shm_ptr,
                                 &seq,
                                 &tc_count,
                                 &last_tc,
                                 &crc_errors,
                                 10)
        != 0)
    {
        rc = 10;
        goto cleanup;
    }

    if (crc_errors != 1U || tc_count != 0U
        || __atomic_load_n(&shm_ptr->tc_safe_state_req, __ATOMIC_ACQUIRE) != 0U)
    {
        rc = 11;
        goto cleanup;
    }

    if (aegis_tmtc_encode(tc_buf, (uint8_t)AEGIS_MSG_TC_SAFE_STATE, 2U, 200U, &tel) != 0)
    {
        rc = 12;
        goto cleanup;
    }
    if (send(client_sock, tc_buf, 13U, 0) != 13)
    {
        rc = 13;
        goto cleanup;
    }
    if (aegis_tmtc_epoll_poll_ex(epoll_fd,
                                 listen_fd,
                                 client_fds,
                                 rx_slots,
                                 AEGIS_TMTC_MAX_CLIENTS,
                                 shm_ptr,
                                 &seq,
                                 &tc_count,
                                 &last_tc,
                                 &crc_errors,
                                 10)
        != 0)
    {
        rc = 14;
        goto cleanup;
    }

    if (tc_count != 0U || rx_slots[0].len != 13U)
    {
        rc = 15;
        goto cleanup;
    }

    if (send(client_sock, tc_buf + 13U, AEGIS_TMTC_PKT_SIZE - 13U, 0)
        != (ssize_t)(AEGIS_TMTC_PKT_SIZE - 13U))
    {
        rc = 16;
        goto cleanup;
    }
    if (aegis_tmtc_epoll_poll_ex(epoll_fd,
                                 listen_fd,
                                 client_fds,
                                 rx_slots,
                                 AEGIS_TMTC_MAX_CLIENTS,
                                 shm_ptr,
                                 &seq,
                                 &tc_count,
                                 &last_tc,
                                 &crc_errors,
                                 10)
        != 0)
    {
        rc = 17;
        goto cleanup;
    }

    if (tc_count != 1U || crc_errors != 1U || last_tc != (uint8_t)AEGIS_MSG_TC_SAFE_STATE
        || __atomic_load_n(&shm_ptr->tc_safe_state_req, __ATOMIC_ACQUIRE) != 1U)
        rc = 18;

cleanup:
    if (shm_fd >= 0)
        (void)close(shm_fd);
    if (client_sock >= 0)
        (void)close(client_sock);
    for (i = 0U; i < AEGIS_TMTC_MAX_CLIENTS; ++i)
    {
        if (client_fds[i] >= 0)
            (void)close(client_fds[i]);
    }
    if (epoll_fd >= 0)
        (void)close(epoll_fd);
    if (listen_fd >= 0)
        (void)close(listen_fd);
    if (shm_ptr != NULL)
        (void)munmap(shm_ptr, sizeof(t_aegis_tmtc_shm));
    (void)shm_unlink(shm_name);
    return (rc);
}

static void settle_5ms(void)
{
    struct timespec req;

    req.tv_sec = 0;
    req.tv_nsec = 5000000L;
    (void)nanosleep(&req, NULL);
}

typedef struct s_tmtc_fixture
{
    char                 shm_name[64];
    t_aegis_tmtc_shm    *shm;
    int                  listen_fd;
    int                  epoll_fd;
    int                  client_sock;
    int                  client_fds[AEGIS_TMTC_MAX_CLIENTS];
    t_aegis_tmtc_rx_slot rx_slots[AEGIS_TMTC_MAX_CLIENTS];
    uint32_t             seq;
    uint32_t             tc_count;
    uint32_t             crc_errors;
    uint8_t              last_tc;
} t_tmtc_fixture;

static void fixture_teardown(t_tmtc_fixture *fx)
{
    size_t i;

    if (fx->client_sock >= 0)
        (void)close(fx->client_sock);
    for (i = 0U; i < AEGIS_TMTC_MAX_CLIENTS; ++i)
    {
        if (fx->client_fds[i] >= 0)
            (void)close(fx->client_fds[i]);
    }
    if (fx->epoll_fd >= 0)
        (void)close(fx->epoll_fd);
    if (fx->listen_fd >= 0)
        (void)close(fx->listen_fd);
    if (fx->shm != NULL)
        (void)munmap(fx->shm, sizeof(t_aegis_tmtc_shm));
    (void)shm_unlink(fx->shm_name);
}

static int fixture_setup(t_tmtc_fixture *fx, const char *tag)
{
    struct epoll_event ev;
    struct sockaddr_in dst;
    uint16_t           port;
    int                fd;
    size_t             i;
    void              *mapped;

    (void)memset(fx, 0, sizeof(*fx));
    fx->listen_fd = -1;
    fx->epoll_fd = -1;
    fx->client_sock = -1;
    for (i = 0U; i < AEGIS_TMTC_MAX_CLIENTS; ++i)
        fx->client_fds[i] = -1;
    (void)snprintf(fx->shm_name, sizeof(fx->shm_name), "/aegis_tmtc_%s_%ld", tag, (long)getpid());
    fd = shm_open(fx->shm_name, O_CREAT | O_RDWR, S_IRUSR | S_IWUSR);
    if (fd < 0)
        return (1);
    if (ftruncate(fd, (off_t)sizeof(t_aegis_tmtc_shm)) != 0)
    {
        (void)close(fd);
        return (2);
    }
    mapped = mmap(NULL, sizeof(t_aegis_tmtc_shm), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    (void)close(fd);
    if (mapped == MAP_FAILED)
        return (3);
    fx->shm = (t_aegis_tmtc_shm *)mapped;
    (void)memset(fx->shm, 0, sizeof(t_aegis_tmtc_shm));

    port = 0U;
    fx->listen_fd = aegis_tmtc_server_open_tcp(0U, &port);
    fx->epoll_fd = epoll_create1(0);
    if (fx->listen_fd < 0 || fx->epoll_fd < 0)
        return (4);
    (void)memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = fx->listen_fd;
    if (epoll_ctl(fx->epoll_fd, EPOLL_CTL_ADD, fx->listen_fd, &ev) != 0)
        return (5);
    fx->client_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (fx->client_sock < 0)
        return (6);
    (void)memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(port);
    if (connect(fx->client_sock, (struct sockaddr *)&dst, sizeof(dst)) != 0)
        return (7);
    return (0);
}

static int fixture_poll(t_tmtc_fixture *fx)
{
    return (aegis_tmtc_epoll_poll_ex(fx->epoll_fd,
                                     fx->listen_fd,
                                     fx->client_fds,
                                     fx->rx_slots,
                                     AEGIS_TMTC_MAX_CLIENTS,
                                     fx->shm,
                                     &fx->seq,
                                     &fx->tc_count,
                                     &fx->last_tc,
                                     &fx->crc_errors,
                                     20));
}

/* Coalesced TC_SAFE_STATE + FIN must be drained before EPOLLRDHUP teardown */
static int test_epoll_rdhup_drains_pending_tc(void)
{
    t_tmtc_fixture         fx;
    t_aegis_telemetry_data tel;
    uint8_t                tc_buf[AEGIS_TMTC_PKT_SIZE];
    int                    rc;

    rc = fixture_setup(&fx, "rdhup");
    if (rc == 0 && fixture_poll(&fx) != 0)
        rc = 10;
    (void)memset(&tel, 0, sizeof(tel));
    if (rc == 0 && aegis_tmtc_encode(tc_buf, (uint8_t)AEGIS_MSG_TC_SAFE_STATE, 1U, 1U, &tel) != 0)
        rc = 11;
    if (rc == 0 && send(fx.client_sock, tc_buf, sizeof(tc_buf), 0) != (ssize_t)sizeof(tc_buf))
        rc = 12;
    if (rc == 0 && shutdown(fx.client_sock, SHUT_WR) != 0)
        rc = 13;
    if (rc == 0)
        settle_5ms();
    if (rc == 0 && fixture_poll(&fx) != 0)
        rc = 14;
    if (rc == 0
        && (fx.tc_count != 1U
            || __atomic_load_n(&fx.shm->tc_safe_state_req, __ATOMIC_ACQUIRE) != 1U))
        rc = 15;
    fixture_teardown(&fx);
    return (rc);
}

/* Garbage prefix must trigger magic resync; following TC_RESET must clear latch */
static int test_epoll_magic_resync_and_tc_reset(void)
{
    t_tmtc_fixture         fx;
    t_aegis_telemetry_data tel;
    uint8_t                wire[3U + AEGIS_TMTC_PKT_SIZE];
    int                    rc;

    rc = fixture_setup(&fx, "resync");
    if (rc == 0 && fixture_poll(&fx) != 0)
        rc = 20;
    if (rc == 0)
        __atomic_store_n(&fx.shm->tc_safe_state_req, 1U, __ATOMIC_RELEASE);
    (void)memset(&tel, 0, sizeof(tel));
    wire[0] = 0xFFU;
    wire[1] = 0xEEU;
    wire[2] = 0xDDU;
    if (rc == 0 && aegis_tmtc_encode(&wire[3], (uint8_t)AEGIS_MSG_TC_RESET, 7U, 9U, &tel) != 0)
        rc = 21;
    if (rc == 0 && send(fx.client_sock, wire, sizeof(wire), 0) != (ssize_t)sizeof(wire))
        rc = 22;
    if (rc == 0)
        settle_5ms();
    if (rc == 0 && fixture_poll(&fx) != 0)
        rc = 23;
    if (rc == 0
        && (fx.crc_errors != 1U || fx.tc_count != 1U
            || fx.last_tc != (uint8_t)AEGIS_MSG_TC_RESET
            || __atomic_load_n(&fx.shm->tc_reset_req, __ATOMIC_ACQUIRE) != 1U
            || __atomic_load_n(&fx.shm->tc_safe_state_req, __ATOMIC_ACQUIRE) != 0U))
        rc = 24;
    fixture_teardown(&fx);
    return (rc);
}

/* SHM HUMS DTC-0x302 must set fault_mask bit 0x04 in TM, cleared by TC_RESET */
static int test_epoll_propagates_hums_dtc_and_reset_clears(void)
{
    t_tmtc_fixture         fx;
    t_aegis_telemetry_data tel;
    uint8_t                rx_buf[AEGIS_TMTC_PKT_SIZE];
    uint8_t                tc_buf[AEGIS_TMTC_PKT_SIZE];
    t_aegis_tmtc_packet    pkt;
    int                    rc;

    rc = fixture_setup(&fx, "hums_dtc");
    if (rc == 0 && fixture_poll(&fx) != 0)
        rc = 30;
    /* Drain initial zeroed TM packet sent upon client accept */
    if (rc == 0
        && recv(fx.client_sock, rx_buf, sizeof(rx_buf), MSG_WAITALL) != (ssize_t)sizeof(rx_buf))
        rc = 30;
    tel.pack_voltage_mv = 417750U;
    tel.pack_current_ma = 50000;
    tel.max_cell_temp_dc = 265;
    tel.contactor_state = 2U;
    tel.fault_mask = 0U;
    if (rc == 0)
    {
        aegis_shm_publish(fx.shm, &tel, AEGIS_SHM_GW_OPERATIONAL, 0U, 5000000ULL);
        aegis_shm_publish_hums(fx.shm, 120, 410, 0x0302U, 1U);
    }
    if (rc == 0 && fixture_poll(&fx) != 0)
        rc = 31;
    if (rc == 0
        && recv(fx.client_sock, rx_buf, sizeof(rx_buf), MSG_WAITALL) != (ssize_t)sizeof(rx_buf))
        rc = 32;
    if (rc == 0 && aegis_tmtc_decode_verify(rx_buf, &pkt) != 0)
        rc = 33;
    if (rc == 0 && (pkt.telemetry.fault_mask & AEGIS_FAULT_BIT_HUMS_ANOMALY) == 0U)
        rc = 34;

    if (rc == 0 && aegis_tmtc_encode(tc_buf, (uint8_t)AEGIS_MSG_TC_RESET, 8U, 10U, &tel) != 0)
        rc = 35;
    if (rc == 0 && send(fx.client_sock, tc_buf, sizeof(tc_buf), 0) != (ssize_t)sizeof(tc_buf))
        rc = 36;
    if (rc == 0)
        settle_5ms();
    if (rc == 0 && fixture_poll(&fx) != 0)
        rc = 37;
    /* Verify TM_ACK (seq=8) followed by TM_TELEMETRY with HUMS anomaly bit 0x04 cleared by epoch */
    if (rc == 0
        && recv(fx.client_sock, rx_buf, sizeof(rx_buf), MSG_WAITALL) != (ssize_t)sizeof(rx_buf))
        rc = 38;
    if (rc == 0
        && (aegis_tmtc_decode_verify(rx_buf, &pkt) != 0
            || pkt.msg_type != (uint8_t)AEGIS_MSG_TM_ACK || pkt.seq != 8U))
        rc = 38;
    if (rc == 0
        && recv(fx.client_sock, rx_buf, sizeof(rx_buf), MSG_WAITALL) != (ssize_t)sizeof(rx_buf))
        rc = 38;
    if (rc == 0
        && (aegis_tmtc_decode_verify(rx_buf, &pkt) != 0
            || pkt.msg_type != (uint8_t)AEGIS_MSG_TM_TELEMETRY
            || pkt.gw_mode != (uint8_t)AEGIS_SHM_GW_OPERATIONAL
            || (pkt.telemetry.fault_mask & AEGIS_FAULT_BIT_HUMS_ANOMALY) != 0U))
        rc = 38;

    /* Negative contract assertions: null args & no-magic stream discard */
    if (rc == 0
        && (aegis_tmtc_encode(NULL, (uint8_t)AEGIS_MSG_TM_TELEMETRY, 0U, 0U, &tel) != EINVAL
            || aegis_tmtc_decode_verify(NULL, &pkt) != EINVAL
            || aegis_tmtc_epoll_poll_ex(-1, 0, fx.client_fds, fx.rx_slots, 1U, fx.shm, &fx.seq,
                                        NULL, NULL, NULL, 0)
                   != EINVAL))
        rc = 39;

    /* Pure non-magic bytes (no 0x01 magic prefix byte) must discard full 32B window */
    if (rc == 0)
    {
        uint8_t noise[AEGIS_TMTC_PKT_SIZE];
        (void)memset(noise, 0xAA, sizeof(noise));
        if (send(fx.client_sock, noise, sizeof(noise), 0) != (ssize_t)sizeof(noise))
            rc = 40;
        else
        {
            settle_5ms();
            if (fixture_poll(&fx) != 0 || fx.rx_slots[0].len != 0U)
                rc = 41;
        }
    }
    fixture_teardown(&fx);
    return (rc);
}

static int test_epoll_rx_quota_and_invalid_msg_type(void)
{
    t_tmtc_fixture         fx;
    t_aegis_telemetry_data tel;
    uint8_t                buf[AEGIS_TMTC_PKT_SIZE];
    t_aegis_tmtc_packet    pkt;
    uint32_t               i;
    int                    rc;

    (void)memset(&tel, 0, sizeof(tel));
    if (aegis_tmtc_encode(buf, 99U, 1U, 1U, &tel) != 0
        || aegis_tmtc_decode_verify(buf, &pkt) != EPROTO)
        return (1);

    rc = fixture_setup(&fx, "quota");
    if (rc == 0 && fixture_poll(&fx) != 0)
        rc = 2;

    /* Client spoofing AEGIS_MSG_TM_TELEMETRY must increment crc_errors, not tc_count */
    if (rc == 0 && aegis_tmtc_encode(buf, (uint8_t)AEGIS_MSG_TM_TELEMETRY, 5U, 5U, &tel) != 0)
        rc = 3;
    if (rc == 0 && send(fx.client_sock, buf, sizeof(buf), 0) != (ssize_t)sizeof(buf))
        rc = 4;
    if (rc == 0)
        settle_5ms();
    if (rc == 0 && fixture_poll(&fx) != 0)
        rc = 5;
    if (rc == 0 && (fx.crc_errors != 1U || fx.tc_count != 0U))
        rc = 6;

    /* Burst 20 TC_SAFE_STATE frames -> bounded to AEGIS_TMTC_MAX_RX_PKTS_PER_POLL (16) on poll 1 */
    for (i = 0U; rc == 0 && i < (AEGIS_TMTC_MAX_RX_PKTS_PER_POLL + 4U); ++i)
    {
        if (aegis_tmtc_encode(buf, (uint8_t)AEGIS_MSG_TC_SAFE_STATE, 10U + i, 20U + i, &tel) != 0
            || send(fx.client_sock, buf, sizeof(buf), 0) != (ssize_t)sizeof(buf))
        {
            rc = 7;
        }
    }
    if (rc == 0)
        settle_5ms();
    if (rc == 0 && fixture_poll(&fx) != 0)
        rc = 8;
    if (rc == 0 && fx.tc_count != AEGIS_TMTC_MAX_RX_PKTS_PER_POLL)
        rc = 9;
    if (rc == 0 && fixture_poll(&fx) != 0)
        rc = 10;
    if (rc == 0 && fx.tc_count != (AEGIS_TMTC_MAX_RX_PKTS_PER_POLL + 4U))
        rc = 11;

    fixture_teardown(&fx);
    return (rc);
}

int main(void)
{
    int rc;

    rc = test_epoll_rx_quota_and_invalid_msg_type();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_epoll_rx_quota_and_invalid_msg_type: %d\n", rc);
        return (1);
    }

    rc = test_epoll_propagates_hums_dtc_and_reset_clears();
    if (rc != 0)
    {
        (void)fprintf(
            stderr, "[FAIL] test_epoll_propagates_hums_dtc_and_reset_clears: %d\n", rc);
        return (1);
    }

    rc = test_epoll_rdhup_drains_pending_tc();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_epoll_rdhup_drains_pending_tc: %d\n", rc);
        return (1);
    }
    rc = test_epoll_magic_resync_and_tc_reset();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_epoll_magic_resync_and_tc_reset: %d\n", rc);
        return (1);
    }
    rc = test_crc32c_standard_vector();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_crc32c_standard_vector: %d\n", rc);
        return (1);
    }
    rc = test_packet_framing_and_corruption();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_packet_framing_and_corruption: %d\n", rc);
        return (1);
    }
    rc = test_epoll_shm_tcp_loopback();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_epoll_shm_tcp_loopback: %d\n", rc);
        return (1);
    }
    rc = test_epoll_tcp_fragmentation_and_crc_reject();
    if (rc != 0)
    {
        (void)fprintf(stderr, "[FAIL] test_epoll_tcp_fragmentation_and_crc_reject: %d\n", rc);
        return (1);
    }
    (void)printf("[PASS] Hardware CRC-32C, 32B TM/TC Framing & epoll SHM Bridge verified.\n");
    return (0);
}
