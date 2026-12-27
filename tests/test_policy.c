#if !defined(__FreeBSD__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "dpi_engine.h"
#include "flow_table.h"
#include "packet_parse.h"
#include "policy.h"
#include "rst_inject.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            g_failures++;                                                      \
        }                                                                      \
    } while (0)

static uint32_t g_free_cb_calls = 0u;

/* A file that nobody else can change. */
static FILE *new_file(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    return fd < 0 ? NULL : fdopen(fd, "w");
}

static void test_free_cb(void *ptr) {
    if (ptr != NULL) {
        g_free_cb_calls++;
        free(ptr);
    }
}

static flow_key_t make_ipv4_key(uint32_t id, uint16_t vlan_id) {
    flow_key_t k;
    memset(&k, 0, sizeof(k));
    /* RFC 5737 TEST-NET-1 / TEST-NET-2 synthetic endpoints */
    k.src_ip[0] = 192u;
    k.src_ip[1] = 0u;
    k.src_ip[2] = 2u;
    k.src_ip[3] = (uint8_t)((id & 0xFEu) + 1u);

    k.dst_ip[0] = 198u;
    k.dst_ip[1] = 51u;
    k.dst_ip[2] = 100u;
    k.dst_ip[3] = (uint8_t)(((id >> 8) & 0xFEu) + 1u);

    k.src_port = (uint16_t)(10000u + (id & 0x7FFFu));
    k.dst_port = (uint16_t)(443u + (id >> 16));
    k.vlan_id = vlan_id;
    k.ip_version = 4u;
    k.proto = 6u;
    return k;
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void test_flow_table_capacity_and_lru_eviction(void) {
    flow_table_t *ft = flow_table_create(64u);
    CHECK(ft != NULL);
    if (ft == NULL) {
        return;
    }

    g_free_cb_calls = 0u;
    flow_table_set_free_cb(ft, test_free_cb);

    for (uint32_t i = 0u; i < 64u + 200u; i++) {
        flow_key_t k = make_ipv4_key(i, 10u);
        int is_new = 0;
        flow_entry_t *e = flow_table_get_or_insert(ft, &k, 1000ULL + i, &is_new);
        CHECK(e != NULL);
        CHECK(is_new == 1);
        if (e != NULL) {
            CHECK(((uintptr_t)e % 64u) == 0u);
            e->ndpi_flow = malloc(16u);
            CHECK(e->ndpi_flow != NULL);
        }
    }

    CHECK(flow_table_count(ft) == 64u);
    CHECK(flow_table_evictions(ft) == 200ULL);
    CHECK(g_free_cb_calls == 200u);

    /* Verify newest 64 keys (200..263) are retained without incrementing evictions. */
    for (uint32_t i = 200u; i < 264u; i++) {
        flow_key_t k = make_ipv4_key(i, 10u);
        int is_new = -1;
        flow_entry_t *e = flow_table_get_or_insert(ft, &k, 2000ULL + i, &is_new);
        CHECK(e != NULL);
        CHECK(is_new == 0);
    }
    CHECK(flow_table_count(ft) == 64u);
    CHECK(flow_table_evictions(ft) == 200ULL);

    /* Verify oldest key (0) was evicted and inserts as new. */
    {
        flow_key_t k0 = make_ipv4_key(0u, 10u);
        int is_new = 0;
        flow_entry_t *e = flow_table_get_or_insert(ft, &k0, 3000ULL, &is_new);
        CHECK(e != NULL);
        CHECK(is_new == 1);
        CHECK(flow_table_evictions(ft) == 201ULL);
    }

    flow_table_destroy(ft);
    CHECK(g_free_cb_calls == 264u);
}

static void test_flow_table_evict_oldest(void) {
    flow_table_t *ft = flow_table_create(8u);
    int is_new = 0;
    CHECK(ft != NULL);
    if (ft == NULL) {
        return;
    }
    g_free_cb_calls = 0u;
    flow_table_set_free_cb(ft, test_free_cb);
    CHECK(flow_table_evict_oldest(ft) == 0);
    for (uint32_t i = 0u; i < 5u; i++) {
        flow_key_t k = make_ipv4_key(i, 10u);
        flow_entry_t *e = flow_table_get_or_insert(ft, &k, 1000ULL + i, &is_new);
        CHECK(e != NULL);
        if (e != NULL) {
            e->ndpi_flow = malloc(16u);
        }
    }
    CHECK(flow_table_evict_oldest(ft) == 1);
    CHECK(flow_table_evict_oldest(ft) == 1);
    CHECK(flow_table_count(ft) == 3u && flow_table_evictions(ft) == 2ULL && g_free_cb_calls == 2u);
    for (uint32_t i = 2u; i < 5u; i++) { /* the newest stay */
        flow_key_t k = make_ipv4_key(i, 10u);
        CHECK(flow_table_get_or_insert(ft, &k, 2000ULL, &is_new) != NULL && is_new == 0);
    }
    while (flow_table_evict_oldest(ft)) {
    }
    CHECK(flow_table_count(ft) == 0u && g_free_cb_calls == 5u);
    for (uint32_t i = 0u; i < 20u; i++) { /* every place can be used again */
        flow_key_t k = make_ipv4_key(100u + i, 10u);
        CHECK(flow_table_get_or_insert(ft, &k, 3000ULL + i, &is_new) != NULL && is_new == 1);
    }
    CHECK(flow_table_count(ft) == 8u);
    flow_table_destroy(ft);
}

static void test_flow_memory_limit(void) {
    /* allocated once and taken off */
#ifdef KARAMAZOV_QUIC
    const size_t names = sizeof(name_reader_t) + sizeof(quic_reader_t);
#else
    const size_t names = sizeof(name_reader_t);
#endif
    CHECK(names < 960u * 1024u);
    CHECK(dpi_engine_flow_memory_limit(64ULL << 20) + names == 8u << 20);
    CHECK(dpi_engine_flow_memory_limit(256ULL << 20) + names == 16u << 20);
    CHECK(dpi_engine_flow_memory_limit(16ULL << 30) + names == 64u << 20);
}

static void test_flow_table_lru_refresh(void) {
    flow_table_t *ft = flow_table_create(4u);
    CHECK(ft != NULL);
    if (ft == NULL) {
        return;
    }

    flow_key_t k0 = make_ipv4_key(1u, 20u);
    flow_key_t k1 = make_ipv4_key(2u, 20u);
    flow_key_t k2 = make_ipv4_key(3u, 20u);
    flow_key_t k3 = make_ipv4_key(4u, 20u);
    flow_key_t k4 = make_ipv4_key(5u, 20u);
    int is_new = 0;

    CHECK(flow_table_get_or_insert(ft, &k0, 100ULL, &is_new) != NULL && is_new == 1);
    CHECK(flow_table_get_or_insert(ft, &k1, 101ULL, &is_new) != NULL && is_new == 1);
    CHECK(flow_table_get_or_insert(ft, &k2, 102ULL, &is_new) != NULL && is_new == 1);
    CHECK(flow_table_get_or_insert(ft, &k3, 103ULL, &is_new) != NULL && is_new == 1);

    /* Touch k0 so it moves to MRU; k1 becomes the LRU victim. */
    flow_entry_t *hit0 = flow_table_get_or_insert(ft, &k0, 104ULL, &is_new);
    CHECK(hit0 != NULL);
    CHECK(is_new == 0);
    CHECK(hit0->last_seen_ms == 104ULL);

    /* Insert k4 -> must evict k1, keeping k0, k2, k3, k4. */
    CHECK(flow_table_get_or_insert(ft, &k4, 105ULL, &is_new) != NULL && is_new == 1);
    CHECK(flow_table_count(ft) == 4u);
    CHECK(flow_table_evictions(ft) == 1ULL);

    CHECK(flow_table_get_or_insert(ft, &k0, 106ULL, &is_new) != NULL && is_new == 0);
    CHECK(flow_table_get_or_insert(ft, &k2, 107ULL, &is_new) != NULL && is_new == 0);
    CHECK(flow_table_get_or_insert(ft, &k3, 108ULL, &is_new) != NULL && is_new == 0);
    CHECK(flow_table_get_or_insert(ft, &k4, 109ULL, &is_new) != NULL && is_new == 0);
    CHECK(flow_table_evictions(ft) == 1ULL);

    /* Confirm k1 is no longer present. */
    CHECK(flow_table_get_or_insert(ft, &k1, 110ULL, &is_new) != NULL && is_new == 1);
    CHECK(flow_table_evictions(ft) == 2ULL);

    flow_table_destroy(ft);
}

static void test_flow_table_sweep_idle(void) {
    flow_table_t *ft = flow_table_create(8u);
    CHECK(ft != NULL);
    if (ft == NULL) {
        return;
    }

    flow_key_t k0 = make_ipv4_key(100u, 1u);
    flow_key_t k1 = make_ipv4_key(101u, 1u);
    flow_key_t k2 = make_ipv4_key(102u, 1u);
    flow_key_t k3 = make_ipv4_key(103u, 1u);
    int is_new = 0;

    CHECK(flow_table_get_or_insert(ft, &k0, 1000ULL, &is_new) != NULL);
    CHECK(flow_table_get_or_insert(ft, &k1, 1500ULL, &is_new) != NULL);
    CHECK(flow_table_get_or_insert(ft, &k2, 5000ULL, &is_new) != NULL);
    CHECK(flow_table_get_or_insert(ft, &k3, 6000ULL, &is_new) != NULL);
    CHECK(flow_table_count(ft) == 4u);

    /* Sweep at t=7000 with idle_ms=3000: k0 (6000ms) and k1 (5500ms) expire. */
    size_t swept = flow_table_sweep_idle(ft, 7000ULL, 3000ULL);
    CHECK(swept == 2u);
    CHECK(flow_table_count(ft) == 2u);

    /* k2 and k3 are still active; k0 is gone. */
    CHECK(flow_table_get_or_insert(ft, &k2, 7100ULL, &is_new) != NULL && is_new == 0);
    CHECK(flow_table_get_or_insert(ft, &k3, 7100ULL, &is_new) != NULL && is_new == 0);
    CHECK(flow_table_get_or_insert(ft, &k0, 7100ULL, &is_new) != NULL && is_new == 1);
    CHECK(flow_table_count(ft) == 3u);

    flow_table_destroy(ft);
}

static size_t build_vlan_ipv4_tcp_frame(uint8_t *buf,
                                        uint16_t vlan_id,
                                        uint8_t ihl,
                                        uint16_t total_len,
                                        uint8_t tcp_doff,
                                        uint16_t src_port,
                                        uint16_t dst_port,
                                        uint8_t tcp_flags,
                                        const uint8_t *payload,
                                        uint16_t payload_len) {
    memset(buf, 0, 128u);
    /* L2 Ethernet header (14 bytes) + 802.1Q tag (4 bytes) */
    write_be16(buf + 12u, 0x8100u);
    write_be16(buf + 14u, vlan_id);
    write_be16(buf + 16u, 0x0800u);

    /* IPv4 header at offset 18 */
    uint8_t *ip = buf + 18u;
    ip[0] = (uint8_t)((4u << 4) | (ihl & 0x0Fu));
    write_be16(ip + 2u, total_len);
    ip[8] = 64u;
    ip[9] = 6u; /* TCP */
    ip[12] = 192u;
    ip[13] = 0u;
    ip[14] = 2u;
    ip[15] = 10u;
    ip[16] = 203u;
    ip[17] = 0u;
    ip[18] = 113u;
    ip[19] = 20u;

    /* TCP header at 18 + ihl*4 */
    uint8_t *tcp = ip + (size_t)ihl * 4u;
    write_be16(tcp + 0u, src_port);
    write_be16(tcp + 2u, dst_port);
    tcp[12] = (uint8_t)(tcp_doff << 4);
    tcp[13] = tcp_flags;

    if (payload != NULL && payload_len > 0u) {
        memcpy(tcp + (size_t)tcp_doff * 4u, payload, payload_len);
    }
    return 18u + (size_t)total_len;
}

static void test_packet_parse_bounds_and_invalid(void) {
    parsed_packet_t out;
    uint8_t frame[128];

    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, NULL, 64u, &out) == -1);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 64u, NULL) == -1);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 65536u, &out) == -1);

    /* Truncated L2 (0..13 bytes) */
    memset(frame, 0, sizeof(frame));
    for (uint32_t len = 0u; len <= 13u; len++) {
        CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, len, &out) == -1);
    }

    /* Truncated 802.1Q VLAN tag */
    write_be16(frame + 12u, 0x8100u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 17u, &out) == -1);

    /* Truncated IPv4 header */
    write_be16(frame + 12u, 0x0800u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 14u + 19u, &out) == -1);

    /* Invalid IPv4: ihl < 5 */
    build_vlan_ipv4_tcp_frame(frame, 100u, 4u, 40u, 5u, 1234u, 443u, 0x02u, NULL, 0u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 18u + 40u, &out) == -1);

    /* Invalid IPv4: ihl*4 (24) > total_len (20) */
    build_vlan_ipv4_tcp_frame(frame, 100u, 6u, 20u, 5u, 1234u, 443u, 0x02u, NULL, 0u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 18u + 40u, &out) == -1);

    /* Invalid IPv4: total_len > caplen - l3_offset */
    build_vlan_ipv4_tcp_frame(frame, 100u, 5u, 60u, 5u, 1234u, 443u, 0x02u, NULL, 0u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 18u + 40u, &out) == -1);

    /* Invalid TCP: doff < 5 */
    build_vlan_ipv4_tcp_frame(frame, 100u, 5u, 40u, 4u, 1234u, 443u, 0x02u, NULL, 0u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 18u + 40u, &out) == -1);

    /* Invalid TCP: truncated L4 (< 20 bytes) */
    build_vlan_ipv4_tcp_frame(frame, 100u, 5u, 30u, 5u, 1234u, 443u, 0x02u, NULL, 0u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 18u + 30u, &out) == -1);

    /* Invalid UDP: len < 8 */
    memset(frame, 0, sizeof(frame));
    write_be16(frame + 12u, 0x0800u);
    frame[14] = 0x45u;
    write_be16(frame + 16u, 28u);
    frame[23] = 17u; /* UDP */
    write_be16(frame + 34u, 5353u);
    write_be16(frame + 36u, 53u);
    write_be16(frame + 38u, 4u); /* invalid UDP len < 8 */
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 42u, &out) == -1);

    /* Invalid UDP: len > l4_avail */
    write_be16(frame + 38u, 20u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 42u, &out) == -1);
}

static void test_packet_parse_valid_vlan_ipv4_tcp(void) {
    uint8_t frame[128];
    const uint8_t payload[5] = {'H', 'E', 'L', 'L', 'O'};
    parsed_packet_t out;

    size_t frame_len = build_vlan_ipv4_tcp_frame(
        frame, 42u, 5u, 45u, 5u, 51500u, 443u, 0x18u, payload, 5u);

    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, (uint32_t)frame_len, &out) == 0);
    CHECK(out.vlan_id == 42u);
    CHECK(out.ethertype == 0x0800u);
    CHECK(out.ip_version == 4u);
    CHECK(out.l4_proto == 6u);
    CHECK(out.l3_offset == 18u);
    CHECK(out.l3_len == 45u);
    CHECK(out.l4_offset == 38u);
    CHECK(out.payload_offset == 58u);
    CHECK(out.payload_len == 5u);
    CHECK(out.src_port == 51500u);
    CHECK(out.dst_port == 443u);
    CHECK(out.tcp_flags == 0x18u);
    CHECK(out.src_ip[0] == 192u && out.src_ip[1] == 0u &&
          out.src_ip[2] == 2u && out.src_ip[3] == 10u);
    CHECK(out.dst_ip[0] == 203u && out.dst_ip[1] == 0u &&
          out.dst_ip[2] == 113u && out.dst_ip[3] == 20u);
    CHECK(memcmp(frame + out.payload_offset, payload, 5u) == 0);
    CHECK(out.key.vlan_id == 42u);
    CHECK(out.key.ip_version == 4u);
    CHECK(out.key.proto == 6u);
    CHECK(out.key.src_port == 51500u);
    CHECK(out.key.dst_port == 443u);
}

static size_t build_ipv6_ext_chain(uint8_t *buf,
                                   uint8_t num_ext,
                                   uint16_t src_port,
                                   uint16_t dst_port) {
    memset(buf, 0, 256u);
    write_be16(buf + 12u, 0x86DDu);

    uint8_t *ip6 = buf + 14u;
    ip6[0] = 0x60u; /* version 6 */
    uint16_t ext_bytes = (uint16_t)(num_ext * 8u);
    uint16_t udp_bytes = 12u; /* 8-byte UDP hdr + 4-byte payload */
    write_be16(ip6 + 4u, (uint16_t)(ext_bytes + udp_bytes));
    ip6[6] = (num_ext > 0u) ? 0u : 17u; /* Hop-by-Hop (0) or UDP (17) */
    ip6[7] = 64u;
    /* RFC 3849 documentation IPv6 addresses */
    ip6[8] = 0x20u;
    ip6[9] = 0x01u;
    ip6[10] = 0x0du;
    ip6[11] = 0xb8u;
    ip6[23] = 1u;

    ip6[24] = 0x20u;
    ip6[25] = 0x01u;
    ip6[26] = 0x0du;
    ip6[27] = 0xb8u;
    ip6[39] = 2u;

    uint8_t *cur = ip6 + 40u;
    for (uint8_t i = 0u; i < num_ext; i++) {
        uint8_t next = (uint8_t)((i + 1u < num_ext) ? 60u : 17u); /* DestOpts -> UDP */
        cur[0] = next;
        cur[1] = 0u; /* 8 bytes total */
        cur += 8u;
    }

    /* UDP header + 4 bytes payload */
    write_be16(cur + 0u, src_port);
    write_be16(cur + 2u, dst_port);
    write_be16(cur + 4u, udp_bytes);
    cur[8] = 0xAAu;
    cur[9] = 0xBBu;
    cur[10] = 0xCCu;
    cur[11] = 0xDDu;

    return 14u + 40u + (size_t)ext_bytes + (size_t)udp_bytes;
}

static void test_packet_parse_ipv6_ext_depth(void) {
    uint8_t frame[256];
    parsed_packet_t out;

    /* 8 extension headers -> valid (ext_depth == 8) */
    size_t len8 = build_ipv6_ext_chain(frame, 8u, 40000u, 53u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, (uint32_t)len8, &out) == 0);
    CHECK(out.ip_version == 6u);
    CHECK(out.l4_proto == 17u);
    CHECK(out.src_port == 40000u);
    CHECK(out.dst_port == 53u);
    CHECK(out.payload_len == 4u);

    CHECK(out.form == 0u);

    /* More are read too, but are odd */
    size_t len9 = build_ipv6_ext_chain(frame, 9u, 40000u, 53u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, (uint32_t)len9, &out) == 0);
    CHECK(out.form == KARAMAZOV_FORM_ODD && out.dst_port == 53u && out.payload_len == 4u);

    /* UDP with a length of zero: up to the end of the packet. Not in IPv4. */
    size_t len0 = build_ipv6_ext_chain(frame, 0u, 40000u, 443u);
    write_be16(frame + 58u, 0u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, (uint32_t)len0, &out) == 0);
    CHECK(out.form == KARAMAZOV_FORM_ODD && out.payload_len == 4u);
    {
        dpi_engine_t *eng = dpi_engine_create();
        flow_entry_t flow = { .packets = 1000u };
        dpi_result_t res;
        CHECK(eng != NULL && dpi_engine_begins_again(eng, &flow, &out, frame) == 1);
        CHECK(dpi_engine_inspect(eng, &flow, &out, frame, 1u, &res) == 0 && strcmp(res.sni, KARAMAZOV_UNREADABLE_NAME) == 0);
        dpi_engine_destroy(eng);
    }

    /* Truncated IPv6 extension header */
    (void)build_ipv6_ext_chain(frame, 9u, 40000u, 53u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, (uint32_t)(14u + 40u + 4u), &out) == -1);
}

static void run_flow_table_benchmark(void) {
    enum { BENCH_CAP = 65536, BENCH_OPS = 200000 };
    flow_table_t *ft = flow_table_create((size_t)BENCH_CAP);
    CHECK(ft != NULL);
    if (ft == NULL) {
        return;
    }

    clock_t t0 = clock();
    for (uint32_t i = 0u; i < (uint32_t)BENCH_OPS; i++) {
        flow_key_t k = make_ipv4_key(i, (uint16_t)(i & 0x0FFFu));
        int is_new = 0;
        flow_entry_t *e = flow_table_get_or_insert(ft, &k, 100000ULL + i, &is_new);
        if (e == NULL) {
            CHECK(e != NULL);
            break;
        }
        e->packets++;
    }
    clock_t t1 = clock();

    double elapsed_sec = (double)(t1 - t0) / (double)CLOCKS_PER_SEC;
    double flows_per_sec = (elapsed_sec > 0.0)
                               ? ((double)BENCH_OPS / elapsed_sec)
                               : (double)BENCH_OPS;

    CHECK(flow_table_count(ft) == (size_t)BENCH_CAP);
    CHECK(flow_table_evictions(ft) == (uint64_t)(BENCH_OPS - BENCH_CAP));

    printf("Benchmark: %d churn ops on %d-slot flow_table in %.4f s (%.0f flows/sec)\n",
           BENCH_OPS, BENCH_CAP, elapsed_sec, flows_per_sec);

    flow_table_destroy(ft);
}

static uint32_t g_alt_cb_calls = 0u;

static void alt_free_cb(void *ptr) {
    if (ptr != NULL) {
        g_alt_cb_calls++;
        free(ptr);
    }
}

static void test_task1_reviewer_edge_cases(void) {
    /* capacity=1 boundary test */
    flow_table_t *ft1 = flow_table_create(1u);
    CHECK(ft1 != NULL);
    if (ft1 != NULL) {
        flow_key_t ka = make_ipv4_key(1u, 10u);
        flow_key_t kb = make_ipv4_key(2u, 10u);
        int is_new = 0;

        CHECK(flow_table_get_or_insert(ft1, &ka, 10ULL, &is_new) != NULL && is_new == 1);
        CHECK(flow_table_count(ft1) == 1u);
        CHECK(flow_table_get_or_insert(ft1, &kb, 11ULL, &is_new) != NULL && is_new == 1);
        CHECK(flow_table_count(ft1) == 1u);
        CHECK(flow_table_evictions(ft1) == 1ULL);
        CHECK(flow_table_get_or_insert(ft1, &kb, 12ULL, &is_new) != NULL && is_new == 0);
        CHECK(flow_table_get_or_insert(ft1, &ka, 13ULL, &is_new) != NULL && is_new == 1);
        CHECK(flow_table_evictions(ft1) == 2ULL);
        flow_table_destroy(ft1);
    }

    /* flow_table_destroy_with_cb override test */
    flow_table_t *ft2 = flow_table_create(4u);
    CHECK(ft2 != NULL);
    if (ft2 != NULL) {
        g_free_cb_calls = 0u;
        g_alt_cb_calls = 0u;
        flow_table_set_free_cb(ft2, test_free_cb);
        for (uint32_t i = 0u; i < 3u; i++) {
            int is_new = 0;
            flow_key_t k = make_ipv4_key(50u + i, 5u);
            flow_entry_t *e = flow_table_get_or_insert(ft2, &k, 100ULL + i, &is_new);
            CHECK(e != NULL);
            if (e != NULL) {
                e->ndpi_flow = malloc(8u);
                CHECK(e->ndpi_flow != NULL);
            }
        }
        flow_table_destroy_with_cb(ft2, alt_free_cb);
        CHECK(g_free_cb_calls == 0u);
        CHECK(g_alt_cb_calls == 3u);
    }

    /* Double 802.1ad (0x88A8) + 802.1Q (0x8100) VLAN stack and 3-VLAN rejection */
    {
        uint8_t frame[128];
        parsed_packet_t out;
        memset(frame, 0, sizeof(frame));
        write_be16(frame + 12u, 0x88A8u);
        write_be16(frame + 14u, 100u);
        write_be16(frame + 16u, 0x8100u);
        write_be16(frame + 18u, 200u);
        write_be16(frame + 20u, 0x0800u);
        frame[22] = 0x45u;
        write_be16(frame + 24u, 28u);
        frame[31] = 17u; /* UDP */
        frame[34] = 192u; frame[35] = 0u; frame[36] = 2u; frame[37] = 1u;
        frame[38] = 198u; frame[39] = 51u; frame[40] = 100u; frame[41] = 2u;
        write_be16(frame + 42u, 53000u);
        write_be16(frame + 44u, 53u);
        write_be16(frame + 46u, 8u);
        CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 22u + 28u, &out) == 0);
        CHECK(out.vlan_id == 200u);
        CHECK(out.l3_offset == 22u);
        CHECK(out.l4_proto == 17u);
        CHECK(out.src_port == 53000u);
        CHECK(out.dst_port == 53u);

        /* 3 stacked VLAN tags must be rejected */
        memset(frame, 0, sizeof(frame));
        write_be16(frame + 12u, 0x88A8u);
        write_be16(frame + 14u, 100u);
        write_be16(frame + 16u, 0x8100u);
        write_be16(frame + 18u, 200u);
        write_be16(frame + 20u, 0x8100u);
        write_be16(frame + 22u, 300u);
        write_be16(frame + 24u, 0x0800u);
        frame[26] = 0x45u;
        write_be16(frame + 28u, 28u);
        frame[35] = 17u;
        CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 26u + 28u, &out) == -1);
    }

    /* Valid UDP with payload and valid ICMP */
    {
        uint8_t frame[128];
        parsed_packet_t out;
        memset(frame, 0, sizeof(frame));
        write_be16(frame + 12u, 0x0800u);
        frame[14] = 0x45u;
        write_be16(frame + 16u, 32u); /* 20 IP + 8 UDP + 4 payload */
        frame[23] = 17u;
        write_be16(frame + 34u, 12345u);
        write_be16(frame + 36u, 53u);
        write_be16(frame + 38u, 12u);
        frame[42] = 'D'; frame[43] = 'N'; frame[44] = 'S'; frame[45] = '!';
        CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 46u, &out) == 0);
        CHECK(out.l4_proto == 17u);
        CHECK(out.payload_offset == 42u);
        CHECK(out.payload_len == 4u);

        memset(frame, 0, sizeof(frame));
        write_be16(frame + 12u, 0x0800u);
        frame[14] = 0x45u;
        write_be16(frame + 16u, 28u); /* 20 IP + 4 ICMP + 4 payload */
        frame[23] = 1u; /* ICMP */
        frame[34] = 8u; /* Echo request */
        CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 42u, &out) == 0);
        CHECK(out.l4_proto == 1u);
        CHECK(out.src_port == 0u);
        CHECK(out.dst_port == 0u);
        CHECK(out.payload_offset == 38u);
        CHECK(out.payload_len == 4u);
    }
}

static void test_shannon_entropy_lut(void) {
    uint8_t zeros[256];
    uint8_t ramp[256];

    CHECK(fabsf(karamazov_shannon_entropy(NULL, 10u)) < 1e-5f);
    CHECK(fabsf(karamazov_shannon_entropy(zeros, 0u)) < 1e-5f);

    memset(zeros, 0, sizeof(zeros));
    CHECK(fabsf(karamazov_shannon_entropy(zeros, sizeof(zeros))) < 1e-5f);

    for (size_t i = 0u; i < sizeof(ramp); i++) {
        ramp[i] = (uint8_t)i;
    }
    float h_ramp = karamazov_shannon_entropy(ramp, sizeof(ramp));
    CHECK(fabsf(h_ramp - 8.0f) < 0.02f);

    /* Large buffer (> 65535 bytes) entropy check */
    enum { BIG_LEN = 70000 };
    uint8_t *big = (uint8_t *)malloc((size_t)BIG_LEN);
    CHECK(big != NULL);
    if (big != NULL) {
        memset(big, 0, (size_t)BIG_LEN);
        CHECK(fabsf(karamazov_shannon_entropy(big, (size_t)BIG_LEN)) < 1e-5f);

        for (size_t i = 0u; i < (size_t)BIG_LEN; i++) {
            big[i] = (uint8_t)(i & 0xFFu);
        }
        CHECK(fabsf(karamazov_shannon_entropy(big, (size_t)BIG_LEN) - 8.0f) < 0.02f);
        free(big);
    }
}

static void test_dpi_engine_inspect(void) {
    static const uint8_t tls_ch_sni[76] = {
        /* TLS record header: Handshake(22), TLS 1.0(0x0301), len=71 */
        0x16u, 0x03u, 0x01u, 0x00u, 0x47u,
        /* Handshake header: ClientHello(1), len=67 */
        0x01u, 0x00u, 0x00u, 0x43u,
        /* ClientVersion TLS 1.2 (0x0303) */
        0x03u, 0x03u,
        /* Random (32 bytes) */
        0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u,
        0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu, 0x10u,
        0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u, 0x18u,
        0x19u, 0x1Au, 0x1Bu, 0x1Cu, 0x1Du, 0x1Eu, 0x1Fu, 0x20u,
        /* SessionID len=0 */
        0x00u,
        /* CipherSuites len=2: TLS_AES_128_GCM_SHA256 */
        0x00u, 0x02u, 0x13u, 0x01u,
        /* CompressionMethods len=1: null */
        0x01u, 0x00u,
        /* Extensions total len=24 */
        0x00u, 0x18u,
        /* Extension SNI (0x0000), len=20 */
        0x00u, 0x00u, 0x00u, 0x14u,
        /* ServerNameList len=18, type=host_name(0), name_len=15 */
        0x00u, 0x12u, 0x00u, 0x00u, 0x0Fu,
        'a', 'p', 'i', '.', 'b', 'a', 'd', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e'
    };

    uint8_t frame[512];
    parsed_packet_t pkt;
    flow_table_t *ft = flow_table_create(16u);
    dpi_engine_t *eng = dpi_engine_create();
    CHECK(ft != NULL && eng != NULL);
    if (ft == NULL || eng == NULL) {
        flow_table_destroy(ft);
        dpi_engine_destroy(eng);
        return;
    }
    flow_table_set_free_cb(ft, dpi_engine_free_flow);

    /* 1. TLS ClientHello SNI extraction */
    memset(frame, 0, sizeof(frame));
    write_be16(frame + 12u, 0x8100u);
    write_be16(frame + 14u, 20u);
    write_be16(frame + 16u, 0x0800u);
    uint8_t *ip = frame + 18u;
    ip[0] = 0x45u;
    write_be16(ip + 2u, (uint16_t)(40u + sizeof(tls_ch_sni)));
    ip[8] = 64u;
    ip[9] = 6u;
    ip[12] = 192u; ip[13] = 0u; ip[14] = 2u; ip[15] = 10u;
    ip[16] = 203u; ip[17] = 0u; ip[18] = 113u; ip[19] = 50u;
    uint8_t *tcp = ip + 20u;
    write_be16(tcp + 0u, 52000u);
    write_be16(tcp + 2u, 443u);
    tcp[12] = 0x50u;
    tcp[13] = 0x18u;
    memcpy(tcp + 20u, tls_ch_sni, sizeof(tls_ch_sni));

    size_t frame_len = 18u + 40u + sizeof(tls_ch_sni);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, (uint32_t)frame_len, &pkt) == 0);

    int is_new = 0;
    flow_entry_t *flow = flow_table_get_or_insert(ft, &pkt.key, 1000ULL, &is_new);
    CHECK(flow != NULL && is_new == 1);

    dpi_result_t res;
    CHECK(dpi_engine_inspect(eng, flow, &pkt, frame, 1000ULL, &res) == 0);
    CHECK(res.vlan_id == 20u);
    CHECK(strcmp(res.sni, "api.bad.example") == 0);
    CHECK(strcmp(res.app_name, "TLS") == 0);
    CHECK(res.payload_entropy > 3.0f);

    /* 2. High-entropy unknown UDP payload */
    memset(frame, 0, sizeof(frame));
    write_be16(frame + 12u, 0x0800u);
    frame[14] = 0x45u;
    write_be16(frame + 16u, (uint16_t)(28u + 256u));
    frame[23] = 17u;
    frame[26] = 192u; frame[27] = 0u; frame[28] = 2u; frame[29] = 11u;
    frame[30] = 198u; frame[31] = 51u; frame[32] = 100u; frame[33] = 99u;
    write_be16(frame + 34u, 45000u);
    write_be16(frame + 36u, 9999u);
    write_be16(frame + 38u, (uint16_t)(8u + 256u));
    for (size_t i = 0u; i < 256u; i++) {
        frame[42u + i] = (uint8_t)i;
    }

    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, (uint32_t)(14u + 28u + 256u), &pkt) == 0);
    flow = flow_table_get_or_insert(ft, &pkt.key, 2000ULL, &is_new);
    CHECK(flow != NULL);
    CHECK(dpi_engine_inspect(eng, flow, &pkt, frame, 2000ULL, &res) == 0);
    CHECK(res.payload_entropy > 7.9f);
    CHECK(res.risk_score > 0u);

    /* 3. Truncated / malformed TLS SNI extension must not OOB-read */
    {
        uint8_t bad_tls[sizeof(tls_ch_sni)];
        memcpy(bad_tls, tls_ch_sni, sizeof(bad_tls));
        bad_tls[60] = 0x32u; /* name_len = 50 > list_end (15 bytes left) */

        memset(frame, 0, sizeof(frame));
        write_be16(frame + 12u, 0x0800u);
        ip = frame + 14u;
        ip[0] = 0x45u;
        write_be16(ip + 2u, (uint16_t)(40u + sizeof(bad_tls)));
        ip[8] = 64u;
        ip[9] = 6u;
        ip[12] = 192u; ip[13] = 0u; ip[14] = 2u; ip[15] = 12u;
        ip[16] = 203u; ip[17] = 0u; ip[18] = 113u; ip[19] = 51u;
        tcp = ip + 20u;
        write_be16(tcp + 0u, 52001u);
        write_be16(tcp + 2u, 443u);
        tcp[12] = 0x50u;
        tcp[13] = 0x18u;
        memcpy(tcp + 20u, bad_tls, sizeof(bad_tls));

        CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, (uint32_t)(14u + 40u + sizeof(bad_tls)), &pkt) == 0);
        flow = flow_table_get_or_insert(ft, &pkt.key, 3000ULL, &is_new);
        CHECK(flow != NULL);
        CHECK(dpi_engine_inspect(eng, flow, &pkt, frame, 3000ULL, &res) == 0);
        CHECK(strcmp(res.sni, KARAMAZOV_UNREADABLE_NAME) == 0);
    }

    /* 4. TLS SNI containing quotes and backslashes must be stripped */
    {
        uint8_t xss_tls[sizeof(tls_ch_sni)];
        static const char dirty_sni[15] = {
            'b', 'a', 'd', '"', 'h', 'o', 's', 't', '\\', 'e', 'v', 'i', 'l', '.', 'x'
        };
        memcpy(xss_tls, tls_ch_sni, sizeof(xss_tls));
        memcpy(xss_tls + 61u, dirty_sni, sizeof(dirty_sni));

        memset(frame, 0, sizeof(frame));
        write_be16(frame + 12u, 0x0800u);
        ip = frame + 14u;
        ip[0] = 0x45u;
        write_be16(ip + 2u, (uint16_t)(40u + sizeof(xss_tls)));
        ip[8] = 64u;
        ip[9] = 6u;
        ip[12] = 192u; ip[13] = 0u; ip[14] = 2u; ip[15] = 13u;
        ip[16] = 203u; ip[17] = 0u; ip[18] = 113u; ip[19] = 52u;
        tcp = ip + 20u;
        write_be16(tcp + 0u, 52002u);
        write_be16(tcp + 2u, 443u);
        tcp[12] = 0x50u;
        tcp[13] = 0x18u;
        memcpy(tcp + 20u, xss_tls, sizeof(xss_tls));

        CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, (uint32_t)(14u + 40u + sizeof(xss_tls)), &pkt) == 0);
        flow = flow_table_get_or_insert(ft, &pkt.key, 4000ULL, &is_new);
        CHECK(flow != NULL);
        CHECK(dpi_engine_inspect(eng, flow, &pkt, frame, 4000ULL, &res) == 0);
        CHECK(strcmp(res.sni, "badhostevil.x") == 0);
        CHECK(strchr(res.sni, '"') == NULL);
        CHECK(strchr(res.sni, '\\') == NULL);
    }

    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
}

/* One TCP segment through the calls of main.c. The server name that the policy sees, or "" if it was not inspected. */
static int reset_after; /* what the daemon does when a rule blocks */

static const char *name_seen(dpi_engine_t *eng, flow_table_t *ft, uint16_t port, uint32_t seq, uint8_t flags, const char *data, size_t len, dpi_result_t *res) {
    static uint8_t frame[2048];
    parsed_packet_t pkt;
    flow_entry_t *flow;
    int is_new = 0;

    memset(frame, 0, 54u);
    write_be16(frame + 12u, 0x0800u);
    frame[14] = 0x45u; frame[23] = 6u; frame[26] = 192u; frame[30] = 203u;
    write_be16(frame + 16u, (uint16_t)(40u + len));
    write_be16(frame + 34u, port);
    write_be16(frame + 36u, 443u);
    write_be16(frame + 38u, (uint16_t)(seq >> 16));
    write_be16(frame + 40u, (uint16_t)seq);
    frame[46] = 0x50u; frame[47] = flags;
    memcpy(frame + 54u, data, len);
    memset(res, 0, sizeof(*res));
    if (parse_frame(KARAMAZOV_LINK_ETHERNET, frame, (uint32_t)(54u + len), &pkt) != 0) { return "not read"; }
    flow = flow_table_get_or_insert(ft, &pkt.key, 1000u, &is_new);
    flow->packets++;
    if (policy_needs_inspection(flow) || dpi_engine_begins_again(eng, flow, &pkt, frame)) {
        CHECK(dpi_engine_inspect(eng, flow, &pkt, frame, 1000u, res) == 0);
        if (reset_after) { dpi_engine_note_reset(eng, flow, &pkt, frame); }
    }
    return res->sni;
}

/* Where a message is only partly seen, and the numbers and the verdict of a connection that a rule ends. */
static void test_ended_connections(void) {
    static const char hello[] =
        "\x16\x03\x01\x00\x43\x01\x00\x00\x3f\x03\x03" "0123456789abcdef0123456789abcdef" "\x00\x00\x02\x13\x01\x01\x00"
        "\x00\x14\x00\x00\x00\x10\x00\x0e\x00\x00\x0b" "bad.example";
    const size_t whole = sizeof(hello) - 1u;
    flow_table_t *ft = flow_table_create(64u);
    dpi_engine_t *eng = dpi_engine_create();
    uint8_t frame[256] = { 0 };
    parsed_packet_t pkt;
    dpi_result_t res;
    flow_entry_t *flow, *back;
    flow_key_t key;

    CHECK(ft != NULL && eng != NULL);
    if (ft == NULL || eng == NULL) { return; }

    /* Any version below 0x1000 in the record: servers in Go take it. */
    for (unsigned version = 0u; version < 0x20u; version++) {
        char odd[sizeof(hello)];
        memcpy(odd, hello, sizeof(hello));
        odd[1] = (char)version;
        CHECK((strcmp(name_seen(eng, ft, (uint16_t)(100u + version), 100u, 0x18u, odd, whole, &res), "bad.example") == 0) == (version < 16u));
    }

    /* The last part first: the server has it already, and waits for what follows. */
    (void)name_seen(eng, ft, 1u, 99u, 2u, "", 0u, &res);
    (void)name_seen(eng, ft, 1u, 130u, 0x18u, hello + 30, whole - 30u, &res);
    CHECK(strcmp(name_seen(eng, ft, 1u, 100u, 0x18u, hello, 30u, &res), "bad.example") == 0);
    write_be16(frame + 12u, 0x0800u);
    frame[14] = 0x45u; frame[23] = 6u; frame[26] = 192u; frame[30] = 203u;
    write_be16(frame + 16u, 70u);
    write_be16(frame + 34u, 1u);
    write_be16(frame + 36u, 443u);
    frame[41] = 100u; frame[46] = 0x50u; frame[47] = 0x18u;
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 84u, &pkt) == 0);
    flow = flow_table_find(ft, &pkt.key);
    CHECK(flow != NULL);
    if (flow == NULL) { return; }
    CHECK(policy_next_number(flow, &pkt, frame) == 100u + whole);
    pkt.form = KARAMAZOV_FORM_CUT; /* the rest of this packet comes later */
    CHECK(policy_next_number(flow, &pkt, frame) == 100u);
    pkt.form = 0u;
    memset(&flow->name, 0, sizeof(flow->name));
    CHECK(policy_next_number(flow, &pkt, frame) == 130u);
    pkt.tcp_flags = 0x02u; /* data in the SYN */
    CHECK(policy_next_number(flow, &pkt, frame) == 131u);
    pkt.tcp_flags = 0x11u;
    CHECK(policy_next_number(flow, &pkt, frame) == 131u);
    pkt.tcp_flags = 0x18u;

    /* It stays ended near that place, also for the answers of the server, and nowhere else. */
    CHECK(!policy_stays_ended(flow, &pkt, frame));
    policy_note_end(flow, &pkt, frame);
    CHECK(flow->ended != 0u && flow->ended_at == 130u && policy_stays_ended(flow, &pkt, frame));
    key = pkt.key;
    memcpy(key.src_ip, pkt.key.dst_ip, 16u);
    memcpy(key.dst_ip, pkt.key.src_ip, 16u);
    key.src_port = pkt.key.dst_port;
    key.dst_port = pkt.key.src_port;
    back = flow_table_get_or_insert(ft, &key, 1000u, NULL);
    CHECK(back != NULL && back->peer == flow);
    write_be16(frame + 38u, 0x7777u); /* far away */
    CHECK(!policy_stays_ended(flow, &pkt, frame));
    frame[45] = 105u; /* what the server acknowledges */
    CHECK(policy_stays_ended(back, &pkt, frame));
    pkt.tcp_flags = 0x02u;
    CHECK(!policy_stays_ended(back, &pkt, frame));
    pkt.tcp_flags = 0x18u;
    write_be16(frame + 42u, 2u); /* 128 KiB further */
    CHECK(!policy_stays_ended(back, &pkt, frame));
    policy_note_end(flow, &pkt, frame); /* one made up elsewhere does not hide the real place */
    CHECK(flow->ended_at == 130u);

    /* Only for a short while: a long transfer passes every number at some time. */
    frame[38] = 0u; frame[39] = 0u;
    CHECK(policy_stays_ended(flow, &pkt, frame));
    flow->last_seen_ms += KARAMAZOV_ENDED_MS + 1u;
    CHECK(!policy_stays_ended(flow, &pkt, frame));
    write_be16(frame + 38u, 0x7777u);
    policy_note_end(flow, &pkt, frame); /* and then the old place does not count either */
    CHECK(flow->ended_at != 130u && policy_stays_ended(flow, &pkt, frame));

    /* A first fragment that ends inside the TCP header, or right after it: no system makes one. */
    for (unsigned size = 0u; size <= 24u; size += 4u) {
        memset(frame + 34u, 0, 60u);
        write_be16(frame + 16u, (uint16_t)(20u + size));
        frame[20] = 0x20u; /* more fragments */
        write_be16(frame + 34u, 7u);
        write_be16(frame + 36u, 443u);
        frame[46] = 0x50u; frame[47] = 0x18u;
        if (size < 8u) {
            CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 34u + size, &pkt) == -1);
            continue;
        }
        CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 34u + size, &pkt) == 0);
        CHECK(pkt.form == (size < 20u ? KARAMAZOV_FORM_CUT | KARAMAZOV_FORM_HEADER_CUT : KARAMAZOV_FORM_CUT));
        CHECK(pkt.tcp_flags == (size < 20u ? 0u : 0x18u) && pkt.payload_len == (size > 20u ? size - 20u : 0u));
        flow = flow_table_get_or_insert(ft, &pkt.key, 1000u, NULL);
        flow->packets = 1000u;
        CHECK(dpi_engine_begins_again(eng, flow, &pkt, frame) == 1);
        CHECK(dpi_engine_inspect(eng, flow, &pkt, frame, 1000u, &res) == 0);
        /* With data that begins no message it is a normal one that was too large. */
        CHECK((strcmp(res.sni, KARAMAZOV_UNREADABLE_NAME) == 0) == (size <= 20u));
        CHECK(policy_ban_address(ft, flow, &pkt, frame, NULL) == NULL);
        frame[20] = 0u; /* not a fragment: broken */
        CHECK((parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 34u + size, &pkt) == 0) == (size >= 20u));
    }
    /* A fragment with the first part of a ClientHello. */
    frame[20] = 0x20u;
    write_be16(frame + 16u, 70u);
    write_be16(frame + 34u, 8u);
    memcpy(frame + 54u, hello, 30u);
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, 84u, &pkt) == 0 && pkt.payload_len == 30u);
    flow = flow_table_get_or_insert(ft, &pkt.key, 1000u, NULL);
    CHECK(dpi_engine_inspect(eng, flow, &pkt, frame, 1000u, &res) == 0 && strcmp(res.sni, KARAMAZOV_UNREADABLE_NAME) == 0);

    /* An unfinished message is kept for two hours instead of two minutes. */
    CHECK(flow_table_count(ft) > 2u && flow->name.state >= NAME_STATE_READING);
    (void)flow_table_sweep_idle(ft, 1000u + 3600000u, 120000u);
    CHECK(flow_table_find(ft, &pkt.key) == flow);
    (void)flow_table_sweep_idle(ft, 1000u + 7300000u, 120000u);
    CHECK(flow_table_count(ft) == 0u);
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
}

/* Questions over TCP, whose length may come in a packet of its own. */
static void test_dns_over_tcp(void) {
    static const char ask[] = "\x00\x1d\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" "\x03" "bad" "\x07" "example" "\x00\x00\x01\x00\x01";
    flow_table_t *ft = flow_table_create(8u);
    dpi_engine_t *eng = dpi_engine_create();
    uint8_t frame[128] = { 0 };

    CHECK(ft != NULL && eng != NULL);
    if (ft == NULL || eng == NULL) { return; }
    for (size_t from = 0u; from <= 4u; from += 2u) {
        for (size_t to = sizeof(ask) - 1u; to >= sizeof(ask) - 6u; to--) {
            size_t len = to - from;
            parsed_packet_t pkt;
            dpi_result_t res;
            flow_entry_t *flow;
            write_be16(frame + 12u, 0x0800u);
            frame[14] = 0x45u; frame[23] = 6u; frame[26] = 192u; frame[30] = 203u;
            write_be16(frame + 16u, (uint16_t)(40u + len));
            frame[35] = (uint8_t)(from + 1u); frame[37] = 53u; frame[46] = 0x50u; frame[47] = 0x18u;
            memcpy(frame + 54u, ask + from, len);
            CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, frame, (uint32_t)(54u + len), &pkt) == 0);
            flow = flow_table_get_or_insert(ft, &pkt.key, 1u, NULL);
            CHECK(dpi_engine_inspect(eng, flow, &pkt, frame, 1u, &res) == 0);
            CHECK((strcmp(res.sni, "bad.example") == 0) == (from < 4u && to > sizeof(ask) - 6u));
            CHECK(from == 4u || to == sizeof(ask) - 6u || (strcmp(res.app_name, "DNS") == 0 && flow_is_dns(flow)));
        }
    }
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
}

/* A rule for a protocol means the applications in it too, unless it allows. */
static void test_rules_for_protocols(void) {
    dpi_result_t res;
    policy_rule_t rule;
    policy_set_t *ps = malloc(sizeof(*ps));
    int id;

    CHECK(ps != NULL);
    if (ps == NULL) { return; }
    memset(&res, 0, sizeof(res));
    memset(&rule, 0, sizeof(rule));
    policy_init(ps);
    snprintf(res.app_name, sizeof(res.app_name), "Facebook");
    snprintf(res.master_name, sizeof(res.master_name), "TLS");
    snprintf(rule.app, sizeof(rule.app), "tls");
    rule.action = KARAMAZOV_ACT_ALLOW;
    CHECK(policy_add_rule(ps, &rule) == 0);
    CHECK(policy_match(ps, &res, &id) == KARAMAZOV_ACT_ALLOW && id == -1);
    rule.action = KARAMAZOV_ACT_ALERT;
    CHECK(policy_add_rule(ps, &rule) == 0);
    CHECK(policy_match(ps, &res, &id) == KARAMAZOV_ACT_ALLOW && id == -1); /* "alert TLS" hides no later rule */
    snprintf(rule.app, sizeof(rule.app), "Facebook");
    CHECK(policy_add_rule(ps, &rule) == 0);
    rule.action = KARAMAZOV_ACT_DROP_RST;
    snprintf(rule.app, sizeof(rule.app), "TLS");
    CHECK(policy_add_rule(ps, &rule) == 0);
    CHECK(policy_match(ps, &res, &id) == KARAMAZOV_ACT_ALERT && id == 3); /* the first one that fits, as always */
    snprintf(res.app_name, sizeof(res.app_name), "Netflix");
    CHECK(policy_match(ps, &res, &id) == KARAMAZOV_ACT_DROP_RST && id == 4);
    snprintf(res.app_name, sizeof(res.app_name), "TLS");
    CHECK(policy_match(ps, &res, &id) == KARAMAZOV_ACT_ALLOW && id == 1);
    snprintf(res.app_name, sizeof(res.app_name), "Netflix");
    snprintf(res.master_name, sizeof(res.master_name), "QUIC");
    CHECK(policy_match(ps, &res, &id) == KARAMAZOV_ACT_ALLOW && id == -1);
    free(ps);
}

static void test_names_over_several_segments(void) {
    /* Two TLS records with one ClientHello for blocked.example. */
    static const char hello[] =
        "\x16\x03\x01\x00\x29\x01\x00\x00\x43\x03\x03" "0123456789abcdef0123456789abcdef" "\x00\x00\x02"
        "\x16\x03\x01\x00\x1e\x13\x01\x01\x00\x00\x18\x00\x00\x00\x14\x00\x12\x00\x00\x0f" "blocked.example";
    static const char request[] = "GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n";
    static const char other[] = "GET / HTTP/1.1\r\nHost: harmless.example\r\n\r\n";
    const struct { const char *data; size_t len; const char *app; } messages[] = {
        { hello, sizeof(hello) - 1u, "TLS" }, { request, sizeof(request) - 1u, "HTTP" } };
    flow_table_t *ft = flow_table_create(1024u);
    dpi_engine_t *eng = dpi_engine_create();
    dpi_result_t res;
    uint16_t port = 1024u;

    CHECK(ft != NULL && eng != NULL);
    if (ft == NULL || eng == NULL) { return; }
    for (size_t m = 0u; m < 2u; m++) {
        const char *data = messages[m].data;
        size_t len = messages[m].len;
        for (size_t cut = 1u; cut < len; cut++) {
            port++;
            CHECK(strcmp(name_seen(eng, ft, port, 99u, 2u, "", 0u, &res), "") == 0);
            CHECK(strcmp(name_seen(eng, ft, port, 100u, 0x18u, data, cut, &res), "") == 0 || m == 1u);
            (void)name_seen(eng, ft, port, 100u + (uint32_t)cut, 0x18u, data + cut, len - cut, &res);
            CHECK(m == 1u || (strcmp(res.sni, "blocked.example") == 0 && strcmp(res.app_name, messages[m].app) == 0));
            port++; /* the second part first */
            (void)name_seen(eng, ft, port, 99u, 2u, "", 0u, &res);
            (void)name_seen(eng, ft, port, 100u + (uint32_t)cut, 0x18u, data + cut, len - cut, &res);
            CHECK(strcmp(res.sni, "") == 0);
            CHECK(strcmp(name_seen(eng, ft, port, 100u, 0x18u, data, cut, &res), "blocked.example") == 0);
            CHECK(strcmp(res.app_name, messages[m].app) == 0);
        }
        /* The end comes twice, with different content. */
        port++;
        (void)name_seen(eng, ft, port, 100u, 0x18u, data, 30u, &res);
        (void)name_seen(eng, ft, port, 140u, 0x18u, "xxxx", 4u, &res);
        CHECK(strcmp(name_seen(eng, ft, port, 130u, 0x18u, data + 30u, len - 30u, &res), KARAMAZOV_UNREADABLE_NAME) == 0);
    }
    /* 100 made-up packets, so that the flow counts as encrypted and known, and then the real beginning. */
    port++;
    for (uint32_t i = 0u; i < 100u; i++) { (void)name_seen(eng, ft, port, 100u, 0x18u, hello, sizeof(hello) - 1u, &res); }
    CHECK(strcmp(name_seen(eng, ft, port, 177u, 0x18u, "\x17\x03\x03\x00\x01x", 6u, &res), "") == 0 && res.app_name[0] == '\0');
    CHECK(strcmp(name_seen(eng, ft, port, 100u, 0x18u, other, sizeof(other) - 1u, &res), "harmless.example") == 0 ||
          strcmp(res.sni, KARAMAZOV_UNREADABLE_NAME) == 0);
    /* The second ClientHello after a HelloRetryRequest, whose name the server takes: after a change of ciphers and a
     * warning, whole and in two parts, also when the connection is no longer inspected. */
    for (size_t cut = 0u; cut < 13u + sizeof(hello) - 1u; cut++) {
        const size_t end = sizeof(hello) - 1u, all = 13u + end;
        char first[sizeof(hello)], second[13u + sizeof(hello)];
        memcpy(first, hello, end);
        memcpy(first + end - 15u, "another.example", 15u);
        memcpy(second, "\x14\x03\x03\x00\x01\x01\x15\x03\x03\x00\x02\x01\x5a", 13u);
        memcpy(second + 13u, hello, end);
        port++;
        (void)name_seen(eng, ft, port, 99u, 2u, "", 0u, &res);
        for (int i = 0; i < 70; i++) { (void)name_seen(eng, ft, port, 100u, 0x18u, first, end, &res); }
        if (cut != 0u) { (void)name_seen(eng, ft, port, 100u + (uint32_t)end, 0x18u, second, cut, &res); }
        (void)name_seen(eng, ft, port, 100u + (uint32_t)(end + cut), 0x18u, second + cut, all - cut, &res);
        CHECK(strcmp(res.sni, "blocked.example") == 0 && strcmp(res.app_name, "TLS") == 0);
    }
    /* The same ports again after a long connection, in both orders. */
    for (int turned = 0; turned < 2; turned++) {
        uint32_t next = 100u + (1u << 24);
        size_t first = turned ? 60u : 0u, second = turned ? 0u : 60u, end = sizeof(hello) - 1u;
        port++;
        (void)name_seen(eng, ft, port, 99u, 2u, "", 0u, &res);
        for (uint32_t i = 0u; i < 100u; i++) { (void)name_seen(eng, ft, port, 100u, 0x18u, hello, end, &res); }
        (void)name_seen(eng, ft, port, 100u + (uint32_t)end, 0x11u, "", 0u, &res);
        (void)name_seen(eng, ft, port, next - 1u, 2u, "", 0u, &res);
        (void)name_seen(eng, ft, port, next + (uint32_t)first, 0x18u, hello + first, turned ? end - 60u : 60u, &res);
        CHECK(strcmp(name_seen(eng, ft, port, next + (uint32_t)second, 0x18u, hello + second, turned ? 60u : end - 60u, &res), "blocked.example") == 0);
    }
    /* The same ports again after a reset that this program sent, three times, whole and in two parts. */
    port++;
    for (uint32_t i = 0u; i < 6u; i++) {
        uint32_t next = 100u + i * (1u << 24);
        size_t end = sizeof(hello) - 1u, first = i % 2u ? 60u : end;
        (void)name_seen(eng, ft, port, next - 1u, 2u, "", 0u, &res);
        if (first < end) { (void)name_seen(eng, ft, port, next, 0x18u, hello, first, &res); }
        reset_after = 1;
        CHECK(strcmp(name_seen(eng, ft, port, next + (uint32_t)(first % end), 0x18u, hello + first % end, first < end ? end - first : end, &res), "blocked.example") == 0);
        reset_after = 0;
    }
    /* The client goes on for a while after that reset, because it came too late. The next connection is read all the same. */
    for (uint32_t i = 0u; i < 4u; i++) {
        uint32_t next = 100u + i * (1u << 24), end = (uint32_t)sizeof(hello) - 1u;
        (void)name_seen(eng, ft, 53u, next - 1u, 2u, "", 0u, &res);
        (void)name_seen(eng, ft, 53u, next, 0x18u, hello, 60u, &res);
        reset_after = 1;
        CHECK(strcmp(name_seen(eng, ft, 53u, next + 60u, 0x18u, hello + 60u, end - 60u, &res), "blocked.example") == 0);
        reset_after = 0;
        (void)name_seen(eng, ft, 53u, next + end, 0x18u, "\x14\x03\x03\x00\x01\x01", 6u, &res);
    }
    /* One made-up packet that the server ignores, because it is far from what it waits for, before the first part or between the two. */
    for (uint32_t i = 0u; i < 24u; i++) {
        static const uint8_t flags[] = { 2u, 4u, 0x11u, 0x18u };
        static const uint32_t places[] = { 1u << 21, 1u << 31, 0u - (1u << 21) };
        uint32_t end = (uint32_t)sizeof(hello) - 1u;
        port++;
        (void)name_seen(eng, ft, port, 99u, 2u, "", 0u, &res);
        if (i < 12u) { (void)name_seen(eng, ft, port, 100u, 0x18u, hello, 60u, &res); }
        (void)name_seen(eng, ft, port, 100u + places[i % 12u / 4u], flags[i % 4u], "\x00\x01", flags[i % 4u] == 0x18u ? 2u : 0u, &res);
        if (i >= 12u) { (void)name_seen(eng, ft, port, 100u, 0x18u, hello, 60u, &res); }
        CHECK(strcmp(name_seen(eng, ft, port, 160u, 0x18u, hello + 60u, end - 60u, &res), "blocked.example") == 0);
    }
    /* What follows the name need not be a port. */
    static const char *const hosts[][2] = { { "blocked.example:80:80", "blocked.example" }, { "blocked.example:x", "blocked.example" },
        { "blocked.example.:80", "blocked.example" }, { "name:80:80", "name" }, { "2001:db8::1", "2001:db8::1" }, { "[2001:db8::1]:80", "[2001:db8::1]:80" } };
    for (size_t i = 0u; i < sizeof(hosts) / sizeof(hosts[0]); i++) {
        char text[128];
        int size = snprintf(text, sizeof(text), "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", hosts[i][0]);
        CHECK(strcmp(name_seen(eng, ft, ++port, 100u, 0x18u, text, (size_t)size, &res), hosts[i][1]) == 0);
    }
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
}

static void test_policy_load_and_match(void) {
    const char *tmp_path = "karamazov_test_dpi_policy.tmp";
    FILE *fp = new_file(tmp_path);
    CHECK(fp != NULL);
    if (fp == NULL) {
        return;
    }
    fprintf(fp,
            "# Comment line should be ignored\n"
            "\n"
            "ban|20|*|*|*.bad.example|*|0\n"
            "drop_rst|0|*|*|*|t13d1516h2_8daaf6152771_b0da82dd1658|0\n"
            "alert|0|SSH|RemoteAccess|*|*|0\n"
            "drop_rst|0|*|*|*|*|70\n");
    fclose(fp);

    policy_set_t ps;
    CHECK(policy_load(&ps, tmp_path) == 0);
    CHECK(ps.count == 4u);
    remove(tmp_path);

    dpi_result_t res;
    int rule_id = -1;

    /* SNI suffix glob + VLAN 20 match -> BAN */
    memset(&res, 0, sizeof(res));
    res.vlan_id = 20u;
    snprintf(res.app_name, sizeof(res.app_name), "TLS");
    snprintf(res.category, sizeof(res.category), "Web");
    snprintf(res.sni, sizeof(res.sni), "api.bad.example");
    CHECK(policy_match(&ps, &res, &rule_id) == KARAMAZOV_ACT_BAN);
    CHECK(rule_id == 3);

    /* Wrong VLAN (10) -> does not match VLAN-20 rule -> ALLOW */
    res.vlan_id = 10u;
    CHECK(policy_match(&ps, &res, &rule_id) == KARAMAZOV_ACT_ALLOW);
    CHECK(rule_id == -1);

    /* Suffix glob must NOT match 'bad.example' or 'evilbad.example' */
    res.vlan_id = 20u;
    snprintf(res.sni, sizeof(res.sni), "evilbad.example");
    CHECK(policy_match(&ps, &res, &rule_id) == KARAMAZOV_ACT_ALLOW);

    /* JA4 exact match -> DROP_RST */
    memset(&res, 0, sizeof(res));
    res.vlan_id = 10u;
    snprintf(res.ja4, sizeof(res.ja4), "t13d1516h2_8daaf6152771_b0da82dd1658");
    CHECK(policy_match(&ps, &res, &rule_id) == KARAMAZOV_ACT_DROP_RST);
    CHECK(rule_id == 4);

    /* App + category case-insensitive match -> ALERT */
    memset(&res, 0, sizeof(res));
    snprintf(res.app_name, sizeof(res.app_name), "ssh");
    snprintf(res.category, sizeof(res.category), "remoteaccess");
    CHECK(policy_match(&ps, &res, &rule_id) == KARAMAZOV_ACT_ALERT);
    CHECK(rule_id == 5);

    /* min_risk threshold -> DROP_RST when >= 70, ALLOW when < 70 */
    memset(&res, 0, sizeof(res));
    res.risk_score = 69u;
    CHECK(policy_match(&ps, &res, &rule_id) == KARAMAZOV_ACT_ALLOW);
    res.risk_score = 70u;
    CHECK(policy_match(&ps, &res, &rule_id) == KARAMAZOV_ACT_DROP_RST);
    CHECK(rule_id == 6);

    /* A line that is no rule is left out, and the ones around it stay */
    {
        static const char *const bad_lines[] = {
            "invalid_action|0|*|*|*|*|0\n",
            "ban|0|*|*|*\n",
            "ban|0|*|*|*|*|0|extra\n",
            "ban|4096|*|*|*|*|0\n",
            "ban|-1|*|*|*|*|0\n",
            "ban|0|*|*|*|*|65536\n",
            "ban|0|*|*|*|*|notanumber\n"
        };
        for (size_t i = 0u; i < sizeof(bad_lines) / sizeof(bad_lines[0]); i++) {
            fp = new_file(tmp_path);
            CHECK(fp != NULL);
            if (fp != NULL) {
                fprintf(fp, "# comment\nalert|0|TLS|*|*|*|0\n%sban|0|HTTP|*|*|*|0", bad_lines[i]);
                fclose(fp);
                CHECK(policy_load(&ps, tmp_path) == 0);
                CHECK(ps.count == 2u && ps.left_out == 1u && ps.first_left_out == 3u);
                CHECK(ps.rules[0].rule_id == 2 && ps.rules[1].rule_id == 4 && ps.rules[1].action == KARAMAZOV_ACT_BAN);
                remove(tmp_path);
            }
        }

        /* So is a line of 512 characters or more, but not a comment of that length, and a byte that ends a string */
        fp = new_file(tmp_path);
        CHECK(fp != NULL);
        if (fp != NULL) {
            fprintf(fp, "#%600s\nban|0|HTTP|*|*|*|0%c|\nban|0|*|*|", "", 0);
            for (int k = 0; k < 520; k++) {
                fputc('a', fp);
            }
            fprintf(fp, "|*|0\ndrop|0|SSH|*|*|*|0\n");
            fclose(fp);
            CHECK(policy_load(&ps, tmp_path) == 0);
            CHECK(ps.count == 1u && ps.left_out == 2u && ps.first_left_out == 2u && ps.rules[0].rule_id == 4);
            remove(tmp_path);
        }
        fp = new_file(tmp_path);
        CHECK(fp != NULL);
        if (fp != NULL) { /* more rules than there is room for */
            for (unsigned k = 0u; k < KARAMAZOV_MAX_POLICY_RULES + 2u; k++) {
                fprintf(fp, "alert|0|TLS|*|*|*|0\n");
            }
            fclose(fp);
            CHECK(policy_load(&ps, tmp_path) == 0 && ps.count == KARAMAZOV_MAX_POLICY_RULES && ps.left_out == 2u);
            CHECK(ps.first_left_out == KARAMAZOV_MAX_POLICY_RULES + 1u);
            remove(tmp_path);
        }
        CHECK(policy_load(&ps, "no-such-file.tmp") == -1 && ps.count == 0u);
    }

    /* Pathological O(N*M) wildcard glob check (must complete cleanly without match) */
    {
        policy_set_t glob_ps;
        policy_rule_t r;
        policy_init(&glob_ps);
        memset(&r, 0, sizeof(r));
        r.rule_id = 99;
        r.action = KARAMAZOV_ACT_BAN;
        snprintf(r.sni_pattern, sizeof(r.sni_pattern),
                 "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b");
        CHECK(policy_add_rule(&glob_ps, &r) == 0);

        memset(&res, 0, sizeof(res));
        memset(res.sni, 'a', 60u);
        res.sni[60] = 'c';
        res.sni[61] = '\0';
        CHECK(policy_match(&glob_ps, &res, &rule_id) == KARAMAZOV_ACT_ALLOW);
        CHECK(rule_id == -1);
    }
}

static uint16_t verify_checksum_sum(const uint8_t *buf, size_t len, uint32_t init) {
    uint32_t sum = init;
    for (size_t i = 0u; i + 1u < len; i += 2u) {
        sum += ((uint32_t)buf[i] << 8) | (uint32_t)buf[i + 1u];
    }
    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFu);
}

static void test_rst_build_and_enforcer_json(void) {
    uint8_t pkt[64];
    size_t out_len = 0u;
    const uint8_t src_bytes[4] = {192u, 0u, 2u, 10u};
    const uint8_t dst_bytes[4] = {203u, 0u, 113u, 20u};

    CHECK(rst_build_tcp(4u, src_bytes, dst_bytes, 51500u, 443u, 0x11223344u, 0x55667788u, pkt, sizeof(pkt), &out_len) == 0);
    CHECK(out_len == 40u);
    CHECK(pkt[0] == 0x45u);
    CHECK((((uint16_t)pkt[2] << 8) | pkt[3]) == 40u);
    CHECK(pkt[9] == 6u);
    CHECK(pkt[20u + 12u] == 0x50u);
    CHECK(pkt[20u + 13u] == 0x14u); /* RST | ACK */

    /* IPv4 header checksum verifies to 0 */
    CHECK(verify_checksum_sum(pkt, 20u, 0u) == 0u);

    /* TCP pseudo-header + TCP header checksum verifies to 0 */
    uint8_t pseudo[12];
    memcpy(pseudo + 0u, pkt + 12u, 4u);
    memcpy(pseudo + 4u, pkt + 16u, 4u);
    pseudo[8] = 0u;
    pseudo[9] = 6u;
    write_be16(pseudo + 10u, 20u);
    uint32_t psum = 0u;
    for (size_t i = 0u; i < 12u; i += 2u) {
        psum += ((uint32_t)pseudo[i] << 8) | (uint32_t)pseudo[i + 1u];
    }
    CHECK(verify_checksum_sum(pkt + 20u, 20u, psum) == 0u);

    /* enforcer_format_ban_json sanitization & IP validation */
    char json[256];
    CHECK(enforcer_format_ban_json("203.0.113.44", 900u,
                                   "bad\"host\\with\nctrl",
                                   json, sizeof(json)) == 0);
    CHECK(strstr(json, "\"ip\":\"203.0.113.44\"") != NULL);
    CHECK(strstr(json, "\"ttl\":900") != NULL);
    CHECK(strstr(json, "\"reason\":\"badhostwithctrl\"") != NULL);
    CHECK(json[strlen(json) - 1u] == '\n');

    CHECK(enforcer_format_ban_json("203.0.113.44;rm -rf /", 900u,
                                   "evil", json, sizeof(json)) == -1);
    CHECK(enforcer_format_ban_json("192.0.2.1\n", 900u,
                                   "evil", json, sizeof(json)) == -1);
}

/* A listener that behaves like the enforcer: accepts, reads one line, then hangs up. */
static int listen_unix(const char *path) {
    struct sockaddr_un addr;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    (void)unlink(path);
    if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 4) != 0) {
        return -1;
    }
    return fd;
}

static int read_one_and_hang_up(int listener, char *buf, size_t cap) {
    int conn = accept(listener, NULL, NULL);
    ssize_t n;

    if (conn < 0) {
        return -1;
    }
    n = read(conn, buf, cap - 1u);
    close(conn);
    buf[n > 0 ? n : 0] = '\0';
    return n > 0 ? 0 : -1;
}

static void test_ipc_link_repairs_itself(void) {
    char dir[] = "/tmp/kz-ipc-XXXXXX";
    char path[64];
    char got[64];
    ipc_link_t link;
    int srv;

    CHECK(mkdtemp(dir) != NULL);
    snprintf(path, sizeof(path), "%s/s.sock", dir);

    /* Nobody listens yet: the line is lost, and the next attempt waits its turn. */
    ipc_link_init(&link, -1, path);
    CHECK(link.fd == -1);
    CHECK(ipc_link_send(&link, "a\n", 1000u) == -1);
    srv = listen_unix(path);
    CHECK(srv >= 0);
    CHECK(ipc_link_send(&link, "b\n", 1000u + KARAMAZOV_IPC_RETRY_MS - 1u) == -1);
    CHECK(ipc_link_send(&link, "c\n", 1000u + KARAMAZOV_IPC_RETRY_MS) == 0);
    CHECK(read_one_and_hang_up(srv, got, sizeof(got)) == 0 && strcmp(got, "c\n") == 0);

    /* The receiver closed the idle connection: the next line still arrives. */
    CHECK(ipc_link_send(&link, "d\n", 20000u) == 0);
    CHECK(read_one_and_hang_up(srv, got, sizeof(got)) == 0 && strcmp(got, "d\n") == 0);

    /* The receiver restarted. */
    close(srv);
    srv = listen_unix(path);
    CHECK(srv >= 0);
    CHECK(ipc_link_send(&link, "e\n", 40000u) == 0);
    CHECK(read_one_and_hang_up(srv, got, sizeof(got)) == 0 && strcmp(got, "e\n") == 0);

    /* A receiver that never reads must not block the caller. */
    {
        size_t lost = 0u;
        for (int i = 0; i < 100000 && lost == 0u; i++) {
            lost += ipc_link_send(&link, "ffffffffffffffffffffffffffffffff\n", 60000u) != 0 ? 1u : 0u;
        }
        CHECK(lost == 1u);
        CHECK(link.fd >= 0);
    }

    ipc_link_close(&link);
    CHECK(link.fd == -1);
    close(srv);
    unlink(path);
    rmdir(dir);
}

static void set_addresses(parsed_packet_t *pkt, int family, const char *src, uint16_t sport,
                          const char *dst, uint16_t dport) {
    memset(pkt, 0, sizeof(*pkt));
    pkt->ip_version = family == AF_INET ? 4u : 6u;
    pkt->l4_proto = 6u;
    pkt->src_port = sport;
    pkt->dst_port = dport;
    CHECK(inet_pton(family, src, pkt->src_ip) == 1);
    CHECK(inet_pton(family, dst, pkt->dst_ip) == 1);
    memcpy(pkt->key.src_ip, pkt->src_ip, 16u);
    memcpy(pkt->key.dst_ip, pkt->dst_ip, 16u);
    pkt->key.src_port = sport;
    pkt->key.dst_port = dport;
    pkt->key.ip_version = pkt->ip_version;
    pkt->key.proto = 6u;
}

static const policy_own_t *g_own;

static const uint8_t *tcp_packet(flow_table_t *ft, parsed_packet_t *pkt, uint8_t flags, uint32_t seq, uint32_t ack) {
    static uint8_t frame[64];
    flow_entry_t *flow;

    memset(frame, 0, sizeof(frame));
    pkt->l4_offset = 34u;
    pkt->tcp_flags = flags;
    for (uint32_t i = 0u; i < 4u; i++) {
        frame[38u + i] = (uint8_t)(seq >> (24u - 8u * i));
        frame[42u + i] = (uint8_t)(ack >> (24u - 8u * i));
    }
    flow = flow_table_get_or_insert(ft, &pkt->key, 1u, NULL);
    policy_watch_peer(ft, flow, pkt, frame, g_own);
    return policy_ban_address(ft, flow, pkt, frame, g_own);
}

/* Whom a ban rule means in a whole connection from a to b: 1 for a, 2 for b, 0 for nobody. */
static int bans(int family, const char *a, uint16_t aport, const char *b, uint16_t bport) {
    parsed_packet_t there, back;
    flow_table_t *ft = flow_table_create(64u);
    const uint8_t *one, *two;

    CHECK(ft != NULL);
    if (ft == NULL) { return 0; }
    set_addresses(&there, family, a, aport, b, bport);
    set_addresses(&back, family, b, bport, a, aport);
    CHECK(tcp_packet(ft, &there, 0x02u, 0xFFFFFFFFu, 0u) == NULL);
    (void)tcp_packet(ft, &back, 0x12u, 5000u, 0u); /* its acknowledgement: the other side's number + 1 */
    one = tcp_packet(ft, &there, 0x18u, 0u, 5001u);
    two = tcp_packet(ft, &back, 0x18u, 5001u, 100u);
    flow_table_destroy(ft);
    CHECK((one == NULL) == (two == NULL));
    if (one == NULL) {
        return 0;
    }
    CHECK((one == there.dst_ip) == (two == back.src_ip));
    return one == there.src_ip ? 1 : 2;
}

static void test_ban_address(void) {
    parsed_packet_t in, out;
    flow_table_t *ft = flow_table_create(64u);

    /* The outside address, whichever side began. */
    CHECK(bans(AF_INET, "192.168.1.5", 50000u, "203.0.113.9", 443u) == 2);
    CHECK(bans(AF_INET, "203.0.113.9", 50000u, "192.168.1.5", 443u) == 1);
    /* Devices with public IPv6 addresses: the server's side, never the device. */
    CHECK(bans(AF_INET6, "2001:db8:1::5", 50000u, "2001:db8:2::9", 443u) == 2);
    CHECK(bans(AF_INET6, "2001:db8:1::5", 50000u, "2001:db8:2::9", 51413u) == 0);
    /* Local traffic and shared provider addresses are nobody to ban. */
    CHECK(bans(AF_INET, "192.168.1.5", 50000u, "10.0.0.2", 22u) == 0);
    CHECK(bans(AF_INET, "100.64.0.1", 50000u, "172.16.3.4", 22u) == 0);
    CHECK(bans(AF_INET6, "fd00::5", 50000u, "fe80::1", 443u) == 0);

    /* The address of this machine, whatever it is: the other side, if that is outside. */
    {
        static policy_own_t own;
        const uint8_t wan[4] = { 198u, 51u, 100u, 7u };
        g_own = &own;
        policy_own_add(&own, 4u, wan);
        CHECK(bans(AF_INET, "203.0.113.5", 40000u, "198.51.100.7", 443u) == 1);
        CHECK(bans(AF_INET, "198.51.100.7", 40000u, "203.0.113.5", 443u) == 2);
        CHECK(bans(AF_INET, "198.51.100.7", 40000u, "203.0.113.5", 51413u) == 2);
        CHECK(bans(AF_INET, "192.168.1.5", 40000u, "198.51.100.7", 443u) == 0);
        CHECK(bans(AF_INET, "192.168.1.5", 40000u, "203.0.113.5", 443u) == 2);
        for (size_t i = own.count; i < KARAMAZOV_OWN_MAX; i++) { policy_own_add(&own, 4u, wan); }
        CHECK(!own.incomplete);
        policy_own_add(&own, 4u, wan); /* not all are known: nobody */
        CHECK(own.incomplete && bans(AF_INET, "192.168.1.5", 40000u, "203.0.113.5", 443u) == 0);
        g_own = NULL;
    }

    /* Packets with a made-up source: whoever sent them never saw our side's number. */
    set_addresses(&in, AF_INET, "203.0.113.9", 50000u, "192.168.1.5", 80u);
    set_addresses(&out, AF_INET, "192.168.1.5", 80u, "203.0.113.9", 50000u);
    CHECK(ft != NULL);
    if (ft == NULL) { return; }
    CHECK(tcp_packet(ft, &in, 0x18u, 1u, 1u) == NULL); /* one packet with a name, no connection */
    CHECK(tcp_packet(ft, &out, 0x04u, 1u, 0u) == NULL);
    CHECK(tcp_packet(ft, &in, 0x02u, 7u, 0u) == NULL);
    CHECK(tcp_packet(ft, &out, 0x12u, 9000u, 8u) == NULL);
    CHECK(tcp_packet(ft, &in, 0x18u, 8u, 0u) == NULL);
    CHECK(tcp_packet(ft, &in, 0x18u, 8u, 9000u) == NULL);
    CHECK(tcp_packet(ft, &in, 0x18u, 8u, 9002u) == NULL);
    CHECK(tcp_packet(ft, &in, 0x08u, 8u, 9001u) == NULL); /* no ACK flag: the number means nothing */
    CHECK(tcp_packet(ft, &in, 0x14u, 8u, 9001u) == NULL);
    CHECK(tcp_packet(ft, &out, 0x12u, 9000u, 8u) == NULL); /* sent again */
    CHECK(tcp_packet(ft, &in, 0x18u, 8u, 9001u) == in.src_ip);
    CHECK(tcp_packet(ft, &out, 0x12u, 9000u, 8u) == out.dst_ip); /* and a late copy changes nothing */
    CHECK(tcp_packet(ft, &in, 0x18u, 9u, 9001u + 0xFFFFu) == in.src_ip);
    /* One in an open connection: no ban from there on, and a new connection counts again. */
    CHECK(tcp_packet(ft, &in, 0x18u, 8u, 9001u + 0x10000u) == NULL);
    CHECK(tcp_packet(ft, &in, 0x18u, 8u, 9001u) == NULL);
    CHECK(tcp_packet(ft, &out, 0x18u, 9001u, 8u) == NULL);
    CHECK(tcp_packet(ft, &in, 0x02u, 7u, 0u) == NULL);
    CHECK(tcp_packet(ft, &out, 0x12u, 12000u, 8u) == NULL);
    CHECK(tcp_packet(ft, &in, 0x18u, 8u, 9001u) == NULL);
    CHECK(tcp_packet(ft, &in, 0x18u, 8u, 12001u) == in.src_ip);

    /* UDP: the name comes in the first packet (QUIC, DNS). */
    in.l4_proto = out.l4_proto = 17u;
    CHECK(tcp_packet(ft, &in, 0x18u, 8u, 12001u) == NULL);
    CHECK(tcp_packet(ft, &out, 0x18u, 8u, 12001u) == NULL);
    flow_table_destroy(ft);
}

static void test_flow_actions(void) {
    parsed_packet_t pkt = { .l4_proto = 6u };
    flow_entry_t flow;

    /* One report per flow and action, then one a minute. */
    memset(&flow, 0, sizeof(flow));
    CHECK(policy_should_report(&flow, KARAMAZOV_ACT_ALLOW, 5u) == 0);
    CHECK(policy_should_report(&flow, KARAMAZOV_ACT_ALERT, 10u) == 1);
    CHECK(policy_should_report(&flow, KARAMAZOV_ACT_ALERT, 20u) == 0);
    CHECK(policy_should_report(&flow, KARAMAZOV_ACT_BAN, 30u) == 1);
    CHECK(policy_should_report(&flow, KARAMAZOV_ACT_BAN, 30u + KARAMAZOV_REPORT_AGAIN_MS - 1u) == 0);
    CHECK(policy_should_report(&flow, KARAMAZOV_ACT_BAN, 30u + KARAMAZOV_REPORT_AGAIN_MS) == 1);

    /* A reset is never answered with a reset: the capture also sees the ones we send. */
    pkt.tcp_flags = 0x18u;
    CHECK(policy_should_reset(&pkt, KARAMAZOV_ACT_DROP_RST) == 1);
    CHECK(policy_should_reset(&pkt, KARAMAZOV_ACT_ALERT) == 0);
    pkt.tcp_flags = 0x14u;
    CHECK(policy_should_reset(&pkt, KARAMAZOV_ACT_DROP_RST) == 0);
    CHECK(policy_should_reset(&pkt, KARAMAZOV_ACT_BAN) == 0);

    /* Skip the bulk of an identified encrypted flow, but not one that must be cut. */
    memset(&flow, 0, sizeof(flow));
    flow.master_proto = 91u;
    flow.detection_done = 1u;
    flow.packets = KARAMAZOV_INSPECT_PACKETS;
    CHECK(policy_needs_inspection(&flow) == 1);
    flow.packets++;
    CHECK(policy_needs_inspection(&flow) == 0);
    flow.action = (uint8_t)KARAMAZOV_ACT_DROP_RST;
    CHECK(policy_needs_inspection(&flow) == 1);
    flow.action = 0u;
    /* Anything else that no rule is about, too. dpi_engine_begins_again() finds later requests with another name. */
    flow.master_proto = 7u;
    CHECK(policy_needs_inspection(&flow) == 0);
    flow.action = (uint8_t)KARAMAZOV_ACT_ALERT; /* what nDPI learns later may matter */
    CHECK(policy_needs_inspection(&flow) == 1);
    flow.action = 0u;
    flow.master_proto = 5u; /* every request of a DNS connection has another name */
    CHECK(policy_needs_inspection(&flow) == 1);

    /* Both directions count together, and a rule that one of them met holds for the other. */
    {
        flow_entry_t peer;
        memset(&peer, 0, sizeof(peer));
        memset(&flow, 0, sizeof(flow));
        flow.peer = &peer;
        peer.peer = &flow;
        flow.packets = 1u;
        peer.packets = KARAMAZOV_INSPECT_PACKETS - 1u;
        CHECK(policy_needs_inspection(&flow) == 1);
        peer.packets++;
        CHECK(policy_needs_inspection(&flow) == 0);
        CHECK(policy_needs_inspection(&peer) == 0);
        peer.action = (uint8_t)KARAMAZOV_ACT_DROP_RST;
        CHECK(policy_needs_inspection(&flow) == 1);
    }
}

static void test_packet_parse_fragments(void) {
    uint8_t v4[14u + 20u + 24u];
    uint8_t v6[14u + 40u + 8u + 24u];
    parsed_packet_t out;

    memset(v4, 0, sizeof(v4));
    v4[12] = 0x08u;
    v4[14] = 0x45u;
    v4[17] = 44u;
    v4[23] = 6u;
    v4[14u + 20u + 12u] = 0x50u;
    v4[20] = 0x20u; /* first fragment: more to come */
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, v4, sizeof(v4), &out) == 0);
    v4[21] = 1u;    /* a later one: its data is not a TCP header */
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, v4, sizeof(v4), &out) == -1);

    memset(v6, 0, sizeof(v6));
    v6[12] = 0x86u;
    v6[13] = 0xDDu;
    v6[14] = 0x60u;
    v6[19] = 32u;
    v6[20] = 44u;
    v6[54] = 6u;
    v6[57] = 1u; /* offset 0, more fragments */
    v6[14u + 40u + 8u + 12u] = 0x50u;
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, v6, sizeof(v6), &out) == 0);
    v6[57] = 8u;
    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, v6, sizeof(v6), &out) == -1);
}

/* Random and mutated frames through the whole chain; the sanitizers catch any bad access. */
static void test_random_frames_through_the_chain(void) {
    static const uint8_t hello[] = {
        0x16, 0x03, 0x01, 0x00, 0x43, 0x01, 0x00, 0x00, 0x3F, 0x03, 0x03 };
    uint32_t x = 2463534242u;
    flow_table_t *ft = flow_table_create(64u);
    dpi_engine_t *eng = dpi_engine_create();
    size_t parsed = 0u;

    CHECK(ft != NULL && eng != NULL);
    flow_table_set_free_cb(ft, dpi_engine_free_flow);
    for (int round = 0; round < 60000; round++) {
        size_t len = 14u + (size_t)(round % 180);
        uint8_t *frame = malloc(len); /* exact size, so one byte too far is seen */
        parsed_packet_t pkt;

        CHECK(frame != NULL);
        for (size_t i = 0u; i < len; i++) {
            x ^= x << 13; x ^= x >> 17; x ^= x << 5;
            frame[i] = (uint8_t)x;
        }
        if (round % 4 != 0 && len >= 54u) { /* mostly plausible IPv4 TCP or UDP */
            uint16_t total = (uint16_t)(len - 14u);
            frame[12] = 0x08u; frame[13] = 0x00u;
            frame[14] = 0x45u;
            frame[16] = (uint8_t)(total >> 8); frame[17] = (uint8_t)total;
            frame[20] = 0u; frame[21] = 0u;
            frame[23] = (round % 2) != 0 ? 6u : 17u;
            if ((round % 2) != 0) {
                frame[46] = 0x50u;
                if (len >= 54u + sizeof(hello)) {
                    memcpy(frame + 54u, hello, sizeof(hello));
                    frame[54u + (x % sizeof(hello))] ^= (uint8_t)(x >> 8);
                }
            } else {
                uint16_t ulen = (uint16_t)(total - 20u);
                frame[37] = 53u; frame[36] = 0u;
                frame[38] = (uint8_t)(ulen >> 8); frame[39] = (uint8_t)ulen;
            }
        }
        if (parse_frame(KARAMAZOV_LINK_ETHERNET, frame, (uint32_t)len, &pkt) == 0) {
            dpi_result_t res;
            flow_entry_t *flow = flow_table_get_or_insert(ft, &pkt.key, (uint64_t)round, NULL);
            parsed++;
            CHECK(flow != NULL);
            (void)dpi_engine_inspect(eng, flow, &pkt, frame, (uint64_t)round, &res);
            {
                flow_entry_t any = { .peer_state = (uint8_t)(round % 5) };
                policy_watch_peer(ft, &any, &pkt, frame, NULL);
                (void)policy_ban_address(ft, &any, &pkt, frame, NULL);
            }
        }
        free(frame);
    }
    CHECK(parsed > 10000u);
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
}

/* Frames of every kind of interface: the same packet, whatever is before it. */
static void test_link_types(void) {
    static const uint8_t ppp[] = { 0xFFu, 3u, 0u, 0x21u }, ppp_short[] = { 0u, 0x21u }, loop[] = { 0u, 0u, 0u, 2u };
    static const uint8_t ethernet[] = { 2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00 };
    static const uint8_t pppoe[] = { 2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x88, 0x64, 0x11, 0, 0, 9, 0, 46, 0, 0x21 };
    static const uint8_t cooked[] = { 0, 0, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0, 0x08, 0x00 };
    static const uint8_t cooked2[] = { 0x08, 0x00, 0, 0, 0, 0, 0, 3, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0 };
    const uint32_t family = 2u;
    const struct { int link; const void *head; uint32_t len; } kinds[] = {
        { KARAMAZOV_LINK_ETHERNET, ethernet, sizeof(ethernet) }, { KARAMAZOV_LINK_ETHERNET, pppoe, sizeof(pppoe) },
        { 0, &family, 4u }, { 9, ppp, sizeof(ppp) }, { 9, ppp_short, sizeof(ppp_short) }, { 12, "", 0u }, { 14, "", 0u },
        { 101, "", 0u }, { 51, pppoe + 14, 8u }, { 108, loop, sizeof(loop) }, { 113, cooked, sizeof(cooked) },
        { 276, cooked2, sizeof(cooked2) } };
    uint8_t whole[128], frame[128];
    parsed_packet_t want, got;
    size_t n = build_vlan_ipv4_tcp_frame(whole, 0u, 5u, 44u, 5u, 40000u, 443u, 0x18u, (const uint8_t *)"abcd", 4u);

    CHECK(parse_frame(KARAMAZOV_LINK_ETHERNET, whole, (uint32_t)n, &want) == 0);
    for (size_t i = 0u; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
        uint32_t len = kinds[i].len + 44u;
        CHECK(parse_knows_link(kinds[i].link) == 1);
        memcpy(frame, kinds[i].head, kinds[i].len);
        memcpy(frame + kinds[i].len, whole + 18u, 44u);
        CHECK(parse_frame(kinds[i].link, frame, len, &got) == 0);
        CHECK(memcmp(&got.key, &want.key, sizeof(got.key)) == 0);
        CHECK(got.payload_len == 4u && memcmp(frame + got.payload_offset, "abcd", 4u) == 0);
        for (uint32_t cut = 0u; cut < kinds[i].len + 40u; cut++) {
            CHECK(parse_frame(kinds[i].link, frame, cut, &got) == -1);
        }
    }
    CHECK(parse_knows_link(105) == 0); /* 802.11 */
    CHECK(parse_frame(105, frame, 100u, &got) == -1);
}

/* Two directions of a connection know each other and share what nDPI keeps, whichever goes first. */
static void test_flow_table_peers(void) {
    for (int first = 0; first < 2; first++) {
        flow_table_t *ft = flow_table_create(3u);
        flow_key_t there = make_ipv4_key(1u, 0u), back = there, other = make_ipv4_key(2u, 0u), third = make_ipv4_key(3u, 0u);
        flow_entry_t *a, *b;
        void *kept;
        int is_new;

        memcpy(back.src_ip, there.dst_ip, 16u);
        memcpy(back.dst_ip, there.src_ip, 16u);
        back.src_port = there.dst_port;
        back.dst_port = there.src_port;
        CHECK(ft != NULL);
        g_free_cb_calls = 0u;
        flow_table_set_free_cb(ft, test_free_cb);
        a = flow_table_get_or_insert(ft, first ? &back : &there, 1u, &is_new);
        CHECK(a->peer == NULL);
        CHECK(flow_table_get_or_insert(ft, &other, 2u, &is_new)->peer == NULL);
        b = flow_table_get_or_insert(ft, first ? &there : &back, 3u, &is_new);
        CHECK(a->peer == b && b->peer == a);
        a->ndpi_flow = kept = malloc(1u);
        (void)flow_table_get_or_insert(ft, &third, 4u, &is_new); /* pushes a out */
        CHECK(b->peer == NULL && b->ndpi_flow == kept && g_free_cb_calls == 0u);
        CHECK(flow_table_sweep_idle(ft, 100u, 10u) == 3u);
        CHECK(g_free_cb_calls == 1u);
        flow_table_destroy(ft);
        CHECK(g_free_cb_calls == 1u);
    }
}

/* Checksums over the pseudo header, for packets that end a connection. */
static void test_end_of_connection_packets(void) {
    uint8_t src[16] = { 0x20, 1, 0xd, 0xb8, 1 }, dst[16] = { 0x20, 1, 0xd, 0xb8, 2 }, quic[QUIC_CLOSE_BYTES], pkt[KARAMAZOV_RST_MAX_LEN];

    memset(quic, 0xA7, sizeof(quic));
    for (int v6 = 0; v6 < 2; v6++) {
        uint8_t version = v6 ? 6u : 4u;
        size_t head = v6 ? 40u : 20u, len = 0u;
        for (int udp = 0; udp < 2; udp++) {
            size_t l4 = udp ? 8u + QUIC_CLOSE_BYTES : 20u;
            uint32_t sum = (udp ? 17u : 6u) + (uint32_t)l4;
            for (size_t cap = 0u; cap < head + l4; cap++) {
                CHECK((udp ? rst_build_quic(version, src, dst, 443u, 50000u, quic, pkt, cap, &len)
                           : rst_build_tcp(version, src, dst, 443u, 50000u, 1u, 2u, pkt, cap, &len)) == -1);
            }
            CHECK((udp ? rst_build_quic(version, src, dst, 443u, 50000u, quic, pkt, sizeof(pkt), &len)
                       : rst_build_tcp(version, src, dst, 443u, 50000u, 1u, 2u, pkt, sizeof(pkt), &len)) == 0);
            CHECK(len == head + l4 && pkt[0] == (v6 ? 0x60u : 0x45u));
            CHECK(memcmp(pkt + (v6 ? 8 : 12), src, v6 ? 16u : 4u) == 0 && memcmp(pkt + (v6 ? 24 : 16), dst, v6 ? 16u : 4u) == 0);
            for (size_t i = v6 ? 8u : 12u; i < head; i += 2u) {
                sum += ((uint32_t)pkt[i] << 8) | pkt[i + 1u];
            }
            CHECK(verify_checksum_sum(pkt + head, l4, sum) == 0u);
        }
    }
}

#ifdef KARAMAZOV_QUIC
/* A QUIC connection to blocked.example whose ClientHello comes in two packets: name, action, and the packets that end it. */
static void test_quic_name_and_end(void) {
    static const uint8_t one[] = {
        0xc2, 0x00, 0x00, 0x00, 0x01, 0x08, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x03, 0x01, 0x02, 0x03, 0x00, 0x40,
        0x41, 0xe4, 0x60, 0x35, 0x52, 0xb6, 0x10, 0x5a, 0xfa, 0x81, 0xc0, 0xc7, 0x74, 0x6d, 0xb1, 0x3e, 0xfe, 0x65, 0x6a, 0x74,
        0xf7, 0xcf, 0x6c, 0x99, 0x05, 0x53, 0x12, 0x69, 0xe1, 0xcc, 0xc0, 0x0b, 0x75, 0xc4, 0x4f, 0xaa, 0x70, 0x4f, 0xcf, 0xaf,
        0x43, 0x64, 0xe7, 0x88, 0xb6, 0xa1, 0x67, 0x28, 0x3d, 0xbf, 0xb0, 0xac, 0xcf, 0x6a, 0x6b, 0x0c, 0xcc, 0x0f, 0xa6, 0xdd,
        0xeb, 0xc3, 0xa3, 0x9e, 0x73, 0xd8
    };
    static const uint8_t two[] = {
        0xc6, 0x00, 0x00, 0x00, 0x01, 0x08, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x03, 0x01, 0x02, 0x03, 0x00, 0x40,
        0x38, 0xcc, 0xc9, 0xf0, 0xb1, 0xdf, 0xb5, 0x3f, 0x92, 0xa5, 0x94, 0x02, 0xd6, 0xc9, 0x5f, 0x89, 0xbd, 0x7a, 0x99, 0x8d,
        0x67, 0x2d, 0xfa, 0x03, 0x98, 0x13, 0xa2, 0xc4, 0x85, 0x7f, 0x72, 0xf0, 0x96, 0x1c, 0x6b, 0x2d, 0xe6, 0x62, 0x1f, 0xf1,
        0x27, 0x83, 0x93, 0xf4, 0x27, 0x2e, 0x9a, 0xd1, 0xa1, 0xad, 0xdf, 0xff, 0x93, 0x34, 0xab, 0xaa, 0x14
    };
    static const uint8_t pc[16] = { 192, 0, 2, 10 }, server[16] = { 198, 51, 100, 7 };
    dpi_engine_t *eng = dpi_engine_create();
    flow_table_t *ft = flow_table_create(16u);
    uint8_t frame[28u + 512u], quic[QUIC_CLOSE_BYTES];
    parsed_packet_t pkt;
    dpi_result_t res;
    flow_entry_t *flow = NULL;
    size_t len;
    int is_new;

    CHECK(eng != NULL && ft != NULL);
    flow_table_set_free_cb(ft, dpi_engine_free_flow);
    for (int i = 0; i < 2; i++) {
        const uint8_t *data = i ? two : one;
        size_t size = i ? sizeof(two) : sizeof(one);
        memset(frame, 0, 28u);
        frame[0] = 0x45u;
        write_be16(frame + 2u, (uint16_t)(28u + size));
        frame[9] = 17u;
        memcpy(frame + 12u, pc, 4u);
        memcpy(frame + 16u, server, 4u);
        write_be16(frame + 20u, 50000u);
        write_be16(frame + 22u, 443u);
        write_be16(frame + 24u, (uint16_t)(8u + size));
        memcpy(frame + 28u, data, size);
        CHECK(parse_frame(101, frame, (uint32_t)(28u + size), &pkt) == 0);
        flow = flow_table_get_or_insert(ft, &pkt.key, 1u, &is_new);
        CHECK(dpi_engine_begins_again(eng, flow, &pkt, frame) == 1);
        CHECK(dpi_engine_inspect(eng, flow, &pkt, frame, 1u, &res) == 0);
        CHECK(strcmp(res.app_name, "QUIC") == 0 && res.quic_begins == 1u);
        CHECK(strcmp(res.sni, i ? "blocked.example" : "") == 0);
    }
    for (int to_server = 0; to_server < 2; to_server++) {
        CHECK(dpi_engine_quic_close(eng, flow, to_server, quic) == 0);
        CHECK((quic[0] & 0xF0u) == 0xC0u && quic[4] == 1u && quic[5] == (to_server ? 8u : 3u));
        CHECK(rst_build_quic(4u, to_server ? pc : server, to_server ? server : pc, 1u, 2u, quic, frame, sizeof(frame), &len) == 0);
        CHECK(len == KARAMAZOV_RST_IPV4_QUIC_LEN);
    }
    /* Our own packet, which the capture shows us too, is not answered with another one. */
    CHECK(rst_build_quic(4u, pc, server, 50000u, 443u, quic, frame, sizeof(frame), &len) == 0);
    CHECK(parse_frame(101, frame, (uint32_t)len, &pkt) == 0);
    flow = flow_table_get_or_insert(ft, &pkt.key, 1u, &is_new);
    CHECK(is_new == 0 && dpi_engine_inspect(eng, flow, &pkt, frame, 1u, &res) == 0 && res.quic_begins == 0u);
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
}
#endif

int main(void) {
#ifdef KARAMAZOV_QUIC
    test_quic_name_and_end();
#endif
    test_link_types();
    test_flow_table_peers();
    test_end_of_connection_packets();
    test_flow_table_capacity_and_lru_eviction();
    test_flow_table_evict_oldest();
    test_flow_memory_limit();
    test_flow_table_lru_refresh();
    test_flow_table_sweep_idle();
    test_packet_parse_bounds_and_invalid();
    test_packet_parse_valid_vlan_ipv4_tcp();
    test_packet_parse_ipv6_ext_depth();
    test_task1_reviewer_edge_cases();
    test_shannon_entropy_lut();
    test_dpi_engine_inspect();
    test_names_over_several_segments();
    test_ended_connections();
    test_dns_over_tcp();
    test_rules_for_protocols();
    test_policy_load_and_match();
    test_rst_build_and_enforcer_json();
    test_ipc_link_repairs_itself();
    test_ban_address();
    test_flow_actions();
    test_packet_parse_fragments();
    test_random_frames_through_the_chain();
    run_flow_table_benchmark();

    printf("Summary: %d checks, %d failures\n", g_checks, g_failures);
    return (g_failures == 0) ? 0 : 1;
}
