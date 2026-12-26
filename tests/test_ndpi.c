/* karamazov-dpid with the real nDPI library: plain TLS, HTTP and DNS must be recognised with the server name.
 * Built by "make -C daemon/karamazov-dpid test-ndpi". */
#include "dpi_engine.h"
#include "flow_table.h"
#include "packet_parse.h"
#include "policy.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *put16(uint8_t *p, unsigned v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
    return p + 2;
}

static size_t client_hello(uint8_t *out, const char *name) {
    size_t n = strlen(name), ext = n + 9u, body = 2u + 32u + 1u + 4u + 2u + 2u + ext;
    uint8_t *p = out;
    *p++ = 0x16;
    p = put16(put16(p, 0x0301), (unsigned)(body + 4u));
    *p++ = 1;
    *p++ = 0;
    p = put16(put16(p, (unsigned)body), 0x0303);
    for (int i = 0; i < 32; i++) {
        *p++ = (uint8_t)(i * 7 + 3);
    }
    *p++ = 0;
    p = put16(put16(p, 2), 0x1301);
    p = put16(p, 0x0100);
    p = put16(put16(put16(put16(p, (unsigned)ext), 0), (unsigned)(n + 5u)), (unsigned)(n + 3u));
    *p++ = 0;
    p = put16(p, (unsigned)n);
    memcpy(p, name, n);
    return (size_t)(p - out) + n;
}

static size_t frame(uint8_t *f, int proto, unsigned port, int back, unsigned flags, const uint8_t *data, size_t len) {
    static const uint8_t pc[4] = { 192, 0, 2, 10 }, server[4] = { 198, 51, 100, 7 };
    size_t head = proto == 6 ? 20u : 8u;
    uint8_t *ip = f + 14, *l4 = ip + 20;
    memset(f, 0, 14u + 20u + head);
    put16(f + 12, 0x0800);
    ip[0] = 0x45;
    put16(ip + 2, (unsigned)(20u + head + len));
    ip[8] = 64;
    ip[9] = (uint8_t)proto;
    memcpy(ip + 12, back ? server : pc, 4);
    memcpy(ip + 16, back ? pc : server, 4);
    put16(l4, back ? port : 40000);
    put16(l4 + 2, back ? 40000 : port);
    if (proto == 6) {
        l4[7] = l4[11] = flags == 2u ? 0 : 1; /* sequence numbers after the handshake */
        l4[12] = 0x50;
        l4[13] = (uint8_t)flags;
        put16(l4 + 14, 1000);
    } else {
        put16(l4 + 4, (unsigned)(8u + len));
    }
    if (len > 0u) {
        memcpy(l4 + head, data, len);
    }
    return 34u + head + len;
}

static int recognised(const char *what, int proto, unsigned port, const uint8_t *data, size_t len, const char *app, const char *name) {
    uint8_t f[2048];
    dpi_result_t res;
    parsed_packet_t pkt;
    int is_new;
    static const unsigned handshake[3][2] = { { 0, 0x02 }, { 1, 0x12 }, { 0, 0x10 } };
    dpi_engine_t *eng = dpi_engine_create();
    flow_table_t *ft = flow_table_create(16);
    if (eng == NULL || ft == NULL) {
        abort();
    }
    flow_table_set_free_cb(ft, dpi_engine_free_flow);
    memset(&res, 0, sizeof(res));
    for (int i = proto == 6 ? 0 : 3; i < 4; i++) {
        size_t n = i < 3 ? frame(f, proto, port, (int)handshake[i][0], handshake[i][1], NULL, 0)
                         : frame(f, proto, port, 0, 0x18, data, len);
        flow_entry_t *flow;
        if (parse_frame(KARAMAZOV_LINK_ETHERNET, f, (uint32_t)n, &pkt) != 0) {
            abort();
        }
        flow = flow_table_get_or_insert(ft, &pkt.key, 1000u + (uint64_t)i, &is_new);
        if (dpi_engine_inspect(eng, flow, &pkt, f, 1000u + (uint64_t)i, &res) != 0) {
            abort();
        }
    }
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
    int ok = strstr(res.app_name, app) != NULL && strcmp(res.sni, name) == 0;
    printf("%s %s: application \"%s\", name \"%s\"\n", ok ? "ok  " : "FAIL", what, res.app_name, res.sni);
    return ok ? 0 : 1;
}

/* A TLS message in parts, then a packet of the same connection behind an IPv6 header that nDPI does not skip.
 * nDPI must still release what it stored: the address sanitizer fails the test otherwise. */
static void unusual_ipv6_header(unsigned header, const uint8_t *hello) {
    dpi_engine_t *eng = dpi_engine_create();
    flow_table_t *ft = flow_table_create(16);
    if (eng == NULL || ft == NULL) {
        abort();
    }
    flow_table_set_free_cb(ft, dpi_engine_free_flow);
    for (int i = 0; i < 3; i++) {
        uint8_t f[256];
        uint8_t *ip = f + 14, *l4 = ip + 40;
        size_t len = i == 1 ? 40u : 0u, extra = i == 2 ? 8u : 0u;
        parsed_packet_t pkt;
        dpi_result_t res;
        int is_new;
        memset(f, 0, sizeof(f));
        put16(f + 12, 0x86dd);
        ip[0] = 0x60;
        put16(ip + 4, (unsigned)(extra + 20u + len));
        ip[6] = (uint8_t)(extra != 0u ? header : 6u);
        ip[7] = 64;
        put16(put16(ip + 8, 0x2001), 0x0db8);
        ip[23] = 1;
        put16(put16(ip + 24, 0x2001), 0x0db8);
        ip[39] = 2;
        if (extra != 0u) {
            l4[0] = 6;
            l4 += 8;
        }
        put16(put16(l4, 40000), 443);
        l4[12] = 0x50;
        l4[13] = i == 0 ? 0x02 : 0x10;
        memcpy(l4 + 20, hello, len);
        if (parse_frame(KARAMAZOV_LINK_ETHERNET, f, (uint32_t)(14u + 40u + extra + 20u + len), &pkt) != 0 || pkt.l4_proto != 6u ||
            dpi_engine_inspect(eng, flow_table_get_or_insert(ft, &pkt.key, 1000u, &is_new), &pkt, f, 1000u, &res) != 0) {
            abort();
        }
    }
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
    printf("ok   IPv6 header %u inside a TLS connection\n", header);
}

/* What nDPI stored for a connection in the middle of a TLS message is released, once, when the flow is forgotten. */
static void forgotten_flow(const uint8_t *hello) {
    dpi_engine_t *eng = dpi_engine_create();
    flow_table_t *ft = flow_table_create(16);
    uint8_t f[2048];
    parsed_packet_t pkt;
    dpi_result_t res;
    int is_new;
    flow_entry_t *flow;
    if (eng == NULL || ft == NULL || parse_frame(KARAMAZOV_LINK_ETHERNET, f, (uint32_t)frame(f, 6, 443, 0, 0x18, hello, 40), &pkt) != 0) {
        abort();
    }
    flow_table_set_free_cb(ft, dpi_engine_free_flow);
    flow = flow_table_get_or_insert(ft, &pkt.key, 1000u, &is_new);
    if (dpi_engine_inspect(eng, flow, &pkt, f, 1000u, &res) != 0 || flow->ndpi_flow == NULL) {
        abort();
    }
    dpi_engine_forget_flow(flow);
    dpi_engine_forget_flow(flow);
    dpi_engine_forget_flow(NULL);
    if (flow->ndpi_flow != NULL || flow_table_get_or_insert(ft, &pkt.key, 1001u, &is_new) != flow || is_new) {
        abort();
    }
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
    printf("ok   forgotten flow\n");
}

/* Unfinished TLS starts make nDPI store the most. What it holds is counted, and returns to nothing with the flows. */
static int counted_memory(const uint8_t *hello) {
    enum { FLOWS = 500 };
    dpi_engine_t *eng = dpi_engine_create();
    flow_table_t *ft = flow_table_create(FLOWS);
    uint8_t f[2048];
    dpi_result_t res;
    int is_new;
    size_t full, left;
    if (eng == NULL || ft == NULL || dpi_engine_flow_memory(eng) != 0u) {
        abort();
    }
    flow_table_set_free_cb(ft, dpi_engine_free_flow);
    for (unsigned i = 0; i < FLOWS; i++) {
        parsed_packet_t pkt;
        size_t n = frame(f, 6, 443, 0, 0x18, hello, 40);
        put16(f + 34, 10000u + i);
        if (parse_frame(KARAMAZOV_LINK_ETHERNET, f, (uint32_t)n, &pkt) != 0 ||
            dpi_engine_inspect(eng, flow_table_get_or_insert(ft, &pkt.key, 1000u, &is_new), &pkt, f, 1000u, &res) != 0) {
            abort();
        }
    }
    full = dpi_engine_flow_memory(eng);
    while (flow_table_evict_oldest(ft)) {
    }
    left = dpi_engine_flow_memory(eng);
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
    int ok = full > FLOWS * 1024u && left < full / 50u;
    printf("%s flow memory: %zu bytes for %d flows, %zu after them\n", ok ? "ok  " : "FAIL", full, (int)FLOWS, left);
    return ok ? 0 : 1;
}

/* A ClientHello in two segments and from port 53, where nDPI 4.8 finds no name. */
static int split_hello(const uint8_t *hello, size_t n) {
    static const unsigned ports[] = { 40000u, 53u, 5353u };
    dpi_engine_t *eng = dpi_engine_create();
    flow_table_t *ft = flow_table_create(1024);
    dpi_result_t res;
    parsed_packet_t pkt;
    uint8_t f[2048];
    int bad = 0, is_new;
    if (eng == NULL || ft == NULL) { return 1; }
    flow_table_set_free_cb(ft, dpi_engine_free_flow);
    for (size_t p = 0u; p < 3u; p++) {
        for (size_t cut = 1u; cut < n; cut += 9u) {
            for (int part = 0; part < 3; part++) {
                size_t from = part == 2 ? cut : 0u, len = part == 0 ? 0u : part == 1 ? cut : n - cut;
                len = frame(f, 6, 443, 0, part == 0 ? 2u : 0x18u, hello + from, len);
                put16(f + 34, ports[p]);
                f[29] = (uint8_t)(cut + 1u);
                put16(f + 40, part == 0 ? 0u : (unsigned)(1u + from));
                if (parse_frame(KARAMAZOV_LINK_ETHERNET, f, (uint32_t)len, &pkt) != 0 ||
                    dpi_engine_inspect(eng, flow_table_get_or_insert(ft, &pkt.key, 1000u, &is_new), &pkt, f, 1000u, &res) != 0) {
                    return 1;
                }
            }
            bad += strcmp(res.sni, "tls.example") != 0;
        }
    }
    printf("%s names over two segments: %d not found\n", bad == 0 ? "ok  " : "FAIL", bad);
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
    return bad;
}

/* A SYN and a ClientHello that the server never gets, far away in the sequence numbers, and packets until the connection
 * is no longer inspected. The request that follows must be looked at. */
static int request_after_made_up_tls(const uint8_t *hello, size_t n) {
    static const char request[] = "GET / HTTP/1.1\r\nHost: web.example\r\n\r\n";
    const struct { unsigned seq; uint8_t flags; const void *data; size_t len; int times; } steps[] = {
        { 0x2000u, 2u, "", 0u, 1 }, { 0x1000u, 2u, "", 0u, 1 }, { 0x1000u, 0x18u, hello, n, 1 },
        { 0x1001u, 0x18u, "\x17\3\3\0\5abcde", 10u, 70 }, { 0x2000u, 0x18u, request, sizeof(request) - 1u, 1 } };
    dpi_engine_t *eng = dpi_engine_create();
    flow_table_t *ft = flow_table_create(1024);
    dpi_result_t res;
    uint8_t f[2048];
    int is_new, seen = 0;
    if (eng == NULL || ft == NULL) { return 1; }
    flow_table_set_free_cb(ft, dpi_engine_free_flow);
    for (size_t s = 0u; s < 5u; s++) {
        for (int i = 0; i < steps[s].times; i++) {
            size_t len = frame(f, 6, 443, 0, steps[s].flags, steps[s].data, steps[s].len);
            parsed_packet_t pkt;
            flow_entry_t *flow;
            put16(f + 38, steps[s].seq);
            if (parse_frame(KARAMAZOV_LINK_ETHERNET, f, (uint32_t)len, &pkt) != 0) { return 1; }
            flow = flow_table_get_or_insert(ft, &pkt.key, 1000u, &is_new);
            flow->packets++;
            seen = 0;
            if (policy_needs_inspection(flow) || dpi_engine_begins_again(eng, flow, &pkt, f)) {
                if (dpi_engine_inspect(eng, flow, &pkt, f, 1000u, &res) != 0) { return 1; }
                seen = strcmp(res.sni, "web.example") == 0;
            }
        }
    }
    printf("%s request after a made-up ClientHello\n", seen ? "ok  " : "FAIL");
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
    return !seen;
}

/* After a reset by this program, the next connection on the same ports is judged by its own name. */
static int same_ports_after_reset(void) {
    dpi_engine_t *eng = dpi_engine_create();
    flow_table_t *ft = flow_table_create(1024);
    dpi_result_t res;
    uint8_t f[2048], hello[512];
    int is_new, bad = 0;
    if (eng == NULL || ft == NULL) { return 1; }
    flow_table_set_free_cb(ft, dpi_engine_free_flow);
    for (int turn = 0; turn < 4; turn++) {
        const char *name = turn % 2 ? "other.example" : "video.example";
        size_t n = client_hello(hello, name), at[5] = { 0u, 0u, 60u, 60u, n };
        for (int i = 0; i < 4; i++) { /* SYN and two parts, and between them a SYN that the server ignores */
            size_t len = frame(f, 6, 443, 0, i % 2 == 0 ? 2u : 0x18u, hello + at[i], i % 2 == 0 ? 0u : at[i + 1] - at[i]);
            parsed_packet_t pkt;
            flow_entry_t *flow;
            put16(f + 38, ((unsigned)turn << 8) + (i == 2 ? 32u : 0u));
            put16(f + 40, i == 0 ? 0u : 1u + (unsigned)at[i]);
            if (parse_frame(KARAMAZOV_LINK_ETHERNET, f, (uint32_t)len, &pkt) != 0) { return 1; }
            flow = flow_table_get_or_insert(ft, &pkt.key, 1000u, &is_new);
            flow->packets++;
            if (dpi_engine_inspect(eng, flow, &pkt, f, 1000u, &res) != 0) { return 1; }
            bad += strcmp(res.sni, i == 3 ? name : "") != 0;
            if (i == 3) { dpi_engine_note_reset(eng, flow, &pkt, f); }
        }
    }
    printf("%s same ports after a reset: %d wrong names\n", bad == 0 ? "ok  " : "FAIL", bad);
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
    return bad;
}

/* A resolver that keeps its port: the name of every question, and the answers with it. */
static int questions_from_one_port(void) {
    dpi_engine_t *eng = dpi_engine_create();
    flow_table_t *ft = flow_table_create(1024);
    dpi_result_t res;
    uint8_t f[2048];
    int is_new, bad = 0;
    if (eng == NULL || ft == NULL) { return 1; }
    flow_table_set_free_cb(ft, dpi_engine_free_flow);
    for (int i = 0; i < 200; i++) { /* more than the first packets of a connection */
        uint8_t dns[] = "\0\1\1\0\0\1\0\0\0\0\0\0\4d000\7example\0\0\1\0\1";
        char want[] = "d000.example";
        parsed_packet_t pkt;
        flow_entry_t *flow;
        size_t len;
        want[1] = (char)('0' + i / 20);
        want[3] = (char)('0' + i / 2 % 10);
        memcpy(dns + 13, want, 4u);
        dns[2] = i % 2 ? 0x81u : 1u;
        len = frame(f, 17, 53, i % 2, 0u, dns, sizeof(dns) - 1u);
        if (parse_frame(KARAMAZOV_LINK_ETHERNET, f, (uint32_t)len, &pkt) != 0) { return 1; }
        flow = flow_table_get_or_insert(ft, &pkt.key, 1000u, &is_new);
        flow->packets++;
        bad += !policy_needs_inspection(flow) || dpi_engine_inspect(eng, flow, &pkt, f, 1000u, &res) != 0 || strcmp(res.sni, want) != 0;
    }
    printf("%s questions from one port: %d wrong names\n", bad == 0 ? "ok  " : "FAIL", bad);
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
    return bad;
}

int main(void) {
    static const char http[] = "GET / HTTP/1.1\r\nHost: web.example\r\nUser-Agent: test\r\n\r\n";
    static const uint8_t dns[] = "\0\1\1\0\0\1\0\0\0\0\0\0\3dns\7example\0\0\1\0\1";
    static const uint8_t over_tcp[] = "\0\35\0\1\1\0\0\1\0\0\0\0\0\0\3dns\7example\0\0\1\0\1";
    uint8_t hello[512];
    size_t n = client_hello(hello, "tls.example");
    int bad = recognised("TLS", 6, 443, hello, n, "TLS", "tls.example") +
              recognised("HTTP", 6, 80, (const uint8_t *)http, sizeof(http) - 1u, "HTTP", "web.example") +
              recognised("DNS", 17, 53, dns, sizeof(dns) - 1u, "DNS", "dns.example") +
              recognised("DNS over TCP", 6, 53, over_tcp, sizeof(over_tcp) - 1u, "DNS", "dns.example") +
              recognised("DNS over TCP, length alone", 6, 53, dns, sizeof(dns) - 1u, "DNS", "dns.example");
    n = client_hello(hello, "www.facebook.com");
    bad += recognised("application in TLS", 6, 443, hello, n, "Facebook", "www.facebook.com");
    n = client_hello(hello, "tls.example");
    unusual_ipv6_header(60u, hello);
    unusual_ipv6_header(139u, hello);
    unusual_ipv6_header(140u, hello);
    forgotten_flow(hello);
    bad += counted_memory(hello);
    bad += split_hello(hello, n);
    bad += request_after_made_up_tls(hello, n);
    bad += same_ports_after_reset();
    bad += questions_from_one_port();
    return bad == 0 ? 0 : 1;
}
