/*
 * Fuzz target for karamazov-dpid: every byte an attacker controls in a captured frame
 * goes through the same calls, in the same order, as the capture loop in main.c.
 *
 * Input: a list of frames, each as [kind of interface, length high][length low][time step][frame bytes].
 * The flow table is kept very small, so evictions, collisions and idle sweeps happen often.
 *
 * Build and run: see tests/fuzz/run.sh
 */
#include "dpi_engine.h"
#include "flow_table.h"
#include "packet_parse.h"
#include "policy.h"
#include "rst_inject.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REQUIRE(c)                                                     \
    do {                                                               \
        if (!(c)) {                                                    \
            fprintf(stderr, "invariant failed: %s:%d %s\n", __FILE__,  \
                    __LINE__, #c);                                     \
            abort();                                                   \
        }                                                              \
    } while (0)

static int printable(const char *s, size_t cap) {
    size_t n = strnlen(s, cap);
    if (n == cap) {
        return 0;
    }
    for (size_t i = 0u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c >= 0x7Fu || c == '"' || c == '\\') {
            return 0;
        }
    }
    return 1;
}

static void make_policy(policy_set_t *ps) {
    static const struct {
        policy_action_t action;
        uint16_t vlan;
        const char *app;
        const char *sni;
        uint16_t risk;
    } rows[] = {
        { KARAMAZOV_ACT_BAN, 7u, "*", "*", 0u },
        { KARAMAZOV_ACT_DROP_RST, 0u, "*", "*a*b*c*.example", 0u },
        { KARAMAZOV_ACT_BAN, 0u, "HTTP", "??*.test", 0u },
        { KARAMAZOV_ACT_ALERT, 0u, "*", "*", 20u },
    };

    policy_init(ps);
    for (size_t i = 0u; i < sizeof(rows) / sizeof(rows[0]); i++) {
        policy_rule_t r;
        memset(&r, 0, sizeof(r));
        r.action = rows[i].action;
        r.vlan_id = rows[i].vlan;
        r.min_risk = rows[i].risk;
        snprintf(r.app, sizeof(r.app), "%s", rows[i].app);
        snprintf(r.sni_pattern, sizeof(r.sni_pattern), "%s", rows[i].sni);
        REQUIRE(policy_add_rule(ps, &r) == 0);
    }
}

/* The kind of interface comes with the frame, in bits that its length does not need. */
static int link_of(uint8_t first) {
    static const int kinds[8] = { KARAMAZOV_LINK_ETHERNET, KARAMAZOV_LINK_NULL, KARAMAZOV_LINK_PPP, KARAMAZOV_LINK_RAW,
                                  KARAMAZOV_LINK_PPP_ETHER, KARAMAZOV_LINK_LINUX_SLL, KARAMAZOV_LINK_LINUX_SLL2, 105 };
    return kinds[first >> 5];
}

static void one_frame(flow_table_t *ft, dpi_engine_t *eng, const policy_set_t *ps, int link,
                      const uint8_t *data, uint32_t len, uint64_t now) {
    parsed_packet_t pkt;
    dpi_result_t res;
    flow_entry_t *flow;
    policy_action_t act;
    static const policy_own_t own = { .count = 1u, .addr = { { 4u, { 192u, 0u, 2u, 1u } } } };
    int is_new = 0;
    int rule = -1;
    int report;
    /* An exact-size heap copy, so that reading one byte too far is seen. */
    uint8_t *frame = (uint8_t *)malloc(len != 0u ? len : 1u);

    REQUIRE(frame != NULL);
    if (len != 0u) {
        memcpy(frame, data, len);
    }
    if (parse_frame(link, frame, len, &pkt) != 0) {
        free(frame);
        return;
    }
    REQUIRE((uint32_t)pkt.payload_offset + pkt.payload_len <= len);
    REQUIRE((uint32_t)pkt.l3_offset + pkt.l3_len <= len);
    REQUIRE(pkt.l4_offset <= pkt.payload_offset);
    REQUIRE(pkt.l4_proto != 6u || (uint32_t)pkt.l4_offset + ((pkt.form & KARAMAZOV_FORM_HEADER_CUT) != 0u ? 8u : 20u) <= len);

    flow = flow_table_get_or_insert(ft, &pkt.key, now, &is_new);
    REQUIRE(flow != NULL);
    flow->packets++;
    policy_watch_peer(ft, flow, &pkt, frame, &own);
    if ((policy_stays_ended(flow, &pkt, frame) || policy_needs_inspection(flow) || dpi_engine_begins_again(eng, flow, &pkt, frame)) &&
        dpi_engine_inspect(eng, flow, &pkt, frame, now, &res) == 0) {
        REQUIRE(printable(res.app_name, sizeof(res.app_name)));
        REQUIRE(printable(res.category, sizeof(res.category)));
        REQUIRE(printable(res.sni, sizeof(res.sni)));
        REQUIRE(printable(res.ja4, sizeof(res.ja4)));
        REQUIRE(res.payload_entropy >= 0.0f && res.payload_entropy <= 8.0f);
        act = policy_match(ps, &res, &rule);
        flow->action = (uint8_t)act;
        report = policy_should_report(flow, act, now);
        if (policy_should_reset(&pkt, act)) {
            uint8_t end[KARAMAZOV_RST_MAX_LEN], quic[QUIC_CLOSE_BYTES];
            size_t end_len = 0u;
            policy_note_end(flow, &pkt, frame);
            REQUIRE(pkt.l4_proto != 6u || flow->ended != 0u);
            if ((pkt.form & KARAMAZOV_FORM_HEADER_CUT) == 0u) {
                dpi_engine_note_reset(eng, flow, &pkt, frame);
            }
            if (pkt.l4_proto == 6u) {
                REQUIRE(rst_build_tcp(pkt.ip_version, pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, 1u, 2u, end,
                                      sizeof(end), &end_len) == 0);
                REQUIRE(end_len == (pkt.ip_version == 4u ? 40u : 60u));
            }
            if (pkt.l4_proto == 17u && res.quic_begins != 0u && dpi_engine_quic_close(eng, flow, (int)(now & 1u), quic) == 0) {
                REQUIRE((quic[0] & 0x80u) != 0u);
                REQUIRE(rst_build_quic(pkt.ip_version, pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, quic, end,
                                       sizeof(end), &end_len) == 0);
                REQUIRE(end_len == (pkt.ip_version == 4u ? 28u : 48u) + QUIC_CLOSE_BYTES);
            }
        }
        if (act == KARAMAZOV_ACT_BAN && report && policy_ban_address(ft, flow, &pkt, frame, &own) != NULL) {
            char json[256];
            REQUIRE(enforcer_format_ban_json("192.0.2.1", 900u,
                                             res.sni[0] != '\0' ? res.sni : res.app_name,
                                             json, sizeof(json)) == 0);
            REQUIRE(strchr(json, '\n') == json + strlen(json) - 1u);
        }
    }
    free(frame);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static dpi_engine_t *eng = NULL;
    static policy_set_t ps;
    flow_table_t *ft;
    uint64_t now = 1000u;
    size_t pos = 0u;

    if (eng == NULL) {
        eng = dpi_engine_create();
        REQUIRE(eng != NULL);
        make_policy(&ps);
    }
    ft = flow_table_create(4u);
    REQUIRE(ft != NULL);
    flow_table_set_free_cb(ft, dpi_engine_free_flow);

    while (pos + 3u <= size) {
        int link = link_of(data[pos]);
        size_t want = ((size_t)(data[pos] & 31u) << 8) | data[pos + 1u];
        now += (uint64_t)data[pos + 2u] * 100u;
        pos += 3u;
        if (want > size - pos) {
            want = size - pos;
        }
        one_frame(ft, eng, &ps, link, data + pos, (uint32_t)want, now);
        REQUIRE(flow_table_count(ft) <= 4u);
        if ((now & 7u) == 0u) {
            (void)flow_table_sweep_idle(ft, now, 5000u);
        }
        pos += want;
    }
    flow_table_destroy(ft);
    return 0;
}
