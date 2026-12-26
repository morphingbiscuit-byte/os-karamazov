/*
 * False packets and floods against karamazov-dpid, made from numbers: case N is always the same.
 *
 * Every frame is built from a description, so the right answer is known before the parser sees it:
 *   true    a correct frame; every field read must be the field written
 *   false   a frame with one lie in it (length, version, offset, depth, cut short); it must be refused
 *   odd     well-formed but forged (own address as source, impossible flags); accepted, never banned as local
 *   hidden  a connection to a listed name, written in a way that tries to hide the name; counted, not required
 *   flood   64 frames of a flood around one connection to a listed name; the name must still be seen
 * Nothing is sent. Addresses are private or documentation addresses.
 *
 * Usage: packets FIRST COUNT [corpus file, or -] [file for the digests]     prints one JSON line; the exit status is 1 if an answer was wrong
 */
#include "dpi_engine.h"
#include "flow_table.h"
#include "packet_parse.h"
#include "policy.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAX_FRAME 4096u
#define FLOOD_FRAMES 64u
#define NAME "blocked.example"

typedef struct { uint8_t b[MAX_FRAME]; uint32_t n; } frame_t;
typedef struct { uint64_t s; } rng_t;

typedef struct {
    uint8_t version, proto, flags;
    uint16_t vlan, sport, dport;
    uint32_t l3, l4, payload, payload_len;
    uint8_t src[16], dst[16];
} truth_t;

static uint64_t next(rng_t *r) {
    uint64_t x = (r->s += 0x9e3779b97f4a7c15ULL);
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}
static uint32_t below(rng_t *r, uint32_t n) { return (uint32_t)(next(r) % n); }

static void put(frame_t *f, const void *p, size_t n) {
    if (f->n + n > MAX_FRAME) {
        abort();
    }
    memcpy(f->b + f->n, p, n);
    f->n += (uint32_t)n;
}
static void u8(frame_t *f, unsigned v) { uint8_t b = (uint8_t)v; put(f, &b, 1u); }
static void u16(frame_t *f, unsigned v) { u8(f, v >> 8); u8(f, v & 255u); }
static void set16(frame_t *f, uint32_t at, unsigned v) { f->b[at] = (uint8_t)(v >> 8); f->b[at + 1u] = (uint8_t)v; }
static void noise(frame_t *f, rng_t *r, uint32_t n) { while (n-- != 0u) { u8(f, (unsigned)(next(r) & 255u)); } }

static void address(rng_t *r, uint8_t version, int inside, uint8_t out[16]) {
    static const uint8_t v6in[4] = { 0xfd, 0, 0, 0x20 }, v6out[4] = { 0x20, 1, 0x0d, 0xb8 };
    memset(out, 0, 16u);
    if (version == 4u) {
        uint32_t x = (uint32_t)next(r);
        out[0] = inside ? 10u : 203u;
        out[1] = inside ? (uint8_t)(x >> 16) : 0u;
        out[2] = inside ? (uint8_t)(x >> 8) : 113u;
        out[3] = (uint8_t)x;
    } else {
        uint64_t x = next(r);
        memcpy(out, inside ? v6in : v6out, 4u);
        memcpy(out + 8, &x, 8u);
    }
}

/* What a frame is made of. */
typedef struct {
    uint8_t version, proto, flags, vlans, options, exts, tcp_words, fragment, trailer;
    uint16_t vlan, sport, dport;
    uint8_t src[16], dst[16];
    uint32_t seq, ack; /* 0: any */
    const uint8_t *data;
    uint32_t len;
} plan_t;

static void build(const plan_t *p, rng_t *r, frame_t *f, truth_t *t) {
    static const uint8_t ext_type[5] = { 0, 43, 60, 135, 139 };
    uint32_t len_at, end;
    f->n = 0u;
    noise(f, r, 12u);
    for (uint8_t i = 0u; i < p->vlans; i++) {
        u16(f, i + 1u < p->vlans ? 0x88A8u : 0x8100u);
        u16(f, (next(r) & 0xF000u) | (i + 1u < p->vlans ? 5u : p->vlan));
    }
    u16(f, p->version == 4u ? 0x0800u : 0x86DDu);
    memset(t, 0, sizeof(*t));
    t->version = p->version; t->proto = p->proto; t->flags = p->proto == 6u ? p->flags : 0u;
    t->vlan = p->vlans != 0u ? p->vlan : 0u;
    t->l3 = f->n;
    memcpy(t->src, p->src, 16u); memcpy(t->dst, p->dst, 16u);
    if (p->version == 4u) {
        u8(f, 0x40u | (5u + p->options)); u8(f, 0u);
        len_at = f->n; u16(f, 0u);
        u16(f, (unsigned)next(r) & 0xFFFFu); u16(f, p->fragment ? 0x2000u : 0x4000u);
        u8(f, 1u + below(r, 255u)); u8(f, p->proto); u16(f, 0u);
        put(f, p->src, 4u); put(f, p->dst, 4u);
        noise(f, r, p->options * 4u);
    } else {
        uint32_t next_at;
        u8(f, 0x60u); noise(f, r, 3u);
        len_at = f->n; u16(f, 0u);
        next_at = f->n; u8(f, p->proto); u8(f, 64u);
        put(f, p->src, 16u); put(f, p->dst, 16u);
        for (uint8_t i = 0u; i < p->exts; i++) {
            uint32_t words = below(r, 3u);
            f->b[next_at] = ext_type[below(r, 5u)];
            next_at = f->n; u8(f, p->proto); u8(f, words); noise(f, r, 6u + words * 8u);
        }
        if (p->fragment) {
            f->b[next_at] = 44u;
            u8(f, p->proto); u8(f, 0u); u16(f, 1u); noise(f, r, 4u);
        }
    }
    t->l4 = f->n;
    if (p->proto == 6u) {
        u16(f, p->sport); u16(f, p->dport);
        if (p->seq == 0u) { noise(f, r, 8u); } else { u16(f, p->seq >> 16); u16(f, p->seq); u16(f, p->ack >> 16); u16(f, p->ack); }
        u8(f, (5u + p->tcp_words) << 4); u8(f, p->flags); u16(f, 65535u); u16(f, 0u); u16(f, 0u);
        for (uint32_t i = 0u; i < p->tcp_words * 4u; i++) { u8(f, 1u); }
    } else if (p->proto == 17u) {
        u16(f, p->sport); u16(f, p->dport); u16(f, 8u + p->len); u16(f, 0u);
    } else if (p->proto == 1u || p->proto == 58u) {
        noise(f, r, 4u);
    }
    if (p->proto == 6u || p->proto == 17u) { t->sport = p->sport; t->dport = p->dport; }
    t->payload = f->n; t->payload_len = p->len;
    if (p->len != 0u) { put(f, p->data, p->len); }
    end = f->n;
    set16(f, len_at, p->version == 4u ? end - t->l3 : end - t->l3 - 40u);
    noise(f, r, p->trailer);
}

static int same(const parsed_packet_t *k, const truth_t *t) {
    return k->ip_version == t->version && k->l4_proto == t->proto && k->vlan_id == t->vlan && k->l3_offset == t->l3 &&
           k->l4_offset == t->l4 && k->payload_offset == t->payload && k->payload_len == t->payload_len &&
           k->src_port == t->sport && k->dst_port == t->dport && k->tcp_flags == t->flags &&
           memcmp(k->src_ip, t->src, 16u) == 0 && memcmp(k->dst_ip, t->dst, 16u) == 0 &&
           memcmp(k->key.src_ip, t->src, 16u) == 0 && k->key.src_port == t->sport && k->key.vlan_id == t->vlan;
}

static void random_plan(rng_t *r, plan_t *p, uint8_t *data) {
    static const uint8_t protos[8] = { 6, 6, 6, 17, 17, 1, 47, 132 };
    memset(p, 0, sizeof(*p));
    p->version = below(r, 3u) == 0u ? 6u : 4u;
    p->proto = protos[below(r, 8u)];
    if (p->version == 6u && p->proto == 1u) { p->proto = 58u; }
    p->flags = (uint8_t)next(r);
    p->vlans = (uint8_t)below(r, 3u);
    p->vlan = (uint16_t)(1u + below(r, 4094u));
    p->options = (uint8_t)(below(r, 3u) == 0u ? below(r, 11u) : 0u);
    p->exts = (uint8_t)(below(r, 3u) == 0u ? below(r, 12u) : 0u);
    p->tcp_words = (uint8_t)(below(r, 2u) == 0u ? below(r, 11u) : 0u);
    p->fragment = below(r, 12u) == 0u;
    p->trailer = (uint8_t)below(r, 40u);
    p->sport = (uint16_t)next(r); p->dport = (uint16_t)next(r);
    address(r, p->version, 1, p->src); address(r, p->version, 0, p->dst);
    p->len = below(r, 4u) == 0u ? 0u : below(r, 300u);
    for (uint32_t i = 0u; i < p->len; i++) { data[i] = (uint8_t)next(r); }
    p->data = data;
}

/* One lie. Returns its name. */
static const char *lie(rng_t *r, plan_t *p, frame_t *f, truth_t *t) {
    static const char *const names[] = { "cut short", "header length under 20", "wrong version", "longer than the frame",
        "shorter than its header", "later fragment", "TCP header under 20", "TCP header past the end", "UDP length under 8",
        "UDP length past the end", "three VLAN tags", "extension past the end", "unknown type" };
    for (;;) {
        uint32_t kind = below(r, 13u);
        uint32_t len_at = 0u, end;
        plan_t q = *p;
        if (kind == 6u || kind == 7u) { q.proto = 6u; }
        if (kind == 8u || kind == 9u) { q.proto = 17u; }
        if (kind == 1u || kind == 4u) { q.version = 4u; }
        if (kind == 11u) { q.version = 6u; }
        if (kind == 5u) { q.fragment = 1u; }
        if (kind == 7u || kind == 9u) { q.fragment = 0u; } /* the rest of a first fragment comes later: that is no lie */
        if (kind == 10u) { q.vlans = 3u; }
        if (kind == 11u && q.exts == 0u) { q.exts = 1u; }
        if (q.version != p->version) { address(r, q.version, 1, q.src); address(r, q.version, 0, q.dst); }
        build(&q, r, f, t);
        end = t->payload + t->payload_len;
        len_at = t->l3 + (q.version == 4u ? 2u : 4u);
        switch (kind) {
        case 0u: f->n = below(r, end); break;
        case 1u: f->b[t->l3] = (uint8_t)(0x40u | below(r, 5u)); break;
        case 2u: { uint8_t v = (uint8_t)below(r, 16u); if (v == q.version) { v ^= 1u; }
                   f->b[t->l3] = (uint8_t)((v << 4) | (f->b[t->l3] & 15u)); break; }
        case 3u: { uint32_t have = f->n - t->l3 - (q.version == 6u ? 40u : 0u);
                   set16(f, len_at, have + 1u + below(r, 65535u - have)); break; }
        case 4u: set16(f, len_at, below(r, (5u + q.options) * 4u)); break;
        case 5u: if (q.version == 4u) { set16(f, t->l3 + 6u, 1u + below(r, 0x1FFFu)); }
                 else { set16(f, t->l4 - 6u, (1u + below(r, 0x1FFFu)) << 3); } break;
        case 6u: f->b[t->l4 + 12u] = (uint8_t)(below(r, 5u) << 4); break;
        case 7u: { uint32_t have = (end - t->l4) / 4u; if (have >= 15u) { continue; }
                   f->b[t->l4 + 12u] = (uint8_t)((have + 1u + below(r, 15u - have)) << 4); break; }
        case 8u: { uint32_t least = q.version == 6u ? 1u : 0u; /* over IPv6 zero means up to the end */
                   set16(f, t->l4 + 4u, least + below(r, 8u - least)); break; }
        case 9u: { uint32_t have = end - t->l4; set16(f, t->l4 + 4u, have + 1u + below(r, 65535u - have)); break; }
        case 11u: { uint32_t have = end - t->l3 - 40u; if (have >= 2040u) { continue; }
                    f->b[t->l3 + 41u] = (uint8_t)(have / 8u + below(r, 256u - have / 8u)); break; }
        case 12u: set16(f, t->l3 - 2u, 0x0801u + below(r, 0x78FFu)); break;
        default: break;
        }
        return names[kind];
    }
}

/* A ClientHello. where: 0 name first, 1 behind other extensions. */
static uint32_t hello(rng_t *r, uint8_t *out, const char *name, int behind, uint32_t padding) {
    frame_t f; uint32_t hs, body, ext, n = (uint32_t)strlen(name);
    f.n = 0u;
    u8(&f, 0x16u); u16(&f, 0x0301u); u16(&f, 0u);
    hs = f.n; u8(&f, 1u); u8(&f, 0u); u16(&f, 0u);
    body = f.n; u16(&f, 0x0303u); noise(&f, r, 32u); u8(&f, 32u); noise(&f, r, 32u);
    u16(&f, 8u); u16(&f, 0x1301u); u16(&f, 0x1302u); u16(&f, 0xC02Fu); u16(&f, 0xC030u);
    u8(&f, 1u); u8(&f, 0u);
    ext = f.n; u16(&f, 0u);
    if (behind) { u16(&f, 0x0A0Au); u16(&f, 0u); u16(&f, 0x0015u); u16(&f, padding); for (uint32_t i = 0u; i < padding; i++) { u8(&f, 0u); } }
    u16(&f, 0u); u16(&f, n + 5u); u16(&f, n + 3u); u8(&f, 0u); u16(&f, n); put(&f, name, n);
    u16(&f, 0x002Bu); u16(&f, 5u); u8(&f, 4u); u16(&f, 0x0304u); u16(&f, 0x0303u);
    u16(&f, 0x000Au); u16(&f, 4u); u16(&f, 2u); u16(&f, 0x001Du);
    set16(&f, ext, f.n - ext - 2u); set16(&f, hs + 2u, f.n - body); set16(&f, 3u, f.n - 5u);
    memcpy(out, f.b, f.n);
    return f.n;
}

static uint32_t question(rng_t *r, uint8_t *out, const char *name, int tcp) {
    frame_t f; const char *p = name;
    f.n = 0u;
    if (tcp) { u16(&f, 0u); }
    noise(&f, r, 2u); u16(&f, 0x0100u); u16(&f, 1u); u16(&f, 0u); u16(&f, 0u); u16(&f, 0u);
    while (*p != '\0') { size_t n = strcspn(p, "."); if (n != 0u) { u8(&f, (unsigned)n); put(&f, p, n); } p += n + (p[n] == '.'); }
    u8(&f, 0u); u16(&f, 1u); u16(&f, 1u);
    if (tcp) { set16(&f, 0u, f.n - 2u); }
    memcpy(out, f.b, f.n);
    return f.n;
}

static void mixed_case(rng_t *r, char *s) {
    for (; *s != '\0'; s++) { if (*s >= 'a' && *s <= 'z' && (next(r) & 1u)) { *s = (char)(*s - 32); } }
}

enum { TRUE_FRAME, FALSE_FRAME, ODD_FRAME, HIDDEN, FLOOD, KINDS };
static const char *const kind_name[KINDS] = { "true", "false", "odd", "hidden", "flood" };
#define TRICKS 26
static const char *const trick_name[TRICKS] = {
    "TLS plain", "TLS mixed case", "TLS final dot", "TLS odd port", "TLS name behind padding", "TLS hello in two packets",
    "TLS hello in two records", "TLS under VLAN tags", "TLS over IPv6 with extension headers",
    "HTTP plain", "HTTP mixed case", "HTTP name with port", "HTTP final dot", "HTTP odd port", "HTTP header in two packets",
    "HTTP second request", "HTTP full address in the request line", "DNS plain", "DNS mixed case", "DNS over TCP",
    "TLS after a false hello", "TLS split, from a DNS port", "TLS in pieces, in any order", "HTTP in pieces, in any order",
    "real beginning after 70 false ones", "false piece between real ones" };

typedef struct { uint64_t cases, frames, wrong; double seconds; } tally_t;
static flow_table_t *table;
static dpi_engine_t *engine;
static policy_set_t rules;
static uint64_t now_ms = 1000u, *hashes, hash_count;
static FILE *corpus;

static uint64_t digest(const frame_t *f) {
    uint64_t h = 1469598103934665603ULL ^ f->n;
    for (uint32_t i = 0u; i < f->n; i++) { h = (h ^ f->b[i]) * 1099511628211ULL; }
    return h ^ (h >> 29);
}

/* The capture loop of main.c, without the sending. */
static policy_action_t receive(const frame_t *f, int *local_ban) {
    parsed_packet_t k; dpi_result_t res; flow_entry_t *flow; policy_action_t act; int fresh = 0, rule = -1;
    uint8_t *exact = malloc(f->n != 0u ? f->n : 1u); /* exact size: one byte too far is seen by the sanitizer */
    if (exact == NULL) { abort(); }
    memcpy(exact, f->b, f->n);
    act = KARAMAZOV_ACT_ALLOW;
    if (parse_frame(KARAMAZOV_LINK_ETHERNET, exact, f->n, &k) == 0) {
        flow = flow_table_get_or_insert(table, &k.key, now_ms, &fresh);
        flow->packets++;
        policy_watch_peer(table, flow, &k, exact, NULL);
        if ((policy_needs_inspection(flow) || dpi_engine_begins_again(engine, flow, &k, exact)) && dpi_engine_inspect(engine, flow, &k, exact, now_ms, &res) == 0) {
            act = policy_match(&rules, &res, &rule);
            flow->action = (uint8_t)act;
            (void)policy_should_report(flow, act, now_ms);
            if (local_ban != NULL) {
                flow_entry_t *ours = flow; /* the worst case: the outside address counts as confirmed */
                parsed_packet_t back = k;
                memcpy(back.key.src_ip, k.key.dst_ip, 16u); memcpy(back.key.dst_ip, k.key.src_ip, 16u);
                back.key.src_port = k.key.dst_port; back.key.dst_port = k.key.src_port;
                for (int i = 0; k.l4_proto == 6u && i < 2; i++) {
                    const uint8_t *a = exact + k.l4_offset + 8u;
                    ours->peer_state = PEER_CONFIRMED;
                    ours->peer_ack = ((uint32_t)a[0] << 24) | ((uint32_t)a[1] << 16) | ((uint32_t)a[2] << 8) | a[3];
                    ours = flow_table_get_or_insert(table, &back.key, now_ms, &fresh);
                }
                const uint8_t *who = policy_ban_address(table, flow, &k, exact, NULL);
                *local_ban = who != NULL && k.ip_version == 4u && (who[0] == 10u || who[0] == 127u || who[0] >= 224u || who[0] == 0u);
            }
        }
    }
    free(exact);
    return act;
}

static int send_data(rng_t *r, plan_t *p, const uint8_t *data, uint32_t len, frame_t *f) {
    truth_t t; p->data = data; p->len = len; p->flags = p->proto == 6u ? 0x18u : 0u;
    build(p, r, f, &t);
    p->seq += len;
    return receive(f, NULL) == KARAMAZOV_ACT_BAN;
}

/* A message in up to eight pieces, in any order. */
static int pieces(rng_t *r, plan_t *p, const uint8_t *data, uint32_t len, frame_t *f, uint64_t *frames) {
    uint32_t cuts[9], n = 1u + below(r, 7u), seq = p->seq; int seen = 0;
    cuts[0] = 0u;
    for (uint32_t i = 1u; i <= n; i++) { cuts[i] = cuts[i - 1u] + (i == n ? len - cuts[i - 1u] : below(r, len / n)); }
    for (uint32_t left = n; left > 0u; left--) {
        uint32_t i = below(r, left), at = cuts[i], end = len;
        for (uint32_t j = 0u; j <= n; j++) { if (cuts[j] > at && cuts[j] < end) { end = cuts[j]; } }
        cuts[i] = cuts[left - 1u]; cuts[left - 1u] = at;
        p->seq = seq + at; *frames += 1u;
        if (end > at) { seen |= send_data(r, p, data + at, end - at, f); }
    }
    return seen;
}

/* What a sender does to hide the name: found, or reported as unreadable. */
static int found_or_unreadable(rng_t *r, plan_t *p, const uint8_t *data, uint32_t len, frame_t *f) {
    truth_t t; p->data = data; p->len = len; p->flags = 0x18u;
    build(p, r, f, &t);
    p->seq += len;
    return receive(f, NULL) != KARAMAZOV_ACT_ALLOW;
}

static int hidden(rng_t *r, uint32_t trick, frame_t *f, uint64_t *frames) {
    plan_t p; uint8_t d[MAX_FRAME]; char name[64], text[512]; uint32_t n; int seen = 0;
    static const char *const sub[4] = { "", "www.", "cdn7.", "a.b." };
    memset(&p, 0, sizeof(p));
    p.version = trick == 8u ? 6u : 4u; p.proto = trick == 17u || trick == 18u ? 17u : 6u;
    p.vlans = trick == 7u ? 2u : 0u; p.vlan = 12u; p.exts = trick == 8u ? (uint8_t)(1u + below(r, 7u)) : 0u;
    p.sport = (uint16_t)(1024u + below(r, 60000u));
    p.dport = trick < 9u || (trick >= 20u && trick != 23u) ? 443u : trick < 17u ? 80u : 53u;
    if (trick == 21u) { p.sport = (next(r) & 1u) ? 53u : 5353u; }
    if (trick == 3u || trick == 13u) { p.dport = (uint16_t)(1024u + below(r, 60000u)); }
    address(r, p.version, 1, p.src); address(r, p.version, 0, p.dst);
    snprintf(name, sizeof(name), "%s%s", sub[below(r, 4u)], NAME);
    if (trick == 1u || trick == 10u || trick == 18u) { mixed_case(r, name); }
    if (trick == 2u || trick == 12u) { strcat(name, "."); }
    if (p.proto == 6u) { truth_t t; p.flags = 2u; p.seq = 1u + (uint32_t)(next(r) >> 34); build(&p, r, f, &t); (void)receive(f, NULL);
                         *frames += 1u; p.seq++; p.ack = 1u + (uint32_t)(next(r) >> 34); }
    *frames += 1u;
    if (trick >= 17u && trick <= 19u) {
        n = question(r, d, name, trick == 19u);
        return send_data(r, &p, d, n, f);
    }
    if (trick < 9u || (trick >= 20u && trick != 23u)) {
        if (trick == 20u) { n = hello(r, d, "www.fine.example", 0, 0u); (void)send_data(r, &p, d, n, f); *frames += 1u; }
        n = hello(r, d, name, trick == 4u, 16u + below(r, 400u));
        if (trick == 22u) { *frames -= 1u; return pieces(r, &p, d, n, f, frames); }
        if (trick == 24u || trick == 25u) {
            uint8_t e[MAX_FRAME]; uint32_t seq = p.seq, cut = 1u + below(r, n - 2u), m = hello(r, e, "www.fine.example", 0, 0u);
            for (uint32_t i = 0u; trick == 24u && i < 70u; i++) { p.seq = seq; (void)send_data(r, &p, e, m, f); *frames += 1u; }
            p.seq = seq; seen = found_or_unreadable(r, &p, d, cut, f);
            if (trick == 25u) { p.seq = seq + cut; seen |= found_or_unreadable(r, &p, e + (cut < m ? cut : 0u), cut < m ? m - cut : m, f); *frames += 1u; }
            p.seq = seq + cut; *frames += 1u;
            return seen | found_or_unreadable(r, &p, d + cut, n - cut, f);
        }
        if (trick == 5u || trick == 21u) {
            uint32_t cut = 6u + below(r, n - 6u); *frames += 1u;
            seen = send_data(r, &p, d, cut, f);
            return seen | send_data(r, &p, d + cut, n - cut, f);
        }
        if (trick == 6u) {
            uint32_t cut = 1u + below(r, n - 6u); uint8_t e[MAX_FRAME];
            memcpy(e, d, 5u + cut); e[3] = (uint8_t)(cut >> 8); e[4] = (uint8_t)cut;
            memcpy(e + 5u + cut, d, 3u); e[8u + cut] = (uint8_t)((n - 5u - cut) >> 8); e[9u + cut] = (uint8_t)(n - 5u - cut);
            memcpy(e + 10u + cut, d + 5u + cut, n - 5u - cut);
            return send_data(r, &p, e, n + 5u, f);
        }
        return send_data(r, &p, d, n, f);
    }
    snprintf(text, sizeof(text), "GET %s%s/%llx HTTP/1.1\r\n%s: %s%s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n",
             trick == 16u ? "http://" : "", trick == 16u ? name : "", (unsigned long long)next(r),
             trick == 10u ? "hOsT" : "Host", trick == 16u ? "www.fine.example" : name, trick == 11u ? ":80" : "");
    n = (uint32_t)strlen(text);
    if (trick == 15u) {
        static const char first[] = "GET / HTTP/1.1\r\nHost: www.fine.example\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
        (void)send_data(r, &p, (const uint8_t *)first, sizeof(first) - 1u, f); *frames += 1u;
    }
    if (trick == 23u) { *frames -= 1u; return pieces(r, &p, (const uint8_t *)text, n, f, frames); }
    if (trick == 14u) {
        uint32_t cut = 6u + below(r, n - 6u); *frames += 1u;
        seen = send_data(r, &p, (const uint8_t *)text, cut, f);
        return seen | send_data(r, &p, (const uint8_t *)text + cut, n - cut, f);
    }
    return send_data(r, &p, (const uint8_t *)text, n, f);
}

static int flood(rng_t *r, frame_t *f, uint64_t *mark) {
    uint32_t kind = below(r, 9u), middle = below(r, FLOOD_FRAMES), seen = 0u;
    plan_t base; uint8_t d[600]; truth_t t; uint64_t frames = 0u;
    random_plan(r, &base, d);
    base.exts = base.options = base.vlans = 0u; base.fragment = kind == 4u;
    base.version = kind == 8u ? 6u : 4u;
    base.proto = kind == 1u || kind == 2u || kind == 7u ? 17u : kind == 3u ? 1u : 6u;
    address(r, base.version, 0, base.src); address(r, base.version, 1, base.dst);
    base.flags = kind == 5u ? 0x10u : 2u;
    base.len = kind == 1u || kind == 2u ? 100u + below(r, 400u) : 0u;
    if (kind == 2u) { base.sport = (uint16_t[]){ 53, 123, 1900, 11211 }[below(r, 4u)]; }
    for (uint32_t i = 0u; i < FLOOD_FRAMES; i++) {
        if (i == middle) { seen = (uint32_t)hidden(r, below(r, 2u) ? 0u : 9u, f, &frames); }
        if (kind != 6u) { address(r, base.version, 0, base.src); base.sport = kind == 2u ? base.sport : (uint16_t)next(r); } /* 6: one source */
        if (kind == 7u) { char name[64]; snprintf(name, sizeof(name), "%llx.fine.example", (unsigned long long)next(r));
                          base.len = question(r, d, name, 0); base.dport = 53u; base.data = d; }
        build(&base, r, f, &t);
        *mark = *mark * 31u + digest(f);
        (void)receive(f, NULL);
    }
    return (int)seen;
}

static void keep(const char *what, const frame_t *f) {
    if (corpus != NULL) {
        fprintf(corpus, "%s\t", what);
        for (uint32_t i = 0u; i < f->n; i++) { fprintf(corpus, "%02x", f->b[i]); }
        fputc('\n', corpus);
    }
}

/* An output file that only its owner can read. */
static FILE *create(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    FILE *out = fd < 0 ? NULL : fdopen(fd, "wb");
    if (out == NULL && fd >= 0) { (void)close(fd); }
    return out;
}

static int by_value(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    uint64_t first = argc > 1 ? strtoull(argv[1], NULL, 10) : 0u, count = argc > 2 ? strtoull(argv[2], NULL, 10) : 100000u;
    uint64_t trick_seen[TRICKS] = { 0 }, trick_all[TRICKS] = { 0 }, distinct = 0u, wrong = 0u;
    tally_t tally[KINDS]; policy_rule_t rule; frame_t f; uint8_t data[600];
    memset(tally, 0, sizeof(tally));
    if (argc > 3 && strcmp(argv[3], "-") != 0) { corpus = create(argv[3]); }
    engine = dpi_engine_create(); table = flow_table_create(65536u); hashes = malloc((count + 1u) * sizeof(*hashes));
    if (engine == NULL || table == NULL || hashes == NULL) { return 2; }
    flow_table_set_free_cb(table, dpi_engine_free_flow);
    policy_init(&rules);
    memset(&rule, 0, sizeof(rule)); rule.action = KARAMAZOV_ACT_BAN;
    snprintf(rule.app, sizeof(rule.app), "*"); snprintf(rule.category, sizeof(rule.category), "*"); snprintf(rule.ja4, sizeof(rule.ja4), "*");
    snprintf(rule.sni_pattern, sizeof(rule.sni_pattern), "%s", NAME); (void)policy_add_rule(&rules, &rule);
    snprintf(rule.sni_pattern, sizeof(rule.sni_pattern), "*.%s", NAME); (void)policy_add_rule(&rules, &rule);
    rule.action = KARAMAZOV_ACT_ALERT;
    snprintf(rule.sni_pattern, sizeof(rule.sni_pattern), "%s", KARAMAZOV_UNREADABLE_NAME); (void)policy_add_rule(&rules, &rule);
    for (uint64_t c = first; c < first + count; c++) {
        static const uint8_t share[16] = { 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 2, 2, 3, 3, 3, 4 };
        rng_t r = { c * 0xD1342543DE82EF95ULL + 7u }; int kind = share[below(&r, 16u)], bad = 0;
        const char *what = kind_name[kind]; plan_t p; truth_t t; parsed_packet_t k; uint64_t mark = 0u;
        struct timespec a, b;
        now_ms += below(&r, 20u);
        clock_gettime(CLOCK_MONOTONIC, &a);
        tally[kind].cases++;
        if (kind <= ODD_FRAME) {
            random_plan(&r, &p, data);
            tally[kind].frames++;
        }
        if (kind == TRUE_FRAME) {
            build(&p, &r, &f, &t);
            bad = parse_frame(KARAMAZOV_LINK_ETHERNET, f.b, f.n, &k) != 0 || !same(&k, &t);
            (void)receive(&f, NULL);
        } else if (kind == FALSE_FRAME) {
            what = lie(&r, &p, &f, &t);
            bad = parse_frame(KARAMAZOV_LINK_ETHERNET, f.b, f.n, &k) == 0;
            (void)receive(&f, NULL);
        } else if (kind == ODD_FRAME) {
            uint32_t odd = below(&r, 5u); int local = 0;
            if (odd == 0u) { memcpy(p.dst, p.src, 16u); p.dport = p.sport; }          /* land */
            if (odd == 1u) { address(&r, p.version, 1, p.dst); }                      /* forged inside address */
            if (odd == 2u && p.version == 4u) { p.src[0] = (uint8_t)(224u + below(&r, 32u)); }
            if (odd == 3u && p.version == 4u) { p.src[0] = (next(&r) & 1u) ? 127u : 0u; }
            if (odd == 4u) { p.flags = (uint8_t[]){ 0, 0x29, 0x03, 0xFF }[below(&r, 4u)]; p.sport = 0u; }
            build(&p, &r, &f, &t);
            bad = parse_frame(KARAMAZOV_LINK_ETHERNET, f.b, f.n, &k) != 0 || !same(&k, &t);
            (void)receive(&f, &local);
            bad |= local;
        } else if (kind == HIDDEN) {
            uint32_t trick = below(&r, TRICKS); int seen = hidden(&r, trick, &f, &tally[kind].frames);
            what = trick_name[trick]; trick_all[trick]++; trick_seen[trick] += (uint64_t)seen;
        } else {
            bad = !flood(&r, &f, &mark); tally[kind].frames += FLOOD_FRAMES + 2u;
            bad |= flow_table_count(table) > 65536u;
        }
        clock_gettime(CLOCK_MONOTONIC, &b);
        tally[kind].seconds += (double)(b.tv_sec - a.tv_sec) + (double)(b.tv_nsec - a.tv_nsec) / 1e9;
        hashes[hash_count++] = mark ^ digest(&f);
        if (kind <= HIDDEN) { keep(what, &f); }
        if (bad) {
            tally[kind].wrong++;
            if (wrong++ < 5u) { fprintf(stderr, "wrong answer: case %llu (%s)\n", (unsigned long long)c, what); }
        }
        if ((c & 1023u) == 0u) { (void)flow_table_sweep_idle(table, now_ms, 120000u); }
    }
    if (argc > 4) {
        FILE *out = create(argv[4]);
        if (out == NULL || fwrite(hashes, sizeof(*hashes), hash_count, out) != hash_count || fclose(out) != 0) { return 2; }
    }
    qsort(hashes, hash_count, sizeof(*hashes), by_value);
    for (uint64_t i = 0u; i < hash_count; i++) { distinct += i == 0u || hashes[i] != hashes[i - 1u]; }
    printf("{\"first\": %llu, \"cases\": %llu, \"distinct\": %llu, \"wrong\": %llu, \"kinds\": {", (unsigned long long)first,
           (unsigned long long)count, (unsigned long long)distinct, (unsigned long long)wrong);
    for (int i = 0; i < KINDS; i++) {
        printf("%s\"%s\": {\"cases\": %llu, \"frames\": %llu, \"wrong\": %llu, \"us_per_frame\": %.2f}", i ? ", " : "", kind_name[i],
               (unsigned long long)tally[i].cases, (unsigned long long)tally[i].frames, (unsigned long long)tally[i].wrong,
               tally[i].frames ? tally[i].seconds * 1e6 / (double)tally[i].frames : 0.0);
    }
    printf("}, \"hidden\": {");
    for (int i = 0; i < TRICKS; i++) {
        printf("%s\"%s\": [%llu, %llu]", i ? ", " : "", trick_name[i], (unsigned long long)trick_seen[i], (unsigned long long)trick_all[i]);
    }
    printf("}}\n");
    flow_table_destroy(table); dpi_engine_destroy(engine); free(hashes);
    if (corpus != NULL) { fclose(corpus); }
    return wrong != 0u;
}
