#include "dpi_engine.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef HAVE_NDPI
#if defined(__has_include)
#if __has_include(<ndpi_api.h>)
#include <ndpi_api.h>
#elif __has_include(<ndpi/ndpi_api.h>)
#include <ndpi/ndpi_api.h>
#else
#error "libndpi headers not found"
#endif
#else
#include <ndpi_api.h>
#endif
#endif /* HAVE_NDPI */

#ifdef HAVE_NDPI
/* nDPI 5.0 (OpenWrt 25.12) and later keep master/app protocols in a nested struct and have
 * JA4; nDPI 4.8 (OpenWrt 23.05 and 24.10) has neither. */
#if defined(NDPI_MAJOR) && NDPI_MAJOR >= 5
#define KARAMAZOV_NDPI_V5 1
#define KZ_MASTER_PROTO(p) ((p).proto.master_protocol)
#define KZ_APP_PROTO(p) ((p).proto.app_protocol)
#else
#define KARAMAZOV_NDPI_V5 0
#define KZ_MASTER_PROTO(p) ((p).master_protocol)
#define KZ_APP_PROTO(p) ((p).app_protocol)
#endif

/* nDPI 6 splits the flow into a core part (risk, host name) and a metadata part (TLS/QUIC
 * fingerprints). The build probes the installed headers for this (KARAMAZOV_NDPI_FLOW_SPLIT). */
#if defined(KARAMAZOV_NDPI_FLOW_SPLIT) && KARAMAZOV_NDPI_FLOW_SPLIT
#define KZ_FLOW_CORE(f) (&(f)->core)
#define KZ_FLOW_META(f) (&(f)->metadata)
#else
#define KZ_FLOW_CORE(f) (f)
#define KZ_FLOW_META(f) (f)
#endif

/* The host name is a fixed array in older nDPI and a heap string in newer releases; read it
 * through a pointer and stop at the first NUL or this many bytes, whichever comes first. */
#define KZ_HOST_SCAN_MAX 256u

/* What nDPI and the flows hold, so that a flood of new flows cannot take the router's memory. Which function
 * hands the allocator to nDPI depends on its release, and the build probes for it (KARAMAZOV_NDPI_ALLOC). */
#ifndef KARAMAZOV_NDPI_ALLOC
#define KARAMAZOV_NDPI_ALLOC 0
#endif
#define KZ_UNSEEN_PER_FLOW 4096u /* assumed where nDPI's own allocations cannot be counted */
#ifdef __FreeBSD__
#include <malloc_np.h>
#else
#include <malloc.h>
#endif

static size_t g_held;

static void *counted(void *p) {
    g_held += malloc_usable_size(p);
    return p;
}

static void uncount(size_t size) { /* never below zero, which would read as an enormous amount */
    g_held -= size < g_held ? size : g_held;
}

static void *counted_calloc(size_t n, size_t size) {
    return counted(calloc(n, size));
}

#if KARAMAZOV_NDPI_ALLOC > 0
static void counted_free(void *p) {
    uncount(malloc_usable_size(p));
    free(p);
}

static void *counted_malloc(size_t size) {
    return counted(malloc(size));
}
#endif

#if KARAMAZOV_NDPI_ALLOC == 2
static void *counted_realloc(void *p, size_t size) {
    size_t before = malloc_usable_size(p);
    void *q = realloc(p, size);
    if (q != NULL) {
        uncount(before);
        (void)counted(q);
    }
    return q;
}
#endif
#endif

/*
 * Precomputed 256-entry log2(1 + i/256) LUT for fast branch-light Shannon
 * entropy calculation without per-byte log2() calls.
 */
static const float g_log2_frac_lut[256] = {
    0.00000000f, 0.00562455f, 0.01122726f, 0.01680829f, 0.02236781f, 0.02790600f,
    0.03342300f, 0.03891899f, 0.04439412f, 0.04984855f, 0.05528244f, 0.06069593f,
    0.06608919f, 0.07146236f, 0.07681560f, 0.08214904f, 0.08746284f, 0.09275714f,
    0.09803208f, 0.10328781f, 0.10852446f, 0.11374217f, 0.11894107f, 0.12412131f,
    0.12928302f, 0.13442632f, 0.13955135f, 0.14465824f, 0.14974712f, 0.15481811f,
    0.15987134f, 0.16490693f, 0.16992500f, 0.17492568f, 0.17990909f, 0.18487534f,
    0.18982456f, 0.19475685f, 0.19967234f, 0.20457114f, 0.20945337f, 0.21431912f,
    0.21916852f, 0.22400167f, 0.22881869f, 0.23361968f, 0.23840474f, 0.24317398f,
    0.24792751f, 0.25266543f, 0.25738784f, 0.26209485f, 0.26678654f, 0.27146303f,
    0.27612441f, 0.28077077f, 0.28540222f, 0.29001885f, 0.29462075f, 0.29920802f,
    0.30378075f, 0.30833903f, 0.31288296f, 0.31741261f, 0.32192809f, 0.32642949f,
    0.33091688f, 0.33539035f, 0.33985000f, 0.34429591f, 0.34872815f, 0.35314683f,
    0.35755200f, 0.36194377f, 0.36632221f, 0.37068741f, 0.37503943f, 0.37937837f,
    0.38370429f, 0.38801729f, 0.39231742f, 0.39660478f, 0.40087944f, 0.40514146f,
    0.40939094f, 0.41362793f, 0.41785251f, 0.42206477f, 0.42626475f, 0.43045255f,
    0.43462823f, 0.43879185f, 0.44294350f, 0.44708323f, 0.45121111f, 0.45532722f,
    0.45943162f, 0.46352437f, 0.46760555f, 0.47167521f, 0.47573343f, 0.47978026f,
    0.48381578f, 0.48784003f, 0.49185310f, 0.49585503f, 0.49984589f, 0.50382574f,
    0.50779464f, 0.51175265f, 0.51569984f, 0.51963625f, 0.52356196f, 0.52747701f,
    0.53138146f, 0.53527538f, 0.53915881f, 0.54303182f, 0.54689446f, 0.55074679f,
    0.55458885f, 0.55842071f, 0.56224242f, 0.56605404f, 0.56985561f, 0.57364719f,
    0.57742883f, 0.58120058f, 0.58496250f, 0.58871464f, 0.59245704f, 0.59618976f,
    0.59991284f, 0.60362634f, 0.60733031f, 0.61102480f, 0.61470984f, 0.61838550f,
    0.62205182f, 0.62570884f, 0.62935662f, 0.63299520f, 0.63662462f, 0.64024494f,
    0.64385619f, 0.64745843f, 0.65105169f, 0.65463603f, 0.65821148f, 0.66177810f,
    0.66533592f, 0.66888498f, 0.67242534f, 0.67595703f, 0.67948010f, 0.68299458f,
    0.68650053f, 0.68999797f, 0.69348696f, 0.69696753f, 0.70043972f, 0.70390357f,
    0.70735913f, 0.71080643f, 0.71424552f, 0.71767642f, 0.72109919f, 0.72451385f,
    0.72792045f, 0.73131903f, 0.73470962f, 0.73809226f, 0.74146699f, 0.74483384f,
    0.74819285f, 0.75154406f, 0.75488750f, 0.75822321f, 0.76155123f, 0.76487159f,
    0.76818432f, 0.77148947f, 0.77478706f, 0.77807713f, 0.78135971f, 0.78463485f,
    0.78790256f, 0.79116289f, 0.79441587f, 0.79766153f, 0.80089990f, 0.80413102f,
    0.80735492f, 0.81057163f, 0.81378119f, 0.81698362f, 0.82017896f, 0.82336724f,
    0.82654849f, 0.82972274f, 0.83289001f, 0.83605036f, 0.83920379f, 0.84235034f,
    0.84549005f, 0.84862294f, 0.85174904f, 0.85486838f, 0.85798100f, 0.86108691f,
    0.86418614f, 0.86727874f, 0.87036472f, 0.87344411f, 0.87651695f, 0.87958325f,
    0.88264305f, 0.88569637f, 0.88874325f, 0.89178370f, 0.89481776f, 0.89784546f,
    0.90086681f, 0.90388185f, 0.90689060f, 0.90989308f, 0.91288934f, 0.91587938f,
    0.91886324f, 0.92184094f, 0.92481250f, 0.92777796f, 0.93073734f, 0.93369065f,
    0.93663794f, 0.93957921f, 0.94251451f, 0.94544384f, 0.94836723f, 0.95128471f,
    0.95419631f, 0.95710204f, 0.96000193f, 0.96289601f, 0.96578428f, 0.96866679f,
    0.97154355f, 0.97441459f, 0.97727992f, 0.98013958f, 0.98299357f, 0.98584194f,
    0.98868469f, 0.99152185f, 0.99435344f, 0.99717948f
};

static inline float fast_log2_u64(uint64_t x) {
    if (x <= 1ULL) {
        return 0.0f;
    }

    unsigned e = 0u;
    uint64_t tmp = x;
    while (tmp >>= 1u) {
        e++;
    }

    uint64_t base = 1ULL << e;
    uint64_t rem = x - base;
    uint32_t idx = (e <= 8u)
                       ? (uint32_t)(rem << (8u - e))
                       : (uint32_t)(rem >> (e - 8u));
    if (idx > 255u) {
        idx = 255u;
    }
    return (float)e + g_log2_frac_lut[idx];
}

float karamazov_shannon_entropy(const uint8_t *data, size_t len) {
    uint64_t counts[256];
    double sum_c_log2 = 0.0;
    double log2_n;
    float h;

    if (data == NULL || len == 0u) {
        return 0.0f;
    }

    memset(counts, 0, sizeof(counts));
    for (size_t i = 0u; i < len; i++) {
        counts[data[i]]++;
    }

    for (size_t b = 0u; b < 256u; b++) {
        uint64_t c = counts[b];
        if (c > 0ULL) {
            sum_c_log2 += (double)c * (double)fast_log2_u64(c);
        }
    }

    log2_n = (double)fast_log2_u64((uint64_t)len);
    h = (float)(log2_n - (sum_c_log2 / (double)len));
    if (h < 0.0f) {
        h = 0.0f;
    } else if (h > 8.0f) {
        h = 8.0f;
    }
    return h;
}

static void copy_sanitized_str(char *dst,
                               size_t dst_cap,
                               const char *src,
                               size_t src_len) {
    size_t out_i = 0u;
    if (dst == NULL || dst_cap == 0u) {
        return;
    }
    if (src == NULL || src_len == 0u) {
        dst[0] = '\0';
        return;
    }
    for (size_t i = 0u; i < src_len && src[i] != '\0' && out_i + 1u < dst_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 0x20u && c < 0x7Fu && c != '"' && c != '\\') {
            dst[out_i++] = (char)c;
        }
    }
    dst[out_i] = '\0';
}

/* A server name for the policy: without a port and without the final dot of a complete name,
 * because "name", "name." and "name:80" are the same server. */
static void copy_host(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    size_t n;
    char *colon;

    copy_sanitized_str(dst, dst_cap, src, src_len);
    colon = strchr(dst, ':');
    if (colon != NULL && dst[0] != '[' && strchr(colon + 1, ':') == NULL) {
        *colon = '\0';
    }
    n = strlen(dst);
    while (n > 0u && dst[n - 1u] == '.') {
        dst[--n] = '\0';
    }
}

static int ci_starts_with(const uint8_t *buf, size_t len, const char *prefix) {
    size_t plen = strlen(prefix);
    if (len < plen) {
        return 0;
    }
    for (size_t i = 0u; i < plen; i++) {
        if (tolower((unsigned char)buf[i]) != tolower((unsigned char)prefix[i])) {
            return 0;
        }
    }
    return 1;
}

static int inspect_http_payload(const uint8_t *p,
                                size_t len,
                                char *host_out,
                                size_t host_cap) {
    static const char *const prefixes[] = {
        "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "HTTP/1."
    };
    int matched = 0;
    size_t pos = 0u;
    size_t target;

    for (size_t i = 0u; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        size_t plen = strlen(prefixes[i]);
        if (len >= plen && memcmp(p, prefixes[i], plen) == 0) {
            matched = 1;
            break;
        }
    }
    if (!matched) {
        return 0;
    }

    /* A full address in the request line ("GET http://name/ HTTP/1.1") counts instead of the
     * Host header (RFC 9112, section 3.2.2), so that is the name to judge. */
    target = 0u;
    while (target < len && p[target] != ' ' && p[target] != '\n') {
        target++;
    }
    if (target + 1u < len && ci_starts_with(p + target + 1u, len - target - 1u, "http://")) {
        size_t v = target + 8u;
        size_t v_end = v;
        while (v_end < len && p[v_end] > ' ' && p[v_end] != '/' && p[v_end] != '?' && p[v_end] != '#') {
            v_end++;
        }
        copy_host(host_out, host_cap, (const char *)(p + v), v_end - v);
        return 1;
    }

    while (pos < len) {
        size_t line_end = pos;
        while (line_end < len && p[line_end] != '\n') {
            line_end++;
        }
        size_t line_len = line_end - pos;
        if (line_len > 0u && p[pos + line_len - 1u] == '\r') {
            line_len--;
        }
        if (line_len == 0u) {
            break;
        }
        if (ci_starts_with(p + pos, line_len, "Host:")) {
            size_t v = pos + 5u;
            size_t v_end = pos + line_len;
            while (v < v_end && (p[v] == ' ' || p[v] == '\t')) {
                v++;
            }
            copy_host(host_out, host_cap, (const char *)(p + v), v_end - v);
            break;
        }
        pos = (line_end < len) ? (line_end + 1u) : len;
    }

    return 1;
}

void dpi_engine_forget_flow(flow_entry_t *flow) {
    if (flow != NULL && flow->ndpi_flow != NULL) {
        dpi_engine_free_flow(flow->ndpi_flow);
        flow->ndpi_flow = NULL;
    }
}

size_t dpi_engine_flow_memory_limit(uint64_t physical_bytes) {
    const uint64_t least = 8ULL << 20, most = 64ULL << 20;
    uint64_t share = physical_bytes / 16u;

    return (size_t)(share < least ? least : (share > most ? most : share));
}

struct dpi_engine {
#ifdef HAVE_NDPI
    struct ndpi_detection_module_struct *ndpi;
    uint32_t flow_struct_size;
    size_t held_by_itself;
#else
    int initialized;
#endif
};

#ifdef HAVE_NDPI

dpi_engine_t *dpi_engine_create(void) {
    dpi_engine_t *eng = (dpi_engine_t *)calloc(1u, sizeof(*eng));
    if (eng == NULL) {
        return NULL;
    }

#if KARAMAZOV_NDPI_ALLOC == 2
    ndpi_set_memory_alloction_functions(counted_malloc, counted_free, counted_calloc, counted_realloc,
                                        NULL, NULL, counted_malloc, counted_free);
#elif KARAMAZOV_NDPI_ALLOC == 1
    set_ndpi_malloc(counted_malloc);
    set_ndpi_free(counted_free);
    set_ndpi_flow_malloc(counted_malloc);
    set_ndpi_flow_free(counted_free);
#endif

    /* Three init signatures: 4.x takes prefs, 5.0 a global context, later releases add a
     * licence type. The Makefile probes for the licence form (KARAMAZOV_NDPI_LICENSE_ARG). */
#if defined(KARAMAZOV_NDPI_LICENSE_ARG) && KARAMAZOV_NDPI_LICENSE_ARG
    eng->ndpi = ndpi_init_detection_module(NULL, NDPI_LICENSE_NOT_FOR_PROFIT_LGPL);
#elif KARAMAZOV_NDPI_V5
    eng->ndpi = ndpi_init_detection_module(NULL);
#else
    eng->ndpi = ndpi_init_detection_module(ndpi_no_prefs);
#endif
    if (eng->ndpi == NULL) {
        free(eng);
        return NULL;
    }

#if KARAMAZOV_NDPI_V5
    if (ndpi_set_config(eng->ndpi, "tls", "metadata.ja4c_fingerprint", "enable") !=
        NDPI_CFG_OK) {
        ndpi_exit_detection_module(eng->ndpi);
        free(eng);
        return NULL;
    }

    if (ndpi_set_config(eng->ndpi, NULL, "flow_risk.any.info", "enable") !=
        NDPI_CFG_OK) {
        ndpi_exit_detection_module(eng->ndpi);
        free(eng);
        return NULL;
    }
#endif

#if KARAMAZOV_NDPI_V5
    if (ndpi_finalize_initialization(eng->ndpi) != 0) {
        ndpi_exit_detection_module(eng->ndpi);
        free(eng);
        return NULL;
    }
#else
    {
        /* Before nDPI 5 every protocol is off until it is asked for. */
        NDPI_PROTOCOL_BITMASK all;
        NDPI_BITMASK_SET_ALL(all);
        (void)ndpi_set_protocol_detection_bitmask2(eng->ndpi, &all);
    }
    ndpi_finalize_initialization(eng->ndpi); /* returns void before nDPI 5 */
#endif

    eng->flow_struct_size = ndpi_detection_get_sizeof_ndpi_flow_struct();
    if (eng->flow_struct_size == 0u) {
        ndpi_exit_detection_module(eng->ndpi);
        free(eng);
        return NULL;
    }
    eng->held_by_itself = g_held;

    return eng;
}

size_t dpi_engine_flow_memory(const dpi_engine_t *eng) {
    return (eng != NULL && g_held > eng->held_by_itself) ? g_held - eng->held_by_itself : 0u;
}

void dpi_engine_destroy(dpi_engine_t *eng) {
    if (eng == NULL) {
        return;
    }
    if (eng->ndpi != NULL) {
        ndpi_exit_detection_module(eng->ndpi);
        eng->ndpi = NULL;
    }
    free(eng);
}

void dpi_engine_free_flow(void *ndpi_flow) {
    if (ndpi_flow != NULL) {
#if KARAMAZOV_NDPI_ALLOC == 0
        uncount(malloc_usable_size(ndpi_flow) + KZ_UNSEEN_PER_FLOW);
#endif
        ndpi_free_flow((struct ndpi_flow_struct *)ndpi_flow);
    }
}

int dpi_engine_inspect(dpi_engine_t *eng,
                       flow_entry_t *flow,
                       const parsed_packet_t *pkt,
                       const uint8_t *frame,
                       uint64_t now_ms,
                       dpi_result_t *out) {
    struct ndpi_flow_struct *nflow;
    ndpi_protocol proto;
    const char *pname;
    const char *cname;
    const char *host;
    uint16_t cli_score = 0u;
    uint16_t srv_score = 0u;
    uint8_t seen_proto = 0u;

    if (eng == NULL || flow == NULL || pkt == NULL || frame == NULL || out == NULL) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->vlan_id = pkt->vlan_id;

    if (flow->ndpi_flow == NULL) {
        flow->ndpi_flow = counted_calloc(1u, eng->flow_struct_size);
        if (flow->ndpi_flow == NULL) {
            return -1;
        }
#if KARAMAZOV_NDPI_ALLOC == 0
        g_held += KZ_UNSEEN_PER_FLOW;
#endif
    }

    nflow = (struct ndpi_flow_struct *)flow->ndpi_flow;
    /* nDPI keeps what it allocated for a TCP flow only while it reads every packet as TCP. It does not skip
     * two IPv6 headers that parse_ipv6() skips (HIP, Shim6), and then forgets that memory. Such a packet
     * is not given to nDPI, which could not look into it anyway. */
    if (ndpi_detection_get_l4(frame + pkt->l3_offset, pkt->l3_len, NULL, NULL, &seen_proto, 0u) == 0u &&
        seen_proto != pkt->l4_proto) {
        memset(&proto, 0, sizeof(proto));
    } else {
        /* Pass L3 IP header pointer (post-Ethernet/VLAN stripping via pkt->l3_offset). */
        proto = ndpi_detection_process_packet(
            eng->ndpi,
            nflow,
            frame + pkt->l3_offset,
            pkt->l3_len,
            now_ms
#if !defined(KARAMAZOV_NDPI_INPUT_INFO) || KARAMAZOV_NDPI_INPUT_INFO
            , NULL
#endif
            );
    }

    out->master_proto = KZ_MASTER_PROTO(proto);
    out->app_proto = KZ_APP_PROTO(proto);

    pname = ndpi_get_proto_name(
        eng->ndpi,
        (out->app_proto != 0u) ? out->app_proto : out->master_proto);
    cname = ndpi_category_get_name(eng->ndpi, proto.category);

    copy_sanitized_str(out->app_name, sizeof(out->app_name), pname,
                       pname != NULL ? strlen(pname) : 0u);
    copy_sanitized_str(out->category, sizeof(out->category), cname,
                       cname != NULL ? strlen(cname) : 0u);

    host = (const char *)KZ_FLOW_CORE(nflow)->host_server_name;
    if (host != NULL && host[0] != '\0') {
        copy_host(out->sni, sizeof(out->sni), host, KZ_HOST_SCAN_MAX);
    }
    /* nDPI reads the name of the first request only; one connection can carry requests to several. */
    if (pkt->l4_proto == 6u && pkt->payload_len > 0u) {
        char name[sizeof(out->sni)] = "";
        if (inspect_http_payload(frame + pkt->payload_offset, pkt->payload_len, name, sizeof(name)) &&
            name[0] != '\0') {
            memcpy(out->sni, name, sizeof(name));
        }
    }

#if KARAMAZOV_NDPI_V5
    if (KZ_FLOW_META(nflow)->protos.tls_quic.ja4_client[0] != '\0') {
        copy_sanitized_str(out->ja4, sizeof(out->ja4),
                           KZ_FLOW_META(nflow)->protos.tls_quic.ja4_client,
                           sizeof(KZ_FLOW_META(nflow)->protos.tls_quic.ja4_client));
    }
#endif

    out->risk_bitmap = (uint64_t)KZ_FLOW_CORE(nflow)->risk;
    out->risk_score = ndpi_risk2score(KZ_FLOW_CORE(nflow)->risk, &cli_score, &srv_score);
    out->detection_done = (out->app_proto != 0u || out->master_proto != 0u) ? 1u : 0u;

    flow->master_proto = out->master_proto;
    flow->app_proto = out->app_proto;
    flow->risk_flags = out->risk_bitmap;
    flow->detection_done = out->detection_done;

    return 0;
}

#else /* Portable mode without libndpi-dev */

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}

static int extract_tls_client_hello_sni(const uint8_t *p,
                                        size_t len,
                                        char *sni_out,
                                        size_t sni_cap,
                                        uint16_t *client_ver_out) {
    size_t pos;
    uint16_t rec_len;
    size_t rec_end;
    uint32_t hs_len;
    size_t hs_end;
    uint8_t sess_len;
    uint16_t cs_len;
    uint8_t comp_len;
    uint16_t ext_len;
    size_t ext_end;

    /* TLS Record Header (5 bytes): ContentType=22 (Handshake), Version=0x03xx */
    if (len < 9u || p[0] != 0x16u || p[1] != 0x03u) {
        return 0;
    }

    rec_len = read_be16(p + 3u);
    if (rec_len < 4u || (size_t)rec_len > len - 5u) {
        return 0;
    }
    rec_end = 5u + (size_t)rec_len;
    pos = 5u;

    /* Handshake Header (4 bytes): HandshakeType=1 (ClientHello) */
    if (p[pos] != 0x01u) {
        return 0;
    }
    hs_len = read_be24(p + pos + 1u);
    pos += 4u;
    if (hs_len > rec_end - pos) {
        return 0;
    }
    hs_end = pos + (size_t)hs_len;

    /* ClientVersion (2) + Random (32) */
    if (pos + 34u > hs_end) {
        return 0;
    }
    if (client_ver_out != NULL) {
        *client_ver_out = read_be16(p + pos);
    }
    pos += 34u;

    /* SessionID */
    if (pos + 1u > hs_end) {
        return 0;
    }
    sess_len = p[pos++];
    if (pos + (size_t)sess_len > hs_end) {
        return 0;
    }
    pos += (size_t)sess_len;

    /* CipherSuites */
    if (pos + 2u > hs_end) {
        return 0;
    }
    cs_len = read_be16(p + pos);
    pos += 2u;
    if (pos + (size_t)cs_len > hs_end) {
        return 0;
    }
    pos += (size_t)cs_len;

    /* CompressionMethods */
    if (pos + 1u > hs_end) {
        return 0;
    }
    comp_len = p[pos++];
    if (pos + (size_t)comp_len > hs_end) {
        return 0;
    }
    pos += (size_t)comp_len;

    /* No extensions present is valid TLS ClientHello without SNI */
    if (pos == hs_end) {
        return 1;
    }
    if (pos + 2u > hs_end) {
        return 0;
    }
    ext_len = read_be16(p + pos);
    pos += 2u;
    if (pos + (size_t)ext_len > hs_end) {
        return 0;
    }
    ext_end = pos + (size_t)ext_len;

    while (pos + 4u <= ext_end) {
        uint16_t ext_type = read_be16(p + pos);
        uint16_t ext_size = read_be16(p + pos + 2u);
        pos += 4u;
        if (pos + (size_t)ext_size > ext_end) {
            return 0;
        }
        if (ext_type == 0x0000u && ext_size >= 5u) {
            size_t sni_pos = pos;
            uint16_t list_len = read_be16(p + sni_pos);
            sni_pos += 2u;
            if ((size_t)list_len <= (size_t)ext_size - 2u) {
                size_t list_end = sni_pos + (size_t)list_len;
                while (sni_pos + 3u <= list_end) {
                    uint8_t name_type = p[sni_pos];
                    uint16_t name_len = read_be16(p + sni_pos + 1u);
                    sni_pos += 3u;
                    if (name_len > 255u || sni_pos + (size_t)name_len > list_end) {
                        return 0;
                    }
                    if (name_type == 0x00u && name_len > 0u) {
                        copy_host(sni_out, sni_cap, (const char *)(p + sni_pos), (size_t)name_len);
                        return 1;
                    }
                    sni_pos += (size_t)name_len;
                }
            }
        }
        pos += (size_t)ext_size;
    }

    return 1;
}

static int inspect_dns_qname(const uint8_t *p,
                             size_t len,
                             uint8_t proto,
                             char *qname_out,
                             size_t qname_cap) {
    size_t off = 0u;
    size_t pos;
    uint16_t qdcount;
    size_t out_i = 0u;

    if (proto == 6u) {
        if (len < 2u) {
            return 0;
        }
        off = 2u;
    }
    if (len - off < 12u) {
        return 0;
    }

    qdcount = read_be16(p + off + 4u);
    if (qdcount == 0u || qdcount > 64u) {
        return 0;
    }

    pos = off + 12u;
    while (pos < len) {
        uint8_t lab_len = p[pos++];
        if (lab_len == 0u) {
            break;
        }
        if (lab_len > 63u || pos + (size_t)lab_len > len) {
            return 0;
        }
        if (out_i > 0u && out_i + 1u < qname_cap) {
            qname_out[out_i++] = '.';
        }
        for (uint8_t j = 0u; j < lab_len && out_i + 1u < qname_cap; j++) {
            unsigned char c = p[pos + j];
            if (c >= 0x20u && c < 0x7Fu && c != '"' && c != '\\') {
                qname_out[out_i++] = (char)c;
            }
        }
        pos += (size_t)lab_len;
    }
    if (qname_cap > 0u) {
        qname_out[out_i] = '\0';
    }
    return 1;
}

dpi_engine_t *dpi_engine_create(void) {
    dpi_engine_t *eng = (dpi_engine_t *)calloc(1u, sizeof(*eng));
    if (eng != NULL) {
        eng->initialized = 1;
    }
    return eng;
}

size_t dpi_engine_flow_memory(const dpi_engine_t *eng) {
    (void)eng; /* this engine keeps nothing for a flow */
    return 0u;
}

void dpi_engine_destroy(dpi_engine_t *eng) {
    free(eng);
}

void dpi_engine_free_flow(void *ndpi_flow) {
    free(ndpi_flow);
}

int dpi_engine_inspect(dpi_engine_t *eng,
                       flow_entry_t *flow,
                       const parsed_packet_t *pkt,
                       const uint8_t *frame,
                       uint64_t now_ms,
                       dpi_result_t *out) {
    const uint8_t *payload;
    size_t plen;

    (void)now_ms;

    if (eng == NULL || flow == NULL || pkt == NULL || frame == NULL || out == NULL) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->vlan_id = pkt->vlan_id;

    payload = frame + pkt->payload_offset;
    plen = (size_t)pkt->payload_len;

    if (plen > 0u) {
        out->payload_entropy = karamazov_shannon_entropy(payload, plen);
    }

    if (pkt->l4_proto == 6u && plen > 0u) {
        uint16_t tls_ver = 0u;
        if (extract_tls_client_hello_sni(payload, plen, out->sni,
                                         sizeof(out->sni), &tls_ver)) {
            out->master_proto = 91u;
            out->app_proto = 91u;
            snprintf(out->app_name, sizeof(out->app_name), "TLS");
            snprintf(out->category, sizeof(out->category), "Web");
            out->detection_done = 1u;
            if (tls_ver == 0x0301u || tls_ver == 0x0302u) {
                out->risk_bitmap |= (1ULL << 1);
                out->risk_score = (uint16_t)(out->risk_score + 20u);
            }
        } else if (plen >= 8u && memcmp(payload, "SSH-2.0-", 8u) == 0) {
            out->master_proto = 92u;
            out->app_proto = 92u;
            snprintf(out->app_name, sizeof(out->app_name), "SSH");
            snprintf(out->category, sizeof(out->category), "RemoteAccess");
            out->detection_done = 1u;
        } else if (inspect_http_payload(payload, plen, out->sni, sizeof(out->sni))) {
            out->master_proto = 7u;
            out->app_proto = 7u;
            snprintf(out->app_name, sizeof(out->app_name), "HTTP");
            snprintf(out->category, sizeof(out->category), "Web");
            out->detection_done = 1u;
        }
    }

    if (out->detection_done == 0u &&
        (pkt->dst_port == 53u || pkt->src_port == 53u) &&
        (pkt->l4_proto == 17u || pkt->l4_proto == 6u) &&
        plen > 0u) {
        if (inspect_dns_qname(payload, plen, pkt->l4_proto,
                              out->sni, sizeof(out->sni))) {
            out->master_proto = 5u;
            out->app_proto = 5u;
            snprintf(out->app_name, sizeof(out->app_name), "DNS");
            snprintf(out->category, sizeof(out->category), "Network");
            out->detection_done = 1u;
        }
    }

    if (out->detection_done == 0u &&
        pkt->l4_proto == 17u &&
        (pkt->dst_port == 443u || pkt->src_port == 443u)) {
        out->master_proto = 188u;
        out->app_proto = 188u;
        snprintf(out->app_name, sizeof(out->app_name), "QUIC");
        snprintf(out->category, sizeof(out->category), "Web");
        out->detection_done = 1u;
    }

    if (out->app_name[0] == '\0') {
        if (pkt->l4_proto == 1u || pkt->l4_proto == 58u) {
            snprintf(out->app_name, sizeof(out->app_name), "ICMP");
            snprintf(out->category, sizeof(out->category), "Network");
        } else {
            snprintf(out->app_name, sizeof(out->app_name), "Unknown");
            snprintf(out->category, sizeof(out->category), "Unspecified");
        }
    }

    if (out->payload_entropy > 7.5f && out->master_proto != 91u &&
        out->master_proto != 92u && out->master_proto != 188u) {
        out->risk_bitmap |= (1ULL << 2);
        out->risk_score = (uint16_t)(out->risk_score + 40u);
    }

    flow->master_proto = out->master_proto;
    flow->app_proto = out->app_proto;
    flow->risk_flags = out->risk_bitmap;
    flow->detection_done = out->detection_done;

    return 0;
}

#endif /* HAVE_NDPI */
