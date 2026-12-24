#include "policy.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *trim_whitespace(char *s) {
    size_t len;
    while (*s != '\0' && isspace((unsigned char)*s)) {
        s++;
    }
    len = strlen(s);
    while (len > 0u && isspace((unsigned char)s[len - 1u])) {
        s[--len] = '\0';
    }
    return s;
}

static int ci_equals(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return 0;
    }
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return 0;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static int is_wildcard_field(const char *s) {
    return (s == NULL || s[0] == '\0' || (s[0] == '*' && s[1] == '\0'));
}

/* Iterative case-insensitive glob matcher supporting '*' and '?'. */
static int ci_glob_match(const char *pat, const char *str) {
    const char *star_pat = NULL;
    const char *star_str = NULL;

    if (pat == NULL || str == NULL) {
        return 0;
    }

    while (*str != '\0') {
        if (*pat == '*') {
            star_pat = pat++;
            star_str = str;
        } else if (*pat == '?' ||
                   tolower((unsigned char)*pat) == tolower((unsigned char)*str)) {
            pat++;
            str++;
        } else if (star_pat != NULL) {
            pat = star_pat + 1;
            str = ++star_str;
        } else {
            return 0;
        }
    }

    while (*pat == '*') {
        pat++;
    }

    return (*pat == '\0');
}

static int parse_action(const char *s, policy_action_t *out) {
    if (ci_equals(s, "allow")) {
        *out = KARAMAZOV_ACT_ALLOW;
        return 0;
    }
    if (ci_equals(s, "alert")) {
        *out = KARAMAZOV_ACT_ALERT;
        return 0;
    }
    if (ci_equals(s, "drop_rst") || ci_equals(s, "drop") || ci_equals(s, "rst")) {
        *out = KARAMAZOV_ACT_DROP_RST;
        return 0;
    }
    if (ci_equals(s, "ban")) {
        *out = KARAMAZOV_ACT_BAN;
        return 0;
    }
    return -1;
}

static int parse_u16_or_wildcard(const char *s, uint32_t max_val, uint16_t *out) {
    char *endptr = NULL;
    unsigned long val;

    if (is_wildcard_field(s)) {
        *out = 0u;
        return 0;
    }
    if (!isdigit((unsigned char)s[0])) {
        return -1;
    }

    errno = 0;
    val = strtoul(s, &endptr, 10);
    if (errno != 0 || endptr == s || *endptr != '\0' || val > max_val) {
        return -1;
    }
    *out = (uint16_t)val;
    return 0;
}

static int copy_field_checked(char *dst, size_t dst_cap, const char *src) {
    int n;
    if (dst == NULL || dst_cap == 0u || src == NULL) {
        return -1;
    }
    n = snprintf(dst, dst_cap, "%s", src);
    if (n < 0 || (size_t)n >= dst_cap) {
        return -1;
    }
    return 0;
}

void policy_init(policy_set_t *ps) {
    if (ps != NULL) {
        memset(ps, 0, sizeof(*ps));
    }
}

int policy_add_rule(policy_set_t *ps, const policy_rule_t *rule) {
    policy_rule_t *dst;

    if (ps == NULL || rule == NULL) {
        return -1;
    }
    if (ps->count >= KARAMAZOV_MAX_POLICY_RULES) {
        return -1;
    }
    if ((unsigned int)rule->action > (unsigned int)KARAMAZOV_ACT_BAN) {
        return -1;
    }

    dst = &ps->rules[ps->count];
    memset(dst, 0, sizeof(*dst));
    dst->rule_id = (rule->rule_id != 0) ? rule->rule_id : (int)(ps->count + 1u);
    dst->action = rule->action;
    dst->vlan_id = rule->vlan_id;
    dst->min_risk = rule->min_risk;

    if (copy_field_checked(dst->app, sizeof(dst->app), rule->app) != 0 ||
        copy_field_checked(dst->category, sizeof(dst->category), rule->category) != 0 ||
        copy_field_checked(dst->sni_pattern, sizeof(dst->sni_pattern),
                           rule->sni_pattern) != 0 ||
        copy_field_checked(dst->ja4, sizeof(dst->ja4), rule->ja4) != 0) {
        memset(dst, 0, sizeof(*dst));
        return -1;
    }

    ps->count++;
    return 0;
}

int policy_load(policy_set_t *ps, const char *path) {
    FILE *fp;
    char line[512];
    int line_no = 0;

    if (ps == NULL || path == NULL || path[0] == '\0') {
        return -1;
    }

    policy_init(ps);

    fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        char *p;
        char *fields[7];
        size_t field_idx = 0u;
        size_t len;
        policy_rule_t rule;

        line_no++;
        len = strlen(line);
        if (len == sizeof(line) - 1u && line[len - 1u] != '\n' && !feof(fp)) {
            fclose(fp);
            policy_init(ps);
            return -1;
        }

        p = trim_whitespace(line);
        if (*p == '\0' || *p == '#') {
            continue;
        }

        fields[field_idx++] = p;
        for (char *c = p; *c != '\0'; c++) {
            if (*c == '|') {
                if (field_idx >= 7u) {
                    fclose(fp);
                    policy_init(ps);
                    return -1;
                }
                *c = '\0';
                fields[field_idx++] = c + 1;
            }
        }

        if (field_idx != 7u) {
            fclose(fp);
            policy_init(ps);
            return -1;
        }

        for (size_t i = 0u; i < 7u; i++) {
            fields[i] = trim_whitespace(fields[i]);
        }

        memset(&rule, 0, sizeof(rule));
        rule.rule_id = line_no;

        if (parse_action(fields[0], &rule.action) != 0 ||
            parse_u16_or_wildcard(fields[1], 4095u, &rule.vlan_id) != 0 ||
            copy_field_checked(rule.app, sizeof(rule.app), fields[2]) != 0 ||
            copy_field_checked(rule.category, sizeof(rule.category), fields[3]) != 0 ||
            copy_field_checked(rule.sni_pattern, sizeof(rule.sni_pattern),
                               fields[4]) != 0 ||
            copy_field_checked(rule.ja4, sizeof(rule.ja4), fields[5]) != 0 ||
            parse_u16_or_wildcard(fields[6], 65535u, &rule.min_risk) != 0 ||
            policy_add_rule(ps, &rule) != 0) {
            fclose(fp);
            policy_init(ps);
            return -1;
        }
    }

    if (ferror(fp)) {
        fclose(fp);
        policy_init(ps);
        return -1;
    }

    fclose(fp);
    return 0;
}

policy_action_t policy_match(const policy_set_t *ps,
                             const dpi_result_t *res,
                             int *matched_rule_id) {
    if (matched_rule_id != NULL) {
        *matched_rule_id = -1;
    }
    if (ps == NULL || res == NULL) {
        return KARAMAZOV_ACT_ALLOW;
    }

    for (size_t i = 0u; i < ps->count; i++) {
        const policy_rule_t *r = &ps->rules[i];

        if (r->vlan_id != 0u && res->vlan_id != r->vlan_id) {
            continue;
        }
        if (!is_wildcard_field(r->app) && !ci_equals(r->app, res->app_name)) {
            continue;
        }
        if (!is_wildcard_field(r->category) && !ci_equals(r->category, res->category)) {
            continue;
        }
        if (!is_wildcard_field(r->sni_pattern)) {
            if (res->sni[0] == '\0' || !ci_glob_match(r->sni_pattern, res->sni)) {
                continue;
            }
        }
        if (!is_wildcard_field(r->ja4)) {
            if (res->ja4[0] == '\0' || strcmp(r->ja4, res->ja4) != 0) {
                continue;
            }
        }
        if (r->min_risk > 0u && res->risk_score < r->min_risk) {
            continue;
        }

        if (matched_rule_id != NULL) {
            *matched_rule_id = r->rule_id;
        }
        return r->action;
    }

    return KARAMAZOV_ACT_ALLOW;
}

int policy_should_report(flow_entry_t *flow, policy_action_t act, uint64_t now_ms) {
    if (flow == NULL || act == KARAMAZOV_ACT_ALLOW) {
        return 0;
    }
    if (flow->reported_action == (uint8_t)act &&
        now_ms - flow->reported_ms < KARAMAZOV_REPORT_AGAIN_MS) {
        return 0;
    }
    flow->reported_action = (uint8_t)act;
    flow->reported_ms = now_ms;
    return 1;
}

static int is_encrypted(const flow_entry_t *flow) {
    const uint16_t tls = 91u, quic = 188u; /* nDPI's numbers, used by the portable engine too */

    return flow->detection_done != 0u && (flow->master_proto == tls || flow->app_proto == tls ||
                                          flow->master_proto == quic || flow->app_proto == quic);
}

int policy_needs_inspection(const flow_entry_t *flow) {
    const flow_entry_t *peer;
    uint64_t packets;
    uint8_t action;

    if (flow == NULL) {
        return 0;
    }
    peer = flow->peer;
    packets = flow->packets;
    action = flow->action;
    if (peer != NULL) {
        packets += peer->packets;
        action = peer->action > action ? peer->action : action;
    }
    /* Each request of a DNS connection has another name. */
    return packets <= KARAMAZOV_INSPECT_PACKETS || flow_is_dns(flow) || action > (uint8_t)KARAMAZOV_ACT_ALERT ||
           (action == (uint8_t)KARAMAZOV_ACT_ALERT && !is_encrypted(flow) && !(peer != NULL && is_encrypted(peer)));
}

int policy_should_reset(const parsed_packet_t *pkt, policy_action_t act) {
    const uint8_t rst_flag = 0x04u;

    return pkt != NULL && (act == KARAMAZOV_ACT_DROP_RST || act == KARAMAZOV_ACT_BAN) &&
           (pkt->tcp_flags & rst_flag) == 0u;
}

/* Addresses that are never a server on the internet: private, shared, loopback, link-local, multicast. */
static int is_local_address(uint8_t ip_version, const uint8_t ip[16]) {
    if (ip_version == 4u) {
        return ip[0] == 0u || ip[0] == 10u || ip[0] == 127u || ip[0] >= 224u ||
               (ip[0] == 100u && (ip[1] & 0xC0u) == 64u) ||
               (ip[0] == 169u && ip[1] == 254u) ||
               (ip[0] == 172u && (ip[1] & 0xF0u) == 16u) ||
               (ip[0] == 192u && ip[1] == 168u);
    }
    return (ip[0] & 0xE0u) != 0x20u; /* everything outside 2000::/3 */
}

static const uint8_t *outside_address(const parsed_packet_t *pkt) {
    int src_local = is_local_address(pkt->ip_version, pkt->src_ip);
    int dst_local = is_local_address(pkt->ip_version, pkt->dst_ip);
    int src_service;
    int dst_service;

    if (src_local != dst_local) {
        return src_local ? pkt->dst_ip : pkt->src_ip;
    }
    src_service = pkt->src_port != 0u && pkt->src_port < 1024u;
    dst_service = pkt->dst_port != 0u && pkt->dst_port < 1024u;
    if (src_local || src_service == dst_service) {
        return NULL;
    }
    return src_service ? pkt->src_ip : pkt->dst_ip;
}

static uint32_t tcp_number(const parsed_packet_t *pkt, const uint8_t *frame, uint32_t at) {
    const uint8_t *p = frame + pkt->l4_offset + at;
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static flow_entry_t *other_direction(const flow_table_t *ft, const parsed_packet_t *pkt) {
    flow_key_t key = pkt->key;

    memcpy(key.src_ip, pkt->key.dst_ip, sizeof(key.src_ip));
    memcpy(key.dst_ip, pkt->key.src_ip, sizeof(key.dst_ip));
    key.src_port = pkt->key.dst_port;
    key.dst_port = pkt->key.src_port;
    return flow_table_find(ft, &key);
}

void policy_watch_peer(const flow_table_t *ft, flow_entry_t *flow, const parsed_packet_t *pkt, const uint8_t *frame) {
    const uint8_t syn = 0x02u, rst = 0x04u, ack = 0x10u;
    const uint32_t tries = 16u;
    const uint8_t *outside;
    flow_entry_t *ours;

    if (flow == NULL || pkt->l4_proto != 6u || ((pkt->tcp_flags & syn) == 0u && flow->peer_state != PEER_ANSWERS)) {
        return;
    }
    outside = outside_address(pkt);
    if (outside == pkt->dst_ip) {
        uint32_t expected = tcp_number(pkt, frame, 4u) + 1u;
        if (flow->peer_state == PEER_UNKNOWN || expected != flow->peer_ack) { /* not one that is sent again */
            flow->peer_ack = expected;
            flow->peer_state = PEER_ASKED;
        }
        return;
    }
    if (outside == NULL) {
        return;
    }
    if ((pkt->tcp_flags & syn) != 0u) {
        flow->peer_state = PEER_ANSWERS;
        flow->peer_ack = 0u; /* here: how many packets were looked at */
    }
    ours = (pkt->tcp_flags & (ack | rst)) == ack ? other_direction(ft, pkt) : NULL;
    if (ours != NULL && ours->peer_state == PEER_ASKED && tcp_number(pkt, frame, 8u) == ours->peer_ack) {
        ours->peer_state = PEER_CONFIRMED;
        flow->peer_state = PEER_UNKNOWN;
    } else if (++flow->peer_ack >= tries) {
        flow->peer_state = PEER_UNKNOWN;
    }
}

const uint8_t *policy_ban_address(const flow_table_t *ft, flow_entry_t *flow, const parsed_packet_t *pkt, const uint8_t *frame) {
    const uint8_t *outside;
    flow_entry_t *ours = flow;

    if (flow == NULL || pkt == NULL || pkt->l4_proto != 6u) {
        return NULL;
    }
    outside = outside_address(pkt);
    if (outside == pkt->src_ip) {
        ours = other_direction(ft, pkt);
    }
    if (outside == NULL || ours == NULL || ours->peer_state != PEER_CONFIRMED) {
        return NULL;
    }
    /* Made up for a connection that is open: its sender does not know our side's number either, and guesses it once in 65,536 times. */
    if (outside == pkt->src_ip && tcp_number(pkt, frame, 8u) - ours->peer_ack >= (1u << 16)) {
        ours->peer_state = PEER_DOUBTED;
        return NULL;
    }
    return outside;
}

const char *policy_action_name(policy_action_t act) {
    switch (act) {
    case KARAMAZOV_ACT_ALLOW:
        return "allow";
    case KARAMAZOV_ACT_ALERT:
        return "alert";
    case KARAMAZOV_ACT_DROP_RST:
        return "drop_rst";
    case KARAMAZOV_ACT_BAN:
        return "ban";
    default:
        return "unknown";
    }
}
