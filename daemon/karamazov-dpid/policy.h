#ifndef KARAMAZOV_DPID_POLICY_H
#define KARAMAZOV_DPID_POLICY_H

#include "dpi_engine.h"

#include <stddef.h>
#include <stdint.h>

#define KARAMAZOV_MAX_POLICY_RULES 1024u

typedef enum policy_action {
    KARAMAZOV_ACT_ALLOW = 0,
    KARAMAZOV_ACT_ALERT = 1,
    KARAMAZOV_ACT_DROP_RST = 2,
    KARAMAZOV_ACT_BAN = 3
} policy_action_t;

typedef struct policy_rule {
    int rule_id;
    policy_action_t action;
    uint16_t vlan_id;   /* 0 = any VLAN */
    uint16_t min_risk;  /* 0 = ignore risk score */
    char app[48];       /* "" or "*" = any. The application, or the protocol that carries it (master_name) */
    char category[32];  /* "" or "*" = any */
    char sni_pattern[256]; /* "" or "*" = any; supports '*' / '?' globs */
    char ja4[64];       /* "" or "*" = any */
} policy_rule_t;

typedef struct policy_set {
    policy_rule_t rules[KARAMAZOV_MAX_POLICY_RULES];
    size_t count;
    size_t left_out; /* lines that are no rule, or for which there is no room */
    size_t first_left_out; /* the number of the first of them */
} policy_set_t;

/* Initialize an empty policy set. */
void policy_init(policy_set_t *ps);

/* Append a rule to the bounded policy set. Returns 0 on success, -1 if full or invalid. */
int policy_add_rule(policy_set_t *ps, const policy_rule_t *rule);

/*
 * Parse line-based policy config:
 *   action|vlan|app|category|sni_pattern|ja4|min_risk
 * Skips '#' comments and blank lines. A line that is no rule is left out, counted and named on stderr: the others still
 * count. Returns 0 on success, -1 if the file cannot be read.
 */
int policy_load(policy_set_t *ps, const char *path);

/*
 * Evaluate rules in order against *res.
 * Sets *matched_rule_id (when non-NULL) to the matched rule's rule_id, or -1 if none matched.
 * Defaults to KARAMAZOV_ACT_ALLOW if no rule matches. A Drop or Ban rule for a protocol (TLS) also means the
 * applications in it (Facebook). A rule that allows or only reports means what is shown under that name: "alert TLS" in
 * front of "drop Facebook" does not open it.
 */
policy_action_t policy_match(const policy_set_t *ps,
                             const dpi_result_t *res,
                             int *matched_rule_id);

/* A matched flow is reported at once, when its action changes, and then once per interval. */
#define KARAMAZOV_REPORT_AGAIN_MS 60000ULL
/* Packets of both directions after which nothing new is to be expected: nDPI stops at 32, and encrypted connections show
 * nothing after the handshake. */
#define KARAMAZOV_INSPECT_PACKETS 64ULL

/* 1 if this result should be reported now; records that it was. */
int policy_should_report(flow_entry_t *flow, policy_action_t act, uint64_t now_ms);

/* 0 once the packets of a connection can be skipped: no rule matches it, or it is an encrypted one and needs no reset or ban.
 * dpi_engine_begins_again() still finds the packets that may bring another server name. */
int policy_needs_inspection(const flow_entry_t *flow);

/* So long: enough for the answers to the first resets. */
#define KARAMAZOV_ENDED_MS 10000u

/*
 * A connection that a rule ended stays ended. The first resets may miss the number that the server waits for, and its answer to
 * them says which one that is. So every packet near that place, in both directions, is answered with new ones. One that
 * lies elsewhere is not: a single made-up packet must not end the connection of somebody else.
 */
void policy_note_end(flow_entry_t *flow, const parsed_packet_t *pkt, const uint8_t *frame);
int policy_stays_ended(flow_entry_t *flow, const parsed_packet_t *pkt, const uint8_t *frame);

/* The number that the receiver of this TCP packet waits for next. */
uint32_t policy_next_number(const flow_entry_t *flow, const parsed_packet_t *pkt, const uint8_t *frame);

/* 1 if a reset should be sent for this packet. Never for a reset: the capture sees our own. */
int policy_should_reset(const parsed_packet_t *pkt, policy_action_t act);

/* The addresses of this machine, never to be banned. */
#define KARAMAZOV_OWN_MAX 256u
typedef struct policy_own {
    size_t count;
    int incomplete; /* some are missing here, so no address can be told from our own */
    struct {
        uint8_t version;
        uint8_t ip[16];
    } addr[KARAMAZOV_OWN_MAX];
} policy_own_t;

void policy_own_add(policy_own_t *own, uint8_t ip_version, const uint8_t *ip);

/*
 * Whether the outside address of a TCP connection is really the one that talks. Anyone can send a single packet with a
 * made-up source and a listed name. Only who receives our side's answers can acknowledge the random number in them.
 */
#define PEER_UNKNOWN 0u
#define PEER_ASKED 1u     /* our side sent its number */
#define PEER_CONFIRMED 2u /* it was acknowledged */
#define PEER_DOUBTED 3u   /* a listed name came in a packet that does not fit this connection */
#define PEER_ANSWERS 4u   /* the other direction: one of the next packets has to acknowledge it */

/* Call it for every packet, before policy_ban_address(). Each direction of a connection is a flow of its own. */
void policy_watch_peer(const flow_table_t *ft, flow_entry_t *flow, const parsed_packet_t *pkt, const uint8_t *frame,
                       const policy_own_t *own);

/*
 * The address a ban rule is about: the one outside address of the packet, or the server's side
 * when both are public. An address of this machine (own) is not outside. Returns 16 bytes inside *pkt, or NULL when there is no
 * clear answer (both addresses are local, or neither side looks like the server) or the address is not confirmed:
 * always for UDP, where a name comes in the first packet, and for a TCP connection whose beginning was not seen.
 */
const uint8_t *policy_ban_address(const flow_table_t *ft, flow_entry_t *flow, const parsed_packet_t *pkt, const uint8_t *frame,
                                  const policy_own_t *own);

/* Return lowercase string representation of a policy_action_t. */
const char *policy_action_name(policy_action_t act);

#endif /* KARAMAZOV_DPID_POLICY_H */
