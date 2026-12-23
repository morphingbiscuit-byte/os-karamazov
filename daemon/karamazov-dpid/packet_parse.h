#ifndef KARAMAZOV_DPID_PACKET_PARSE_H
#define KARAMAZOV_DPID_PACKET_PARSE_H

#include "flow_table.h"

#include <stddef.h>
#include <stdint.h>

#define KARAMAZOV_MAX_VLAN_DEPTH 2u
#define KARAMAZOV_MAX_IPV6_EXT_DEPTH 8u

typedef struct parsed_packet {
    uint16_t vlan_id;
    uint16_t ethertype;
    uint8_t ip_version;
    uint8_t l4_proto;
    uint16_t l3_offset;
    uint16_t l3_len;
    uint16_t l4_offset;
    uint16_t payload_offset;
    uint16_t payload_len;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t tcp_flags;
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    flow_key_t key;
} parsed_packet_t;

/* The Rust parser (rust/crates/karamazov-packet-ffi) fills this struct: change both together. */
_Static_assert(sizeof(flow_key_t) == 40 && sizeof(parsed_packet_t) == 94 && offsetof(parsed_packet_t, src_ip) == 21 &&
               offsetof(parsed_packet_t, key) == 54, "layout shared with Rust");

/*
 * Strictly bounds-checked L2/VLAN/L3/L4 parser.
 *
 * Parses Ethernet II + up to 2 stacked 802.1Q / 802.1ad (0x8100 / 0x88A8)
 * VLAN tags, IPv4 (0x0800) or IPv6 (0x86DD) with up to 8 extension headers
 * (ext_depth <= 8), and TCP (6) / UDP (17) / ICMP (1) / ICMPv6 (58).
 *
 * Returns 0 on success and populates *out (including out->key).
 * Returns -1 on NULL input, invalid bounds, unsupported EtherType,
 * malformed header lengths, ext_depth > 8, or a fragment other than the first.
 */
int parse_l2_l3_l4(const uint8_t *frame, uint32_t caplen, parsed_packet_t *out);

/*
 * Server names in the first bytes of a TCP connection, also when a TLS ClientHello or an HTTP request comes in several
 * packets or TLS records. One name_reader holds all of them: NAME_SLOTS messages of NAME_BYTES each and never more. When
 * all slots are taken, a finished or the oldest one is given up, and its connection counts as unreadable.
 *
 * Bytes are placed by their TCP sequence number. A byte that comes again with another value makes the name unreadable,
 * because it is not known which one the server takes. So do a gap that is not filled and a message that does not fit.
 * A segment far from the expected byte is looked at by itself and changes nothing: servers ignore it.
 */
#define NAME_SLOTS 64u
#define NAME_BYTES 4096u

typedef struct name_slot {
    uint32_t start;
    uint32_t used; /* 0: free */
    uint16_t ticket;
    uint16_t len; /* bytes without a gap */
    uint8_t done;
    uint8_t waits; /* segments that did not extend them */
    uint8_t gap; /* 1: something came before what precedes it. 2: and looked like a beginning */
    uint8_t spare;
    uint8_t seen[NAME_BYTES / 8u];
    uint8_t data[NAME_BYTES];
} name_slot_t;

typedef struct name_reader {
    uint32_t clock;
    name_slot_t slot[NAME_SLOTS];
} name_reader_t;

_Static_assert(sizeof(name_flow_t) == 12 && sizeof(name_slot_t) == 4624 && sizeof(name_reader_t) == 4u + 64u * 4624u, "layout shared with Rust");

enum { NAME_NOTHING = 0, NAME_FOUND = 1, NAME_UNREADABLE = 2, NAME_READING = 3 };
#define NAME_STATE_READING 7u /* name_flow_t.state from here on: the message is not complete */
#define NAME_NEXT_START (1u << 20)
/* Whether a SYN whose first byte will be `start` begins a real connection on the ports of one that has ended (state 1).
 * Systems count its number up from the last one (RFC 6528, RFC 9293). */
#define NAME_USED_AGAIN(f, start_) ((f)->state == 1u && (start_) - (f)->start >= NAME_NEXT_START && (start_) - (f)->start < (1u << 31))
#define NAME_STATE_BEGINS(state) ((state) == 2u || (state) == 3u) /* a SYN came, and nothing after it yet */
#define NAME_STATE_CUT 6u /* a FIN or RST came after what may have been the first letters of a message */

/* tcp: a TCP segment from its header on, without what follows the IP packet. name: filled only for NAME_FOUND. */
int read_name(name_reader_t *reader, name_flow_t *flow, const uint8_t *tcp, uint32_t len, char name[256]);

#endif /* KARAMAZOV_DPID_PACKET_PARSE_H */
