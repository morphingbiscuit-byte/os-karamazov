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

#endif /* KARAMAZOV_DPID_PACKET_PARSE_H */
