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
    uint8_t form; /* KARAMAZOV_FORM_ */
    flow_key_t key;
} parsed_packet_t;

#define KARAMAZOV_FORM_CUT 1u /* the first of several IP fragments: the rest of the payload is not seen */
/* The same, but it ends inside the TCP header. Only its first 8 bytes (ports and sequence number) can be read. */
#define KARAMAZOV_FORM_HEADER_CUT 2u
/* No system sends it, but servers may take it: UDP over IPv6 with a length of zero, more than 8 extension headers. */
#define KARAMAZOV_FORM_ODD 4u

/* The Rust parser (rust/crates/karamazov-packet-ffi) fills this struct: change both together. */
_Static_assert(sizeof(flow_key_t) == 40 && sizeof(parsed_packet_t) == 94 && offsetof(parsed_packet_t, src_ip) == 21 &&
               offsetof(parsed_packet_t, form) == 53 && offsetof(parsed_packet_t, key) == 54, "layout shared with Rust");

/* What comes before the IP packet, as in libpcap's DLT_ numbers. */
#define KARAMAZOV_LINK_NULL 0 /* FreeBSD: WireGuard, OpenVPN, PPPoE */
#define KARAMAZOV_LINK_ETHERNET 1
#define KARAMAZOV_LINK_PPP 9
#define KARAMAZOV_LINK_RAW 12 /* Linux: WireGuard, OpenVPN */
#define KARAMAZOV_LINK_RAW_OPENBSD 14
#define KARAMAZOV_LINK_PPP_ETHER 51
#define KARAMAZOV_LINK_RAW_FILE 101
#define KARAMAZOV_LINK_LOOP 108
#define KARAMAZOV_LINK_LINUX_SLL 113 /* Linux: PPPoE, "any" */
#define KARAMAZOV_LINK_LINUX_SLL2 276

/* Whether frames of this kind of interface can be read. */
int parse_knows_link(int link);

/*
 * Strictly bounds-checked L2/VLAN/L3/L4 parser for a frame of that kind of interface.
 *
 * Parses Ethernet II + up to 2 stacked 802.1Q / 802.1ad (0x8100 / 0x88A8)
 * VLAN tags and PPPoE, IPv4 (0x0800) or IPv6 (0x86DD) with extension headers
 * (KARAMAZOV_FORM_ODD from the ninth on), and TCP (6) / UDP (17) / ICMP (1) / ICMPv6 (58).
 *
 * Returns 0 on success and populates *out (including out->key).
 * Returns -1 on NULL input, invalid bounds, unsupported EtherType,
 * malformed header lengths, or a fragment other than the first.
 * The first fragment of a packet has only the payload that is in it.
 */
int parse_frame(int link, const uint8_t *frame, uint32_t caplen, parsed_packet_t *out);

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
#define NAME_NEXT_START (1u << 20)
/* Whether a SYN whose first byte will be `start` begins a real connection on the ports of one that has ended (state 1).
 * Systems count its number up from the last one (RFC 6528, RFC 9293). */
#define NAME_USED_AGAIN(f, start_) ((f)->state == 1u && (start_) - (f)->start >= NAME_NEXT_START && (start_) - (f)->start < (1u << 31))
#define NAME_STATE_BEGINS(state) ((state) == 2u || (state) == 3u) /* a SYN came, and nothing after it yet */
#define NAME_STATE_READ(state) ((state) == 4u || (state) == 5u) /* start and len are those of what was read last */
#define NAME_STATE_CUT 6u /* a FIN or RST came after what may have been the first letters of a message */

/* tcp: a TCP segment from its header on, without what follows the IP packet. name: filled only for NAME_FOUND. */
int read_name(name_reader_t *reader, name_flow_t *flow, const uint8_t *tcp, uint32_t len, char name[256]);

/*
 * The same for QUIC versions 1 and 2, whose first packets are protected with keys that everybody can derive. Only the Rust
 * parser has it (KARAMAZOV_QUIC): decryption of what strangers send stays in memory-safe code. Without it, names in QUIC
 * are those that nDPI finds.
 */
typedef struct quic_reader {
    uint32_t space[2u + 128u * 1179u + 256u * 20u]; /* empty when all are zero */
} quic_reader_t;

#define QUIC_CLOSE_BYTES 120u

/* datagram: what follows the UDP header. flow: of one direction, not used by read_name() at the same time. */
int read_quic(quic_reader_t *reader, name_flow_t *flow, const uint8_t *datagram, uint32_t len, char name[256]);

/* Whether a datagram may begin a connection. */
int quic_may_begin(const uint8_t *datagram, uint32_t len);

/* The packet with which one side of the connection that read_quic() looked at last tells the other that it ends.
 * Returns 0, or -1 if the reader no longer has the connection. */
int quic_close(const quic_reader_t *reader, const name_flow_t *flow, int to_server, uint8_t out[QUIC_CLOSE_BYTES]);

#endif /* KARAMAZOV_DPID_PACKET_PARSE_H */
