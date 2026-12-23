#include "packet_parse.h"

#include <string.h>

#define ETH_HDR_LEN 14u
#define VLAN_TAG_LEN 4u
#define IPV4_MIN_HDR_LEN 20u
#define IPV6_HDR_LEN 40u
#define IPV6_FRAG_HDR_LEN 8u
#define TCP_MIN_HDR_LEN 20u
#define UDP_HDR_LEN 8u
#define ICMP_MIN_HDR_LEN 4u

#define ETHERTYPE_IPV4 0x0800u
#define ETHERTYPE_IPV6 0x86DDu
#define ETHERTYPE_VLAN_8021Q 0x8100u
#define ETHERTYPE_VLAN_8021AD 0x88A8u

#define PROTO_HOPOPT 0u
#define PROTO_ICMP 1u
#define PROTO_TCP 6u
#define PROTO_UDP 17u
#define PROTO_ROUTING 43u
#define PROTO_FRAGMENT 44u
#define PROTO_ESP 50u
#define PROTO_AH 51u
#define PROTO_ICMPV6 58u
#define PROTO_DSTOPTS 60u
#define PROTO_MOBILITY 135u
#define PROTO_HIP 139u
#define PROTO_SHIM6 140u

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static int is_ipv6_ext_hdr(uint8_t next_hdr) {
    switch (next_hdr) {
    case PROTO_HOPOPT:
    case PROTO_ROUTING:
    case PROTO_FRAGMENT:
    case PROTO_DSTOPTS:
    case PROTO_MOBILITY:
    case PROTO_HIP:
    case PROTO_SHIM6:
        return 1;
    default:
        return 0;
    }
}

static int parse_ipv4(const uint8_t *frame,
                      uint32_t caplen,
                      uint32_t offset,
                      parsed_packet_t *out,
                      uint32_t *l4_offset_out,
                      uint32_t *l3_end_out,
                      uint8_t *l4_proto_out) {
    uint8_t ver_ihl;
    uint8_t version;
    uint8_t ihl;
    uint32_t ihl_bytes;
    uint16_t total_len;

    if (offset + IPV4_MIN_HDR_LEN > caplen) {
        return -1;
    }

    ver_ihl = frame[offset];
    version = (uint8_t)(ver_ihl >> 4);
    ihl = (uint8_t)(ver_ihl & 0x0Fu);

    if (version != 4u || ihl < 5u) {
        return -1;
    }

    ihl_bytes = (uint32_t)ihl * 4u;
    total_len = read_be16(frame + offset + 2u);

    if (ihl_bytes > (uint32_t)total_len) {
        return -1;
    }
    if (offset + (uint32_t)total_len > caplen) {
        return -1;
    }

    /* Only the first fragment carries the TCP or UDP header; later ones are plain data. */
    if ((read_be16(frame + offset + 6u) & 0x1FFFu) != 0u) {
        return -1;
    }

    out->ip_version = 4u;
    out->l3_len = total_len;
    memcpy(out->src_ip, frame + offset + 12u, 4u);
    memcpy(out->dst_ip, frame + offset + 16u, 4u);

    *l4_proto_out = frame[offset + 9u];
    *l4_offset_out = offset + ihl_bytes;
    *l3_end_out = offset + (uint32_t)total_len;
    return 0;
}

static int parse_ipv6(const uint8_t *frame,
                      uint32_t caplen,
                      uint32_t offset,
                      parsed_packet_t *out,
                      uint32_t *l4_offset_out,
                      uint32_t *l3_end_out,
                      uint8_t *l4_proto_out) {
    uint8_t version;
    uint16_t payload_len;
    uint32_t total_len;
    uint32_t l3_end;
    uint32_t cursor;
    uint8_t next_hdr;
    uint8_t ext_depth = 0u;

    if (offset + IPV6_HDR_LEN > caplen) {
        return -1;
    }

    version = (uint8_t)(frame[offset] >> 4);
    if (version != 6u) {
        return -1;
    }

    payload_len = read_be16(frame + offset + 4u);
    total_len = IPV6_HDR_LEN + (uint32_t)payload_len;
    if (offset + total_len > caplen || total_len > 65535u) {
        return -1;
    }

    out->ip_version = 6u;
    out->l3_len = (uint16_t)total_len;
    memcpy(out->src_ip, frame + offset + 8u, 16u);
    memcpy(out->dst_ip, frame + offset + 24u, 16u);

    l3_end = offset + total_len;
    cursor = offset + IPV6_HDR_LEN;
    next_hdr = frame[offset + 6u];

    while (is_ipv6_ext_hdr(next_hdr)) {
        ext_depth++;
        if (ext_depth > KARAMAZOV_MAX_IPV6_EXT_DEPTH) {
            return -1;
        }

        if (next_hdr == PROTO_FRAGMENT) {
            if (cursor + IPV6_FRAG_HDR_LEN > l3_end) {
                return -1;
            }
            if ((read_be16(frame + cursor + 2u) & 0xFFF8u) != 0u) {
                return -1; /* not the first fragment */
            }
            next_hdr = frame[cursor];
            cursor += IPV6_FRAG_HDR_LEN;
        } else {
            uint32_t ext_len;
            if (cursor + 8u > l3_end) {
                return -1;
            }
            ext_len = ((uint32_t)frame[cursor + 1u] + 1u) * 8u;
            if (cursor + ext_len > l3_end) {
                return -1;
            }
            next_hdr = frame[cursor];
            cursor += ext_len;
        }
    }

    /* Stop L4 parsing cleanly on IPsec encapsulation headers (ESP/AH). */
    if (next_hdr == PROTO_ESP || next_hdr == PROTO_AH) {
        *l4_proto_out = next_hdr;
        *l4_offset_out = cursor;
        *l3_end_out = l3_end;
        return 0;
    }

    *l4_proto_out = next_hdr;
    *l4_offset_out = cursor;
    *l3_end_out = l3_end;
    return 0;
}

static int parse_l4(const uint8_t *frame,
                    uint32_t l4_offset,
                    uint32_t l3_end,
                    uint8_t l4_proto,
                    parsed_packet_t *out) {
    uint32_t l4_avail;

    if (l4_offset > l3_end) {
        return -1;
    }
    l4_avail = l3_end - l4_offset;

    out->l4_proto = l4_proto;
    out->l4_offset = (uint16_t)l4_offset;

    if (l4_proto == PROTO_TCP) {
        uint8_t doff;
        uint32_t tcp_hdr_len;

        if (l4_avail < TCP_MIN_HDR_LEN) {
            return -1;
        }
        doff = (uint8_t)(frame[l4_offset + 12u] >> 4);
        if (doff < 5u) {
            return -1;
        }
        tcp_hdr_len = (uint32_t)doff * 4u;
        if (tcp_hdr_len > l4_avail) {
            return -1;
        }

        out->src_port = read_be16(frame + l4_offset);
        out->dst_port = read_be16(frame + l4_offset + 2u);
        out->tcp_flags = frame[l4_offset + 13u];
        out->payload_offset = (uint16_t)(l4_offset + tcp_hdr_len);
        out->payload_len = (uint16_t)(l4_avail - tcp_hdr_len);
    } else if (l4_proto == PROTO_UDP) {
        uint16_t udp_len;

        if (l4_avail < UDP_HDR_LEN) {
            return -1;
        }
        udp_len = read_be16(frame + l4_offset + 4u);
        if (udp_len < UDP_HDR_LEN || (uint32_t)udp_len > l4_avail) {
            return -1;
        }

        out->src_port = read_be16(frame + l4_offset);
        out->dst_port = read_be16(frame + l4_offset + 2u);
        out->payload_offset = (uint16_t)(l4_offset + UDP_HDR_LEN);
        out->payload_len = (uint16_t)(udp_len - UDP_HDR_LEN);
    } else if (l4_proto == PROTO_ICMP || l4_proto == PROTO_ICMPV6) {
        if (l4_avail < ICMP_MIN_HDR_LEN) {
            return -1;
        }

        out->src_port = 0u;
        out->dst_port = 0u;
        out->payload_offset = (uint16_t)(l4_offset + ICMP_MIN_HDR_LEN);
        out->payload_len = (uint16_t)(l4_avail - ICMP_MIN_HDR_LEN);
    } else {
        out->src_port = 0u;
        out->dst_port = 0u;
        out->payload_offset = (uint16_t)l4_offset;
        out->payload_len = (uint16_t)l4_avail;
    }

    return 0;
}

int parse_l2_l3_l4(const uint8_t *frame, uint32_t caplen, parsed_packet_t *out) {
    uint32_t offset = ETH_HDR_LEN;
    uint16_t ethertype;
    uint8_t vlan_depth = 0u;
    uint32_t l4_offset = 0u;
    uint32_t l3_end = 0u;
    uint8_t l4_proto = 0u;

    if (frame == NULL || out == NULL || caplen < ETH_HDR_LEN || caplen > 65535u) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    ethertype = read_be16(frame + 12u);

    while (ethertype == ETHERTYPE_VLAN_8021Q || ethertype == ETHERTYPE_VLAN_8021AD) {
        uint16_t tci;

        if (vlan_depth >= KARAMAZOV_MAX_VLAN_DEPTH) {
            return -1;
        }
        if (offset + VLAN_TAG_LEN > caplen) {
            return -1;
        }

        tci = read_be16(frame + offset);
        out->vlan_id = (uint16_t)(tci & 0x0FFFu);
        ethertype = read_be16(frame + offset + 2u);
        offset += VLAN_TAG_LEN;
        vlan_depth++;
    }

    out->ethertype = ethertype;
    out->l3_offset = (uint16_t)offset;

    if (ethertype == ETHERTYPE_IPV4) {
        if (parse_ipv4(frame, caplen, offset, out, &l4_offset, &l3_end, &l4_proto) != 0) {
            return -1;
        }
    } else if (ethertype == ETHERTYPE_IPV6) {
        if (parse_ipv6(frame, caplen, offset, out, &l4_offset, &l3_end, &l4_proto) != 0) {
            return -1;
        }
    } else {
        return -1;
    }

    if (parse_l4(frame, l4_offset, l3_end, l4_proto, out) != 0) {
        return -1;
    }

    memcpy(out->key.src_ip, out->src_ip, sizeof(out->key.src_ip));
    memcpy(out->key.dst_ip, out->dst_ip, sizeof(out->key.dst_ip));
    out->key.src_port = out->src_port;
    out->key.dst_port = out->dst_port;
    out->key.vlan_id = out->vlan_id;
    out->key.ip_version = out->ip_version;
    out->key.proto = out->l4_proto;

    return 0;
}
