#include "packet_parse.h"

#include <string.h>
#include <strings.h>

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
#define ETHERTYPE_PPPOE 0x8864u

#define PPP_IPV4 0x0021u
#define PPP_IPV6 0x0057u

#define PROTO_HOPOPT 0u
#define PROTO_ICMP 1u
#define PROTO_TCP 6u
#define PROTO_UDP 17u
#define PROTO_ROUTING 43u
#define PROTO_FRAGMENT 44u
#define PROTO_ICMPV6 58u
#define PROTO_DSTOPTS 60u
#define PROTO_MOBILITY 135u
#define PROTO_HIP 139u
#define PROTO_SHIM6 140u

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint16_t ppp_ethertype(uint16_t proto) {
    return proto == PPP_IPV4 ? ETHERTYPE_IPV4 : proto == PPP_IPV6 ? ETHERTYPE_IPV6 : 0u;
}

static uint16_t raw_ip_ethertype(uint8_t first) {
    return (first >> 4) == 4u ? ETHERTYPE_IPV4 : (first >> 4) == 6u ? ETHERTYPE_IPV6 : 0u;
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
                      uint8_t *l4_proto_out,
                      int *cut) {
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

    *cut = (frame[offset + 6u] & 0x20u) != 0u; /* more fragments follow */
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
                      uint8_t *l4_proto_out,
                      int *cut) {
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
            out->form |= KARAMAZOV_FORM_ODD; /* each header has 8 bytes or more, so the packet ends the loop */
            ext_depth = KARAMAZOV_MAX_IPV6_EXT_DEPTH;
        }

        if (next_hdr == PROTO_FRAGMENT) {
            if (cursor + IPV6_FRAG_HDR_LEN > l3_end) {
                return -1;
            }
            if ((read_be16(frame + cursor + 2u) & 0xFFF8u) != 0u) {
                return -1; /* not the first fragment */
            }
            *cut = (frame[cursor + 3u] & 1u) != 0u;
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

    *l4_proto_out = next_hdr;
    *l4_offset_out = cursor;
    *l3_end_out = l3_end;
    return 0;
}

static int parse_l4(const uint8_t *frame,
                    uint32_t l4_offset,
                    uint32_t l3_end,
                    uint8_t l4_proto,
                    int cut,
                    parsed_packet_t *out) {
    uint32_t l4_avail;

    if (l4_offset > l3_end) {
        return -1;
    }
    l4_avail = l3_end - l4_offset;

    out->l4_proto = l4_proto;
    out->l4_offset = (uint16_t)l4_offset;
    out->form |= cut != 0 ? KARAMAZOV_FORM_CUT : 0u;

    if (l4_proto == PROTO_TCP) {
        uint8_t doff;
        uint32_t tcp_hdr_len;

        if (l4_avail < TCP_MIN_HDR_LEN && (cut == 0 || l4_avail < 8u)) {
            return -1;
        }
        doff = l4_avail > 12u ? (uint8_t)(frame[l4_offset + 12u] >> 4) : 15u;
        if (doff < 5u) {
            return -1;
        }
        tcp_hdr_len = (uint32_t)doff * 4u;
        if (tcp_hdr_len > l4_avail && cut == 0) {
            return -1;
        }

        out->src_port = read_be16(frame + l4_offset);
        out->dst_port = read_be16(frame + l4_offset + 2u);
        if (tcp_hdr_len > l4_avail) {
            out->form |= KARAMAZOV_FORM_HEADER_CUT;
            tcp_hdr_len = l4_avail;
        } else {
            out->tcp_flags = frame[l4_offset + 13u];
        }
        out->payload_offset = (uint16_t)(l4_offset + tcp_hdr_len);
        out->payload_len = (uint16_t)(l4_avail - tcp_hdr_len);
    } else if (l4_proto == PROTO_UDP) {
        uint16_t udp_len;

        if (l4_avail < UDP_HDR_LEN) {
            return -1;
        }
        udp_len = read_be16(frame + l4_offset + 4u);
        if (udp_len == 0u && out->ip_version == 6u) { /* RFC 2675. Linux takes it in small packets too */
            out->form |= KARAMAZOV_FORM_ODD;
            udp_len = (uint16_t)l4_avail;
        }
        if (udp_len < UDP_HDR_LEN || (cut == 0 && (uint32_t)udp_len > l4_avail)) {
            return -1;
        }
        if ((uint32_t)udp_len > l4_avail) { /* the rest is in the next fragments */
            udp_len = (uint16_t)l4_avail;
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

/* Where the packet begins and its EtherType, which is 0 for a type of PPP packet that is not read. */
static int parse_link(int link, const uint8_t *frame, uint32_t caplen, uint32_t *offset, uint16_t *ethertype) {
    switch (link) {
    case KARAMAZOV_LINK_ETHERNET:
        *offset = ETH_HDR_LEN;
        break;
    case KARAMAZOV_LINK_LINUX_SLL:
        *offset = 16u;
        break;
    case KARAMAZOV_LINK_LINUX_SLL2:
        *offset = 20u;
        break;
    case KARAMAZOV_LINK_NULL:
    case KARAMAZOV_LINK_LOOP: /* four bytes whose order and numbers differ between systems */
        *offset = 4u;
        break;
    case KARAMAZOV_LINK_PPP: /* with or without address and control */
        *offset = caplen >= 2u && frame[0] == 0xFFu && frame[1] == 0x03u ? 4u : 2u;
        break;
    case KARAMAZOV_LINK_PPP_ETHER:
        *offset = 8u;
        break;
    case KARAMAZOV_LINK_RAW:
    case KARAMAZOV_LINK_RAW_OPENBSD:
    case KARAMAZOV_LINK_RAW_FILE:
        *offset = 0u;
        break;
    default:
        return -1;
    }
    if (caplen <= *offset) {
        return -1;
    }
    switch (link) {
    case KARAMAZOV_LINK_ETHERNET:
    case KARAMAZOV_LINK_LINUX_SLL:
        *ethertype = read_be16(frame + *offset - 2u);
        break;
    case KARAMAZOV_LINK_LINUX_SLL2:
        *ethertype = read_be16(frame);
        break;
    case KARAMAZOV_LINK_PPP:
    case KARAMAZOV_LINK_PPP_ETHER:
        *ethertype = ppp_ethertype(read_be16(frame + *offset - 2u));
        break;
    default:
        *ethertype = raw_ip_ethertype(frame[*offset]);
        break;
    }
    return 0;
}

int parse_knows_link(int link) {
    static const uint8_t some[24] = { 0 };
    uint32_t offset;
    uint16_t ethertype;
    return parse_link(link, some, sizeof(some), &offset, &ethertype) == 0;
}

int parse_frame(int link, const uint8_t *frame, uint32_t caplen, parsed_packet_t *out) {
    uint32_t offset = 0u;
    uint16_t ethertype = 0u;
    int cut = 0;
    uint8_t vlan_depth = 0u;
    uint32_t l4_offset = 0u;
    uint32_t l3_end = 0u;
    uint8_t l4_proto = 0u;

    if (frame == NULL || out == NULL || caplen > 65535u || parse_link(link, frame, caplen, &offset, &ethertype) != 0) {
        return -1;
    }

    memset(out, 0, sizeof(*out));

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

    if (ethertype == ETHERTYPE_PPPOE) { /* version, type, code, session, length; then the PPP protocol */
        if (offset + 8u > caplen || frame[offset] != 0x11u || frame[offset + 1u] != 0u) {
            return -1;
        }
        ethertype = ppp_ethertype(read_be16(frame + offset + 6u));
        offset += 8u;
    }

    out->ethertype = ethertype;
    out->l3_offset = (uint16_t)offset;

    if (ethertype == ETHERTYPE_IPV4) {
        if (parse_ipv4(frame, caplen, offset, out, &l4_offset, &l3_end, &l4_proto, &cut) != 0) {
            return -1;
        }
    } else if (ethertype == ETHERTYPE_IPV6) {
        if (parse_ipv6(frame, caplen, offset, out, &l4_offset, &l3_end, &l4_proto, &cut) != 0) {
            return -1;
        }
    } else {
        return -1;
    }

    if (parse_l4(frame, l4_offset, l3_end, l4_proto, cut, out) != 0) {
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

/* Server names over several segments. rust/crates/karamazov-packet/src/names.rs has the same rules. ------------------- */

/* ENDED: after a FIN or RST. CUT: the same, after what may have been the first letters of a message. ODD: a second
 * beginning, which may be made up. */
enum { FLOW_NEW, FLOW_ENDED, FLOW_FIRST, FLOW_ODD, FLOW_PLAIN, FLOW_NAMED, FLOW_CUT, FLOW_READING = NAME_STATE_READING, FLOW_SURE };
_Static_assert(FLOW_ENDED == 1 && FLOW_FIRST == 2 && FLOW_ODD == 3 && FLOW_PLAIN == 4 && FLOW_NAMED == 5 && FLOW_CUT == NAME_STATE_CUT, "NAME_STATE_ in packet_parse.h");
/* In name_flow_t.slot, the higher the stricter: a message of several segments has been read, and another one after it,
 * and there was a second beginning, after which only a whole message in one segment says something. */
#define ONE_READ 0x40u
#define MORE_READ 0x80u
#define TWO_STARTS 0xC0u
/* MORE: may still become a message. SURE: is one, but not complete. NAMELESS: complete. BAD: is one with wrong lengths. */
enum { SCAN_NO, SCAN_MORE, SCAN_SURE, SCAN_NAMELESS, SCAN_NAME, SCAN_BAD };

#define NAME_WAITS 16u
#define METHOD_MAX 32u
#define FIN_OR_RST 0x05u
#define SYN 0x02u
#define URG 0x20u

static int take_name(const uint8_t *p, uint32_t n, char name[256]) {
    if (n == 0u || n > 255u || memchr(p, 0, n) != NULL) {
        return SCAN_BAD;
    }
    memcpy(name, p, n);
    name[n] = '\0';
    return SCAN_NAME;
}

/* have bytes of a ClientHello that has total bytes. SCAN_MORE if the name may still come. */
static int hello_name(const uint8_t *p, uint32_t have, uint32_t total, char name[256]) {
    uint32_t pos = 38u; /* type, length, version, random */
    uint32_t end;

    if (total < pos) { return SCAN_BAD; }
    for (uint32_t field = 0u; field < 3u; field++) { /* session, ciphers, compression: a length and that many bytes */
        uint32_t wide = field == 1u ? 2u : 1u, size;
        if (wide > total - pos) { return SCAN_BAD; }
        if (pos + wide > have) { return SCAN_MORE; }
        size = wide == 2u ? read_be16(p + pos) : p[pos];
        pos += wide;
        if (size > total - pos) { return SCAN_BAD; }
        pos += size;
    }
    if (pos == total) { return SCAN_NAMELESS; }
    if (2u > total - pos) { return SCAN_BAD; }
    if (pos + 2u > have) { return SCAN_MORE; }
    end = read_be16(p + pos);
    pos += 2u;
    if (end > total - pos) { return SCAN_BAD; }
    end += pos;
    while (pos < end) {
        uint32_t type, size;
        if (4u > end - pos) { return SCAN_BAD; }
        if (pos + 4u > have) { return SCAN_MORE; }
        type = read_be16(p + pos);
        size = read_be16(p + pos + 2u);
        pos += 4u;
        if (size > end - pos) { return SCAN_BAD; }
        if (type == 0u) { /* list length, kind of name, length, name */
            if (size < 5u) { return SCAN_BAD; }
            if (pos + size > have) { return SCAN_MORE; }
            if (p[pos + 2u] != 0u || (uint32_t)read_be16(p + pos + 3u) > size - 5u) { return SCAN_BAD; }
            return take_name(p + pos + 5u, read_be16(p + pos + 3u), name);
        }
        pos += size;
    }
    return SCAN_NAMELESS;
}

#define NOT_WHOLE UINT32_MAX
/* The version of a record is below 0x1000. OpenSSL wants 3.x there, but servers in Go only this for the first ones. */
#define ANY_VERSION 0x10u

/* The size of a record that a server passes over in front of a second ClientHello and between its parts: a change of
 * ciphers or a warning. 0: another record. NOT_WHOLE: it is not complete. */
static uint32_t between(const uint8_t *p, uint32_t n) {
    static const uint8_t whole[2][7] = { { 0x14u, 3u, 0u, 0u, 1u, 1u }, { 0x15u, 3u, 0u, 0u, 2u, 1u, 0u } };
    uint32_t i, kind, size;

    if (n == 0u || (p[0] != 0x14u && p[0] != 0x15u)) { return 0u; }
    kind = p[0] - 0x14u;
    size = 6u + kind;
    for (i = 1u; i < n && i < size; i++) {
        if (i == 1u ? p[i] >= ANY_VERSION : p[i] != whole[kind][i] && i != 2u && i != 6u) { return 0u; }
    }
    return n < size ? NOT_WHOLE : size;
}

/* Whether another handshake message comes next. */
static int follows(const uint8_t *p, uint32_t n) {
    uint32_t size;

    while ((size = between(p, n)) != 0u) {
        if (size == NOT_WHOLE) { return 1; }
        p += size;
        n -= size;
    }
    return n != 0u && p[0] == 0x16u;
}

static int scan_tls(const uint8_t *p, uint32_t n, char name[256]) {
    uint8_t hello[NAME_BYTES];
    uint32_t at = 0u, have = 0u, total = 0u;
    int broken = 0, open = 0, passed = 0, sure, found; /* passed: over a record of another kind, just now */

    while (at < n && have < NAME_BYTES) {
        uint32_t size, part;
        if (have >= 4u) {
            total = 4u + (((uint32_t)hello[1] << 16) | ((uint32_t)hello[2] << 8) | hello[3]);
            if (have >= total) { break; }
        }
        size = between(p + at, n - at);
        if (size == NOT_WHOLE) { open = 1; break; }
        if (size != 0u) {
            at += size;
            passed = 1;
            continue;
        }
        if (p[at] != 0x16u || (n - at > 1u && p[at + 1u] >= ANY_VERSION)) { broken = 1; break; }
        if (n - at < 5u) { break; }
        size = read_be16(p + at + 3u);
        if (size > 16640u) { broken = 1; break; }
        at += 5u;
        part = size < n - at ? size : n - at;
        if (part > NAME_BYTES - have) { part = NAME_BYTES - have; }
        memcpy(hello + have, p + at, part);
        have += part;
        passed = 0;
        if (part < size) { open = 1; break; }
        at += part;
    }
    if (have == 0u) { return broken || (passed && at == n) ? SCAN_NO : SCAN_MORE; }
    if (hello[0] != 1u || (have > 1u && hello[1] > 3u)) { return SCAN_NO; }
    sure = have > 5u;
    if (!sure) { return broken ? SCAN_NO : SCAN_MORE; }
    total = 4u + (((uint32_t)hello[1] << 16) | ((uint32_t)hello[2] << 8) | hello[3]);
    found = hello_name(hello, have < total ? have : total, total, name);
    if (found == SCAN_MORE) { return broken ? SCAN_BAD : SCAN_SURE; }
    /* A client that knows what the server will ask for can send its second ClientHello with the first one. */
    if (have >= total && (open || have > total || follows(p + at, n - at))) { return SCAN_BAD; }
    return found;
}

static int same_letters(const uint8_t *p, uint32_t n, const char *lower) {
    for (uint32_t i = 0u; lower[i] != '\0'; i++) {
        if (i >= n || (p[i] >= 'A' && p[i] <= 'Z' ? p[i] + 32 : p[i]) != lower[i]) { return 0; }
    }
    return 1;
}

static int is_letter(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

/* RFC 9110, section 5.6.2: token */
static int in_method(uint8_t c) {
    return is_letter(c) || (c >= '0' && c <= '9') || (c != 0u && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

/* Where the name in a request line begins, if it is a full address ("http://name/", or "name:443" after CONNECT), or 0.
 * at: the first byte after the method. SCAN_SURE if this is a request. */
static int request_target(const uint8_t *p, uint32_t n, uint32_t at, int connect, uint32_t *name_at) {
    uint32_t i = at;

    while (i < n && p[i] == ' ') { i++; }
    if (i == n) { return SCAN_MORE; }
    if (connect) {
        *name_at = i;
        return SCAN_SURE;
    }
    if (p[i] == '/' || p[i] == '*') { return SCAN_SURE; }
    if (!is_letter(p[i])) { return SCAN_NO; }
    while (i < n && (is_letter(p[i]) || (p[i] >= '0' && p[i] <= '9') || p[i] == '+' || p[i] == '-' || p[i] == '.')) { i++; }
    for (uint32_t k = 0u; k < 3u; k++, i++) {
        if (i == n) { return SCAN_MORE; }
        if (p[i] != (uint8_t)"://"[k]) { return SCAN_NO; }
    }
    *name_at = i;
    return SCAN_SURE;
}

/* Servers skip empty lines before a request and take methods that they do not know, so both count as a request here. */
static int scan_http(const uint8_t *p, uint32_t n, char name[256]) {
    uint32_t method = 0u, target, address = 0u, pos;
    int first = 1, named = 0, connect, found;

    while (method < n && (p[method] == '\r' || p[method] == '\n')) { method++; }
    target = method;
    while (target < n && target - method <= METHOD_MAX && in_method(p[target])) { target++; }
    if (target - method > METHOD_MAX) { return SCAN_NO; }
    if (target == n) { return SCAN_MORE; }
    if (target == method || p[target] != ' ') { return SCAN_NO; }
    connect = target - method == 7u && memcmp(p + method, "CONNECT", 7u) == 0;
    found = request_target(p, n, target, connect, &address);
    if (found != SCAN_SURE) { return found; }
    pos = method;
    while (pos < n) {
        const uint8_t *line = p + pos, *nl = memchr(line, '\n', n - pos);
        uint32_t size;
        if (nl == NULL) { return SCAN_SURE; }
        size = (uint32_t)(nl - line);
        pos += size + 1u;
        if (size > 0u && line[size - 1u] == '\r') { size--; }
        if (first) {
            uint32_t stop = method + size, v = address, end;
            int version = 0;
            first = 0;
            for (uint32_t i = target; i + 6u <= stop && !version; i++) { version = memcmp(p + i, " HTTP/", 6u) == 0; }
            if (!version) { return SCAN_NO; }
            if (address != 0u) {
                for (end = v; end < stop && p[end] > ' ' && p[end] != '/' && p[end] != '?' && p[end] != '#'; end++) {
                    if (p[end] == '@') { v = end + 1u; }
                }
                found = take_name(p + v, end - v, name);
                /* A full address counts instead of the Host header (RFC 9112, section 3.2.2). With other schemes than
                 * http, servers differ in which of the two they go by. */
                if (found != SCAN_NAME || connect || (address - target >= 8u && same_letters(p + address - 8u, 8u, " http://"))) { return found; }
                named = 1;
            }
        } else if (size == 0u) {
            return named ? SCAN_NAME : SCAN_NAMELESS;
        } else if (same_letters(line, size, "host:")) {
            uint32_t v = 5u;
            while (v < size && (line[v] == ' ' || line[v] == '\t')) { v++; }
            while (size > v && (line[size - 1u] == ' ' || line[size - 1u] == '\t')) { size--; }
            if (v == size) { /* some servers go on in the next line if it begins with a blank */
                if (pos == n) { return SCAN_SURE; }
                return named || p[pos] == ' ' || p[pos] == '\t' ? SCAN_BAD : SCAN_NAMELESS;
            }
            if (named) { return strlen(name) == size - v && strncasecmp(name, (const char *)line + v, size - v) == 0 ? SCAN_NAME : SCAN_BAD; }
            return take_name(line + v, size - v, name);
        }
    }
    return SCAN_SURE;
}

static int scan(const uint8_t *p, uint32_t n, char name[256]) {
    return p[0] - 0x14u <= 2u ? scan_tls(p, n, name) : scan_http(p, n, name);
}

static name_slot_t *slot_of(name_reader_t *r, const name_flow_t *f) {
    name_slot_t *s = &r->slot[f->slot % NAME_SLOTS];
    return f->ticket != 0u && s->used != 0u && s->ticket == f->ticket ? s : NULL;
}

/* 0 if a byte that is known comes with another value. */
static int put(name_slot_t *s, uint32_t at, const uint8_t *p, uint32_t n) {
    for (uint32_t i = 0u; i < n && at + i < NAME_BYTES; i++) {
        uint32_t k = at + i;
        uint8_t bit = (uint8_t)(1u << (k & 7u));
        if ((s->seen[k >> 3] & bit) != 0u && s->data[k] != p[i]) { return 0; }
        s->seen[k >> 3] |= bit;
        s->data[k] = p[i];
    }
    while (s->len < NAME_BYTES && (s->seen[s->len >> 3] & (1u << (s->len & 7u))) != 0u) { s->len++; }
    return 1;
}

static void note_gap(name_slot_t *s, uint32_t at, const uint8_t *p, uint32_t n) {
    char name[256];
    if (at > s->len && s->gap < 2u) { s->gap = scan(p, n, name) == SCAN_NO ? 1u : 2u; }
}

/* A new message, with its first bytes. */
static int open_slot(name_reader_t *r, name_flow_t *f, uint32_t at, const uint8_t *p, uint32_t n) {
    uint32_t best = 0u;
    name_slot_t *s = slot_of(r, f);

    if (s != NULL) { s->used = 0u; }
    for (uint32_t i = 1u; i < NAME_SLOTS; i++) {
        const name_slot_t *a = &r->slot[i], *b = &r->slot[best];
        int free_a = a->used == 0u ? 2 : a->done, free_b = b->used == 0u ? 2 : b->done;
        if (free_a > free_b || (free_a == free_b && a->used < b->used)) { best = i; }
    }
    s = &r->slot[best];
    memset(s->seen, 0, sizeof(s->seen));
    r->clock = r->clock == UINT32_MAX ? 1u : r->clock + 1u;
    s->used = r->clock;
    s->ticket = s->ticket == UINT16_MAX ? 1u : (uint16_t)(s->ticket + 1u);
    s->start = f->start;
    s->len = 0u;
    s->done = s->waits = 0u;
    s->gap = 0u;
    f->slot = (uint8_t)(best | (f->slot >= ONE_READ ? MORE_READ : 0u));
    f->ticket = s->ticket;
    f->len = UINT16_MAX; /* while it is read: where it must end */
    note_gap(s, at, p, n);
    (void)put(s, at, p, n);
    return NAME_READING;
}

static void go_to(name_flow_t *f, int state, uint32_t start, uint32_t n) {
    f->state = (uint8_t)state;
    f->start = start;
    f->len = (uint16_t)n;
}

static int give_up(name_flow_t *f, name_slot_t *s, uint32_t seq, uint32_t n) {
    if (s != NULL) { s->used = 0u; }
    go_to(f, FLOW_PLAIN, seq, n);
    return NAME_UNREADABLE;
}

/* Whether there are bytes after a gap. */
static int more_after(const name_slot_t *s) {
    uint32_t i = (s->len >> 3) + 1u;
    if (s->len < NAME_BYTES && (s->seen[s->len >> 3] >> (s->len & 7u)) != 0u) { return 1; }
    while (i < sizeof(s->seen) && s->seen[i] == 0u) { i++; }
    return i < sizeof(s->seen);
}

/* A segment for a message that is being read. */
static int next_part(name_flow_t *f, name_slot_t *s, uint32_t seq, const uint8_t *p, uint32_t n, char name[256]) {
    uint32_t at = seq - f->start, before = s->len;
    int found;

    note_gap(s, at, p, n);
    if (at >= NAME_BYTES || !put(s, at, p, n)) { return give_up(f, s, seq, n); }
    if (s->len == before) { return ++s->waits < NAME_WAITS ? NAME_READING : give_up(f, s, seq, n); }
    found = scan(s->data, s->len, name);
    if (found == SCAN_BAD || (found == SCAN_NO && s->gap == 2u) || /* the beginning came late and may be made up */
        (s->len == NAME_BYTES && (found == SCAN_MORE || found == SCAN_SURE))) {
        return give_up(f, s, seq, n);
    }
    if (found == SCAN_MORE || found == SCAN_SURE) {
        f->state = found == SCAN_SURE ? FLOW_SURE : FLOW_READING;
        return NAME_READING;
    }
    if ((s->gap != 0u && more_after(s)) || s->len > f->len) { return give_up(f, s, seq, n); }
    s->done = 1u; /* kept, to see whether a byte comes again with another value */
    if (f->slot < ONE_READ) { f->slot |= ONE_READ; }
    f->mark = (uint16_t)((f->start + s->len) >> 8);
    go_to(f, found == SCAN_NO ? FLOW_PLAIN : FLOW_NAMED, f->start, s->len);
    return found == SCAN_NAME ? NAME_FOUND : NAME_NOTHING;
}

/* Whether a segment may lie in the message that was read last, whose place has been given to another connection. */
static int was_pushed_out(const name_flow_t *f, const name_slot_t *s, uint32_t seq) {
    return f->slot >= ONE_READ && s == NULL && (uint16_t)(f->mark - (uint16_t)(seq >> 8)) <= NAME_BYTES >> 8;
}

/* A segment from behind that is no message: whether it may belong to one that was read, with other bytes. */
static int may_contradict(const name_flow_t *f, const name_slot_t *s, uint32_t seq) {
    return f->slot >= MORE_READ || was_pushed_out(f, s, seq) ? NAME_UNREADABLE : NAME_NOTHING;
}

/* Whether a segment lies far from the message that is being read, or from where one is expected. */
static int is_far(const name_flow_t *f, uint32_t seq) {
    return seq - f->start + NAME_BYTES >= 2u * NAME_BYTES;
}

/* What a segment says by itself. */
static int by_itself(const uint8_t *p, uint32_t n, uint8_t flags, char name[256]) {
    int found = n == 0u ? SCAN_NO : scan(p, n, name);
    if (found == SCAN_NAME && (flags & URG) == 0u) { return NAME_FOUND; }
    return found == SCAN_NO || found == SCAN_NAMELESS ? NAME_NOTHING : NAME_UNREADABLE;
}

/* A segment that changes nothing, because it is far from where the connection is. */
static int apart(const name_flow_t *f, uint32_t seq, const uint8_t *p, uint32_t n, uint8_t flags, int reading, char name[256]) {
    int found = by_itself(p, n, flags, name);
    if (found == NAME_NOTHING && n != 0u && may_contradict(f, NULL, seq) == NAME_UNREADABLE) { return NAME_UNREADABLE; }
    return found == NAME_NOTHING && reading ? NAME_READING : found;
}

static int read_segment(name_reader_t *reader, name_flow_t *f, const uint8_t *tcp, uint32_t len, uint32_t head, char name[256]) {
    uint32_t seq = ((uint32_t)tcp[4] << 24) | ((uint32_t)tcp[5] << 16) | ((uint32_t)tcp[6] << 8) | tcp[7];
    const uint8_t *p = tcp + head;
    uint32_t n = len - head;
    name_slot_t *s = slot_of(reader, f);
    int reading = f->state >= FLOW_READING, cut = f->state == FLOW_CUT, first, forward, pushed_out, mixed = 0, rest, found;
    int32_t off;

    if ((tcp[13] & SYN) != 0u) { seq++; }
    /* Far from the message that is being read, or from where one is expected, a server ignores a segment (RFC 5961,
     * RFC 9293). It says nothing about the message, but may belong to another connection. */
    if (is_far(f, seq) && ((tcp[13] & SYN) != 0u || n == 0u) && (f->state == FLOW_FIRST || (reading && s != NULL))) {
        return apart(f, seq, p, n, tcp[13], reading, name);
    }
    if (is_far(f, seq) && n != 0u && seq - f->start < (1u << 31) && reading && s != NULL && ++s->waits < NAME_WAITS) {
        if (seq - f->start < NAME_NEXT_START && s->gap == 0u) { s->gap = 1u; } /* the server may have more of it than was seen here */
        return apart(f, seq, p, n, tcp[13], 1, name);
    }
    if (is_far(f, seq) && n != 0u && (f->start - seq > (1u << 31) || n <= f->start - seq)) {
        if (f->state == FLOW_FIRST && f->len < NAME_WAITS) { /* there is no message yet, so len counts how many were passed over */
            f->len++;
            return apart(f, seq, p, n, tcp[13], 0, name);
        }
        if ((tcp[13] & URG) != 0u && f->start - seq <= (1u << 31) && reading && s != NULL) { return apart(f, seq, p, n, tcp[13], 1, name); }
    }
    if ((tcp[13] & SYN) != 0u) {
        if (f->state == FLOW_NEW || f->state == FLOW_ENDED || f->start != seq) {
            /* Another connection, or a packet that only we are meant to believe. So what was read is not forgotten. After
             * the end, systems count the number of the next one up from the last (RFC 6528, RFC 9293), and what still comes
             * for the last one is then told apart by its distance. */
            int next = f->state == FLOW_NEW || NAME_USED_AGAIN(f, seq);
            go_to(f, next ? FLOW_FIRST : FLOW_ODD, seq, 0u);
            if (reading || cut) {
                if (s != NULL) { s->used = 0u; }
                return NAME_UNREADABLE;
            }
        }
    }
    /* What still comes for a connection that has ended, until the ports are used again. */
    rest = f->state == FLOW_ENDED && (tcp[13] & SYN) == 0u && seq - f->start + NAME_BYTES < NAME_NEXT_START;
    if ((tcp[13] & (URG | SYN)) == URG && !rest && !(f->state == FLOW_PLAIN && (n == 0u || scan(p, n, name) == SCAN_NO))) {
        return give_up(f, s, seq, n); /* the server may take a byte out of what follows */
    }
    if (n == 0u) { return NAME_NOTHING; }
    if (cut) { return give_up(f, s, seq, n); }
    if (f->state == FLOW_NEW) { go_to(f, FLOW_FIRST, seq, 0u); }
    off = (int32_t)(seq - f->start);
    if ((f->state == FLOW_ENDED && !rest && off >= (int32_t)f->len) || (f->state == FLOW_FIRST && is_far(f, seq))) {
        f->state = FLOW_ODD;
    }
    pushed_out = was_pushed_out(f, s, seq);
    if (f->state == FLOW_ODD) {
        if (f->slot >= ONE_READ && f->slot < TWO_STARTS && s == NULL) { /* what was read before can no longer be compared */
            if (scan(p, n, name) == SCAN_NAME) { return NAME_FOUND; }
            f->slot |= TWO_STARTS;
            return give_up(f, NULL, seq, n);
        }
        f->slot |= TWO_STARTS;
        f->start = seq;
        off = 0;
    }

    if (!reading && s != NULL) { /* the message that was read last */
        int32_t at = (int32_t)(seq - s->start);
        uint32_t skip = at < 0 ? 0u - (uint32_t)at : 0u, from = at < 0 ? 0u : (uint32_t)at;
        if (skip < n && from < s->len) {
            uint32_t both = n - skip < s->len - from ? n - skip : s->len - from;
            if (memcmp(s->data + from, p + skip, both) != 0) { return NAME_UNREADABLE; }
            if (at >= 0) {
                if (both == n) { return NAME_NOTHING; }
                p += both;
                n -= both;
                seq += both;
                off += (int32_t)both;
            }
        }
    }
    if (off < 0) { /* late, or the real beginning after something made up: the rest may have passed already */
        uint32_t old = 0u - (uint32_t)off;
        found = scan(p, n, name);
        if (found == SCAN_NAME) { return NAME_FOUND; }
        if (found == SCAN_MORE || found == SCAN_SURE || found == SCAN_BAD || (f->state == FLOW_FIRST && (n > 1u || p[0] != 0u))) {
            return NAME_UNREADABLE; /* before the SYN there is nothing but a keepalive */
        }
        if (may_contradict(f, s, seq) == NAME_UNREADABLE) { return NAME_UNREADABLE; }
        if (old >= n) { return NAME_NOTHING; }
        p += old;
        n -= old;
        seq += old;
        off = 0;
    }
    if (rest) {
        found = by_itself(p, n, tcp[13], name);
        return found == NAME_NOTHING && (f->slot >= MORE_READ || (f->slot >= ONE_READ && s == NULL)) ? NAME_UNREADABLE : found;
    }
    if (reading) {
        uint32_t before = s != NULL ? s->len : 0u;
        found = s != NULL ? next_part(f, s, seq, p, n, name) : give_up(f, NULL, seq, n);
        if (found != NAME_NOTHING || f->state != FLOW_PLAIN || (uint32_t)off != before) { return found; }
        mixed = (s = slot_of(reader, f)) != NULL && s->gap != 0u; /* bytes that came out of order would be forgotten with a new message */
        f->len = (uint16_t)before; /* what came before this segment was no message, but this may begin one */
    }

    first = f->state == FLOW_FIRST || f->state == FLOW_ODD;
    forward = !first && (uint32_t)off >= f->len;
    found = first && off > 0 ? SCAN_NO : scan(p, n, name); /* a message after a gap at the very beginning may be made up */
    if ((f->state == FLOW_PLAIN || f->state == FLOW_ENDED) && !forward && (found == SCAN_MORE || found == SCAN_SURE)) { found = SCAN_BAD; } /* was something else before */
    if ((found == SCAN_MORE || found == SCAN_SURE) &&
        (mixed || (off == 0 && !first && !forward && may_contradict(f, s, seq) == NAME_UNREADABLE))) { found = SCAN_BAD; }
    if (pushed_out && (f->state == FLOW_ODD || f->slot >= TWO_STARTS) && found == SCAN_NO) { return give_up(f, NULL, seq, n); }
    if (off > 0 && !forward && (found == SCAN_NO || found == SCAN_MORE)) { /* not from the beginning */
        if (pushed_out || f->state == FLOW_PLAIN || f->state == FLOW_ENDED || off >= (int32_t)NAME_BYTES) { return may_contradict(f, s, seq); }
        f->state = FLOW_READING;
        return open_slot(reader, f, (uint32_t)off, p, n);
    }
    if (found == SCAN_NO && !first && !forward && may_contradict(f, s, seq) == NAME_UNREADABLE) { return NAME_UNREADABLE; }
    if (found == SCAN_BAD || ((n >= NAME_BYTES || f->slot >= TWO_STARTS) && (found == SCAN_MORE || found == SCAN_SURE))) {
        return give_up(f, NULL, seq, n);
    }
    if (found == SCAN_MORE || found == SCAN_SURE) {
        uint32_t old = (uint32_t)f->len - (uint32_t)off; /* only used if it is not negative */
        go_to(f, found == SCAN_SURE ? FLOW_SURE : FLOW_READING, seq, n);
        found = open_slot(reader, f, 0u, p, n);
        s = slot_of(reader, f);
        if (!first && !forward && s != NULL) {
            if (s->gap == 0u) { s->gap = 1u; } /* more of it may have passed already, so its end is no harmless one */
            f->len = (uint16_t)old; /* the server has these bytes: this may repeat them, but not hide what follows */
        }
        return found;
    }
    go_to(f, found == SCAN_NO ? FLOW_PLAIN : FLOW_NAMED, seq, n);
    if (mixed && found == SCAN_NO) { go_to(f, FLOW_PLAIN, s->start, s->len); } /* all of it has been read */
    return found == SCAN_NAME ? NAME_FOUND : NAME_NOTHING;
}

int read_name(name_reader_t *reader, name_flow_t *f, const uint8_t *tcp, uint32_t len, char name[256]) {
    uint32_t head;
    int result;

    if (reader == NULL || f == NULL || tcp == NULL || name == NULL || len < TCP_MIN_HDR_LEN || len > 65535u) {
        return NAME_NOTHING;
    }
    head = (uint32_t)(tcp[12] >> 4) * 4u;
    if (head < TCP_MIN_HDR_LEN || head > len) { return NAME_NOTHING; }
    result = read_segment(reader, f, tcp, len, head, name);
    if ((tcp[13] & FIN_OR_RST) != 0u && f->state >= FLOW_FIRST && f->state != FLOW_CUT) { /* the ports may be used again */
        const name_slot_t *s = slot_of(reader, f);
        uint32_t seq = ((uint32_t)tcp[4] << 24) | ((uint32_t)tcp[5] << 16) | ((uint32_t)tcp[6] << 8) | tcp[7];
        if (f->state == FLOW_FIRST && is_far(f, seq)) { return result; }
        if (f->state >= FLOW_READING && s != NULL) {
            /* Servers end a connection only at the byte that they wait for (RFC 5961). Elsewhere it may go on. */
            uint32_t at = seq + ((tcp[13] & SYN) != 0u) + (len - head) - f->start;
            if (at != s->len) { return at < NAME_NEXT_START && (f->state == FLOW_SURE || s->gap != 0u) ? NAME_UNREADABLE : result; }
        }
        if (f->state == FLOW_READING && s != NULL && s->gap == 0u) {
            f->state = FLOW_CUT;
        } else {
            if (f->state >= FLOW_READING) { result = give_up(f, slot_of(reader, f), f->start, 0u); }
            f->state = f->state == FLOW_FIRST || f->state == FLOW_ODD ? FLOW_ODD : FLOW_ENDED;
        }
    }
    return result;
}
