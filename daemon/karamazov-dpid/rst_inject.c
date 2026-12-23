#if !defined(__FreeBSD__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "rst_inject.h"

#include <stdio.h>
#include <string.h>

#if defined(__unix__) || defined(__FreeBSD__) || defined(__linux__) || defined(__APPLE__)
#define KARAMAZOV_HAVE_UNIX_SOCK 1
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#else
#define KARAMAZOV_HAVE_UNIX_SOCK 0
#endif

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static uint32_t sum_16bit_words(const uint8_t *data, size_t len) {
    uint32_t sum = 0u;
    size_t i = 0u;

    while (i + 1u < len) {
        sum += ((uint32_t)data[i] << 8) | (uint32_t)data[i + 1u];
        i += 2u;
    }
    if (i < len) {
        sum += (uint32_t)data[i] << 8;
    }
    return sum;
}

static uint16_t finalize_ones_complement(uint32_t sum) {
    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFu);
}

/* The IP header before `l4`, which has `len` bytes and a checksum of zero at `sum_at`. Both checksums are filled in. */
static int build_ip(uint8_t ip_version, const uint8_t *src, const uint8_t *dst, uint8_t proto, uint8_t *buf, size_t len, size_t sum_at) {
    size_t head = ip_version == 6u ? 40u : 20u, size = ip_version == 6u ? 16u : 4u;
    uint8_t *l4 = buf + head;
    uint32_t sum;

    memset(buf, 0, head);
    if (ip_version == 6u) {
        buf[0] = 0x60u;
        write_be16(buf + 4u, (uint16_t)len);
        buf[6] = proto;
        buf[7] = 64u; /* hop limit */
        memcpy(buf + 8u, src, 16u);
        memcpy(buf + 24u, dst, 16u);
    } else {
        buf[0] = 0x45u; /* Version=4, IHL=5 (20 bytes) */
        write_be16(buf + 2u, (uint16_t)(head + len));
        write_be16(buf + 6u, 0x4000u); /* Don't Fragment */
        buf[8] = 64u;                  /* TTL */
        buf[9] = proto;
        memcpy(buf + 12u, src, 4u);
        memcpy(buf + 16u, dst, 4u);
        write_be16(buf + 10u, finalize_ones_complement(sum_16bit_words(buf, 20u)));
    }
    /* The pseudo header: addresses, protocol, length (RFC 9293, RFC 8200). */
    sum = sum_16bit_words(src, size) + sum_16bit_words(dst, size) + proto + (uint32_t)len + sum_16bit_words(l4, len);
    write_be16(l4 + sum_at, finalize_ones_complement(sum));
    if (proto == 17u && l4[sum_at] == 0u && l4[sum_at + 1u] == 0u) {
        write_be16(l4 + sum_at, 0xFFFFu); /* zero would mean "no checksum" */
    }
    return (int)(head + len);
}

int rst_build_tcp(uint8_t ip_version, const uint8_t *src_ip, const uint8_t *dst_ip, uint16_t src_port, uint16_t dst_port,
                  uint32_t seq_num, uint32_t ack_num, uint8_t *buf, size_t buf_cap, size_t *out_len) {
    size_t head = ip_version == 6u ? 40u : 20u;
    uint8_t *tcp;

    if (buf == NULL || out_len == NULL || src_ip == NULL || dst_ip == NULL || buf_cap < head + 20u) {
        return -1;
    }
    tcp = buf + head;
    memset(tcp, 0, 20u);
    write_be16(tcp + 0u, src_port);
    write_be16(tcp + 2u, dst_port);
    write_be32(tcp + 4u, seq_num);
    write_be32(tcp + 8u, ack_num);
    tcp[12] = 0x50u; /* Data offset = 5 (20 bytes) */
    tcp[13] = 0x14u; /* RST (0x04) | ACK (0x10) */
    *out_len = (size_t)build_ip(ip_version, src_ip, dst_ip, 6u, buf, 20u, 16u);
    return 0;
}

int rst_build_ipv4_tcp(uint32_t src_ip_be, uint32_t dst_ip_be, uint16_t src_port, uint16_t dst_port, uint32_t seq_num,
                       uint32_t ack_num, uint8_t *buf, size_t buf_cap, size_t *out_len) {
    return rst_build_tcp(4u, (const uint8_t *)&src_ip_be, (const uint8_t *)&dst_ip_be, src_port, dst_port, seq_num, ack_num,
                         buf, buf_cap, out_len);
}

int rst_build_quic(uint8_t ip_version, const uint8_t *src_ip, const uint8_t *dst_ip, uint16_t src_port, uint16_t dst_port,
                   const uint8_t quic[QUIC_CLOSE_BYTES], uint8_t *buf, size_t buf_cap, size_t *out_len) {
    size_t head = ip_version == 6u ? 40u : 20u;
    uint8_t *udp;

    if (buf == NULL || out_len == NULL || src_ip == NULL || dst_ip == NULL || quic == NULL ||
        buf_cap < head + 8u + QUIC_CLOSE_BYTES) {
        return -1;
    }
    udp = buf + head;
    write_be16(udp + 0u, src_port);
    write_be16(udp + 2u, dst_port);
    write_be16(udp + 4u, (uint16_t)(8u + QUIC_CLOSE_BYTES));
    write_be16(udp + 6u, 0u);
    memcpy(udp + 8u, quic, QUIC_CLOSE_BYTES);
    *out_len = (size_t)build_ip(ip_version, src_ip, dst_ip, 17u, buf, 8u + QUIC_CLOSE_BYTES, 6u);
    return 0;
}

static int is_valid_ip_token(const char *ip_str) {
    size_t len = 0u;

    if (ip_str == NULL || ip_str[0] == '\0') {
        return 0;
    }

    for (const char *p = ip_str; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        int ok = ((c >= '0' && c <= '9') ||
                  (c >= 'a' && c <= 'f') ||
                  (c >= 'A' && c <= 'F') ||
                  c == '.' || c == ':' || c == '/');
        if (!ok) {
            return 0;
        }
        len++;
        if (len > 64u) {
            return 0;
        }
    }
    return 1;
}

static void sanitize_json_reason(const char *src, char *dst, size_t dst_cap) {
    size_t out_i = 0u;

    if (dst_cap == 0u) {
        return;
    }
    if (src == NULL || src[0] == '\0') {
        snprintf(dst, dst_cap, "dpi_policy");
        return;
    }

    for (size_t i = 0u; src[i] != '\0' && out_i + 1u < dst_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x20u || c >= 0x7Fu || c == '"' || c == '\\') {
            continue;
        }
        dst[out_i++] = (char)c;
    }

    if (out_i == 0u) {
        snprintf(dst, dst_cap, "dpi_policy");
        return;
    }
    dst[out_i] = '\0';
}

int enforcer_format_ban_json(const char *ip_str,
                             uint32_t ttl_sec,
                             const char *reason,
                             char *buf,
                             size_t buf_cap) {
    char safe_reason[128];
    int written;

    if (!is_valid_ip_token(ip_str) || buf == NULL || buf_cap == 0u) {
        return -1;
    }

    sanitize_json_reason(reason, safe_reason, sizeof(safe_reason));

    written = snprintf(buf, buf_cap,
                       "{\"action\":\"ban\",\"ip\":\"%s\",\"ttl\":%u,\"reason\":\"%s\"}\n",
                       ip_str, ttl_sec, safe_reason);
    if (written < 0 || (size_t)written >= buf_cap) {
        if (buf_cap > 0u) {
            buf[0] = '\0';
        }
        return -1;
    }
    return 0;
}

#if KARAMAZOV_HAVE_UNIX_SOCK
/* Inside the FreeBSD sandbox only connectat() on an already open directory is allowed. */
static int unix_connect(int dir_fd, int fd, struct sockaddr_un *addr) {
#ifdef __FreeBSD__
    if (dir_fd >= 0) {
        const char *slash = strrchr(addr->sun_path, '/');
        if (slash != NULL) {
            memmove(addr->sun_path, slash + 1, strlen(slash + 1) + 1u);
        }
        return connectat(dir_fd, fd, (struct sockaddr *)addr, sizeof(*addr));
    }
#else
    (void)dir_fd;
#endif
    return connect(fd, (struct sockaddr *)addr, sizeof(*addr));
}
#endif

static int ipc_connect(int dir_fd, const char *sock_path) {
#if KARAMAZOV_HAVE_UNIX_SOCK
    int fd;
    int flags;
    struct sockaddr_un addr;
    size_t path_len;

    if (sock_path == NULL || sock_path[0] == '\0') {
        return -1;
    }
    path_len = strlen(sock_path);
    if (path_len >= sizeof(addr.sun_path)) {
        return -1;
    }

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    flags = fcntl(fd, F_GETFD, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, path_len + 1u);

    /* Non-blocking first, so a busy receiver can never stop packet capture. */
    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0 ||
        unix_connect(dir_fd, fd, &addr) != 0) {
        close(fd);
        return -1;
    }

    return fd;
#else
    (void)dir_fd;
    (void)sock_path;
    return -1;
#endif
}

void ipc_link_init(ipc_link_t *link, int dir_fd, const char *sock_path) {
    if (link == NULL) {
        return;
    }
    link->dir_fd = dir_fd;
    link->path = sock_path;
    link->retry_at_ms = 0u;
    link->fd = ipc_connect(-1, sock_path); /* called before the sandbox closes */
}

void ipc_link_close(ipc_link_t *link) {
#if KARAMAZOV_HAVE_UNIX_SOCK
    if (link != NULL && link->fd >= 0) {
        close(link->fd);
        link->fd = -1;
    }
#else
    (void)link;
#endif
}

int ipc_link_send(ipc_link_t *link, const char *json_line, uint64_t now_ms) {
    if (link == NULL || json_line == NULL) {
        return -1;
    }
    if (link->fd >= 0) {
        int rc = enforcer_send_line(link->fd, json_line);
        if (rc >= 0) {
            return rc == 0 ? 0 : -1; /* busy: drop this line, keep the connection */
        }
    }
    /* The receiver closed an idle connection, restarted, or was not there yet. */
    ipc_link_close(link);
    if (now_ms < link->retry_at_ms) {
        return -1;
    }
    link->fd = ipc_connect(link->dir_fd, link->path);
    if (link->fd >= 0 && enforcer_send_line(link->fd, json_line) == 0) {
        return 0;
    }
    ipc_link_close(link);
    link->retry_at_ms = now_ms + KARAMAZOV_IPC_RETRY_MS;
    return -1;
}

int enforcer_send_line(int fd, const char *json_line) {
#if KARAMAZOV_HAVE_UNIX_SOCK
    size_t total;
    size_t sent = 0u;

    if (fd < 0 || json_line == NULL) {
        return -1;
    }

    total = strlen(json_line);
    while (sent < total) {
        ssize_t n;
#ifdef MSG_NOSIGNAL
        n = send(fd, json_line + sent, total - sent, MSG_NOSIGNAL);
#else
        n = write(fd, json_line + sent, total - sent);
#endif
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return (sent == 0u && (errno == EAGAIN || errno == EWOULDBLOCK)) ? 1 : -1;
        }
        if (n == 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
#else
    (void)fd;
    (void)json_line;
    return -1;
#endif
}
