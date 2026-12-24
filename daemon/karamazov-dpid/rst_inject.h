#ifndef KARAMAZOV_DPID_RST_INJECT_H
#define KARAMAZOV_DPID_RST_INJECT_H

#include "packet_parse.h"

#include <stddef.h>
#include <stdint.h>

#define KARAMAZOV_RST_IPV4_TCP_LEN 40u
#define KARAMAZOV_RST_IPV4_QUIC_LEN (28u + QUIC_CLOSE_BYTES)
#define KARAMAZOV_RST_MAX_LEN (48u + QUIC_CLOSE_BYTES)

/*
 * Build a raw IP and TCP packet with RST and ACK for IPv4 (4) or IPv6 (6): 40 or 60 bytes. The addresses are as they are
 * in a packet, the numbers in the byte order of the host. Returns 0 and sets *out_len, or -1 on invalid arguments.
 */
int rst_build_tcp(uint8_t ip_version, const uint8_t *src_ip, const uint8_t *dst_ip, uint16_t src_port, uint16_t dst_port,
                  uint32_t seq_num, uint32_t ack_num, uint8_t *buf, size_t buf_cap, size_t *out_len);

/* An IP and UDP packet around what dpi_engine_quic_close() gives. */
int rst_build_quic(uint8_t ip_version, const uint8_t *src_ip, const uint8_t *dst_ip, uint16_t src_port, uint16_t dst_port,
                   const uint8_t quic[QUIC_CLOSE_BYTES], uint8_t *buf, size_t buf_cap, size_t *out_len);

/*
 * Format a single-line JSON ban request for karamazov-enforcer's Unix IPC socket.
 * Validates ip_str strictly and strips quotes, backslashes, and control
 * characters from reason.
 * Returns 0 on success, -1 on invalid IP or insufficient buffer capacity.
 */
int enforcer_format_ban_json(const char *ip_str,
                             uint32_t ttl_sec,
                             const char *reason,
                             char *buf,
                             size_t buf_cap);

/* How long to wait after a failed connection attempt before the next one. */
#define KARAMAZOV_IPC_RETRY_MS 5000ULL

/*
 * A connection to one of the other Karamazov services that repairs itself. The receivers close
 * idle connections and can restart at any time, so a single connection made at start is not enough.
 */
typedef struct ipc_link {
    int fd;
    int dir_fd;        /* directory that holds the socket; used to reconnect inside the sandbox */
    const char *path;  /* must outlive the link */
    uint64_t retry_at_ms;
} ipc_link_t;

/* Connect now if possible; a missing receiver is retried when there is something to send. */
void ipc_link_init(ipc_link_t *link, int dir_fd, const char *sock_path);
void ipc_link_close(ipc_link_t *link);

/* Send one JSON line, reconnecting once if needed. Never blocks. Returns 0 on success, -1 if it was lost. */
int ipc_link_send(ipc_link_t *link, const char *json_line, uint64_t now_ms);

/*
 * Write a complete JSON line to a connected Unix socket fd.
 * Returns 0 on success, 1 when the receiver is busy and nothing was written, -1 on any other
 * error (including a line that was only partly written).
 */
int enforcer_send_line(int fd, const char *json_line);

#endif /* KARAMAZOV_DPID_RST_INJECT_H */
