#ifndef KARAMAZOV_DPID_RST_INJECT_H
#define KARAMAZOV_DPID_RST_INJECT_H

#include <stddef.h>
#include <stdint.h>

#define KARAMAZOV_RST_IPV4_TCP_LEN 40u

/*
 * Build a 40-byte raw IPv4 + TCP RST/ACK packet (ihl=5, total_len=40, proto=6)
 * with RFC 793 / RFC 1071 IPv4 header and TCP pseudo-header checksums.
 *
 * src_ip_be / dst_ip_be are big-endian (network byte order) 32-bit IPv4 addresses.
 * src_port, dst_port, seq_num, ack_num are host byte order integers.
 *
 * Returns 0 on success and sets *out_len = 40; returns -1 on invalid arguments.
 */
int rst_build_ipv4_tcp(uint32_t src_ip_be,
                       uint32_t dst_ip_be,
                       uint16_t src_port,
                       uint16_t dst_port,
                       uint32_t seq_num,
                       uint32_t ack_num,
                       uint8_t *buf,
                       size_t buf_cap,
                       size_t *out_len);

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

/*
 * Open and connect a non-blocking AF_UNIX SOCK_STREAM client socket to sock_path.
 * Returns fd >= 0 on success, or -1 on error.
 */
int enforcer_connect_unix(const char *sock_path);

/*
 * Write a complete JSON line to a connected Unix socket fd.
 * Returns 0 on success, -1 on error or partial/blocked write.
 */
int enforcer_send_line(int fd, const char *json_line);

#endif /* KARAMAZOV_DPID_RST_INJECT_H */
