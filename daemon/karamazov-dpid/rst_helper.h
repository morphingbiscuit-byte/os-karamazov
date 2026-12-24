#ifndef KARAMAZOV_DPID_RST_HELPER_H
#define KARAMAZOV_DPID_RST_HELPER_H

#include <stddef.h>
#include <stdint.h>

/*
 * FreeBSD refuses sendto() with an address in capability mode, so the sandboxed daemon cannot send its
 * TCP resets itself. A small process keeps the raw socket and does only that. It reads packets of exactly
 * KARAMAZOV_RST_IPV4_TCP_LEN or KARAMAZOV_RST_IPV4_QUIC_LEN bytes from a pipe, sends those that are plain IPv4 TCP
 * resets or QUIC packets of the first kind to the destination written in them, and ends when the daemon ends.
 */

/* Whether this is a packet as rst_build_tcp() or rst_build_quic() makes it for IPv4: no options or fragments, and
 * RST and ACK, or the header of a QUIC Initial packet of version 1 or 2. */
int rst_helper_accepts(const uint8_t *pkt, size_t len);

/*
 * Start the process after privileges were dropped and before the sandbox. Closes raw_fd in the caller.
 * Returns the non-blocking pipe to write packets to, or -1.
 */
int rst_helper_start(int raw_fd);

/* Hand over one packet. Never blocks. Returns 0, or -1 if the packet was lost. */
int rst_helper_send(int pipe_fd, const uint8_t *pkt, size_t len);

#endif /* KARAMAZOV_DPID_RST_HELPER_H */
