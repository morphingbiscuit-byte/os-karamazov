/* The process that sends TCP resets for the sandboxed karamazov-dpid. With root rights the
 * packets are really sent, on the loopback interface only. */
#if !defined(__FreeBSD__)
#define _DEFAULT_SOURCE
#endif
#include "rst_helper.h"
#include "rst_inject.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/capsicum.h>
#endif

static int bad;

static void check(const char *name, int fine) {
    printf("%s %s\n", fine ? "ok  " : "FAIL", name);
    bad += !fine;
}

/* How many packets from the test address arrive within the time. */
static int arrived(int fd, int ms, int *resets) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    uint8_t got[256];
    int count = 0;

    while (poll(&p, 1u, ms) == 1) {
        ssize_t n = recv(fd, got, sizeof(got), 0);
        in_addr_t from = inet_addr("192.0.2.1");
        if (n == 40 && memcmp(got + 12, &from, 4u) == 0) {
            count++;
            *resets += got[33] == 0x14u;
        }
    }
    return count;
}

int main(void) {
    static const uint8_t here[4] = { 192u, 0u, 2u, 1u }, there[4] = { 127u, 0u, 0u, 1u };
    static const size_t fixed[] = { 0u, 2u, 3u, 6u, 7u, 9u, 32u, 33u };
    uint8_t pkt[KARAMAZOV_RST_IPV4_TCP_LEN];
    uint8_t quic_pkt[KARAMAZOV_RST_IPV4_QUIC_LEN];
    size_t len = 0u, quic_len = 0u;
#ifdef __FreeBSD__
    int in = -1; /* FreeBSD hands no TCP to raw sockets: tests/freebsd_rst.sh looks with tcpdump */
    int out = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    int on = 1;
#else
    int in = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    int out = socket(AF_INET, in >= 0 ? SOCK_RAW : SOCK_DGRAM, in >= 0 ? IPPROTO_RAW : 0);
#endif
    int pipe_fd;
    int status = 0;

    setvbuf(stdout, NULL, _IONBF, 0u);
    check("a packet can be built",
          rst_build_tcp(4u, here, there, 443u, 50000u, 1u, 2u, pkt, sizeof(pkt), &len) == 0);
    check("a reset is accepted", rst_helper_accepts(pkt, len));
    check("a shorter packet is refused", !rst_helper_accepts(pkt, len - 1u));
    check("a longer packet is refused", !rst_helper_accepts(pkt, len + 1u));
    for (size_t i = 0u; i < sizeof(fixed) / sizeof(fixed[0]); i++) {
        pkt[fixed[i]] ^= 0x02u;
        check("another kind of packet is refused", !rst_helper_accepts(pkt, len));
        pkt[fixed[i]] ^= 0x02u;
    }

    {
        static const size_t fixed_quic[] = { 0u, 2u, 3u, 6u, 7u, 9u, 24u, 25u, 29u, 30u, 31u, 32u };
        uint8_t quic[QUIC_CLOSE_BYTES] = { 0xC3u, 0u, 0u, 0u, 1u }, end[KARAMAZOV_RST_MAX_LEN];
        uint8_t src[4] = { 192u, 0u, 2u, 1u }, dst[4] = { 127u, 0u, 0u, 1u };
        check("the end of a QUIC connection can be built",
              rst_build_quic(4u, src, dst, 443u, 50000u, quic, end, sizeof(end), &quic_len) == 0);
        memcpy(quic_pkt, end, sizeof(quic_pkt));
        check("it is accepted", rst_helper_accepts(quic_pkt, quic_len));
        check("a shorter one is refused", !rst_helper_accepts(quic_pkt, quic_len - 1u));
        for (size_t i = 0u; i < sizeof(fixed_quic) / sizeof(fixed_quic[0]); i++) {
            quic_pkt[fixed_quic[i]] ^= 0x02u;
            check("another kind of UDP packet is refused", !rst_helper_accepts(quic_pkt, quic_len));
            quic_pkt[fixed_quic[i]] ^= 0x02u;
        }
        quic_pkt[28] ^= 0x20u;
        check("a Handshake packet is refused", !rst_helper_accepts(quic_pkt, quic_len));
        memcpy(quic_pkt + 28, "\xd3\x6b\x33\x43\xcf", 5u);
        check("version 2 is accepted", rst_helper_accepts(quic_pkt, quic_len));
    }

    check("no raw socket, no helper", rst_helper_start(-1) == -1);
    pipe_fd = rst_helper_start(dup(out));
    check("the helper starts", pipe_fd >= 0);
#ifdef __FreeBSD__
    {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = inet_addr("127.0.0.1");
        check("the raw socket is ready", setsockopt(out, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on)) == 0);
        check("capability mode starts", cap_enter() == 0);
        check("this process can no longer send with an address",
              sendto(out, pkt, len, 0, (struct sockaddr *)&sin, sizeof(sin)) < 0 && errno == ECAPMODE);
    }
#endif
    pkt[33] = 0x02u; /* SYN */
    check("a SYN is not handed over", rst_helper_send(pipe_fd, pkt, len) == -1);
    check("a SYN can be forced into the pipe", write(pipe_fd, pkt, len) == (ssize_t)len);
    pkt[33] = 0x14u;
    check("the end of a QUIC connection is handed over", rst_helper_send(pipe_fd, quic_pkt, quic_len) == 0);
    check("a reset is handed over", rst_helper_send(pipe_fd, pkt, len) == 0);
    if (in >= 0) {
        int resets = 0;
        pkt[33] = 0x02u;
        check("another SYN is forced in", write(pipe_fd, pkt, len) == (ssize_t)len);
        check("one packet is sent", arrived(in, 500, &resets) == 1);
        check("it is the reset", resets == 1);
        pkt[33] = 0x14u;
    } else {
        printf("     (no root rights: sending is not checked)\n");
    }
#ifndef __FreeBSD__ /* capability mode does not allow waitpid() */
    check("the helper still runs", waitpid(-1, &status, WNOHANG) == 0);
    close(pipe_fd);
    check("the helper ends with the daemon", waitpid(-1, &status, 0) > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
#else
    (void)status;
    (void)arrived;
    close(pipe_fd);
#endif
    return bad == 0 ? 0 : 1;
}
