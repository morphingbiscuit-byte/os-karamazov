#if !defined(__FreeBSD__)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "rst_helper.h"
#include "rst_inject.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __FreeBSD__
#include <sys/capsicum.h>
#endif

int rst_helper_accepts(const uint8_t *pkt, size_t len) {
    return pkt != NULL && len == KARAMAZOV_RST_IPV4_TCP_LEN &&
           pkt[0] == 0x45u &&
           pkt[2] == 0u && pkt[3] == KARAMAZOV_RST_IPV4_TCP_LEN &&
           pkt[6] == 0x40u && pkt[7] == 0u && /* do not fragment, offset 0 */
           pkt[9] == 6u &&
           pkt[32] == 0x50u && pkt[33] == 0x14u; /* no TCP options; RST and ACK only */
}

/* Keep only the two descriptors this process needs, as 0 and 1. */
static int keep_only(int pipe_fd, int raw_fd) {
    int high_pipe = fcntl(pipe_fd, F_DUPFD, 3);
    int high_raw = fcntl(raw_fd, F_DUPFD, 3);

    if (high_pipe < 0 || high_raw < 0 || dup2(high_pipe, 0) < 0 || dup2(high_raw, 1) < 0) {
        return -1;
    }
#ifdef __FreeBSD__
    {
        cap_rights_t rights;
        closefrom(2);
        cap_rights_init(&rights, CAP_READ);
        if (cap_rights_limit(0, &rights) < 0) {
            return -1;
        }
        cap_rights_init(&rights, CAP_WRITE, CAP_CONNECT);
        if (cap_rights_limit(1, &rights) < 0) {
            return -1;
        }
    }
#else
    {
        long max = sysconf(_SC_OPEN_MAX);
        if (max < 0 || max > 65536) {
            max = 65536;
        }
        for (int fd = 2; fd < (int)max; fd++) {
            (void)close(fd);
        }
    }
#endif
    return 0;
}

static void serve(void) {
    uint8_t pkt[KARAMAZOV_RST_IPV4_TCP_LEN];
    size_t have = 0u;

    for (;;) {
        ssize_t n = read(0, pkt + have, sizeof(pkt) - have);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return; /* the daemon is gone */
        }
        have += (size_t)n;
        if (have < sizeof(pkt)) {
            continue;
        }
        have = 0u;
        if (rst_helper_accepts(pkt, sizeof(pkt))) {
            struct sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            memcpy(&sin.sin_addr, pkt + 16u, 4u);
            (void)sendto(1, pkt, sizeof(pkt), 0, (struct sockaddr *)&sin, sizeof(sin));
        }
    }
}

int rst_helper_start(int raw_fd) {
    int ends[2];
    pid_t pid;

    if (raw_fd < 0) {
        return -1;
    }
    if (pipe(ends) != 0) {
        close(raw_fd);
        return -1;
    }
    pid = fork();
    if (pid == 0) {
        const struct rlimit none = { 0, 0 };
        /* The daemon decides when both stop: this process ends with the pipe. */
        signal(SIGINT, SIG_IGN);
        signal(SIGTERM, SIG_IGN);
        if (keep_only(ends[0], raw_fd) == 0 && setrlimit(RLIMIT_NOFILE, &none) == 0 &&
            setrlimit(RLIMIT_CORE, &none) == 0 && setrlimit(RLIMIT_NPROC, &none) == 0) {
            serve();
        }
        _exit(0);
    }
    close(raw_fd);
    close(ends[0]);
    signal(SIGPIPE, SIG_IGN); /* losing the helper costs the resets, not the daemon */
    if (pid < 0 || fcntl(ends[1], F_SETFL, O_NONBLOCK) != 0 || fcntl(ends[1], F_SETFD, FD_CLOEXEC) != 0) {
        close(ends[1]);
        return -1;
    }
    return ends[1];
}

int rst_helper_send(int pipe_fd, const uint8_t *pkt, size_t len) {
    if (pipe_fd < 0 || !rst_helper_accepts(pkt, len)) {
        return -1;
    }
    /* A write this small is complete or not done at all. */
    return write(pipe_fd, pkt, len) == (ssize_t)len ? 0 : -1;
}
