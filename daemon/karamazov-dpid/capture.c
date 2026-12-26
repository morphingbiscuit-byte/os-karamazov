#if !defined(__FreeBSD__)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#endif

#include "capture.h"

#ifdef HAVE_PCAP

#include "packet_parse.h"

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

/* BPF buffer: the default (a few hundred KiB) overflows during short bursts on a busy link. */
#define BUFFER_BYTES (8 * 1024 * 1024)
#define BUFFER_LEAST (2 * 1024 * 1024)
/* Packets from one interface before the next has its turn. */
#define TURN 64u
#define RESTART_EVERY_MS 60000ULL

_Static_assert(CAPTURE_MAX <= (1u << (16u - CAPTURE_KEY_SHIFT)), "the interface number has to fit in the key");

void capture_init(capture_set_t *set) {
    memset(set, 0, sizeof(*set));
    set->probe_fd = -1;
}

int capture_add(capture_set_t *set, const char *name) {
    size_t len = strlen(name);

    if (len == 0u || len >= CAPTURE_NAME_MAX || name[0] == '-') {
        return -1;
    }
    for (size_t i = 0u; i < len; i++) { /* it goes into JSON and the log */
        if (name[i] <= ' ' || name[i] > '~' || name[i] == '"' || name[i] == '\\' || name[i] == '/') {
            return -1;
        }
    }
    for (size_t i = 0u; i < set->count; i++) {
        if (strcmp(set->iface[i].name, name) == 0) {
            return 0;
        }
    }
    if (set->count >= CAPTURE_MAX) {
        return -1;
    }
    memcpy(set->iface[set->count].name, name, len + 1u);
    set->iface[set->count].fd = -1;
    set->count++;
    return 0;
}

int capture_buffer_bytes(size_t interfaces, uint64_t ram_bytes) {
    int each;

    if (interfaces <= 1u || ram_bytes >= (1ULL << 30)) {
        return BUFFER_BYTES;
    }
    /* A small router: up to four interfaces share what one had. */
    each = BUFFER_BYTES / (int)interfaces;
    return each > BUFFER_LEAST ? each : BUFFER_LEAST;
}

static pcap_t *open_one(capture_iface_t *f, int buffer, int nonblock) {
    char err[PCAP_ERRBUF_SIZE] = "";
    pcap_t *p = pcap_create(f->name, err);
    int rc;

    if (p == NULL) {
        fprintf(stderr, "karamazov-dpid: pcap_create(%s) failed: %s\n", f->name, err);
        return NULL;
    }
    (void)pcap_set_snaplen(p, 65535);
    (void)pcap_set_promisc(p, 1);
    (void)pcap_set_timeout(p, 2); /* ms: a QUIC server on a near network cannot be told later that the connection ends */
    if (pcap_set_buffer_size(p, buffer) != 0) {
        fprintf(stderr, "karamazov-dpid: could not set a capture buffer of %d bytes; using the default\n", buffer);
    }
    rc = pcap_activate(p);
    if (rc < 0) {
        fprintf(stderr, "karamazov-dpid: cannot read %s: %s (%s)\n", f->name, pcap_statustostr(rc), pcap_geterr(p));
        pcap_close(p);
        return NULL;
    }
    if (rc > 0) {
        fprintf(stderr, "karamazov-dpid: pcap_activate(%s) warning: %s\n", f->name, pcap_geterr(p));
    }
    f->link = pcap_datalink(p);
    if (!parse_knows_link(f->link)) {
        const char *kind = pcap_datalink_val_to_name(f->link);
        fprintf(stderr, "karamazov-dpid: cannot read the frames of %s (%s)\n", f->name, kind != NULL ? kind : "unknown kind");
        f->unreadable = 1u;
        pcap_close(p);
        return NULL;
    }
    if (nonblock && pcap_setnonblock(p, 1, err) != 0) {
        fprintf(stderr, "karamazov-dpid: pcap_setnonblock(%s) failed: %s\n", f->name, err);
        pcap_close(p);
        return NULL;
    }
    return p;
}

static int is_up(int fd, const char *name) {
    struct ifreq req;

    memset(&req, 0, sizeof(req));
    if (fd < 0 || strlen(name) >= sizeof(req.ifr_name)) {
        return 0;
    }
    memcpy(req.ifr_name, name, strlen(name));
    return ioctl(fd, SIOCGIFFLAGS, &req) == 0 && (req.ifr_flags & IFF_UP) != 0;
}

static void add_address(policy_own_t *own, const struct sockaddr *sa) {
    if (sa->sa_family == AF_INET) {
        struct sockaddr_in sin;
        memcpy(&sin, sa, sizeof(sin));
        policy_own_add(own, 4u, (const uint8_t *)&sin.sin_addr);
    } else if (sa->sa_family == AF_INET6) { /* only on FreeBSD */
        struct sockaddr_in6 sin6;
        memcpy(&sin6, sa, sizeof(sin6));
        policy_own_add(own, 6u, (const uint8_t *)&sin6.sin6_addr);
    }
}

#ifdef __linux__
/* The kernel lists IPv6 addresses only here or through a socket that the sandbox does not allow. */
static int add_ipv6_addresses(policy_own_t *own) {
    int fd = open("/proc/net/if_inet6", O_RDONLY | O_CLOEXEC);
    char buf[2048];
    uint8_t ip[16];
    unsigned at = 0u; /* in the line, which begins with 32 digits */
    ssize_t n;

    if (fd < 0) {
        return errno == ENOENT ? 0 : -1; /* without IPv6 there is no such file */
    }
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            char c = buf[i];
            unsigned digit = c >= '0' && c <= '9' ? (unsigned)(c - '0') : (unsigned)(c - 'a') + 10u;
            if (c == '\n') {
                at = 0u;
                continue;
            }
            if (at < 32u) {
                ip[at / 2u] = (uint8_t)((at & 1u) != 0u ? ip[at / 2u] << 4 | digit : digit);
                if (at == 31u) {
                    policy_own_add(own, 6u, ip);
                }
            }
            at++;
        }
    }
    close(fd);
    return n < 0 ? -1 : 0;
}
#endif

int capture_own_addresses(const capture_set_t *set, policy_own_t *own) {
    static union {
        struct ifreq align;
        char bytes[(KARAMAZOV_OWN_MAX + 8u) * sizeof(struct ifreq)];
    } list;
    static policy_own_t now;
    struct ifconf conf;
    size_t used, step;

    memset(&now, 0, sizeof(now));
    conf.ifc_len = (int)sizeof(list);
    conf.ifc_buf = list.bytes;
    if (set->probe_fd < 0 || ioctl(set->probe_fd, SIOCGIFCONF, &conf) != 0 || conf.ifc_len < 0) {
        return -1;
    }
    used = (size_t)conf.ifc_len;
    /* The kernel leaves out what does not fit and does not say so. */
    now.incomplete = used + 2u * sizeof(struct ifreq) > sizeof(list);
    for (size_t at = 0u; at + sizeof(struct ifreq) <= used; at += step) {
        const struct ifreq *req = (const struct ifreq *)(const void *)(list.bytes + at);
#ifdef __linux__
        step = sizeof(*req);
#else
        step = _SIZEOF_ADDR_IFREQ(*req);
#endif
        add_address(&now, &req->ifr_addr);
    }
#ifdef __linux__
    if (add_ipv6_addresses(&now) != 0) {
        return -1;
    }
#endif
    *own = now;
    return 0;
}

size_t capture_open(capture_set_t *set, uint64_t ram_bytes, uint64_t now_ms) {
    int buffer = capture_buffer_bytes(set->count, ram_bytes);

#ifdef __linux__
    /* The Linux read timeout does not end a wait without packets, so a quiet interface would never
     * write statistics: do not block in libpcap, wait in poll(). */
    set->use_poll = 1;
#else
    set->use_poll = set->count > 1u;
#endif
    set->started_ms = now_ms;
    set->left = TURN;
    set->probe_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    for (size_t i = 0u; i < set->count; i++) {
        capture_iface_t *f = &set->iface[i];
        f->was_away = is_up(set->probe_fd, f->name) ? 0u : 1u; /* it may come before the first capture_check() */
        f->pcap = open_one(f, buffer, set->use_poll);
        if (f->pcap != NULL) {
            f->fd = pcap_fileno(f->pcap);
            set->open++;
        }
    }
    return set->open;
}

static void read_counters(capture_iface_t *f) {
    struct pcap_stat ps;

    if (pcap_stats(f->pcap, &ps) == 0) {
        f->kernel_dropped = (uint64_t)ps.ps_drop;
        f->iface_dropped = (uint64_t)ps.ps_ifdrop;
    }
}

static void lose(capture_set_t *set, capture_iface_t *f) {
    pcap_t *p = f->pcap;

    fprintf(stderr, "karamazov-dpid: no longer reading %s: %s\n", f->name, pcap_geterr(p));
    read_counters(f);
    f->pcap = NULL; /* first, for the signal handler */
    f->fd = -1;
    f->was_away = 1u;
    f->is_back = 0u;
    set->open--;
    pcap_close(p);
}

static void wait_for_packets(const capture_set_t *set) {
    struct pollfd fds[CAPTURE_MAX];
    nfds_t n = 0;

    for (size_t i = 0u; i < set->count; i++) {
        if (set->iface[i].pcap != NULL) {
            fds[n].fd = set->iface[i].fd;
            fds[n].events = POLLIN;
            fds[n].revents = 0;
            n++;
        }
    }
    (void)poll(fds, n, 1000);
}

int capture_next(capture_set_t *set, struct pcap_pkthdr **hdr, const u_char **frame, size_t *which) {
    /* Once round, and back to the one that has just used up its turn. */
    for (size_t tries = 0u; tries <= set->count && set->open > 0u; tries++) {
        capture_iface_t *f = &set->iface[set->at];

        if (f->pcap != NULL && set->left > 0u) {
            int rc = pcap_next_ex(f->pcap, hdr, frame);
            if (rc == 1 && *hdr != NULL && *frame != NULL) {
                set->left--;
                f->packets++;
                *which = set->at;
                return 1;
            }
            if (rc == PCAP_ERROR_BREAK) {
                return -1;
            }
            if (rc < 0) {
                lose(set, f);
            } else if (!set->use_poll) {
                return 0; /* it has waited in libpcap */
            }
        }
        set->at = (set->at + 1u) % set->count;
        set->left = TURN;
    }
    if (set->open == 0u) {
        return -1;
    }
    wait_for_packets(set);
    return 0;
}

void capture_stop(capture_set_t *set) {
    for (size_t i = 0u; i < set->count; i++) {
        pcap_t *p = set->iface[i].pcap;
        if (p != NULL) {
            pcap_breakloop(p);
        }
    }
}

void capture_check(capture_set_t *set) {
    for (size_t i = 0u; i < set->count; i++) {
        capture_iface_t *f = &set->iface[i];

        if (f->pcap != NULL) {
            read_counters(f);
        } else if (!is_up(set->probe_fd, f->name)) {
            f->was_away = 1u;
            f->is_back = 0u;
        } else if (f->is_back < 2u) {
            f->is_back++;
        }
    }
}

int capture_wants_restart(const capture_set_t *set, uint64_t now_ms) {
#ifdef __linux__ /* procd starts it again; FreeBSD's daemon(8) as the plugin uses it does not */
    if (now_ms < set->started_ms + RESTART_EVERY_MS) {
        return 0;
    }
    for (size_t i = 0u; i < set->count; i++) {
        const capture_iface_t *f = &set->iface[i];
        /* One that was up all the time and could not be read will not be readable now. */
        if (f->pcap == NULL && f->was_away && f->is_back >= 2u) {
            return 1;
        }
    }
#else
    (void)set;
    (void)now_ms;
#endif
    return 0;
}

void capture_dropped(const capture_set_t *set, uint64_t *kernel, uint64_t *iface) {
    *kernel = 0u;
    *iface = 0u;
    for (size_t i = 0u; i < set->count; i++) {
        *kernel += set->iface[i].kernel_dropped;
        *iface += set->iface[i].iface_dropped;
    }
}

void capture_json(const capture_set_t *set, char *out, size_t cap) {
    size_t used = 1u;

    if (cap < 3u) {
        if (cap > 0u) {
            out[0] = '\0';
        }
        return;
    }
    out[0] = '[';
    for (size_t i = 0u; i < set->count; i++) {
        const capture_iface_t *f = &set->iface[i];
        int n = snprintf(out + used, cap - used, "%s{\"name\":\"%s\",\"state\":\"%s\",\"packets\":%llu,\"dropped\":%llu}",
                         used > 1u ? "," : "", f->name,
                         f->pcap != NULL ? "watching" : f->unreadable ? "unreadable" : "missing",
                         (unsigned long long)f->packets, (unsigned long long)f->kernel_dropped);
        if (n < 0 || (size_t)n + 2u > cap - used) {
            break;
        }
        used += (size_t)n;
    }
    out[used] = ']';
    out[used + 1u] = '\0';
}

void capture_close(capture_set_t *set) {
    for (size_t i = 0u; i < set->count; i++) {
        if (set->iface[i].pcap != NULL) {
            pcap_close(set->iface[i].pcap);
            set->iface[i].pcap = NULL;
        }
    }
    set->open = 0u;
    if (set->probe_fd >= 0) {
        close(set->probe_fd);
        set->probe_fd = -1;
    }
}

#else
typedef int capture_needs_libpcap;
#endif
