#if !defined(__FreeBSD__)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "capture.h"
#include "dpi_engine.h"
#include "flow_table.h"
#include "packet_parse.h"
#include "policy.h"
#include "rst_helper.h"
#include "rst_inject.h"
#include "sandbox_linux.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <pwd.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifdef __FreeBSD__
#include <net/bpf.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#endif

/* Whether TCP resets go through the separate process in rst_helper.c. Needed in FreeBSD's capability mode. */
#ifndef KARAMAZOV_RST_HELPER
#ifdef __FreeBSD__
#define KARAMAZOV_RST_HELPER 1
#else
#define KARAMAZOV_RST_HELPER 0
#endif
#endif

#define KARAMAZOV_DEFAULT_POLICY "/usr/local/etc/karamazov/dpi-policy.conf"
#define KARAMAZOV_DEFAULT_RUN_DIR "/var/run/karamazov"
#define KARAMAZOV_DEFAULT_DPI_SOCK "/var/run/karamazov/dpi.sock"
#define KARAMAZOV_DEFAULT_ENFORCER_SOCK "/var/run/karamazov/enforcer.sock"
#define KARAMAZOV_DEFAULT_USER "_karamazov"

#define KARAMAZOV_FLOW_TABLE_CAPACITY 65536u
#define KARAMAZOV_FLOW_IDLE_MS 120000ULL
#define KARAMAZOV_STATS_INTERVAL_MS 5000ULL

/* Reported in dpi-stats.json so the setup check can tell an idle, capture-less build apart. */
#ifdef HAVE_PCAP
#define KARAMAZOV_HAS_CAPTURE 1
#else
#define KARAMAZOV_HAS_CAPTURE 0
#endif

static volatile sig_atomic_t g_running = 1;

typedef struct dpid_stats {
    uint64_t packets_total;
    uint64_t packets_parsed;
    uint64_t packets_dropped;
    uint64_t alerts_total;
    uint64_t rst_sent_total;
    uint64_t bans_sent_total;
    /* From pcap_stats(): packets the kernel dropped because dpid fell behind (buffer full),
     * and packets the interface itself dropped. Non-zero kernel drops mean missed inspection. */
    uint64_t kernel_dropped;
    uint64_t iface_dropped;
} dpid_stats_t;

#ifdef HAVE_PCAP
static capture_set_t *volatile g_capture = NULL;
#endif

static void handle_signal(int sig) {
    (void)sig;
    g_running = 0;
#ifdef HAVE_PCAP
    if (g_capture != NULL) {
        capture_stop(g_capture); /* without this a quiet interface never notices the stop */
    } else {
        _exit(0); /* still loading, or already done: there is nothing to save */
    }
#endif
}

/* The sockets, or the pipe to the process that has them, for packets that end a connection. */
typedef struct reset_out {
    int v4;
    int v6; /* Linux only: FreeBSD does not send IPv6 packets with the address of somebody else */
} reset_out_t;

static uint64_t now_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
}

#ifdef HAVE_PCAP
static void format_ip_addr(uint8_t ip_version,
                           const uint8_t ip[16],
                           char *out,
                           size_t out_cap) {
    if (out == NULL || out_cap == 0u) {
        return;
    }
    if (ip_version == 4u) {
        if (inet_ntop(AF_INET, ip, out, (socklen_t)out_cap) == NULL) {
            snprintf(out, out_cap, "0.0.0.0");
        }
    } else if (ip_version == 6u) {
        if (inet_ntop(AF_INET6, ip, out, (socklen_t)out_cap) == NULL) {
            snprintf(out, out_cap, "::");
        }
    } else {
        snprintf(out, out_cap, "0.0.0.0");
    }
}
#endif

static void write_stats_json(int run_dir_fd,
                             const flow_table_t *ft,
                             const dpid_stats_t *st,
                             const policy_set_t *policy,
                             const char *interfaces) {
    char buf[800u + CAPTURE_JSON_MAX];
    int n;
    int fd;

    if (run_dir_fd < 0 || ft == NULL || st == NULL || policy == NULL) {
        return;
    }

    n = snprintf(buf, sizeof(buf),
                 "{\"active_flows\":%zu,\"evictions\":%llu,"
                 "\"packets_total\":%llu,\"packets_parsed\":%llu,"
                 "\"packets_dropped\":%llu,\"alerts_total\":%llu,"
                 "\"rst_sent_total\":%llu,\"bans_sent_total\":%llu,"
                 "\"kernel_dropped\":%llu,\"iface_dropped\":%llu,"
                 "\"rules\":%zu,\"rules_left_out\":%zu,\"first_left_out\":%zu,"
                 "\"flow_capacity\":%u,\"capture\":%s,\"interfaces\":%s}\n",
                 flow_table_count(ft),
                 (unsigned long long)flow_table_evictions(ft),
                 (unsigned long long)st->packets_total,
                 (unsigned long long)st->packets_parsed,
                 (unsigned long long)st->packets_dropped,
                 (unsigned long long)st->alerts_total,
                 (unsigned long long)st->rst_sent_total,
                 (unsigned long long)st->bans_sent_total,
                 (unsigned long long)st->kernel_dropped,
                 (unsigned long long)st->iface_dropped,
                 policy->count, policy->left_out, policy->first_left_out,
                 (unsigned)KARAMAZOV_FLOW_TABLE_CAPACITY,
                 KARAMAZOV_HAS_CAPTURE ? "true" : "false", interfaces);
    if (n <= 0 || (size_t)n >= sizeof(buf)) {
        return;
    }

    fd = openat(run_dir_fd, "dpi-stats.json.tmp",
                O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
    if (fd < 0) {
        return;
    }

    {
        size_t off = 0u;
        size_t total = (size_t)n;
        while (off < total) {
            ssize_t w = write(fd, buf + off, total - off);
            if (w <= 0) {
                break;
            }
            off += (size_t)w;
        }
    }
    close(fd);
    (void)renameat(run_dir_fd, "dpi-stats.json.tmp", run_dir_fd, "dpi-stats.json");
}

#ifdef HAVE_PCAP
static void sanitize_json_field(const char *src, char *dst, size_t dst_cap) {
    size_t out_i = 0u;

    if (dst == NULL || dst_cap == 0u) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    for (size_t i = 0u; src[i] != '\0' && out_i + 1u < dst_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 0x20u && c < 0x7Fu && c != '"' && c != '\\') {
            dst[out_i++] = (char)c;
        }
    }
    dst[out_i] = '\0';
}

static void emit_telemetry_json(ipc_link_t *telemetry,
                                uint64_t now_ms,
                                const char *iface,
                                const parsed_packet_t *pkt,
                                const uint8_t *frame,
                                const dpi_result_t *res,
                                policy_action_t act,
                                int rule_id) {
    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];
    char safe_app[48];
    char safe_cat[32];
    char safe_sni[256];
    char safe_ja4[64];
    char line[1024];
    int n;

    if (telemetry == NULL || pkt == NULL || frame == NULL || res == NULL) {
        return;
    }

    format_ip_addr(pkt->ip_version, pkt->src_ip, src_ip, sizeof(src_ip));
    format_ip_addr(pkt->ip_version, pkt->dst_ip, dst_ip, sizeof(dst_ip));
    sanitize_json_field(res->app_name, safe_app, sizeof(safe_app));
    sanitize_json_field(res->category, safe_cat, sizeof(safe_cat));
    sanitize_json_field(res->sni, safe_sni, sizeof(safe_sni));
    sanitize_json_field(res->ja4, safe_ja4, sizeof(safe_ja4));

    n = snprintf(line, sizeof(line),
                 "{\"in_iface\":\"%s\",\"vlan\":%u,\"proto\":%u,\"src_ip\":\"%s\",\"src_port\":%u,"
                 "\"dst_ip\":\"%s\",\"dst_port\":%u,\"app\":\"%s\","
                 "\"category\":\"%s\",\"sni\":\"%s\",\"ja4\":\"%s\","
                 "\"risk_score\":%u,\"entropy\":%.3f,\"action\":\"%s\","
                 "\"rule_id\":%d}\n",
                 iface, res->vlan_id, pkt->l4_proto, src_ip, pkt->src_port,
                 dst_ip, pkt->dst_port, safe_app, safe_cat,
                 safe_sni, safe_ja4, res->risk_score,
                 (double)karamazov_shannon_entropy(frame + pkt->payload_offset, pkt->payload_len),
                 policy_action_name(act), rule_id);
    if (n > 0 && (size_t)n < sizeof(line)) {
        (void)ipc_link_send(telemetry, line, now_ms);
    }
}

static int open_raw_ipv6_socket(void) {
#ifdef __linux__
    return socket(AF_INET6, SOCK_RAW, IPPROTO_RAW); /* with this protocol the caller writes the header */
#else
    return -1;
#endif
}

static int open_raw_ipv4_socket(void) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    int on = 1;
    if (fd < 0) {
        return -1;
    }
    if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Sends a packet of rst_build_tcp() or rst_build_quic() to the address in it. */
static int send_end(const reset_out_t *out, const uint8_t *pkt, size_t len) {
#if KARAMAZOV_RST_HELPER
    return (pkt[0] >> 4) == 4u ? rst_helper_send(out->v4, pkt, len) : -1;
#else
    if ((pkt[0] >> 4) == 4u) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        memcpy(&sin.sin_addr, pkt + 16u, 4u);
        return sendto(out->v4, pkt, len, 0, (struct sockaddr *)&sin, sizeof(sin)) >= 0 ? 0 : -1;
    } else {
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        memcpy(&sin6.sin6_addr, pkt + 24u, 16u);
        return sendto(out->v6, pkt, len, 0, (struct sockaddr *)&sin6, sizeof(sin6)) >= 0 ? 0 : -1;
    }
#endif
}

/* Tells both sides that the connection is over. Returns 1 if both were told. */
static int end_connection(const reset_out_t *out, const dpi_engine_t *eng, const flow_entry_t *flow, const parsed_packet_t *pkt,
                          const uint8_t *frame, const dpi_result_t *res, dpid_stats_t *st) {
    uint8_t buf[KARAMAZOV_RST_MAX_LEN];
    size_t len = 0u;
    int told = 0;

    if ((pkt->ip_version == 4u ? out->v4 : out->v6) < 0) {
        return 0;
    }
    for (int to_source = 1; to_source >= 0; to_source--) { /* as if it came from the other side */
        const uint8_t *from = to_source ? pkt->dst_ip : pkt->src_ip, *to = to_source ? pkt->src_ip : pkt->dst_ip;
        uint16_t from_port = to_source ? pkt->dst_port : pkt->src_port, to_port = to_source ? pkt->src_port : pkt->dst_port;
        int rc = -1;

        if (pkt->l4_proto == 6u) {
            uint32_t next = policy_next_number(flow, pkt, frame), ack = 0u;
            if ((pkt->form & KARAMAZOV_FORM_HEADER_CUT) != 0u) {
                if (to_source) { continue; } /* its number is not in this fragment */
            } else {
                ack = read_be32(frame + pkt->l4_offset + 8u);
            }
            rc = rst_build_tcp(pkt->ip_version, from, to, from_port, to_port, to_source ? ack : next, to_source ? next : ack,
                               buf, sizeof(buf), &len);
        } else if (pkt->l4_proto == 17u && res->quic_begins != 0u) {
            uint8_t quic[QUIC_CLOSE_BYTES];
            rc = dpi_engine_quic_close(eng, flow, !to_source, quic);
            if (rc == 0) {
                rc = rst_build_quic(pkt->ip_version, from, to, from_port, to_port, quic, buf, sizeof(buf), &len);
            }
        }
        if (rc == 0 && send_end(out, buf, len) == 0) {
            st->rst_sent_total++;
            told++;
        }
    }
    return told == 2;
}
#endif /* HAVE_PCAP */

#ifdef HAVE_PCAP
/* Reads our own addresses again if they are older than max_age. A failure leaves the last ones, or no ban at all. */
static void refresh_own(const capture_set_t *capture, policy_own_t *own, uint64_t now_ms, uint64_t max_age) {
    static uint64_t read_ms;
    static int told;

    if (own->count != 0u && now_ms < read_ms + max_age) {
        return;
    }
    read_ms = now_ms;
    if (capture_own_addresses(capture, own) != 0 && !told) {
        fprintf(stderr, "karamazov-dpid: cannot read the addresses of this machine%s\n",
                own->count == 0u ? "; nothing will be banned" : "");
        told = 1;
    }
}
#endif

static int drop_privileges_to_user(const char *username) {
    struct passwd *pw;

    if (geteuid() != 0) {
        return 0;
    }

    pw = getpwnam(username);
    if (pw == NULL) {
        fprintf(stderr, "karamazov-dpid: user '%s' not found\n", username);
        return -1;
    }
    if (setgroups(1, &pw->pw_gid) != 0) {
        perror("karamazov-dpid: setgroups");
        return -1;
    }
    if (setgid(pw->pw_gid) != 0) {
        perror("karamazov-dpid: setgid");
        return -1;
    }
    if (setuid(pw->pw_uid) != 0) {
        perror("karamazov-dpid: setuid");
        return -1;
    }
    return 0;
}

static int enter_sandbox(const int *capture_fds, size_t captures,
                         int raw_fd,
                         int enforcer_fd,
                         int telemetry_fd,
                         int run_dir_fd) {
#ifdef __FreeBSD__
    cap_rights_t rights;

    for (size_t i = 0u; i < captures; i++) {
        unsigned long bpf_ioctls[] = { BIOCGSTATS, BIOCROTZBUF };
        cap_rights_init(&rights, CAP_READ, CAP_IOCTL, CAP_EVENT);
        if (cap_rights_limit(capture_fds[i], &rights) < 0) {
            perror("karamazov-dpid: cap_rights_limit(pcap)");
            return -1;
        }
        if (cap_ioctls_limit(capture_fds[i], bpf_ioctls, 2u) < 0) {
            perror("karamazov-dpid: cap_ioctls_limit(pcap)");
            return -1;
        }
    }

    if (raw_fd >= 0) { /* the pipe to the reset helper */
        cap_rights_init(&rights, CAP_WRITE, CAP_EVENT);
        if (cap_rights_limit(raw_fd, &rights) < 0) {
            perror("karamazov-dpid: cap_rights_limit(raw)");
            return -1;
        }
    }

    if (enforcer_fd >= 0) {
        cap_rights_init(&rights, CAP_WRITE, CAP_EVENT);
        if (cap_rights_limit(enforcer_fd, &rights) < 0) {
            perror("karamazov-dpid: cap_rights_limit(enforcer)");
            return -1;
        }
    }

    if (telemetry_fd >= 0) {
        cap_rights_init(&rights, CAP_WRITE, CAP_EVENT);
        if (cap_rights_limit(telemetry_fd, &rights) < 0) {
            perror("karamazov-dpid: cap_rights_limit(telemetry)");
            return -1;
        }
    }

    if (run_dir_fd >= 0) {
        cap_rights_init(&rights,
                        CAP_LOOKUP,
                        CAP_CONNECTAT,
                        CAP_CREATE,
                        CAP_WRITE,
                        CAP_FTRUNCATE,
                        CAP_UNLINKAT,
                        CAP_RENAMEAT_SOURCE,
                        CAP_RENAMEAT_TARGET);
        if (cap_rights_limit(run_dir_fd, &rights) < 0) {
            perror("karamazov-dpid: cap_rights_limit(run_dir)");
            return -1;
        }
    }

    if (cap_enter() < 0) {
        perror("karamazov-dpid: cap_enter");
        return -1;
    }
#else
    (void)capture_fds;
    (void)captures;
    (void)raw_fd;
    (void)enforcer_fd;
    (void)telemetry_fd;
    (void)run_dir_fd;
#ifdef __linux__
    {
        int rc = karamazov_sandbox_enter();
        if (rc < 0) {
            perror("karamazov-dpid: sandbox");
            return -1;
        }
        if (rc > 0) {
            fprintf(stderr, "karamazov-dpid: this kernel has no system call filter; "
                            "running with the service user's rights only\n");
        }
    }
#endif
#endif
    return 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s -i iface [-i iface ...] [-p policy.conf] [-r run_dir] "
            "[-e enforcer.sock] [-t dpi.sock] [-u user]\n",
            prog);
}

int main(int argc, char **argv) {
    const char *policy_path = KARAMAZOV_DEFAULT_POLICY;
    const char *run_dir = KARAMAZOV_DEFAULT_RUN_DIR;
    const char *enforcer_sock = KARAMAZOV_DEFAULT_ENFORCER_SOCK;
    const char *dpi_sock = KARAMAZOV_DEFAULT_DPI_SOCK;
    const char *drop_user = KARAMAZOV_DEFAULT_USER;

    flow_table_t *ft = NULL;
    dpi_engine_t *eng = NULL;
    static policy_set_t policy; /* too big for the stack */
    dpid_stats_t stats;

    int capture_fds[CAPTURE_MAX];
    size_t captures = 0u;
    int interfaces = 0;
    char interfaces_json[CAPTURE_JSON_MAX] = "[]";
    reset_out_t raw = { -1, -1 };
    ipc_link_t enforcer = { -1, -1, NULL, 0u };
    ipc_link_t telemetry = { -1, -1, NULL, 0u };
    int run_dir_fd = -1;
    int exit_code = 1;
    uint64_t last_stats_ms = 0ULL;
    uint64_t last_sweep_ms = 0ULL;
    struct sigaction sa;

#ifdef HAVE_PCAP
    static capture_set_t capture; /* static: the signal handler reads it */
    static policy_own_t own;
    size_t flow_memory_limit = 0u;

    own.incomplete = 1; /* until they are read */

    capture_init(&capture);
#endif

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
            const char *name = argv[++i];
            if (name[0] == '\0') {
                continue;
            }
            interfaces++;
#ifdef HAVE_PCAP
            if (capture_add(&capture, name) != 0) {
                fprintf(stderr, "karamazov-dpid: interface left out: not a name, or more than %u\n", CAPTURE_MAX);
            }
#endif
        } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            policy_path = argv[++i];
        } else if (strcmp(argv[i], "-r") == 0 && i + 1 < argc) {
            run_dir = argv[++i];
        } else if (strcmp(argv[i], "-e") == 0 && i + 1 < argc) {
            enforcer_sock = argv[++i];
        } else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) {
            dpi_sock = argv[++i];
        } else if (strcmp(argv[i], "-u") == 0 && i + 1 < argc) {
            drop_user = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }

    if (interfaces == 0) {
        fprintf(stderr, "karamazov-dpid: no capture interface given; pass -i <iface> "
                        "(set the DPI interface in the plugin settings)\n");
        print_usage(argv[0]);
        return 1;
    }

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    memset(&stats, 0, sizeof(stats));
    policy_init(&policy);
    if (policy_load(&policy, policy_path) != 0) {
        fprintf(stderr, "karamazov-dpid: policy '%s' not loaded; defaulting to allow\n",
                policy_path);
        policy_init(&policy);
    }

    ft = flow_table_create(KARAMAZOV_FLOW_TABLE_CAPACITY);
    eng = dpi_engine_create();
    if (ft == NULL || eng == NULL) {
        fprintf(stderr, "karamazov-dpid: failed to allocate flow table or DPI engine\n");
        goto cleanup;
    }
    flow_table_set_free_cb(ft, dpi_engine_free_flow);
#ifdef HAVE_PCAP
    flow_memory_limit = dpi_engine_flow_memory_limit((uint64_t)sysconf(_SC_PHYS_PAGES) * (uint64_t)sysconf(_SC_PAGESIZE));
#endif

    /*
     * Privilege-separated startup order (FreeBSD 14 Capsicum):
     * 1. Open the interfaces (capture.c) + raw socket + run_dir_fd + Unix IPC sockets.
     * 2. Drop privileges to _karamazov via setgid/setuid.
     * 3. Start the process that sends TCP resets (rst_helper.c); it keeps the raw socket, this one closes it.
     * 4. Limit descriptor rights (cap_rights_limit + cap_ioctls_limit) and cap_enter().
     */
#ifdef HAVE_PCAP
    if (capture_open(&capture, (uint64_t)sysconf(_SC_PHYS_PAGES) * (uint64_t)sysconf(_SC_PAGESIZE), now_monotonic_ms()) == 0u) {
        fprintf(stderr, "karamazov-dpid: none of the interfaces can be read\n");
        goto cleanup;
    }
    for (size_t i = 0u; i < capture.count; i++) {
        if (capture.iface[i].pcap != NULL) {
            capture_fds[captures++] = capture.iface[i].fd;
        }
    }
    g_capture = &capture;
    raw.v4 = open_raw_ipv4_socket();
    raw.v6 = open_raw_ipv6_socket();
#endif

    run_dir_fd = open(run_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    ipc_link_init(&enforcer, run_dir_fd, enforcer_sock);
    ipc_link_init(&telemetry, run_dir_fd, dpi_sock);

    if (drop_privileges_to_user(drop_user) != 0) {
        goto cleanup;
    }

#if defined(HAVE_PCAP) && KARAMAZOV_RST_HELPER
    raw.v4 = rst_helper_start(raw.v4);
#endif
#ifdef HAVE_PCAP
    if (raw.v4 < 0) {
        fprintf(stderr, "karamazov-dpid: cannot send TCP resets; rules that block will only report\n");
    }
#endif

    if (enter_sandbox(capture_fds, captures, raw.v4, enforcer.fd,
                      telemetry.fd, run_dir_fd) != 0) {
        goto cleanup;
    }

    last_stats_ms = now_monotonic_ms();
    last_sweep_ms = last_stats_ms;
#ifdef HAVE_PCAP
    refresh_own(&capture, &own, last_stats_ms, 0u);
#endif

#ifdef HAVE_PCAP
    while (g_running) {
        struct pcap_pkthdr *hdr = NULL;
        const u_char *frame = NULL;
        size_t which = 0u;
        int rc = capture_next(&capture, &hdr, &frame, &which);
        uint64_t now_ms = now_monotonic_ms();

        if (rc == 1) {
            parsed_packet_t pkt;
            stats.packets_total++;

            if (parse_frame(capture.iface[which].link, frame, hdr->caplen, &pkt) == 0) {
                int is_new = 0;
                int over = 0; /* a rule has ended this connection already */
                flow_entry_t *flow;

                /* The same connection on two interfaces is two: before and after a router its numbers differ. */
                pkt.key.vlan_id |= (uint16_t)(which << CAPTURE_KEY_SHIFT);

                stats.packets_parsed++;
                flow = flow_table_get_or_insert(ft, &pkt.key, now_ms, &is_new);
                if (flow != NULL) {
                    flow->packets++;
                    policy_watch_peer(ft, flow, &pkt, frame, &own);
                    over = policy_stays_ended(flow, &pkt, frame);
                }
                if (flow != NULL && (over || policy_needs_inspection(flow) || dpi_engine_begins_again(eng, flow, &pkt, frame))) {
                    dpi_result_t res;
                    int rule_id = -1;
                    policy_action_t act;
                    int report;

                    if (dpi_engine_inspect(eng, flow, &pkt, frame, now_ms, &res) == 0) {
                        act = policy_match(&policy, &res, &rule_id);
                        flow->action = (uint8_t)act;

                        report = policy_should_report(flow, act, now_ms);
                        if (report) {
                            stats.alerts_total++;
                            emit_telemetry_json(&telemetry, now_ms, capture.iface[which].name, &pkt, frame, &res, act, rule_id);
                        }
                        if (policy_should_reset(&pkt, act)) {
                            policy_note_end(flow, &pkt, frame);
                        }
                        if (policy_should_reset(&pkt, over ? KARAMAZOV_ACT_DROP_RST : act) && end_connection(&raw, eng, flow, &pkt, frame, &res, &stats)) {
                            dpi_engine_note_reset(eng, flow, &pkt, frame);
                        }
                        const uint8_t *banned = NULL;
                        if (act == KARAMAZOV_ACT_BAN && report) {
                            refresh_own(&capture, &own, now_ms, 1000u); /* the provider may have given us another one */
                            banned = policy_ban_address(ft, flow, &pkt, frame, &own);
                        }
                        if (banned != NULL) {
                            char ip_buf[INET6_ADDRSTRLEN];
                            char json_buf[256];
                            format_ip_addr(pkt.ip_version, banned,
                                           ip_buf, sizeof(ip_buf));
                            if (enforcer_format_ban_json(
                                    ip_buf, 900u,
                                    res.sni[0] != '\0' ? res.sni : res.app_name,
                                    json_buf, sizeof(json_buf)) == 0) {
                                if (ipc_link_send(&enforcer, json_buf, now_ms) == 0) {
                                    stats.bans_sent_total++;
                                }
                            }
                        }
                    }
                } else {
                    dpi_engine_forget_flow(flow);
                }
                while (dpi_engine_flow_memory(eng) > flow_memory_limit && flow_table_evict_oldest(ft)) {
                }
            } else {
                stats.packets_dropped++;
            }
        } else if (rc != 0) { /* all interfaces are gone, or a stop was asked for */
            break;
        }
        if (now_ms >= last_sweep_ms + 10000ULL) {
            (void)flow_table_sweep_idle(ft, now_ms, KARAMAZOV_FLOW_IDLE_MS);
            last_sweep_ms = now_ms;
        }
        if (now_ms >= last_stats_ms + KARAMAZOV_STATS_INTERVAL_MS) {
            capture_check(&capture);
            refresh_own(&capture, &own, now_ms, 0u);
            capture_dropped(&capture, &stats.kernel_dropped, &stats.iface_dropped);
            capture_json(&capture, interfaces_json, sizeof(interfaces_json));
            write_stats_json(run_dir_fd, ft, &stats, &policy, interfaces_json);
            last_stats_ms = now_ms;
            if (capture_wants_restart(&capture, now_ms)) {
                fprintf(stderr, "karamazov-dpid: a missing interface is back; starting again to read it\n");
                break;
            }
        }
    }
#else
    while (g_running) {
        struct timespec req = { 0, 100000000L };
        uint64_t now_ms = now_monotonic_ms();
        if (now_ms >= last_sweep_ms + 10000ULL) {
            (void)flow_table_sweep_idle(ft, now_ms, KARAMAZOV_FLOW_IDLE_MS);
            last_sweep_ms = now_ms;
        }
        if (now_ms >= last_stats_ms + KARAMAZOV_STATS_INTERVAL_MS) {
            write_stats_json(run_dir_fd, ft, &stats, &policy, interfaces_json);
            last_stats_ms = now_ms;
        }
        nanosleep(&req, NULL);
    }
#endif

    write_stats_json(run_dir_fd, ft, &stats, &policy, interfaces_json);
    exit_code = 0;

cleanup:
#ifdef HAVE_PCAP
    g_capture = NULL;
    capture_close(&capture);
#endif
    if (raw.v4 >= 0) {
        close(raw.v4);
    }
    if (raw.v6 >= 0) {
        close(raw.v6);
    }
    ipc_link_close(&enforcer);
    ipc_link_close(&telemetry);
    if (run_dir_fd >= 0) {
        close(run_dir_fd);
    }
    flow_table_destroy(ft);
    dpi_engine_destroy(eng);
    return exit_code;
}
