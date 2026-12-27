#ifndef KARAMAZOV_DPID_CAPTURE_H
#define KARAMAZOV_DPID_CAPTURE_H

/*
 * Reads packets from one or several interfaces. An interface that is missing, or goes away, does not
 * stop the others. Everything here is opened before the rights are given up, so an interface that comes
 * back can be read only after a new start: capture_wants_restart() says when that is worth it.
 */

#include "policy.h"

#include <stddef.h>
#include <stdint.h>

/* The number of the interface takes the upper 4 bits of flow_key_t.vlan_id, which a VLAN tag never uses. */
#define CAPTURE_MAX 16u
#define CAPTURE_KEY_SHIFT 12u
#define CAPTURE_NAME_MAX 32u
#define CAPTURE_JSON_MAX (CAPTURE_MAX * 160u)

#ifdef HAVE_PCAP

#if defined(__has_include)
#if __has_include(<pcap/pcap.h>)
#include <pcap/pcap.h>
#else
#include <pcap.h>
#endif
#else
#include <pcap/pcap.h>
#endif

typedef struct capture_iface {
    char name[CAPTURE_NAME_MAX];
    pcap_t *pcap; /* NULL: not read at the moment */
    int fd;
    int link;
    uint64_t packets;
    uint64_t kernel_dropped;
    uint64_t iface_dropped;
    uint8_t unreadable; /* there, but of a kind that the parser does not know */
    uint8_t was_away;
    uint8_t is_back; /* how many checks in a row found it up again */
} capture_iface_t;

typedef struct capture_set {
    capture_iface_t iface[CAPTURE_MAX];
    size_t count;
    size_t open;
    size_t at;     /* whose turn it is */
    unsigned left; /* packets left in this turn */
    int probe_fd;
    int use_poll;
    uint64_t started_ms;
} capture_set_t;

void capture_init(capture_set_t *set);

/* Returns -1 if the name cannot be one, or there is no room. A name that is already there counts once. */
int capture_add(capture_set_t *set, const char *name);

/* Opens what can be opened and says on stderr what cannot. Returns the number of open interfaces. */
size_t capture_open(capture_set_t *set, uint64_t ram_bytes, uint64_t now_ms);

/* The addresses that this machine has now, on all interfaces. Returns -1 and leaves *own as it is if they cannot be read. */
int capture_own_addresses(const capture_set_t *set, policy_own_t *own);

/* 1: a packet of set->iface[*which]. 0: none came within a second. -1: no interface is left, or capture_stop(). */
int capture_next(capture_set_t *set, struct pcap_pkthdr **hdr, const u_char **frame, size_t *which);

/* For a signal handler. */
void capture_stop(capture_set_t *set);

/* Reads the counters of the kernel and looks after missing interfaces. Call it every few seconds. */
void capture_check(capture_set_t *set);

/* Whether a missing interface is up again and a new start would read it. At most once a minute. */
int capture_wants_restart(const capture_set_t *set, uint64_t now_ms);

void capture_dropped(const capture_set_t *set, uint64_t *kernel, uint64_t *iface);

/* [{"name":"br-lan","state":"watching","packets":1,"dropped":0}, ...] */
void capture_json(const capture_set_t *set, char *out, size_t cap);

void capture_close(capture_set_t *set);

/* The size of each capture buffer. */
int capture_buffer_bytes(size_t interfaces, uint64_t ram_bytes);

#endif /* HAVE_PCAP */
#endif
