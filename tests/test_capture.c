/* Several interfaces at once (capture.c), with a libpcap that does what the test says. */
#define _GNU_SOURCE
#include "capture.h"
#include "packet_parse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct pcap {
    char name[32];
    int waiting; /* packets to hand out */
    int broken;  /* the next read fails */
    int stopped;
    int buffer;
    int pipe[2];
    struct pcap_pkthdr hdr;
    u_char frame[4];
};

static struct pcap g_card[CAPTURE_MAX + 2u];
static size_t g_cards;
static int g_closed;

pcap_t *pcap_create(const char *name, char *err) {
    struct pcap *p = &g_card[g_cards++];
    (void)err;
    memset(p, 0, sizeof(*p));
    snprintf(p->name, sizeof(p->name), "%s", name);
    return p;
}
int pcap_set_snaplen(pcap_t *p, int n) { (void)p; (void)n; return 0; }
int pcap_set_promisc(pcap_t *p, int on) { (void)p; (void)on; return 0; }
int pcap_set_timeout(pcap_t *p, int ms) { (void)p; (void)ms; return 0; }
int pcap_set_buffer_size(pcap_t *p, int n) { p->buffer = n; return 0; }
int pcap_activate(pcap_t *p) {
    if (strncmp(p->name, "gone", 4u) == 0) {
        return PCAP_ERROR;
    }
    return pipe(p->pipe);
}
const char *pcap_geterr(pcap_t *p) { (void)p; return "as the test wants"; }
const char *pcap_statustostr(int rc) { (void)rc; return "error"; }
int pcap_datalink(pcap_t *p) { return strncmp(p->name, "odd", 3u) == 0 ? 105 : 1; }
const char *pcap_datalink_val_to_name(int link) { (void)link; return NULL; }
int pcap_setnonblock(pcap_t *p, int on, char *err) { (void)p; (void)on; (void)err; return 0; }
int pcap_fileno(pcap_t *p) { return p->pipe[0]; }
int pcap_next_ex(pcap_t *p, struct pcap_pkthdr **hdr, const u_char **frame) {
    if (p->stopped) {
        return PCAP_ERROR_BREAK;
    }
    if (p->broken) {
        return PCAP_ERROR;
    }
    if (p->waiting == 0) {
        return 0;
    }
    p->waiting--;
    *hdr = &p->hdr;
    *frame = p->frame;
    return 1;
}
int pcap_stats(pcap_t *p, struct pcap_stat *ps) {
    memset(ps, 0, sizeof(*ps));
    ps->ps_drop = p->name[0] == 'a' ? 3u : 4u;
    return 0;
}
void pcap_breakloop(pcap_t *p) { p->stopped = 1; }
void pcap_close(pcap_t *p) {
    if (p->pipe[0] != 0) {
        close(p->pipe[0]);
        close(p->pipe[1]);
    }
    g_closed++;
}
int parse_knows_link(int link) { return link == 1; }

#define CHECK(what)                                                    \
    do {                                                               \
        if (!(what)) {                                                 \
            fprintf(stderr, "line %d: %s\n", __LINE__, #what);         \
            exit(1);                                                   \
        }                                                              \
    } while (0)

static capture_set_t g_set;

static void start(const char *const *names, size_t n) {
    g_cards = 0u;
    g_closed = 0;
    capture_init(&g_set);
    for (size_t i = 0u; i < n; i++) {
        CHECK(capture_add(&g_set, names[i]) == 0);
    }
}

static void test_names(void) {
    char name[8];

    capture_init(&g_set);
    CHECK(capture_add(&g_set, "") != 0);
    CHECK(capture_add(&g_set, "-i") != 0);
    CHECK(capture_add(&g_set, "a b") != 0);
    CHECK(capture_add(&g_set, "a\"b") != 0);
    CHECK(capture_add(&g_set, "../a") != 0);
    CHECK(capture_add(&g_set, "a\n") != 0);
    CHECK(capture_add(&g_set, "an-interface-name-that-is-too-long") != 0);
    CHECK(g_set.count == 0u);
    for (unsigned i = 0u; i < CAPTURE_MAX; i++) {
        snprintf(name, sizeof(name), "eth%u", i);
        CHECK(capture_add(&g_set, name) == 0);
    }
    CHECK(capture_add(&g_set, "eth3") == 0 && g_set.count == CAPTURE_MAX);
    CHECK(capture_add(&g_set, "more") != 0 && g_set.count == CAPTURE_MAX);
    capture_close(&g_set);
}

static void test_buffers(void) {
    const uint64_t small = 256ULL << 20, large = 4ULL << 30;
    const int mib = 1024 * 1024;

    CHECK(capture_buffer_bytes(1u, small) == 8 * mib);
    CHECK(capture_buffer_bytes(2u, small) == 4 * mib);
    CHECK(capture_buffer_bytes(4u, small) == 2 * mib);
    CHECK(capture_buffer_bytes(16u, small) == 2 * mib);
    CHECK(capture_buffer_bytes(16u, large) == 8 * mib);
}

static void test_turns(void) {
    static const char *const names[] = { "a", "b" };
    struct pcap_pkthdr *hdr;
    const u_char *frame;
    size_t which = 9u;
    int first_b = 0, got[2] = { 0, 0 };

    start(names, 2u);
    CHECK(capture_open(&g_set, 1ULL << 28, 0u) == 2u && g_card[0].buffer == 4 * 1024 * 1024);
    g_card[0].waiting = 1000; /* a busy one */
    g_card[1].waiting = 1;
    for (int i = 1; i <= 1001; i++) {
        CHECK(capture_next(&g_set, &hdr, &frame, &which) == 1 && which < 2u);
        got[which]++;
        if (which == 1u) {
            first_b = i;
        }
    }
    CHECK(got[0] == 1000 && got[1] == 1);
    CHECK(first_b > 0 && first_b <= 65); /* it does not wait for the busy one to be empty */
    CHECK(g_set.iface[0].packets == 1000u && g_set.iface[1].packets == 1u);

    capture_stop(&g_set);
    CHECK(capture_next(&g_set, &hdr, &frame, &which) == -1);
    capture_close(&g_set);
    CHECK(g_closed == 2);
}

static void test_missing(void) {
    static const char *const names[] = { "a", "gone0", "odd0", "b" };
    struct pcap_pkthdr *hdr;
    const u_char *frame;
    size_t which = 9u;
    uint64_t kernel = 0u, iface = 0u;
    char json[CAPTURE_JSON_MAX], tiny[60];

    start(names, 4u);
    CHECK(capture_open(&g_set, 1ULL << 32, 1000u) == 2u);
    g_card[0].broken = 1;
    g_card[3].waiting = 2;
    CHECK(capture_next(&g_set, &hdr, &frame, &which) == 1 && which == 3u && g_set.open == 1u);
    capture_check(&g_set);
    capture_dropped(&g_set, &kernel, &iface);
    CHECK(kernel == 7u && iface == 0u); /* what the lost one had missed still counts */
    capture_json(&g_set, json, sizeof(json));
    CHECK(strcmp(json, "[{\"name\":\"a\",\"state\":\"missing\",\"packets\":0,\"dropped\":3},"
                       "{\"name\":\"gone0\",\"state\":\"missing\",\"packets\":0,\"dropped\":0},"
                       "{\"name\":\"odd0\",\"state\":\"unreadable\",\"packets\":0,\"dropped\":0},"
                       "{\"name\":\"b\",\"state\":\"watching\",\"packets\":1,\"dropped\":4}]") == 0);
    capture_json(&g_set, tiny, sizeof(tiny)); /* no room: still a whole list */
    CHECK(strcmp(tiny, "[]") == 0 || tiny[strlen(tiny) - 1u] == ']');

    g_card[3].broken = 1;
    CHECK(capture_next(&g_set, &hdr, &frame, &which) == -1 && g_set.open == 0u);
    capture_close(&g_set);
}

/* lo is always there and up; the name with "gone" cannot be opened and does not exist. */
static void test_new_start(void) {
    static const char *const names[] = { "a", "gone0", "lo" };

    start(names, 3u);
    CHECK(capture_open(&g_set, 1ULL << 32, 0u) == 2u);
#ifdef __linux__
    CHECK(g_set.iface[1].was_away == 1u); /* already, without a check: PPPoE comes seconds later at boot */
#endif
    for (int i = 0; i < 3; i++) {
        capture_check(&g_set);
    }
    CHECK(!capture_wants_restart(&g_set, 1000000u)); /* still gone */
#ifdef __linux__
    memcpy(g_set.iface[1].name, "lo", 3u); /* now it is there */
    capture_check(&g_set);
    CHECK(!capture_wants_restart(&g_set, 1000000u)); /* seen once only */
    capture_check(&g_set);
    CHECK(!capture_wants_restart(&g_set, 59999u));
    CHECK(capture_wants_restart(&g_set, 60000u));
    g_set.iface[1].was_away = 0u; /* it was up all the time, and could not be opened */
    CHECK(!capture_wants_restart(&g_set, 60000u));
#endif
    capture_close(&g_set);
}

/* Our own addresses: 127.0.0.1 is on every machine. */
static void test_own_addresses(void) {
    static const char *const names[] = { "a" };
    static const uint8_t loopback[16] = { 127u, 0u, 0u, 1u };
    static policy_own_t own;
    size_t i = 0u;

    start(names, 1u);
    CHECK(capture_own_addresses(&g_set, &own) == -1); /* not open yet */
    CHECK(capture_open(&g_set, 1ULL << 32, 0u) == 1u);
    for (int again = 0; again < 2; again++) {
        CHECK(capture_own_addresses(&g_set, &own) == 0 && own.count > 0u && !own.incomplete);
    }
    while (i < own.count && (own.addr[i].version != 4u || memcmp(own.addr[i].ip, loopback, 16u) != 0)) {
        i++;
    }
    CHECK(i < own.count);
    capture_close(&g_set);
}

int main(void) {
    test_names();
    test_buffers();
    test_turns();
    test_missing();
    test_new_start();
    test_own_addresses();
    puts("test_capture: all passed");
    return 0;
}
