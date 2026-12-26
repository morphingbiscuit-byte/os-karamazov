#ifndef KARAMAZOV_DPID_FLOW_TABLE_H
#define KARAMAZOV_DPID_FLOW_TABLE_H

#include <stddef.h>
#include <stdint.h>

/*
 * Canonical 5-tuple + VLAN + IP-version flow key.
 *
 * Key semantics:
 *   flow_table_get_or_insert() keys deterministically on the exact flow_key_t
 *   passed by the caller (exact src/dst direction, ports, vlan_id, ip_version,
 *   and proto).
 *
 * For IPv4 (ip_version == 4), the 4-byte address occupies bytes [0..3] and
 * bytes [4..15] must be zero.
 */
typedef struct flow_key {
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t vlan_id;
    uint8_t ip_version;
    uint8_t proto;
} flow_key_t;

/* What read_name() in packet_parse.h remembers of one direction of a connection. Cleared for a new one. */
typedef struct name_flow {
    uint32_t start; /* sequence number of the message that is read, or of the last segment that went on from there */
    uint16_t len;   /* of that segment */
    uint16_t mark;  /* where the last message of several segments ended, in steps of 256 */
    uint16_t ticket; /* whether the slot still belongs to this connection. 0: it never had one */
    uint8_t slot;
    uint8_t state;
} name_flow_t;

#define NAME_STATE_READING 7u /* name_flow_t.state from here on: the message is not complete */

/*
 * Cache-line aligned flow entry stored inside the pre-allocated fixed pool.
 * Total struct size is padded to a multiple of 64 bytes.
 */
typedef struct flow_entry {
    _Alignas(64) flow_key_t key;
    struct flow_entry *peer; /* the other direction of the same connection, if it is in the table */
    uint64_t last_seen_ms;
    uint64_t packets;
    uint32_t peer_ack;  /* policy_watch_peer(). From our side: what the outside address must acknowledge */
    uint8_t peer_state; /* PEER_ in policy.h */
    void *ndpi_flow; /* one for both directions: NULL here if the peer has it */
    uint64_t reported_ms;   /* when this flow was last reported */
    uint32_t hash_slot;
    int32_t lru_prev;
    int32_t lru_next;
    uint16_t master_proto;
    uint16_t app_proto;
    uint8_t in_use;
    uint8_t detection_done;
    uint8_t action;
    uint8_t reported_action; /* what was reported then; 0 = nothing yet */
    name_flow_t name;
    uint32_t ended_at; /* policy_note_end(): the sequence number at which a rule ended the connection */
    uint8_t ended;
    uint16_t ended_when; /* in steps of 256 ms: starts again after 4 hours, long after the mark was cleared */
} flow_entry_t;

typedef struct flow_table flow_table_t;

/* 5 is nDPI's number for DNS, used by the portable engine too. nDPI 5 and later has it as the application. */
static inline int flow_is_dns(const flow_entry_t *flow) {
    return flow->master_proto == 5u || flow->app_proto == 5u;
}

/*
 * Allocate a fixed-capacity flow table with pre-allocated entry pool and
 * open-addressed bucket index array (>= 2x capacity, power of two).
 * Returns NULL on invalid capacity (0 or > INT32_MAX / 2) or OOM.
 * Each table hashes with its own random seed, so nobody outside can pick addresses and
 * ports that all land in the same bucket.
 */
flow_table_t *flow_table_create(size_t capacity);

/*
 * Register an optional callback invoked for non-NULL entry->ndpi_flow
 * pointers whenever an entry is evicted, swept idle, or destroyed.
 * If the other direction is still in the table, it takes the pointer over instead.
 */
void flow_table_set_free_cb(flow_table_t *ft, void (*free_flow_cb)(void *));

/*
 * Destroy the flow table and release all pre-allocated buffers.
 * Invokes any registered free_flow_cb for active entries with non-NULL ndpi_flow.
 */
void flow_table_destroy(flow_table_t *ft);

/*
 * Destroy the flow table using an explicit flow-cleanup callback (overrides
 * any previously registered callback for this teardown).
 */
void flow_table_destroy_with_cb(flow_table_t *ft, void (*free_flow_cb)(void *));

/*
 * Look up an existing flow or insert a new one at now_ms.
 * Performs ZERO heap allocations. When full, evicts the least-recently-used
 * entry in O(1) time and increments the eviction counter.
 * Sets *is_new to 1 if inserted (or evicted-and-reused), 0 on hit.
 */
flow_entry_t *flow_table_get_or_insert(flow_table_t *ft,
                                       const flow_key_t *key,
                                       uint64_t now_ms,
                                       int *is_new);

/* Look up an existing flow and leave it as it is. NULL if there is none. */
flow_entry_t *flow_table_find(const flow_table_t *ft, const flow_key_t *key);

/* Remove the least-recently-used entry and count it as an eviction. Returns 0 if the table is empty. */
int flow_table_evict_oldest(flow_table_t *ft);

/*
 * Evict all active entries whose (now_ms - last_seen_ms) > idle_ms. One with an unfinished TLS or HTTP message stays
 * FLOW_UNFINISHED_TIMES as long: some servers wait without a limit, and without its first part the rest says nothing.
 * For lack of room it goes like the others. Performs ZERO heap allocations. Walks from LRU tail in O(idle) time
 * assuming monotonic timestamps. Returns the number of entries removed.
 */
#define FLOW_UNFINISHED_TIMES 60u
size_t flow_table_sweep_idle(flow_table_t *ft,
                             uint64_t now_ms,
                             uint64_t idle_ms);

/* Return current number of active flows in the table. */
size_t flow_table_count(const flow_table_t *ft);

/* Return cumulative number of entries that had to go for lack of room. */
uint64_t flow_table_evictions(const flow_table_t *ft);

#endif /* KARAMAZOV_DPID_FLOW_TABLE_H */
