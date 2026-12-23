#include "flow_table.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define FLOW_SLOT_EMPTY (-1)

_Static_assert(_Alignof(flow_entry_t) == 64u,
               "flow_entry_t must be 64-byte aligned");
_Static_assert(sizeof(flow_entry_t) == 128u, "a flow entry takes two cache lines");

struct flow_table {
    int32_t *buckets;
    flow_entry_t *entries;
    void *entries_raw;
    void (*free_flow_cb)(void *);
    size_t capacity;
    size_t bucket_count;
    size_t bucket_mask;
    size_t count;
    uint64_t evictions;
    uint64_t seed;
    int32_t free_head;
    int32_t lru_head;
    int32_t lru_tail;
};

static uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static uint64_t load_u64_unaligned(const uint8_t *p) {
    uint64_t v = 0;
    memcpy(&v, p, sizeof(v));
    return v;
}

/* Unpredictable seed. The fallback is weaker but still differs per start and per table. */
static uint64_t random_seed(const void *table) {
    uint64_t seed = 0u;
    FILE *f = fopen("/dev/urandom", "rb");

    if (f != NULL) {
        size_t got = fread(&seed, sizeof(seed), 1u, f);
        (void)fclose(f);
        if (got == 1u) {
            return seed;
        }
    }
    return splitmix64((uint64_t)time(NULL) ^ (uint64_t)(uintptr_t)table);
}

static uint64_t flow_key_hash(const flow_table_t *ft, const flow_key_t *k) {
    uint64_t h = ft->seed;
    uint64_t meta = ((uint64_t)k->src_port) |
                    ((uint64_t)k->dst_port << 16) |
                    ((uint64_t)k->vlan_id << 32) |
                    ((uint64_t)k->ip_version << 48) |
                    ((uint64_t)k->proto << 56);

    h = splitmix64(h ^ load_u64_unaligned(k->src_ip));
    h = splitmix64(h ^ load_u64_unaligned(k->src_ip + 8));
    h = splitmix64(h ^ load_u64_unaligned(k->dst_ip));
    h = splitmix64(h ^ load_u64_unaligned(k->dst_ip + 8));
    h = splitmix64(h ^ meta);
    return h;
}

static int flow_key_equal(const flow_key_t *a, const flow_key_t *b) {
    return a->src_port == b->src_port &&
           a->dst_port == b->dst_port &&
           a->vlan_id == b->vlan_id &&
           a->ip_version == b->ip_version &&
           a->proto == b->proto &&
           memcmp(a->src_ip, b->src_ip, sizeof(a->src_ip)) == 0 &&
           memcmp(a->dst_ip, b->dst_ip, sizeof(a->dst_ip)) == 0;
}

void flow_key_normalize_bidirectional(flow_key_t *key) {
    int cmp;
    uint8_t tmp_ip[16];
    uint16_t tmp_port;

    if (key == NULL) {
        return;
    }

    cmp = memcmp(key->src_ip, key->dst_ip, sizeof(key->src_ip));
    if (cmp > 0 || (cmp == 0 && key->src_port > key->dst_port)) {
        memcpy(tmp_ip, key->src_ip, sizeof(tmp_ip));
        memcpy(key->src_ip, key->dst_ip, sizeof(key->src_ip));
        memcpy(key->dst_ip, tmp_ip, sizeof(key->dst_ip));

        tmp_port = key->src_port;
        key->src_port = key->dst_port;
        key->dst_port = tmp_port;
    }
}

static void lru_remove(flow_table_t *ft, int32_t idx) {
    flow_entry_t *e = &ft->entries[idx];
    int32_t prev = e->lru_prev;
    int32_t next = e->lru_next;

    if (prev != -1) {
        ft->entries[prev].lru_next = next;
    } else {
        ft->lru_head = next;
    }

    if (next != -1) {
        ft->entries[next].lru_prev = prev;
    } else {
        ft->lru_tail = prev;
    }

    e->lru_prev = -1;
    e->lru_next = -1;
}

static void lru_push_front(flow_table_t *ft, int32_t idx) {
    flow_entry_t *e = &ft->entries[idx];

    e->lru_prev = -1;
    e->lru_next = ft->lru_head;

    if (ft->lru_head != -1) {
        ft->entries[ft->lru_head].lru_prev = idx;
    } else {
        ft->lru_tail = idx;
    }

    ft->lru_head = idx;
}

static void lru_move_to_front(flow_table_t *ft, int32_t idx) {
    if (ft->lru_head == idx) {
        return;
    }
    lru_remove(ft, idx);
    lru_push_front(ft, idx);
}

/*
 * Knuth Algorithm R backward-shift deletion for open-addressed linear probing.
 * Keeps the bucket table completely tombstone-free under continuous churn.
 */
static void hash_remove_slot(flow_table_t *ft, uint32_t slot) {
    size_t mask = ft->bucket_mask;
    size_t i = (size_t)slot;
    size_t j = i;

    for (;;) {
        j = (j + 1u) & mask;
        if (ft->buckets[j] == FLOW_SLOT_EMPTY) {
            ft->buckets[i] = FLOW_SLOT_EMPTY;
            break;
        }

        int32_t cand_idx = ft->buckets[j];
        size_t r = (size_t)flow_key_hash(ft, &ft->entries[cand_idx].key) & mask;

        if (((j - r) & mask) >= ((j - i) & mask)) {
            ft->buckets[i] = cand_idx;
            ft->entries[cand_idx].hash_slot = (uint32_t)i;
            i = j;
        }
    }
}

static size_t compute_bucket_count(size_t capacity) {
    size_t min_buckets;
    size_t p = 4u;

    if (capacity > SIZE_MAX / 2u) {
        return 0u;
    }
    min_buckets = capacity * 2u;

    while (p < min_buckets) {
        if (p > SIZE_MAX / 2u) {
            return 0u;
        }
        p <<= 1u;
    }
    return p;
}

flow_table_t *flow_table_create(size_t capacity) {
    flow_table_t *ft;
    size_t bucket_count;
    size_t entries_bytes;
    uintptr_t raw_addr;
    uintptr_t aligned_addr;

    if (capacity == 0u || capacity > (size_t)(INT32_MAX / 2)) {
        return NULL;
    }

    bucket_count = compute_bucket_count(capacity);
    if (bucket_count == 0u || bucket_count > (size_t)UINT32_MAX) {
        return NULL;
    }

    if (capacity > (SIZE_MAX - 63u) / sizeof(flow_entry_t)) {
        return NULL;
    }
    entries_bytes = capacity * sizeof(flow_entry_t) + 63u;

    ft = (flow_table_t *)calloc(1u, sizeof(*ft));
    if (ft == NULL) {
        return NULL;
    }

    ft->seed = random_seed(ft);
    ft->buckets = (int32_t *)malloc(bucket_count * sizeof(int32_t));
    if (ft->buckets == NULL) {
        free(ft);
        return NULL;
    }

    ft->entries_raw = calloc(1u, entries_bytes);
    if (ft->entries_raw == NULL) {
        free(ft->buckets);
        free(ft);
        return NULL;
    }

    raw_addr = (uintptr_t)ft->entries_raw;
    aligned_addr = (raw_addr + 63u) & ~(uintptr_t)63u;
    ft->entries = (flow_entry_t *)aligned_addr;

    ft->capacity = capacity;
    ft->bucket_count = bucket_count;
    ft->bucket_mask = bucket_count - 1u;
    ft->count = 0u;
    ft->evictions = 0u;
    ft->free_flow_cb = NULL;
    ft->lru_head = -1;
    ft->lru_tail = -1;
    ft->free_head = 0;

    for (size_t i = 0u; i < bucket_count; i++) {
        ft->buckets[i] = FLOW_SLOT_EMPTY;
    }

    for (size_t i = 0u; i < capacity; i++) {
        ft->entries[i].lru_prev = -1;
        ft->entries[i].lru_next = (i + 1u < capacity) ? (int32_t)(i + 1u) : -1;
        ft->entries[i].in_use = 0u;
    }

    return ft;
}

void flow_table_set_free_cb(flow_table_t *ft, void (*free_flow_cb)(void *)) {
    if (ft != NULL) {
        ft->free_flow_cb = free_flow_cb;
    }
}

void flow_table_destroy_with_cb(flow_table_t *ft, void (*free_flow_cb)(void *)) {
    if (ft == NULL) {
        return;
    }

    if (free_flow_cb != NULL) {
        for (size_t i = 0u; i < ft->capacity; i++) {
            if (ft->entries[i].in_use != 0u && ft->entries[i].ndpi_flow != NULL) {
                free_flow_cb(ft->entries[i].ndpi_flow);
                ft->entries[i].ndpi_flow = NULL;
            }
        }
    }

    free(ft->entries_raw);
    free(ft->buckets);
    free(ft);
}

void flow_table_destroy(flow_table_t *ft) {
    if (ft == NULL) {
        return;
    }
    flow_table_destroy_with_cb(ft, ft->free_flow_cb);
}

static void remove_entry(flow_table_t *ft, int32_t idx) {
    flow_entry_t *e = &ft->entries[idx];

    lru_remove(ft, idx);
    hash_remove_slot(ft, e->hash_slot);
    if (e->peer != NULL) {
        e->peer->peer = NULL;
        if (e->peer->ndpi_flow == NULL) {
            e->peer->ndpi_flow = e->ndpi_flow;
            e->ndpi_flow = NULL;
        }
    }
    if (ft->free_flow_cb != NULL && e->ndpi_flow != NULL) {
        ft->free_flow_cb(e->ndpi_flow);
    }
    memset(e, 0, sizeof(*e));
    e->lru_prev = -1;
    e->lru_next = ft->free_head;
    ft->free_head = idx;
    ft->count--;
}

int flow_table_evict_oldest(flow_table_t *ft) {
    if (ft == NULL || ft->lru_tail == -1) {
        return 0;
    }
    remove_entry(ft, ft->lru_tail);
    ft->evictions++;
    return 1;
}

flow_entry_t *flow_table_find(const flow_table_t *ft, const flow_key_t *key) {
    size_t slot = (size_t)flow_key_hash(ft, key) & ft->bucket_mask;

    while (ft->buckets[slot] != FLOW_SLOT_EMPTY) {
        flow_entry_t *e = &ft->entries[ft->buckets[slot]];
        if (flow_key_equal(&e->key, key)) {
            return e;
        }
        slot = (slot + 1u) & ft->bucket_mask;
    }
    return NULL;
}

static flow_entry_t *find_other_direction(const flow_table_t *ft, const flow_key_t *key) {
    flow_key_t back = *key;

    memcpy(back.src_ip, key->dst_ip, sizeof(back.src_ip));
    memcpy(back.dst_ip, key->src_ip, sizeof(back.dst_ip));
    back.src_port = key->dst_port;
    back.dst_port = key->src_port;
    return flow_table_find(ft, &back);
}

flow_entry_t *flow_table_get_or_insert(flow_table_t *ft,
                                       const flow_key_t *key,
                                       uint64_t now_ms,
                                       int *is_new) {
    size_t mask;
    size_t slot;
    uint64_t h;
    int32_t idx;
    flow_entry_t *e;

    if (ft == NULL || key == NULL) {
        if (is_new != NULL) {
            *is_new = 0;
        }
        return NULL;
    }

    mask = ft->bucket_mask;
    h = flow_key_hash(ft, key);
    slot = (size_t)h & mask;

    while (ft->buckets[slot] != FLOW_SLOT_EMPTY) {
        idx = ft->buckets[slot];
        e = &ft->entries[idx];
        if (flow_key_equal(&e->key, key)) {
            e->last_seen_ms = now_ms;
            lru_move_to_front(ft, idx);
            if (is_new != NULL) {
                *is_new = 0;
            }
            return e;
        }
        slot = (slot + 1u) & mask;
    }

    idx = ft->free_head;
    if (idx == -1) {
        if (flow_table_evict_oldest(ft) == 0) {
            if (is_new != NULL) {
                *is_new = 0;
            }
            return NULL;
        }
        idx = ft->free_head;

        /* Re-locate empty insertion slot after backward-shift deletion. */
        slot = (size_t)h & mask;
        while (ft->buckets[slot] != FLOW_SLOT_EMPTY) {
            slot = (slot + 1u) & mask;
        }
    }
    ft->free_head = ft->entries[idx].lru_next;
    ft->count++;

    e = &ft->entries[idx];
    memset(e, 0, sizeof(*e));
    e->key = *key;
    e->last_seen_ms = now_ms;
    e->hash_slot = (uint32_t)slot;
    e->peer = find_other_direction(ft, key); /* not in the index itself yet */
    if (e->peer != NULL) {
        e->peer->peer = e;
    }
    e->lru_prev = -1;
    e->lru_next = -1;
    e->in_use = 1u;

    ft->buckets[slot] = idx;
    lru_push_front(ft, idx);

    if (is_new != NULL) {
        *is_new = 1;
    }
    return e;
}

size_t flow_table_sweep_idle(flow_table_t *ft,
                             uint64_t now_ms,
                             uint64_t idle_ms) {
    size_t swept = 0u;

    if (ft == NULL) {
        return 0u;
    }

    while (ft->lru_tail != -1) {
        int32_t idx = ft->lru_tail;
        flow_entry_t *e = &ft->entries[idx];

        if (now_ms <= e->last_seen_ms || (now_ms - e->last_seen_ms) <= idle_ms) {
            break;
        }

        remove_entry(ft, idx);
        swept++;
    }

    return swept;
}

size_t flow_table_count(const flow_table_t *ft) {
    return (ft != NULL) ? ft->count : 0u;
}

uint64_t flow_table_evictions(const flow_table_t *ft) {
    return (ft != NULL) ? ft->evictions : 0u;
}
