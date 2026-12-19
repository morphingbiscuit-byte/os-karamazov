#include "karamazov_ml.h"

#include <float.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            g_failures++;                                                      \
        }                                                                      \
    } while (0)

static void write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void write_lei16(uint8_t *p, int16_t v) {
    uint16_t u = 0u;
    memcpy(&u, &v, sizeof(u));
    write_le16(p, u);
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void write_le64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

static void write_lef32(uint8_t *p, float v) {
    uint32_t u = 0u;
    memcpy(&u, &v, sizeof(u));
    write_le32(p, u);
}

static void encode_node(uint8_t *dst,
                        int16_t feature_idx,
                        int16_t left_child,
                        int16_t right_child,
                        float threshold,
                        float leaf_value) {
    write_lei16(dst, feature_idx);
    write_lei16(dst + 2u, left_child);
    write_lei16(dst + 4u, right_child);
    write_le16(dst + 6u, 0u);
    write_lef32(dst + 8u, threshold);
    write_lef32(dst + 12u, leaf_value);
}

static void sign_model_buffer(uint8_t *buf, size_t payload_size) {
    size_t hash_len = 48u + payload_size;
    uint8_t *tmp = (uint8_t *)malloc(hash_len);
    if (tmp == NULL) {
        return;
    }
    memcpy(tmp, buf, 48u);
    memcpy(tmp + 48u, buf + KARAMAZOV_ML_HEADER_SIZE, payload_size);
    karamazov_sha256(tmp, hash_len, buf + 48u);
    free(tmp);
}

static uint8_t *build_synthetic_karamazovml(uint32_t if_trees,
                                        uint32_t gb_trees,
                                        int inject_cycle,
                                        size_t *out_len) {
    size_t if_nodes = (size_t)if_trees * KARAMAZOV_ML_IFOREST_MAX_NODES;
    size_t gb_nodes = (size_t)gb_trees * KARAMAZOV_ML_GBDT_MAX_NODES;
    size_t payload_size = (if_nodes + gb_nodes) * KARAMAZOV_ML_NODE_SIZE;
    size_t total_len = KARAMAZOV_ML_HEADER_SIZE + payload_size;

    uint8_t *buf = (uint8_t *)calloc(1u, total_len);
    if (buf == NULL) {
        return NULL;
    }

    buf[0] = 'A';
    buf[1] = 'G';
    buf[2] = 'M';
    buf[3] = 'L';
    write_le32(buf + 4u, KARAMAZOV_ML_VERSION);
    write_le32(buf + 8u, 0u);
    write_le32(buf + 12u, KARAMAZOV_ML_NUM_FEATURES);
    write_le32(buf + 16u, if_trees);
    write_le32(buf + 20u, KARAMAZOV_ML_IFOREST_MAX_NODES);
    write_le32(buf + 24u, gb_trees);
    write_le32(buf + 28u, KARAMAZOV_ML_GBDT_MAX_NODES);
    write_lef32(buf + 32u, 7.47195f);
    write_lef32(buf + 36u, -2.50f);
    write_le64(buf + 40u, (uint64_t)payload_size);

    uint8_t *p = buf + KARAMAZOV_ML_HEADER_SIZE;
    for (uint32_t t = 0u; t < if_trees; t++) {
        uint8_t *tree = p + ((size_t)t * KARAMAZOV_ML_IFOREST_MAX_NODES * KARAMAZOV_ML_NODE_SIZE);
        for (uint32_t i = 0u; i < KARAMAZOV_ML_IFOREST_MAX_NODES; i++) {
            encode_node(tree + ((size_t)i * KARAMAZOV_ML_NODE_SIZE), -1, -1, -1, 0.0f, 0.0f);
        }
        /* Split on feature 0 at 0.50: <= goes left (benign leaf 16.0), > goes right (anom leaf 1.0). */
        encode_node(tree, 0, 1, 2, 0.50f, 0.0f);
        if (inject_cycle && t == 0u) {
            encode_node(tree + (1u * KARAMAZOV_ML_NODE_SIZE), 1, 0, 3, 0.50f, 0.0f);
        } else {
            encode_node(tree + (1u * KARAMAZOV_ML_NODE_SIZE), -1, -1, -1, 0.0f, 16.0f);
        }
        encode_node(tree + (2u * KARAMAZOV_ML_NODE_SIZE), -1, -1, -1, 0.0f, 1.0f);
    }

    p += if_nodes * KARAMAZOV_ML_NODE_SIZE;
    for (uint32_t t = 0u; t < gb_trees; t++) {
        uint8_t *tree = p + ((size_t)t * KARAMAZOV_ML_GBDT_MAX_NODES * KARAMAZOV_ML_NODE_SIZE);
        for (uint32_t i = 0u; i < KARAMAZOV_ML_GBDT_MAX_NODES; i++) {
            encode_node(tree + ((size_t)i * KARAMAZOV_ML_NODE_SIZE), -1, -1, -1, 0.0f, 0.0f);
        }
        /* Split on feature 2 at 0.50: <= goes left (0.0 logit), > goes right (+1.25 logit). */
        encode_node(tree, 2, 1, 2, 0.50f, 0.0f);
        encode_node(tree + (1u * KARAMAZOV_ML_NODE_SIZE), -1, -1, -1, 0.0f, 0.0f);
        encode_node(tree + (2u * KARAMAZOV_ML_NODE_SIZE), -1, -1, -1, 0.0f, 1.25f);
    }

    sign_model_buffer(buf, payload_size);
    *out_len = total_len;
    return buf;
}

static void test_sha256_nist(void) {
    static const uint8_t abc[3] = {'a', 'b', 'c'};
    static const uint8_t expected_abc[32] = {
        0xbau, 0x78u, 0x16u, 0xbfu, 0x8fu, 0x01u, 0xcfu, 0xeau,
        0x41u, 0x41u, 0x40u, 0xdeu, 0x5du, 0xaeu, 0x22u, 0x23u,
        0xb0u, 0x03u, 0x61u, 0xa3u, 0x96u, 0x17u, 0x7au, 0x9cu,
        0xb4u, 0x10u, 0xffu, 0x61u, 0xf2u, 0x00u, 0x15u, 0xadu
    };
    static const uint8_t expected_empty[32] = {
        0xe3u, 0xb0u, 0xc4u, 0x42u, 0x98u, 0xfcu, 0x1cu, 0x14u,
        0x9au, 0xfbu, 0xf4u, 0xc8u, 0x99u, 0x6fu, 0xb9u, 0x24u,
        0x27u, 0xaeu, 0x41u, 0xe4u, 0x64u, 0x9bu, 0x93u, 0x4cu,
        0xa4u, 0x95u, 0x99u, 0x1bu, 0x78u, 0x52u, 0xb8u, 0x55u
    };

    uint8_t out[32];
    karamazov_sha256(abc, 3u, out);
    CHECK(memcmp(out, expected_abc, 32u) == 0);

    karamazov_sha256(abc, 0u, out);
    CHECK(memcmp(out, expected_empty, 32u) == 0);
}

static void test_model_load_score_and_integrity(void) {
    size_t len = 0u;
    uint8_t *buf = build_synthetic_karamazovml(8u, 4u, 0, &len);
    CHECK(buf != NULL);
    if (buf == NULL) {
        return;
    }

    karamazov_ml_model_t *m = (karamazov_ml_model_t *)calloc(1u, sizeof(*m));
    CHECK(m != NULL);
    if (m == NULL) {
        free(buf);
        return;
    }

    CHECK(karamazov_ml_load_buffer(m, buf, len) == 0);
    CHECK(m->loaded == 1u);

    float benign[16] = {
        0.15f, 0.20f, 0.10f, 0.30f, 0.20f, 0.50f, 0.05f, 0.05f,
        0.05f, 0.02f, 0.02f, 0.30f, 0.02f, 0.04f, 0.00f, 0.01f
    };
    float anomalous[16] = {
        0.92f, 0.90f, 0.95f, 0.95f, 0.92f, 0.04f, 0.85f, 0.80f,
        0.90f, 0.85f, 0.80f, 0.92f, 0.85f, 0.90f, 1.00f, 0.90f
    };

    float if_benign = karamazov_ml_score_iforest(m, benign);
    float if_anom = karamazov_ml_score_iforest(m, anomalous);
    CHECK(if_benign >= 0.0f && if_benign < 0.30f);
    CHECK(if_anom > 0.75f && if_anom <= 1.0f);

    float gb_benign = karamazov_ml_score_gbdt(m, benign);
    float gb_anom = karamazov_ml_score_gbdt(m, anomalous);
    CHECK(gb_benign >= 0.0f && gb_benign < 0.30f);
    CHECK(gb_anom > 0.75f && gb_anom <= 1.0f);

    /* Sanitize NaN / Inf feature inputs cleanly. */
    float dirty[16];
    memcpy(dirty, benign, sizeof(dirty));
    dirty[0] = NAN;
    dirty[2] = INFINITY;
    float s_if_dirty = karamazov_ml_score_iforest(m, dirty);
    float s_gb_dirty = karamazov_ml_score_gbdt(m, dirty);
    CHECK(isfinite(s_if_dirty) && s_if_dirty >= 0.0f && s_if_dirty <= 1.0f);
    CHECK(isfinite(s_gb_dirty) && s_gb_dirty >= 0.0f && s_gb_dirty <= 1.0f);

    /* Flip 1 byte in payload -> SHA-256 must fail before load. */
    uint8_t *tampered = (uint8_t *)malloc(len);
    CHECK(tampered != NULL);
    if (tampered != NULL) {
        memcpy(tampered, buf, len);
        tampered[KARAMAZOV_ML_HEADER_SIZE + 12u] ^= 0x01u;
        karamazov_ml_model_t *bad = (karamazov_ml_model_t *)calloc(1u, sizeof(*bad));
        CHECK(bad != NULL);
        if (bad != NULL) {
            bad->loaded = 1u;
            CHECK(karamazov_ml_load_buffer(bad, tampered, len) < 0);
            CHECK(bad->loaded == 0u);
            free(bad);
        }

        /* Flip 1 byte in header -> SHA-256 must fail before load. */
        memcpy(tampered, buf, len);
        tampered[8] ^= 0x01u;
        CHECK(karamazov_ml_load_buffer(m, tampered, len) < 0);
        CHECK(m->loaded == 0u);
        /* An impossible path length must fail even with a valid digest. */
        memcpy(tampered, buf, len);
        write_lef32(tampered + KARAMAZOV_ML_HEADER_SIZE + KARAMAZOV_ML_NODE_SIZE + 12u, -1e30f);
        sign_model_buffer(tampered, len - KARAMAZOV_ML_HEADER_SIZE);
        CHECK(karamazov_ml_load_buffer(m, tampered, len) < 0);
        CHECK(m->loaded == 0u);
        free(tampered);
    }

    /* Cycle inside tree even with valid SHA-256 must fail load. */
    size_t cyc_len = 0u;
    uint8_t *cyc_buf = build_synthetic_karamazovml(4u, 2u, 1, &cyc_len);
    CHECK(cyc_buf != NULL);
    if (cyc_buf != NULL) {
        CHECK(karamazov_ml_load_buffer(m, cyc_buf, cyc_len) < 0);
        CHECK(m->loaded == 0u);
        free(cyc_buf);
    }

    /* Reload valid model and run 100,000-eval microbenchmark. */
    CHECK(karamazov_ml_load_buffer(m, buf, len) == 0);
    struct timespec t0;
    struct timespec t1;
    timespec_get(&t0, TIME_UTC);
    volatile float sink = 0.0f;
    for (int i = 0; i < 100000; i++) {
        sink += karamazov_ml_score_iforest(m, (i & 1) ? anomalous : benign);
        sink += karamazov_ml_score_gbdt(m, (i & 1) ? anomalous : benign);
    }
    timespec_get(&t1, TIME_UTC);
    (void)sink;

    double elapsed_us =
        ((double)(t1.tv_sec - t0.tv_sec) * 1e6) +
        ((double)(t1.tv_nsec - t0.tv_nsec) / 1e3);
    double us_per_eval = elapsed_us / 200000.0;
    printf("Benchmark: 200,000 evals (100k iForest + 100k GBDT) in %.2f ms (%.3f us/eval)\n",
           elapsed_us / 1000.0, us_per_eval);
    CHECK(us_per_eval >= 0.0);

    free(m);
    free(buf);
}

static void test_welford_anti_poisoning(void) {
    karamazov_welford_t w;
    karamazov_welford_init(&w);
    CHECK(w.count == 0u);

    float clean_a[16] = {
        0.10f, 0.20f, 0.30f, 0.40f, 0.20f, 0.50f, 0.05f, 0.05f,
        0.05f, 0.02f, 0.02f, 0.30f, 0.02f, 0.04f, 0.00f, 0.01f
    };
    float clean_b[16] = {
        0.12f, 0.22f, 0.32f, 0.42f, 0.22f, 0.52f, 0.06f, 0.06f,
        0.06f, 0.03f, 0.03f, 0.32f, 0.03f, 0.05f, 0.00f, 0.02f
    };
    float poison[16] = {
        99.0f, 99.0f, 99.0f, 99.0f, 99.0f, 99.0f, 99.0f, 99.0f,
        99.0f, 99.0f, 99.0f, 99.0f, 99.0f, 99.0f, 99.0f, 99.0f
    };

    /* threat_score >= 20.0f or non-finite must be ignored (anti-poisoning). */
    CHECK(karamazov_welford_update(&w, poison, 25.0f) == 0);
    CHECK(w.count == 0u);
    CHECK(karamazov_welford_update(&w, poison, 20.0f) == 0);
    CHECK(w.count == 0u);
    CHECK(karamazov_welford_update(&w, poison, NAN) == 0);
    CHECK(w.count == 0u);

    /* Clean updates (threat_score = 5.0f) accepted. */
    CHECK(karamazov_welford_update(&w, clean_a, 5.0f) == 1);
    CHECK(karamazov_welford_update(&w, clean_b, 5.0f) == 1);
    CHECK(karamazov_welford_update(&w, clean_a, 5.0f) == 1);
    CHECK(karamazov_welford_update(&w, clean_b, 5.0f) == 1);
    CHECK(w.count == 4u);

    /* Poison attempt after baseline established must not shift mean or count. */
    double prev_mean0 = w.mean[0];
    CHECK(karamazov_welford_update(&w, poison, 25.0f) == 0);
    CHECK(w.count == 4u);
    CHECK(fabs(w.mean[0] - prev_mean0) < 1e-12);

    float anom[16];
    memcpy(anom, clean_a, sizeof(anom));
    anom[0] = 0.90f;
    CHECK(karamazov_welford_max_zscore(&w, clean_a) < 2.0f);
    CHECK(karamazov_welford_max_zscore(&w, anom) > 10.0f);
    anom[0] = FLT_MAX;
    CHECK(karamazov_welford_max_zscore(&w, anom) == FLT_MAX);
    w.count = UINT64_MAX;
    CHECK(karamazov_welford_update(&w, clean_b, 5.0f) == 0);
    CHECK(w.count == UINT64_MAX && w.mean[0] == prev_mean0);
}

int main(void) {
    test_sha256_nist();
    test_model_load_score_and_integrity();
    test_welford_anti_poisoning();

    if (g_failures != 0) {
        fprintf(stderr, "FAILED %d of %d checks\n", g_failures, g_checks);
        return 1;
    }
    printf("PASS %d checks\n", g_checks);
    return 0;
}
