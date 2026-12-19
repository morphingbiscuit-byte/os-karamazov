#ifndef KARAMAZOV_ML_H
#define KARAMAZOV_ML_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KARAMAZOV_ML_MAGIC_0 'A'
#define KARAMAZOV_ML_MAGIC_1 'G'
#define KARAMAZOV_ML_MAGIC_2 'M'
#define KARAMAZOV_ML_MAGIC_3 'L'

#define KARAMAZOV_ML_VERSION 1u
#define KARAMAZOV_ML_NUM_FEATURES 16u
#define KARAMAZOV_ML_MAX_TREES 64u
#define KARAMAZOV_ML_IFOREST_MAX_NODES 511u
#define KARAMAZOV_ML_IFOREST_MAX_DEPTH 8u
#define KARAMAZOV_ML_GBDT_MAX_NODES 63u
#define KARAMAZOV_ML_GBDT_MAX_DEPTH 5u
#define KARAMAZOV_ML_HEADER_SIZE 80u
#define KARAMAZOV_ML_NODE_SIZE 16u
#define KARAMAZOV_ML_MAX_FILE_BYTES (2u * 1024u * 1024u)
#define KARAMAZOV_ML_POISON_SCORE_THRESHOLD 20.0f

/*
 * Little-endian 80-byte binary header for .karamazovml model artifacts.
 * sha256 covers header bytes [0..47] concatenated with payload_size bytes
 * immediately following the 80-byte header.
 */
typedef struct karamazov_ml_header {
    char magic[4];
    uint32_t version;
    uint32_t flags;
    uint32_t num_features;
    uint32_t iforest_num_trees;
    uint32_t iforest_max_nodes;
    uint32_t gbdt_num_trees;
    uint32_t gbdt_max_nodes;
    float iforest_c_norm;
    float gbdt_base_score;
    uint64_t payload_size;
    uint8_t sha256[32];
} karamazov_ml_header_t;

_Static_assert(sizeof(karamazov_ml_header_t) == 80,
               "karamazov_ml_header_t must be exactly 80 bytes");

/*
 * Flat 16-byte binary decision tree node (zero padding).
 * Internal nodes: feature_idx in [0..15], left/right in [0..max_nodes-1].
 * Leaf nodes: feature_idx == -1, left_child == -1, right_child == -1.
 */
typedef struct karamazov_ml_node {
    int16_t feature_idx;
    int16_t left_child;
    int16_t right_child;
    uint16_t reserved;
    float threshold;
    float leaf_value;
} karamazov_ml_node_t;

_Static_assert(sizeof(karamazov_ml_node_t) == 16,
               "karamazov_ml_node_t must be exactly 16 bytes");

/*
 * Pre-allocated cache-line aligned model container (~574 KiB, zero hot-path malloc).
 */
typedef struct karamazov_ml_model {
    _Alignas(64) karamazov_ml_header_t header;
    _Alignas(64) karamazov_ml_node_t
        iforest_nodes[KARAMAZOV_ML_MAX_TREES * KARAMAZOV_ML_IFOREST_MAX_NODES];
    _Alignas(64) karamazov_ml_node_t
        gbdt_nodes[KARAMAZOV_ML_MAX_TREES * KARAMAZOV_ML_GBDT_MAX_NODES];
    uint8_t loaded;
} karamazov_ml_model_t;

/*
 * Online Welford variance tracker with anti-poisoning score gate.
 */
typedef struct karamazov_welford {
    _Alignas(64) double mean[KARAMAZOV_ML_NUM_FEATURES];
    _Alignas(64) double m2[KARAMAZOV_ML_NUM_FEATURES];
    uint64_t count;
} karamazov_welford_t;

/*
 * Pure-C11 SHA-256 digest (zero OpenSSL dependency).
 */
void karamazov_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/*
 * Verify header, bounds, tree acyclicity/depth, and embedded SHA-256 digest
 * over buffer before populating model and marking loaded = 1.
 * Returns 0 on success, -1 on failure.
 */
int karamazov_ml_load_buffer(karamazov_ml_model_t *m, const uint8_t *buf, size_t len);

/*
 * Read up to 2 MiB from path and load via karamazov_ml_load_buffer().
 * Returns 0 on success, -1 on failure.
 */
int karamazov_ml_load_file(karamazov_ml_model_t *m, const char *path);

/*
 * Score a 16-feature flow vector with the loaded Isolation Forest.
 * Returns anomaly score in [0.0f, 1.0f]; returns 0.0f if model is not loaded.
 */
float karamazov_ml_score_iforest(const karamazov_ml_model_t *m,
                             const float features[16]);

/*
 * Score a 16-feature file vector with the loaded Compact GBDT ensemble.
 * Returns malware probability in [0.0f, 1.0f]; returns 0.0f if not loaded.
 */
float karamazov_ml_score_gbdt(const karamazov_ml_model_t *m,
                          const float features[16]);

/*
 * Initialize online Welford tracker state to zero.
 */
void karamazov_welford_init(karamazov_welford_t *w);

/*
 * Update Welford baseline statistics only when threat_score is finite,
 * non-negative, and strictly below 20.0f (anti-poisoning gate).
 * Returns 1 if accepted and updated, 0 if rejected.
 */
int karamazov_welford_update(karamazov_welford_t *w,
                         const float features[16],
                         float threat_score);

/*
 * Compute maximum absolute z-score across the 16 features relative to the
 * clean Welford baseline. Returns 0.0f if fewer than 2 clean samples recorded.
 */
float karamazov_welford_max_zscore(const karamazov_welford_t *w,
                               const float features[16]);

#ifdef __cplusplus
}
#endif

#endif /* KARAMAZOV_ML_H */
