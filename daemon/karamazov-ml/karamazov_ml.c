#include "karamazov_ml.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct karamazov_sha256_ctx {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t buf[64];
    size_t buf_len;
} karamazov_sha256_ctx_t;

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline int16_t read_lei16(const uint8_t *p) {
    uint16_t u = read_le16(p);
    int16_t s = 0;
    memcpy(&s, &u, sizeof(s));
    return s;
}

static inline uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline float read_lef32(const uint8_t *p) {
    uint32_t u = read_le32(p);
    float f = 0.0f;
    memcpy(&f, &u, sizeof(f));
    return f;
}

static const uint32_t g_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void sha256_transform(karamazov_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0u; i < 16u; i++) {
        w[i] = read_be32(block + (i * 4u));
    }
    for (size_t i = 16u; i < 64u; i++) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^
                      (w[i - 15u] >> 3u);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^
                      (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0u; i < 64u; i++) {
        uint32_t s1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + g_sha256_k[i] + w[i];
        uint32_t s0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_init(karamazov_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->total_bytes = 0u;
    ctx->buf_len = 0u;
}

static void sha256_update(karamazov_sha256_ctx_t *ctx,
                          const uint8_t *data,
                          size_t len) {
    if (len == 0u || data == NULL) {
        return;
    }
    ctx->total_bytes += (uint64_t)len;
    size_t offset = 0u;

    if (ctx->buf_len > 0u) {
        size_t need = 64u - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        offset += take;
        if (ctx->buf_len == 64u) {
            sha256_transform(ctx, ctx->buf);
            ctx->buf_len = 0u;
        }
    }

    while (offset + 64u <= len) {
        sha256_transform(ctx, data + offset);
        offset += 64u;
    }

    if (offset < len) {
        ctx->buf_len = len - offset;
        memcpy(ctx->buf, data + offset, ctx->buf_len);
    }
}

static void sha256_final(karamazov_sha256_ctx_t *ctx, uint8_t out[32]) {
    uint64_t bitlen = ctx->total_bytes * 8ull;
    uint8_t pad = 0x80u;
    sha256_update(ctx, &pad, 1u);
    /* Restore total_bytes-independent bitlen for final 64-bit length field. */
    uint8_t zero = 0x00u;
    while (ctx->buf_len != 56u) {
        if (ctx->buf_len > 56u) {
            while (ctx->buf_len < 64u) {
                ctx->buf[ctx->buf_len++] = 0x00u;
            }
            sha256_transform(ctx, ctx->buf);
            ctx->buf_len = 0u;
        } else {
            ctx->buf[ctx->buf_len++] = zero;
        }
    }

    ctx->buf[56] = (uint8_t)((bitlen >> 56) & 0xFFu);
    ctx->buf[57] = (uint8_t)((bitlen >> 48) & 0xFFu);
    ctx->buf[58] = (uint8_t)((bitlen >> 40) & 0xFFu);
    ctx->buf[59] = (uint8_t)((bitlen >> 32) & 0xFFu);
    ctx->buf[60] = (uint8_t)((bitlen >> 24) & 0xFFu);
    ctx->buf[61] = (uint8_t)((bitlen >> 16) & 0xFFu);
    ctx->buf[62] = (uint8_t)((bitlen >> 8) & 0xFFu);
    ctx->buf[63] = (uint8_t)(bitlen & 0xFFu);
    sha256_transform(ctx, ctx->buf);

    for (size_t i = 0u; i < 8u; i++) {
        write_be32(out + (i * 4u), ctx->state[i]);
    }
}

void karamazov_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    if (out == NULL) {
        return;
    }
    karamazov_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

typedef struct dfs_frame {
    uint16_t node_idx;
    uint16_t depth;
    uint8_t step;
} dfs_frame_t;

static int validate_tree_nodes(const karamazov_ml_node_t *nodes,
                               uint32_t max_nodes,
                               uint32_t max_depth, int is_iforest) {
    if (nodes == NULL || max_nodes == 0u ||
        max_nodes > KARAMAZOV_ML_IFOREST_MAX_NODES) {
        return -1;
    }

    for (uint32_t i = 0u; i < max_nodes; i++) {
        const karamazov_ml_node_t *n = &nodes[i];
        if (n->reserved != 0u) {
            return -1;
        }
        if (!isfinite(n->threshold) || !isfinite(n->leaf_value)) {
            return -1;
        }
        if (n->feature_idx == -1) {
            if (is_iforest && n->leaf_value < 0.0f) {
                return -1;
            }
            if (n->left_child != -1 || n->right_child != -1) {
                return -1;
            }
        } else {
            if (n->feature_idx < 0 ||
                n->feature_idx >= (int16_t)KARAMAZOV_ML_NUM_FEATURES) {
                return -1;
            }
            if (n->left_child < 0 || (uint32_t)n->left_child >= max_nodes) {
                return -1;
            }
            if (n->right_child < 0 || (uint32_t)n->right_child >= max_nodes) {
                return -1;
            }
            if (n->left_child == (int16_t)i || n->right_child == (int16_t)i ||
                n->left_child == n->right_child) {
                return -1;
            }
        }
    }

    /* Iterative 3-color DFS from root 0: guarantees acyclic strict tree and bounded depth. */
    uint8_t color[KARAMAZOV_ML_IFOREST_MAX_NODES];
    dfs_frame_t stack[KARAMAZOV_ML_IFOREST_MAX_NODES + 1u];
    memset(color, 0, max_nodes);

    size_t sp = 0u;
    stack[sp].node_idx = 0u;
    stack[sp].depth = 0u;
    stack[sp].step = 0u;
    sp++;
    color[0] = 1u;

    while (sp > 0u) {
        size_t top_idx = sp - 1u;
        uint16_t u = stack[top_idx].node_idx;
        uint16_t d = stack[top_idx].depth;
        const karamazov_ml_node_t *nu = &nodes[u];

        if (nu->feature_idx < 0) {
            color[u] = 2u;
            sp--;
            continue;
        }
        if (d >= max_depth) {
            return -1;
        }

        if (stack[top_idx].step == 0u) {
            stack[top_idx].step = 1u;
            uint16_t lc = (uint16_t)nu->left_child;
            if (color[lc] != 0u) {
                return -1;
            }
            if (sp >= KARAMAZOV_ML_IFOREST_MAX_NODES + 1u) {
                return -1;
            }
            color[lc] = 1u;
            stack[sp].node_idx = lc;
            stack[sp].depth = (uint16_t)(d + 1u);
            stack[sp].step = 0u;
            sp++;
        } else if (stack[top_idx].step == 1u) {
            stack[top_idx].step = 2u;
            uint16_t rc = (uint16_t)nu->right_child;
            if (color[rc] != 0u) {
                return -1;
            }
            if (sp >= KARAMAZOV_ML_IFOREST_MAX_NODES + 1u) {
                return -1;
            }
            color[rc] = 1u;
            stack[sp].node_idx = rc;
            stack[sp].depth = (uint16_t)(d + 1u);
            stack[sp].step = 0u;
            sp++;
        } else {
            color[u] = 2u;
            sp--;
        }
    }

    return 0;
}

static void decode_header(const uint8_t *buf, karamazov_ml_header_t *hdr) {
    memcpy(hdr->magic, buf, 4u);
    hdr->version = read_le32(buf + 4u);
    hdr->flags = read_le32(buf + 8u);
    hdr->num_features = read_le32(buf + 12u);
    hdr->iforest_num_trees = read_le32(buf + 16u);
    hdr->iforest_max_nodes = read_le32(buf + 20u);
    hdr->gbdt_num_trees = read_le32(buf + 24u);
    hdr->gbdt_max_nodes = read_le32(buf + 28u);
    hdr->iforest_c_norm = read_lef32(buf + 32u);
    hdr->gbdt_base_score = read_lef32(buf + 36u);
    hdr->payload_size = read_le64(buf + 40u);
    memcpy(hdr->sha256, buf + 48u, 32u);
}

static void decode_node(const uint8_t *buf, karamazov_ml_node_t *node) {
    node->feature_idx = read_lei16(buf);
    node->left_child = read_lei16(buf + 2u);
    node->right_child = read_lei16(buf + 4u);
    node->reserved = read_le16(buf + 6u);
    node->threshold = read_lef32(buf + 8u);
    node->leaf_value = read_lef32(buf + 12u);
}

int karamazov_ml_load_buffer(karamazov_ml_model_t *m, const uint8_t *buf, size_t len) {
    if (m == NULL) {
        return -1;
    }
    m->loaded = 0u;

    if (buf == NULL || len < KARAMAZOV_ML_HEADER_SIZE ||
        len > KARAMAZOV_ML_MAX_FILE_BYTES) {
        return -1;
    }

    karamazov_ml_header_t hdr;
    decode_header(buf, &hdr);

    if (hdr.magic[0] != KARAMAZOV_ML_MAGIC_0 || hdr.magic[1] != KARAMAZOV_ML_MAGIC_1 ||
        hdr.magic[2] != KARAMAZOV_ML_MAGIC_2 || hdr.magic[3] != KARAMAZOV_ML_MAGIC_3) {
        return -1;
    }
    if (hdr.version != KARAMAZOV_ML_VERSION || hdr.flags != 0u ||
        hdr.num_features != KARAMAZOV_ML_NUM_FEATURES) {
        return -1;
    }
    if (hdr.iforest_num_trees < 1u ||
        hdr.iforest_num_trees > KARAMAZOV_ML_MAX_TREES ||
        hdr.iforest_max_nodes != KARAMAZOV_ML_IFOREST_MAX_NODES) {
        return -1;
    }
    if (hdr.gbdt_num_trees < 1u ||
        hdr.gbdt_num_trees > KARAMAZOV_ML_MAX_TREES ||
        hdr.gbdt_max_nodes != KARAMAZOV_ML_GBDT_MAX_NODES) {
        return -1;
    }
    if (!isfinite(hdr.iforest_c_norm) || hdr.iforest_c_norm <= 0.0f ||
        !isfinite(hdr.gbdt_base_score)) {
        return -1;
    }

    uint64_t iforest_count =
        (uint64_t)hdr.iforest_num_trees * (uint64_t)hdr.iforest_max_nodes;
    uint64_t gbdt_count =
        (uint64_t)hdr.gbdt_num_trees * (uint64_t)hdr.gbdt_max_nodes;
    uint64_t expected_payload =
        (iforest_count + gbdt_count) * (uint64_t)KARAMAZOV_ML_NODE_SIZE;

    if (hdr.payload_size != expected_payload) {
        return -1;
    }
    if ((uint64_t)len != (uint64_t)KARAMAZOV_ML_HEADER_SIZE + hdr.payload_size) {
        return -1;
    }

    /* Verify SHA-256 over header bytes [0..47] + payload bytes before loading. */
    uint8_t digest[32];
    karamazov_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, buf, 48u);
    sha256_update(&ctx, buf + KARAMAZOV_ML_HEADER_SIZE, (size_t)hdr.payload_size);
    sha256_final(&ctx, digest);

    uint8_t diff = 0u;
    for (size_t i = 0u; i < 32u; i++) {
        diff |= (uint8_t)(digest[i] ^ hdr.sha256[i]);
    }
    if (diff != 0u) {
        return -1;
    }

    memset(m, 0, sizeof(*m));
    m->header = hdr;

    const uint8_t *p = buf + KARAMAZOV_ML_HEADER_SIZE;
    for (size_t i = 0u; i < (size_t)iforest_count; i++) {
        decode_node(p + (i * KARAMAZOV_ML_NODE_SIZE), &m->iforest_nodes[i]);
    }
    p += iforest_count * KARAMAZOV_ML_NODE_SIZE;
    for (size_t i = 0u; i < (size_t)gbdt_count; i++) {
        decode_node(p + (i * KARAMAZOV_ML_NODE_SIZE), &m->gbdt_nodes[i]);
    }

    for (uint32_t t = 0u; t < hdr.iforest_num_trees; t++) {
        const karamazov_ml_node_t *tree =
            &m->iforest_nodes[(size_t)t * hdr.iforest_max_nodes];
        if (validate_tree_nodes(tree, hdr.iforest_max_nodes,
                                KARAMAZOV_ML_IFOREST_MAX_DEPTH, 1) != 0) {
            memset(m, 0, sizeof(*m));
            return -1;
        }
    }
    for (uint32_t t = 0u; t < hdr.gbdt_num_trees; t++) {
        const karamazov_ml_node_t *tree =
            &m->gbdt_nodes[(size_t)t * hdr.gbdt_max_nodes];
        if (validate_tree_nodes(tree, hdr.gbdt_max_nodes,
                                KARAMAZOV_ML_GBDT_MAX_DEPTH, 0) != 0) {
            memset(m, 0, sizeof(*m));
            return -1;
        }
    }

    m->loaded = 1u;
    return 0;
}

int karamazov_ml_load_file(karamazov_ml_model_t *m, const char *path) {
    if (m == NULL) {
        return -1;
    }
    m->loaded = 0u;
    if (path == NULL) {
        return -1;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return -1;
    }

    uint8_t *buf = (uint8_t *)malloc((size_t)KARAMAZOV_ML_MAX_FILE_BYTES + 1u);
    if (buf == NULL) {
        fclose(fp);
        return -1;
    }

    size_t total = 0u;
    while (total <= KARAMAZOV_ML_MAX_FILE_BYTES) {
        size_t want = ((size_t)KARAMAZOV_ML_MAX_FILE_BYTES + 1u) - total;
        size_t nread = fread(buf + total, 1u, want, fp);
        total += nread;
        if (nread == 0u) {
            break;
        }
    }

    int read_err = ferror(fp);
    fclose(fp);

    int rc = -1;
    if (!read_err && total <= KARAMAZOV_ML_MAX_FILE_BYTES) {
        rc = karamazov_ml_load_buffer(m, buf, total);
    }

    free(buf);
    return rc;
}

static void sanitize_features(const float in[16], float out[16]) {
    for (size_t i = 0u; i < KARAMAZOV_ML_NUM_FEATURES; i++) {
        float v = in[i];
        out[i] = isfinite(v) ? v : 0.0f;
    }
}

float karamazov_ml_score_iforest(const karamazov_ml_model_t *m,
                             const float features[16]) {
    if (m == NULL || m->loaded != 1u || features == NULL) {
        return 0.0f;
    }

    float clean[KARAMAZOV_ML_NUM_FEATURES];
    sanitize_features(features, clean);

    double total_path = 0.0;
    const uint32_t ntrees = m->header.iforest_num_trees;
    const uint32_t max_nodes = m->header.iforest_max_nodes;

    for (uint32_t t = 0u; t < ntrees; t++) {
        const karamazov_ml_node_t *tree =
            &m->iforest_nodes[(size_t)t * (size_t)max_nodes];
        int16_t idx = 0;
        float leaf_val = 0.0f;

        for (uint32_t step = 0u; step <= KARAMAZOV_ML_IFOREST_MAX_DEPTH; step++) {
            if (idx < 0 || (uint32_t)idx >= max_nodes) {
                break;
            }
            const karamazov_ml_node_t *n = &tree[idx];
            if (n->feature_idx < 0) {
                leaf_val = n->leaf_value;
                break;
            }
            int16_t f = n->feature_idx;
            if (f >= (int16_t)KARAMAZOV_ML_NUM_FEATURES) {
                break;
            }
            idx = (clean[f] <= n->threshold) ? n->left_child : n->right_child;
        }
        total_path += (double)leaf_val;
    }

    double avg_path = total_path / (double)ntrees;
    double score = pow(2.0, -avg_path / (double)m->header.iforest_c_norm);
    if (!isfinite(score)) {
        return 0.0f;
    }
    if (score < 0.0) {
        return 0.0f;
    }
    if (score > 1.0) {
        return 1.0f;
    }
    return (float)score;
}

float karamazov_ml_score_gbdt(const karamazov_ml_model_t *m,
                          const float features[16]) {
    if (m == NULL || m->loaded != 1u || features == NULL) {
        return 0.0f;
    }

    float clean[KARAMAZOV_ML_NUM_FEATURES];
    sanitize_features(features, clean);

    double logit = (double)m->header.gbdt_base_score;
    const uint32_t ntrees = m->header.gbdt_num_trees;
    const uint32_t max_nodes = m->header.gbdt_max_nodes;

    for (uint32_t t = 0u; t < ntrees; t++) {
        const karamazov_ml_node_t *tree =
            &m->gbdt_nodes[(size_t)t * (size_t)max_nodes];
        int16_t idx = 0;
        float leaf_val = 0.0f;

        for (uint32_t step = 0u; step <= KARAMAZOV_ML_GBDT_MAX_DEPTH; step++) {
            if (idx < 0 || (uint32_t)idx >= max_nodes) {
                break;
            }
            const karamazov_ml_node_t *n = &tree[idx];
            if (n->feature_idx < 0) {
                leaf_val = n->leaf_value;
                break;
            }
            int16_t f = n->feature_idx;
            if (f >= (int16_t)KARAMAZOV_ML_NUM_FEATURES) {
                break;
            }
            idx = (clean[f] <= n->threshold) ? n->left_child : n->right_child;
        }
        logit += (double)leaf_val;
    }

    if (!isfinite(logit)) {
        return 0.0f;
    }
    if (logit >= 40.0) {
        return 1.0f;
    }
    if (logit <= -40.0) {
        return 0.0f;
    }
    double prob = 1.0 / (1.0 + exp(-logit));
    if (prob < 0.0) {
        return 0.0f;
    }
    if (prob > 1.0) {
        return 1.0f;
    }
    return (float)prob;
}

void karamazov_welford_init(karamazov_welford_t *w) {
    if (w == NULL) {
        return;
    }
    memset(w, 0, sizeof(*w));
}

int karamazov_welford_update(karamazov_welford_t *w,
                         const float features[16],
                         float threat_score) {
    if (w == NULL || features == NULL || w->count == UINT64_MAX) {
        return 0;
    }
    if (!isfinite(threat_score) || threat_score < 0.0f ||
        threat_score >= KARAMAZOV_ML_POISON_SCORE_THRESHOLD) {
        return 0;
    }
    for (size_t i = 0u; i < KARAMAZOV_ML_NUM_FEATURES; i++) {
        if (!isfinite(features[i])) {
            return 0;
        }
    }

    w->count++;
    double inv_n = 1.0 / (double)w->count;
    for (size_t i = 0u; i < KARAMAZOV_ML_NUM_FEATURES; i++) {
        double x = (double)features[i];
        double delta = x - w->mean[i];
        w->mean[i] += delta * inv_n;
        double delta2 = x - w->mean[i];
        w->m2[i] += delta * delta2;
    }
    return 1;
}

float karamazov_welford_max_zscore(const karamazov_welford_t *w,
                               const float features[16]) {
    if (w == NULL || features == NULL || w->count < 2u) {
        return 0.0f;
    }

    double max_z = 0.0;
    double denom_n = (double)(w->count - 1u);
    for (size_t i = 0u; i < KARAMAZOV_ML_NUM_FEATURES; i++) {
        double x = isfinite(features[i]) ? (double)features[i] : w->mean[i];
        double var = w->m2[i] / denom_n;
        double diff = fabs(x - w->mean[i]);
        double z = 0.0;
        if (var > 1e-12) {
            z = diff / sqrt(var);
        } else if (diff > 1e-6) {
            z = diff / 1e-3;
        }
        if (isfinite(z) && z > max_z) {
            max_z = z;
        }
    }
    return max_z > FLT_MAX ? FLT_MAX : (float)max_z;
}
