/*
 * C-versus-golden check for the .karamazovml scorer.
 *
 * Reads rust/crates/karamazov-ml/tests/golden/golden.txt (written by gen_golden.py) and checks
 * that the C implementation in daemon/karamazov-ml agrees with the Python reference on every
 * score, and rejects every tampered model. Rust is held to the same file by tests/golden.rs, so
 * a pass here and there means C and Rust agree through the shared reference.
 *
 *   cc -std=c11 -O2 -I daemon/karamazov-ml rust/tools/c_parity.c daemon/karamazov-ml/karamazov_ml.c \
 *      -lm -o c_parity && ./c_parity rust/crates/karamazov-ml/tests/golden
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "karamazov_ml.h"

#define MAX_ULPS 4u
#define LINE_MAX_BYTES 4096

static karamazov_ml_model_t g_model;
static uint8_t g_raw[2 * 1024 * 1024 + 64];
static size_t g_raw_len;

static int32_t ordered(float x) {
    uint32_t u;
    memcpy(&u, &x, 4);
    int32_t i = (int32_t)u;
    return i < 0 ? (int32_t)(INT32_MIN - i) : i;
}

static uint32_t ulps(float a, float b) {
    int64_t d = (int64_t)ordered(a) - (int64_t)ordered(b);
    return (uint32_t)(d < 0 ? -d : d);
}

static float from_bits(uint32_t u) {
    float f;
    memcpy(&f, &u, 4);
    return f;
}

static int read_file(const char *path, uint8_t *buf, size_t cap, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    *len = fread(buf, 1, cap, f);
    fclose(f);
    return 0;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* Apply "offset:hex,offset:hex" patches to g_raw. */
static int apply_patches(char *spec) {
    for (char *tok = strtok(spec, ","); tok; tok = strtok(NULL, ",")) {
        char *colon = strchr(tok, ':');
        if (!colon) return -1;
        *colon = 0;
        size_t off = (size_t)strtoul(tok, NULL, 10);
        for (char *h = colon + 1; h[0] && h[1]; h += 2, off++) {
            if (off >= g_raw_len) return -1;
            g_raw[off] = (uint8_t)(hexval(h[0]) * 16 + hexval(h[1]));
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <golden dir>\n", argv[0]);
        return 2;
    }
    char path[1024];
    snprintf(path, sizeof path, "%s/golden.txt", argv[1]);
    FILE *g = fopen(path, "r");
    if (!g) {
        perror(path);
        return 2;
    }

    static char line[LINE_MAX_BYTES];
    char current[256] = "";
    unsigned vectors = 0, rejects = 0, failures = 0, worst = 0;
    int have_model = 0;

    while (fgets(line, sizeof line, g)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!strncmp(line, "model ", 6)) {
            snprintf(current, sizeof current, "%s", line + 6);
            snprintf(path, sizeof path, "%s/%s", argv[1], current);
            memset(&g_model, 0, sizeof g_model);
            have_model = karamazov_ml_load_file(&g_model, path) == 0;
            if (!have_model) {
                printf("FAIL: C cannot load %s\n", current);
                failures++;
            }
        } else if (!strncmp(line, "vec ", 4) && have_model) {
            uint32_t w[18];
            float x[16];
            char *p = line + 4;
            for (int i = 0; i < 18; i++) w[i] = (uint32_t)strtoul(p, &p, 16);
            for (int i = 0; i < 16; i++) x[i] = from_bits(w[i]);
            float a = karamazov_ml_score_iforest(&g_model, x);
            float b = karamazov_ml_score_gbdt(&g_model, x);
            uint32_t da = ulps(a, from_bits(w[16])), db = ulps(b, from_bits(w[17]));
            if (da > worst) worst = da;
            if (db > worst) worst = db;
            if (da > MAX_ULPS || db > MAX_ULPS) {
                printf("FAIL: %s vec %u: iforest %g vs %g (%u ulps), gbdt %g vs %g (%u ulps)\n", current,
                       vectors, a, from_bits(w[16]), da, b, from_bits(w[17]), db);
                failures++;
            }
            vectors++;
        } else if (!strncmp(line, "reject ", 7)) {
            char name[128], model[128], patches[1024], digest[128];
            int reseal;
            if (sscanf(line + 7, "%127s %127s %d %1023s %127s", name, model, &reseal, patches, digest) != 5) {
                printf("FAIL: bad reject line: %s\n", line);
                failures++;
                continue;
            }
            snprintf(path, sizeof path, "%s/%s", argv[1], model);
            if (read_file(path, g_raw, sizeof g_raw, &g_raw_len) || apply_patches(patches)) {
                printf("FAIL: cannot build reject case %s\n", name);
                failures++;
                continue;
            }
            if (reseal)
                for (int i = 0; i < 32; i++) g_raw[48 + i] = (uint8_t)(hexval(digest[2 * i]) * 16 + hexval(digest[2 * i + 1]));
            memset(&g_model, 0, sizeof g_model);
            if (karamazov_ml_load_buffer(&g_model, g_raw, g_raw_len) == 0) {
                printf("FAIL: C accepted tampered model %s\n", name);
                failures++;
            }
            rejects++;
        }
    }
    fclose(g);
    printf("C parity: %u vectors (worst %u ulps), %u rejects checked, %u failures\n", vectors, worst, rejects,
           failures);
    return failures || vectors < 500 || rejects < 25;
}
