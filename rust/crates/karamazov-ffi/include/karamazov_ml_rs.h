/* C ABI for the Rust karamazov-ml crate. ABI version 1. */
#ifndef KARAMAZOV_ML_RS_H
#define KARAMAZOV_ML_RS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KARAMAZOV_RS_ABI_VERSION 1u
#define KARAMAZOV_RS_NUM_FEATURES 16

typedef struct KaramazovRsModel KaramazovRsModel;

uint32_t karamazov_rs_abi_version(void);

/* Load and fully verify a .karamazovml v1 model. Return NULL on any failure. */
KaramazovRsModel *karamazov_rs_model_load_buffer(const uint8_t *buf, size_t len);
KaramazovRsModel *karamazov_rs_model_load_file(const char *path);
void karamazov_rs_model_free(KaramazovRsModel *m);

/* Scores are in [0, 1]. Both return -1.0f if an argument is NULL.
 * features points to KARAMAZOV_RS_NUM_FEATURES floats; any alignment is accepted. A buffer longer than
 * 2 MiB is rejected by karamazov_rs_model_load_buffer. */
float karamazov_rs_score_iforest(const KaramazovRsModel *m, const float *features);
float karamazov_rs_score_gbdt(const KaramazovRsModel *m, const float *features);

/* SHA-256 of data[0..len] into out[32]. Returns 0, or -1 on NULL arguments. */
int karamazov_rs_sha256(const uint8_t *data, size_t len, uint8_t *out);

#ifdef __cplusplus
}
#endif

#endif
