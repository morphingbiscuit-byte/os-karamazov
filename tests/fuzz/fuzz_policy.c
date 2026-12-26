/* Fuzz target for the policy file reader and the glob matcher of karamazov-dpid. */
#include "policy.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int fd = -1;
    static char path[64];
    static policy_set_t ps;
    dpi_result_t res;
    int rule;

    if (fd < 0) {
        fd = memfd_create("policy", 0u);
        if (fd < 0) {
            abort();
        }
        snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    }
    if (ftruncate(fd, 0) != 0 || pwrite(fd, data, size, 0) != (ssize_t)size) {
        abort();
    }
    if (policy_load(&ps, path) != 0 && ps.count != 0u) {
        abort(); /* a file that cannot be read must leave no rules behind */
    }
    if ((ps.left_out == 0u) != (ps.first_left_out == 0u)) {
        abort();
    }
    if (ps.count > KARAMAZOV_MAX_POLICY_RULES) {
        abort();
    }
    memset(&res, 0, sizeof(res));
    snprintf(res.app_name, sizeof(res.app_name), "TLS");
    memset(res.sni, 'a', sizeof(res.sni) - 1u);
    (void)policy_match(&ps, &res, &rule);
    return 0;
}
