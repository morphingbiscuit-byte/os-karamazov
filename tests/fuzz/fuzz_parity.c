/* The C and the Rust packet parser must give the same answer for every frame. See run.sh. */
#include "packet_parse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int c_parse(const uint8_t *frame, uint32_t caplen, parsed_packet_t *out); /* packet_parse.c, renamed by run.sh */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    parsed_packet_t c, rust;
    int a = c_parse(data, (uint32_t)size, &c), b = parse_l2_l3_l4(data, (uint32_t)size, &rust);
    ((uint8_t *)&c)[53] = ((uint8_t *)&rust)[53] = 0; /* padding before the key */
    /* The contents mean nothing after a failure. */
    if (a != b || (a == 0 && (memcmp(&c, &rust, sizeof(c)) != 0))) {
        fprintf(stderr, "the parsers disagree: C %d, Rust %d\n", a, b);
        abort();
    }
    return 0;
}
