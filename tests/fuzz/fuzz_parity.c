/* The C and the Rust packet parser must give the same answer for every frame of every kind of interface. The input is one
 * frame as fuzz_dpid.c takes it. See run.sh. */
#include "packet_parse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* packet_parse.c, renamed by run.sh */
int c_parse(int link, const uint8_t *frame, uint32_t caplen, parsed_packet_t *out);
int c_knows(int link);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const int kinds[] = { 1, 0, 9, 12, 51, 113, 276, 105, 14, 101, 108, 1, 1, 1, 1, 1 };
    parsed_packet_t c, rust;
    int a, b, link;

    if (size < 3u) {
        return 0;
    }
    link = kinds[(data[0] >> 5) | ((data[2] >> 4) & 8u)]; /* so also the kinds that fuzz_dpid.c leaves out */
    data += 3;
    size -= 3u;
    a = c_parse(link, data, (uint32_t)size, &c);
    b = parse_frame(link, data, (uint32_t)size, &rust);
    if (c_knows(link) != parse_knows_link(link) || (link == 105 && a == 0)) {
        fprintf(stderr, "the parsers disagree about interfaces of kind %d\n", link);
        abort();
    }
    ((uint8_t *)&c)[53] = ((uint8_t *)&rust)[53] = 0; /* padding before the key */
    /* The contents mean nothing after a failure. */
    if (a != b || (a == 0 && (memcmp(&c, &rust, sizeof(c)) != 0))) {
        fprintf(stderr, "the parsers disagree: C %d, Rust %d\n", a, b);
        abort();
    }
    return 0;
}
