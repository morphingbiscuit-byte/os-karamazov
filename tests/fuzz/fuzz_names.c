/* The C and the Rust reader of server names must do the same with any segments in any order, and keep the same state.
 * See run.sh. */
#include "packet_parse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int c_names(name_reader_t *reader, name_flow_t *flow, const uint8_t *tcp, uint32_t len, char name[256]); /* packet_parse.c, renamed by run.sh */

static name_reader_t c_reader, rust_reader;

static int before(uint8_t *tcp, const uint8_t *message, size_t size, uint8_t flags, uint32_t seq, uint32_t from, uint32_t len) {
    if (from > size) { from = (uint32_t)size; }
    if (len > size - from) { len = (uint32_t)(size - from); }
    memset(tcp, 0, 20);
    tcp[4] = (uint8_t)(seq >> 24); tcp[5] = (uint8_t)(seq >> 16); tcp[6] = (uint8_t)(seq >> 8); tcp[7] = (uint8_t)seq;
    tcp[12] = 0x50; tcp[13] = flags;
    memcpy(tcp + 20, message + from, len);
    return (int)len + 20;
}

/* Input: the number of steps, steps of six bytes (connection and flags, place in the stream, place in the text, length), then the text. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    name_flow_t c_flow[4], rust_flow[4];
    size_t steps = size > 0u ? data[0] % 64u : 0u;
    const uint8_t *text = data + 1u + 6u * steps;

    if (size < 1u + 6u * steps) { return 0; }
    size -= 1u + 6u * steps;
    memset(&c_reader, 0, sizeof(c_reader)); memset(&rust_reader, 0, sizeof(rust_reader));
    memset(c_flow, 0, sizeof(c_flow)); memset(rust_flow, 0, sizeof(rust_flow));
    c_reader.clock = rust_reader.clock = UINT32_MAX - 5u;
    for (size_t i = 0u; i < steps; i++) {
        const uint8_t *s = data + 1u + 6u * i;
        uint32_t seq = 0xFFFFFFF0u + s[1] + (s[0] & 0x40u ? 0x1000u * s[1] : 0u), from = s[2] | (uint32_t)(s[3] & 15u) << 8;
        uint8_t *tcp = malloc(20u + size); char a[256], b[256];
        int len, x, y;
        if (tcp == NULL) { abort(); }
        len = before(tcp, text, size, (uint8_t)((s[0] >> 2) & 7u), s[0] & 0x20u ? 0xFFFFFFF0u + from : seq, from, s[4] | (uint32_t)(s[5] & 15u) << 8);
        tcp = realloc(tcp, (size_t)len); /* exact size: one byte too far is seen by the sanitizer */
        if (tcp == NULL) { abort(); }
        memset(a, 1, sizeof(a)); memset(b, 1, sizeof(b));
        x = c_names(&c_reader, &c_flow[s[0] & 3u], tcp, (uint32_t)len, a);
        y = read_name(&rust_reader, &rust_flow[s[0] & 3u], tcp, (uint32_t)len, b);
        if (x != y || (x == NAME_FOUND && (strcmp(a, b) != 0 || a[0] == '\0')) || memcmp(&c_flow[s[0] & 3u], &rust_flow[s[0] & 3u], sizeof(c_flow[0])) != 0 ||
            memcmp(&c_reader, &rust_reader, sizeof(c_reader)) != 0) {
            fprintf(stderr, "step %zu: the readers disagree: C %d, Rust %d\n", i, x, y);
            abort();
        }
        free(tcp);
    }
    return 0;
}
