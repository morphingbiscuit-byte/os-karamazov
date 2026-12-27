#ifndef KARAMAZOV_DPID_DPI_ENGINE_H
#define KARAMAZOV_DPID_DPI_ENGINE_H

#include "flow_table.h"
#include "packet_parse.h"

#include <stddef.h>
#include <stdint.h>

typedef struct dpi_result {
    uint16_t master_proto;
    uint16_t app_proto;
    uint16_t vlan_id;
    uint16_t risk_score;
    uint64_t risk_bitmap;
    float payload_entropy; /* set by the portable engine only; no rule reads it, and it takes longer than nDPI */
    char app_name[48];
    char master_name[48]; /* the protocol that carries the application, such as TLS, or the same. Empty: not known */
    char category[32];
    char sni[256];
    char ja4[64];
    uint8_t detection_done;
    uint8_t quic_begins; /* this datagram holds a part of a QUIC ClientHello: dpi_engine_quic_close() can answer it */
} dpi_result_t;

typedef struct dpi_engine dpi_engine_t;

/*
 * Compute Shannon entropy [0.0f .. 8.0f] of data[0..len-1] using a tight
 * integer byte-frequency histogram and a precomputed 256-entry log2 LUT
 * (zero per-byte log2() calls in the hot path).
 */
float karamazov_shannon_entropy(const uint8_t *data, size_t len);

/*
 * Create and initialize the DPI engine.
 * When compiled with HAVE_NDPI=1, initializes libndpi, enables JA4 client
 * fingerprinting and flow_risk.any.info before finalizing initialization.
 */
dpi_engine_t *dpi_engine_create(void);

/* Destroy the DPI engine and release global detection resources. */
void dpi_engine_destroy(dpi_engine_t *eng);

/*
 * Flow cleanup callback compatible with flow_table_set_free_cb() /
 * flow_table_destroy_with_cb().
 */
void dpi_engine_free_flow(void *ndpi_flow);

/* res->sni when a connection begins with a TLS ClientHello, also in QUIC, or an HTTP request whose server name cannot be told: bytes that
 * came twice with different content, a gap that is not filled, wrong lengths, or a beginning of more than 4 KiB. Also when a
 * packet has a form that no system sends (KARAMAZOV_FORM_ODD), or its first fragment stops before or in such a beginning.
 * No real server has it (RFC 2606). */
#define KARAMAZOV_UNREADABLE_NAME "unreadable.invalid"

/* Bytes that nDPI holds for flows at present. */
size_t dpi_engine_flow_memory(const dpi_engine_t *eng);

/*
 * How many it may hold: a sixteenth of the memory, between 8 and 64 MiB. A flow takes about 1 KiB, but one
 * that begins a TLS handshake and never goes on takes several, and anybody inside can begin 65536 of them.
 * The buffers for names in several segments (444 KiB, allocated at the start) are taken off this limit.
 */
size_t dpi_engine_flow_memory_limit(uint64_t physical_bytes);

/*
 * Release what nDPI keeps for a connection (about 1 KiB, more for TLS) once policy_needs_inspection()
 * says that no later packet of it is inspected. The entries with their verdict stay in the table.
 */
void dpi_engine_forget_flow(flow_entry_t *flow);

/*
 * After a reset was sent to both sides because of this packet: note the end of the connection, which nobody else may tell.
 * Without it, the next connection on the same ports looks like a second, made-up beginning.
 */
void dpi_engine_note_reset(dpi_engine_t *eng, flow_entry_t *flow, const parsed_packet_t *pkt, const uint8_t *frame);

/* The QUIC packet that ends the connection to which a datagram with quic_begins belongs. Returns 0, or -1 if there is none. */
int dpi_engine_quic_close(const dpi_engine_t *eng, const flow_entry_t *flow, int to_server, uint8_t out[QUIC_CLOSE_BYTES]);

/*
 * For a flow whose packets are no longer inspected: whether this one may be, or belong to, a TLS ClientHello, or lies
 * not after what was read last. The packets until then may have been made up, for us and not for the server. The end of a
 * connection and the start of the next one on the same ports are noted here too, without nDPI.
 */
int dpi_engine_begins_again(dpi_engine_t *eng, flow_entry_t *flow, const parsed_packet_t *pkt, const uint8_t *frame);

/*
 * Inspect a parsed packet within an active flow entry and populate *out.
 * Strips L2/VLAN tags via pkt->l3_offset when passing L3 bytes to libndpi.
 * Returns 0 on success, -1 on invalid arguments or allocation failure.
 */
int dpi_engine_inspect(dpi_engine_t *eng,
                       flow_entry_t *flow,
                       const parsed_packet_t *pkt,
                       const uint8_t *frame,
                       uint64_t now_ms,
                       dpi_result_t *out);

#endif /* KARAMAZOV_DPID_DPI_ENGINE_H */
