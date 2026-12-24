//! `parse_frame()`, `read_name()` and `read_quic()` of `daemon/karamazov-dpid/packet_parse.h`, so that `karamazov-dpid` can be linked with the
//! Rust parser instead of `packet_parse.c`. The only `unsafe` code is the step from C pointers to a slice and back.

use karamazov_packet::names::{NameFlow, NameReader, Reading};
use karamazov_packet::quic::{self, QuicReader, CLOSE_BYTES};
use karamazov_packet::{knows_link, parse_link};
use std::os::raw::{c_char, c_int};

/// `flow_key_t` of `flow_table.h`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FlowKey {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub vlan_id: u16,
    pub ip_version: u8,
    pub proto: u8,
}

/// `parsed_packet_t` of `packet_parse.h`. The header checks its side of the layout with `_Static_assert`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ParsedPacket {
    pub vlan_id: u16,
    pub ethertype: u16,
    pub ip_version: u8,
    pub l4_proto: u8,
    pub l3_offset: u16,
    pub l3_len: u16,
    pub l4_offset: u16,
    pub payload_offset: u16,
    pub payload_len: u16,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub key: FlowKey,
}

const _: () = assert!(std::mem::size_of::<ParsedPacket>() == 94 && std::mem::size_of::<FlowKey>() == 40);
const _: () =
    assert!(std::mem::size_of::<NameFlow>() == 12 && std::mem::size_of::<NameReader>() == 4 + 64 * 4624);

/// Returns 0 and fills `out`, or -1. Unlike the C parser it leaves `out` cleared after a failure.
///
/// # Safety
/// `frame` must be null or point to `caplen` readable bytes, and `out` must be null or point to a writable
/// `parsed_packet_t`.
#[no_mangle]
pub unsafe extern "C" fn parse_l2_l3_l4(frame: *const u8, caplen: u32, out: *mut ParsedPacket) -> c_int {
    parse_frame(1, frame, caplen, out)
}

/// Whether `parse_frame` can read frames of this kind of interface.
#[no_mangle]
pub extern "C" fn parse_knows_link(link: c_int) -> c_int {
    c_int::from(knows_link(link))
}

/// The same for a frame that was captured on another kind of interface.
///
/// # Safety
/// As for `parse_l2_l3_l4`.
#[no_mangle]
pub unsafe extern "C" fn parse_frame(
    link: c_int,
    frame: *const u8,
    caplen: u32,
    out: *mut ParsedPacket,
) -> c_int {
    if frame.is_null() || out.is_null() || caplen > 65535 {
        return -1;
    }
    let found = parse_link(link, std::slice::from_raw_parts(frame, caplen as usize));
    let result = found.map_or_else(ParsedPacket::default, |p| ParsedPacket {
        vlan_id: p.vlan_id,
        ethertype: p.ethertype,
        ip_version: p.ip_version,
        l4_proto: p.l4_proto,
        l3_offset: p.l3_offset,
        l3_len: p.l3_len,
        l4_offset: p.l4_offset,
        payload_offset: p.payload_offset,
        payload_len: p.payload_len,
        src_port: p.src_port,
        dst_port: p.dst_port,
        tcp_flags: p.tcp_flags,
        src_ip: p.src_ip,
        dst_ip: p.dst_ip,
        key: FlowKey {
            src_ip: p.src_ip,
            dst_ip: p.dst_ip,
            src_port: p.src_port,
            dst_port: p.dst_port,
            vlan_id: p.vlan_id,
            ip_version: p.ip_version,
            proto: p.l4_proto,
        },
    });
    out.write(result);
    if found.is_some() {
        0
    } else {
        -1
    }
}

/// Server names over several segments, see `packet_parse.h`.
///
/// # Safety
/// `reader` and `flow` must be null or point to the structs of `packet_parse.h`, which only this call uses meanwhile.
/// `tcp` must be null or point to `len` readable bytes, and `name` must be null or point to 256 writable ones.
#[no_mangle]
pub unsafe extern "C" fn read_name(
    reader: *mut NameReader,
    flow: *mut NameFlow,
    tcp: *const u8,
    len: u32,
    name: *mut c_char,
) -> c_int {
    if reader.is_null() || flow.is_null() || tcp.is_null() || name.is_null() || len > 65535 {
        return 0;
    }
    let found = (*reader).read(&mut *flow, std::slice::from_raw_parts(tcp, len as usize));
    give(found, name)
}

/// # Safety
/// `name` must point to 256 writable bytes.
unsafe fn give(found: Reading, name: *mut c_char) -> c_int {
    match found {
        Reading::Nothing => 0,
        Reading::Found(found) => {
            let bytes = found.as_bytes(); // at most 255
            std::ptr::copy_nonoverlapping(bytes.as_ptr().cast(), name, bytes.len());
            name.add(bytes.len()).write(0);
            1
        }
        Reading::Unreadable => 2,
        Reading::Going => 3,
    }
}

const _: () = assert!(
    std::mem::size_of::<QuicReader>() == 8 + 128 * 4716 + 256 * 80 && std::mem::align_of::<QuicReader>() == 4
);

/// Server names in QUIC, see `packet_parse.h`.
///
/// # Safety
/// As for `read_name`. `datagram` must be null or point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn read_quic(
    reader: *mut QuicReader,
    flow: *mut NameFlow,
    datagram: *const u8,
    len: u32,
    name: *mut c_char,
) -> c_int {
    if reader.is_null() || flow.is_null() || datagram.is_null() || name.is_null() || len > 65535 {
        return 0;
    }
    let found = (*reader).read(&mut *flow, std::slice::from_raw_parts(datagram, len as usize));
    give(found, name)
}

/// Whether a datagram may begin a QUIC connection.
///
/// # Safety
/// `datagram` must be null or point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn quic_may_begin(datagram: *const u8, len: u32) -> c_int {
    if datagram.is_null() || len > 65535 {
        return 0;
    }
    c_int::from(quic::may_begin(std::slice::from_raw_parts(
        datagram,
        len as usize,
    )))
}

/// Writes the packet that ends a QUIC connection and returns 0, or -1.
///
/// # Safety
/// `reader` and `flow` must be null or point to the structs of `packet_parse.h`, and `out` must be null or point to
/// `QUIC_CLOSE_BYTES` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn quic_close(
    reader: *const QuicReader,
    flow: *const NameFlow,
    to_server: c_int,
    out: *mut u8,
) -> c_int {
    if reader.is_null() || flow.is_null() || out.is_null() {
        return -1;
    }
    match (*reader).close(&*flow, to_server != 0) {
        Some(packet) => {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), out, CLOSE_BYTES);
            0
        }
        None => -1,
    }
}
