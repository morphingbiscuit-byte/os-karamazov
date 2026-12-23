//! `parse_l2_l3_l4()` and `read_name()` of `daemon/karamazov-dpid/packet_parse.h`, so that `karamazov-dpid` can be linked with the
//! Rust parser instead of `packet_parse.c`. The only `unsafe` code is the step from C pointers to a slice and back.

use karamazov_packet::names::{NameFlow, NameReader, Reading};
use karamazov_packet::parse;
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
    if frame.is_null() || out.is_null() || caplen > 65535 {
        return -1;
    }
    let found = parse(std::slice::from_raw_parts(frame, caplen as usize));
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
    match (*reader).read(&mut *flow, std::slice::from_raw_parts(tcp, len as usize)) {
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
