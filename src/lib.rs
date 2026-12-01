//! Zero-copy parsing, serialization, and [`etherparse::PacketBuilder`] support
//! for **RIP** (Routing Information Protocol):
//!
//! * **RIPv1** (RFC 1058)
//! * **RIPv2** (RFC 2453, including authentication entries and RFC 4822)
//! * **RIPng** (RFC 2080, IPv6)

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

mod rip_command;
mod rip_header;
mod rip_slice;
mod rip_unknown_slice;
mod rip_v1_entry;
mod rip_v1_slice;
mod rip_v2_entry;
mod rip_v2_slice;
mod ripng_entry;
mod ripng_header;
mod ripng_slice;

pub use rip_command::*;
pub use rip_header::*;
pub use rip_slice::*;
pub use rip_unknown_slice::*;
pub use rip_v1_entry::*;
pub use rip_v1_slice::*;
pub use rip_v2_entry::*;
pub use rip_v2_slice::*;
pub use ripng_entry::*;
pub use ripng_header::*;
pub use ripng_slice::*;

pub mod packet_builder;
pub use packet_builder::*;

/// Standard UDP port for RIPv1 and RIPv2 (RFC 1058 / RFC 2453).
pub const RIP_UDP_PORT: u16 = 520;

/// Standard UDP port for RIPng (RFC 2080).
pub const RIPNG_UDP_PORT: u16 = 521;

/// RIPv1 protocol version number.
pub const RIP_VERSION_1: u8 = 1;

/// RIPv2 protocol version number.
pub const RIP_VERSION_2: u8 = 2;

/// RIPng protocol version number (RFC 2080).
pub const RIPNG_VERSION_1: u8 = 1;

/// Metric value representing infinity / unreachable in RIPv1 and RIPv2.
pub const RIP_INFINITY: u32 = 16;

/// Metric value representing infinity / unreachable in RIPng.
pub const RIPNG_INFINITY: u8 = 16;

/// Metric value (`0xFF`) identifying a Next Hop RTE in RIPng (RFC 2080 §2.1.1).
pub const RIPNG_METRIC_NEXT_HOP: u8 = 0xFF;

/// Address Family Identifier for unspecified (used in full routing table requests).
pub const RIP_AFI_UNSPEC: u16 = 0;

/// Address Family Identifier for IPv4 (`AF_INET`).
pub const RIP_AFI_INET: u16 = 2;

/// Address Family Identifier (`0xFFFF`) marking a RIPv2 Authentication Entry (RFC 2453 §4.1).
pub const RIPV2_AFI_AUTH: u16 = 0xFFFF;

/// RIPv2 Authentication Type for Simple Password (RFC 2453 §4.1).
pub const RIPV2_AUTH_TYPE_SIMPLE_PASSWORD: u16 = 2;

/// RIPv2 Authentication Type for Keyed Message Digest (RFC 4822).
pub const RIPV2_AUTH_TYPE_KEYED_DIGEST: u16 = 3;

/// Well-known IPv4 multicast address for RIPv2 routers (`224.0.0.9`, RFC 2453 §4).
pub const RIPV2_MULTICAST_ADDR: [u8; 4] = [224, 0, 0, 9];

/// Well-known link-local IPv6 multicast address for RIPng routers (`ff02::9`, RFC 2080 §2.1).
pub const RIPNG_MULTICAST_ADDR: [u8; 16] = [
    0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09,
];

/// Helper function for reading a big-endian `u16` from a raw pointer.
///
/// # Safety
///
/// Caller must ensure `ptr` is valid for reads of 2 bytes.
#[inline]
pub(crate) unsafe fn get_unchecked_be_u16(ptr: *const u8) -> u16 {
    u16::from_be_bytes([*ptr, *ptr.add(1)])
}

/// Helper function for reading a big-endian `u32` from a raw pointer.
///
/// # Safety
///
/// Caller must ensure `ptr` is valid for reads of 4 bytes.
#[inline]
pub(crate) unsafe fn get_unchecked_be_u32(ptr: *const u8) -> u32 {
    u32::from_be_bytes([*ptr, *ptr.add(1), *ptr.add(2), *ptr.add(3)])
}
