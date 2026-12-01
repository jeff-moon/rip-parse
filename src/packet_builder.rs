//! Extensions for [`etherparse::PacketBuilder`] adding `.rip(...)` and
//! `.ripng(...)` builder steps.
//!
//! # Example (RIPv2)
//!
//! ```
//! use etherparse::PacketBuilder;
//! use rip_parse::{
//!     PacketBuilderIpExt, RipCommand, RipHeader, RipV2Entry, RipV2RouteEntry,
//!     RIPV2_MULTICAST_ADDR, RIP_AFI_INET, RIP_VERSION_2,
//! };
//!
//! let entries = [RipV2Entry::Route(RipV2RouteEntry {
//!     address_family_identifier: RIP_AFI_INET,
//!     route_tag: 0,
//!     ip_address: [10, 0, 0, 0],
//!     subnet_mask: [255, 255, 255, 0],
//!     next_hop: [0, 0, 0, 0],
//!     metric: 1,
//! })];
//!
//! let builder = PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 1], [0x01, 0x00, 0x5e, 0, 0, 9])
//!     .ipv4([192, 168, 1, 1], RIPV2_MULTICAST_ADDR, 1)
//!     .rip(RipHeader::new(RipCommand::RESPONSE, RIP_VERSION_2));
//!
//! let mut result = Vec::with_capacity(builder.size_for_entries(entries.len()));
//! builder.write_v2_entries(&mut result, &entries).unwrap();
//! ```

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use etherparse::{
    err::packet::BuildSliceWriteError, IpHeaders, PacketBuilderStep, UdpHeader,
};
#[cfg(feature = "alloc")]
use etherparse::err::packet::BuildVecWriteError;
#[cfg(feature = "std")]
use etherparse::err::packet::BuildWriteError;

use crate::{
    RipHeader, RipV1Entry, RipV2Entry, RipngEntry, RipngHeader, RIPNG_UDP_PORT, RIP_UDP_PORT,
};

#[cfg(not(feature = "alloc"))]
const NO_STD_STACK_BUF_LEN: usize = 1500;

/// Extension methods on [`etherparse::PacketBuilderStep<IpHeaders>`] for
/// building RIP and RIPng packets.
pub trait PacketBuilderIpExt {
    /// Adds a UDP header on port `520 -> 520` ([`RIP_UDP_PORT`]) followed by a
    /// RIPv1/RIPv2 header.
    fn rip(self, rip_header: RipHeader) -> RipPacketBuilder;

    /// Adds a UDP header with custom ports followed by a RIPv1/RIPv2 header.
    fn rip_with_ports(
        self,
        source_port: u16,
        destination_port: u16,
        rip_header: RipHeader,
    ) -> RipPacketBuilder;

    /// Adds a UDP header on port `521 -> 521` ([`RIPNG_UDP_PORT`]) followed by
    /// a RIPng header.
    fn ripng(self, ripng_header: RipngHeader) -> RipngPacketBuilder;

    /// Adds a UDP header with custom ports followed by a RIPng header.
    fn ripng_with_ports(
        self,
        source_port: u16,
        destination_port: u16,
        ripng_header: RipngHeader,
    ) -> RipngPacketBuilder;
}

impl PacketBuilderIpExt for PacketBuilderStep<IpHeaders> {
    fn rip(self, rip_header: RipHeader) -> RipPacketBuilder {
        self.rip_with_ports(RIP_UDP_PORT, RIP_UDP_PORT, rip_header)
    }

    fn rip_with_ports(
        self,
        source_port: u16,
        destination_port: u16,
        rip_header: RipHeader,
    ) -> RipPacketBuilder {
        RipPacketBuilder {
            inner: self.udp(source_port, destination_port),
            rip_header,
        }
    }

    fn ripng(self, ripng_header: RipngHeader) -> RipngPacketBuilder {
        self.ripng_with_ports(RIPNG_UDP_PORT, RIPNG_UDP_PORT, ripng_header)
    }

    fn ripng_with_ports(
        self,
        source_port: u16,
        destination_port: u16,
        ripng_header: RipngHeader,
    ) -> RipngPacketBuilder {
        RipngPacketBuilder {
            inner: self.udp(source_port, destination_port),
            ripng_header,
        }
    }
}

/// Extension methods on [`etherparse::PacketBuilderStep<UdpHeader>`] for
/// attaching a RIP or RIPng header to an existing UDP packet builder step.
pub trait PacketBuilderUdpExt {
    /// Attaches a RIPv1/RIPv2 header to this UDP packet builder.
    fn rip(self, rip_header: RipHeader) -> RipPacketBuilder;

    /// Attaches a RIPng header to this UDP packet builder.
    fn ripng(self, ripng_header: RipngHeader) -> RipngPacketBuilder;
}

impl PacketBuilderUdpExt for PacketBuilderStep<UdpHeader> {
    fn rip(self, rip_header: RipHeader) -> RipPacketBuilder {
        RipPacketBuilder {
            inner: self,
            rip_header,
        }
    }

    fn ripng(self, ripng_header: RipngHeader) -> RipngPacketBuilder {
        RipngPacketBuilder {
            inner: self,
            ripng_header,
        }
    }
}

/// Packet builder step for serializing a RIPv1/RIPv2 packet over UDP with
/// automatic IP/UDP length and checksum calculation.
pub struct RipPacketBuilder {
    inner: PacketBuilderStep<UdpHeader>,
    rip_header: RipHeader,
}

impl RipPacketBuilder {
    /// Returns the total serialized size of the packet in bytes given the
    /// raw byte length of the RIP entries payload.
    #[inline]
    pub fn size(&self, entries_payload_size: usize) -> usize {
        self.inner.size(RipHeader::LEN + entries_payload_size)
    }

    /// Returns the total serialized size of the packet in bytes for
    /// `num_entries` 20-byte RIP Route Table Entries.
    #[inline]
    pub fn size_for_entries(&self, num_entries: usize) -> usize {
        self.size(num_entries * RipV1Entry::LEN)
    }

    /// Writes all headers (link, IP, UDP, RIP) and raw `entries_payload` to `writer`.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write<T: std::io::Write + Sized>(
        self,
        writer: &mut T,
        entries_payload: &[u8],
    ) -> Result<(), BuildWriteError> {
        let mut combined = Vec::with_capacity(RipHeader::LEN + entries_payload.len());
        combined.extend_from_slice(&self.rip_header.to_bytes());
        combined.extend_from_slice(entries_payload);
        self.inner.write(writer, &combined)
    }

    /// Writes all headers and raw `entries_payload` to a [`Vec<u8>`].
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn write_to_vec(
        self,
        buffer: &mut Vec<u8>,
        entries_payload: &[u8],
    ) -> Result<(), BuildVecWriteError> {
        let mut combined = Vec::with_capacity(RipHeader::LEN + entries_payload.len());
        combined.extend_from_slice(&self.rip_header.to_bytes());
        combined.extend_from_slice(entries_payload);
        self.inner.write_to_vec(buffer, &combined)
    }

    /// Writes all headers and raw `entries_payload` into `buffer`, returning
    /// the number of bytes written.
    ///
    /// Note: When compiled without the `alloc` feature, the combined RIP
    /// header + `entries_payload` length is limited to 1500 bytes (using a
    /// stack buffer). For larger payloads without `alloc`, use
    /// [`Self::write_to_slice_with_scratch`].
    pub fn write_to_slice(
        self,
        buffer: &mut [u8],
        entries_payload: &[u8],
    ) -> Result<usize, BuildSliceWriteError> {
        #[cfg(feature = "alloc")]
        {
            let mut combined = Vec::with_capacity(RipHeader::LEN + entries_payload.len());
            combined.extend_from_slice(&self.rip_header.to_bytes());
            combined.extend_from_slice(entries_payload);
            self.inner.write_to_slice(buffer, &combined)
        }
        #[cfg(not(feature = "alloc"))]
        {
            let mut scratch = [0u8; NO_STD_STACK_BUF_LEN];
            self.write_to_slice_with_scratch(buffer, &mut scratch, entries_payload)
        }
    }

    /// Writes all headers and raw `entries_payload` into `buffer` using a
    /// caller-supplied `scratch` buffer for the combined RIP header + payload,
    /// returning the number of bytes written.
    ///
    /// `scratch` must be at least `RipHeader::LEN + entries_payload.len()` bytes.
    /// This avoids both heap allocation and the 1500-byte `no_alloc` stack limit.
    pub fn write_to_slice_with_scratch(
        self,
        buffer: &mut [u8],
        scratch: &mut [u8],
        entries_payload: &[u8],
    ) -> Result<usize, BuildSliceWriteError> {
        let total = RipHeader::LEN + entries_payload.len();
        if total > scratch.len() {
            return Err(BuildSliceWriteError::PayloadLen(
                etherparse::err::ValueTooBigError {
                    actual: total,
                    max_allowed: scratch.len(),
                    value_type: etherparse::err::ValueType::UdpPayloadLengthIpv4,
                },
            ));
        }
        scratch[..RipHeader::LEN].copy_from_slice(&self.rip_header.to_bytes());
        scratch[RipHeader::LEN..total].copy_from_slice(entries_payload);
        self.inner.write_to_slice(buffer, &scratch[..total])
    }

    /// Serializes typed RIPv1 entries and writes the full packet to `writer`.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write_v1_entries<T: std::io::Write + Sized>(
        self,
        writer: &mut T,
        entries: &[RipV1Entry],
    ) -> Result<(), BuildWriteError> {
        let mut payload = Vec::with_capacity(RipHeader::LEN + entries.len() * RipV1Entry::LEN);
        payload.extend_from_slice(&self.rip_header.to_bytes());
        for entry in entries {
            payload.extend_from_slice(&entry.to_bytes());
        }
        self.inner.write(writer, &payload)
    }

    /// Serializes typed RIPv1 entries and writes the full packet to a [`Vec<u8>`].
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn write_v1_entries_to_vec(
        self,
        buffer: &mut Vec<u8>,
        entries: &[RipV1Entry],
    ) -> Result<(), BuildVecWriteError> {
        let mut payload = Vec::with_capacity(RipHeader::LEN + entries.len() * RipV1Entry::LEN);
        payload.extend_from_slice(&self.rip_header.to_bytes());
        for entry in entries {
            payload.extend_from_slice(&entry.to_bytes());
        }
        self.inner.write_to_vec(buffer, &payload)
    }

    /// Serializes typed RIPv1 entries and writes the full packet into `buffer`.
    ///
    /// Note: Without the `alloc` feature, the RIP payload is limited to 1500
    /// bytes. For larger payloads without `alloc`, use
    /// [`Self::write_v1_entries_to_slice_with_scratch`].
    pub fn write_v1_entries_to_slice(
        self,
        buffer: &mut [u8],
        entries: &[RipV1Entry],
    ) -> Result<usize, BuildSliceWriteError> {
        #[cfg(feature = "alloc")]
        {
            let mut payload = Vec::with_capacity(RipHeader::LEN + entries.len() * RipV1Entry::LEN);
            payload.extend_from_slice(&self.rip_header.to_bytes());
            for entry in entries {
                payload.extend_from_slice(&entry.to_bytes());
            }
            self.inner.write_to_slice(buffer, &payload)
        }
        #[cfg(not(feature = "alloc"))]
        {
            let mut scratch = [0u8; NO_STD_STACK_BUF_LEN];
            self.write_v1_entries_to_slice_with_scratch(buffer, &mut scratch, entries)
        }
    }

    /// Serializes typed RIPv1 entries and writes the full packet into `buffer`
    /// using a caller-supplied `scratch` buffer of at least
    /// `RipHeader::LEN + entries.len() * RipV1Entry::LEN` bytes.
    pub fn write_v1_entries_to_slice_with_scratch(
        self,
        buffer: &mut [u8],
        scratch: &mut [u8],
        entries: &[RipV1Entry],
    ) -> Result<usize, BuildSliceWriteError> {
        let total = RipHeader::LEN + entries.len() * RipV1Entry::LEN;
        if total > scratch.len() {
            return Err(BuildSliceWriteError::PayloadLen(
                etherparse::err::ValueTooBigError {
                    actual: total,
                    max_allowed: scratch.len(),
                    value_type: etherparse::err::ValueType::UdpPayloadLengthIpv4,
                },
            ));
        }
        scratch[..RipHeader::LEN].copy_from_slice(&self.rip_header.to_bytes());
        let mut offset = RipHeader::LEN;
        for entry in entries {
            scratch[offset..offset + RipV1Entry::LEN].copy_from_slice(&entry.to_bytes());
            offset += RipV1Entry::LEN;
        }
        self.inner.write_to_slice(buffer, &scratch[..total])
    }

    /// Serializes typed RIPv2 entries (routes and/or auth) and writes the full packet to `writer`.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write_v2_entries<T: std::io::Write + Sized>(
        self,
        writer: &mut T,
        entries: &[RipV2Entry],
    ) -> Result<(), BuildWriteError> {
        let mut payload = Vec::with_capacity(RipHeader::LEN + entries.len() * RipV2Entry::LEN);
        payload.extend_from_slice(&self.rip_header.to_bytes());
        for entry in entries {
            payload.extend_from_slice(&entry.to_bytes());
        }
        self.inner.write(writer, &payload)
    }

    /// Serializes typed RIPv2 entries (routes and/or auth) and writes the full packet to a [`Vec<u8>`].
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn write_v2_entries_to_vec(
        self,
        buffer: &mut Vec<u8>,
        entries: &[RipV2Entry],
    ) -> Result<(), BuildVecWriteError> {
        let mut payload = Vec::with_capacity(RipHeader::LEN + entries.len() * RipV2Entry::LEN);
        payload.extend_from_slice(&self.rip_header.to_bytes());
        for entry in entries {
            payload.extend_from_slice(&entry.to_bytes());
        }
        self.inner.write_to_vec(buffer, &payload)
    }

    /// Serializes typed RIPv2 entries (routes and/or auth) and writes the full packet into `buffer`.
    ///
    /// Note: Without the `alloc` feature, the RIP payload is limited to 1500
    /// bytes. For larger payloads without `alloc`, use
    /// [`Self::write_v2_entries_to_slice_with_scratch`].
    pub fn write_v2_entries_to_slice(
        self,
        buffer: &mut [u8],
        entries: &[RipV2Entry],
    ) -> Result<usize, BuildSliceWriteError> {
        #[cfg(feature = "alloc")]
        {
            let mut payload = Vec::with_capacity(RipHeader::LEN + entries.len() * RipV2Entry::LEN);
            payload.extend_from_slice(&self.rip_header.to_bytes());
            for entry in entries {
                payload.extend_from_slice(&entry.to_bytes());
            }
            self.inner.write_to_slice(buffer, &payload)
        }
        #[cfg(not(feature = "alloc"))]
        {
            let mut scratch = [0u8; NO_STD_STACK_BUF_LEN];
            self.write_v2_entries_to_slice_with_scratch(buffer, &mut scratch, entries)
        }
    }

    /// Serializes typed RIPv2 entries (routes and/or auth) and writes the full
    /// packet into `buffer` using a caller-supplied `scratch` buffer of at least
    /// `RipHeader::LEN + entries.len() * RipV2Entry::LEN` bytes.
    pub fn write_v2_entries_to_slice_with_scratch(
        self,
        buffer: &mut [u8],
        scratch: &mut [u8],
        entries: &[RipV2Entry],
    ) -> Result<usize, BuildSliceWriteError> {
        let total = RipHeader::LEN + entries.len() * RipV2Entry::LEN;
        if total > scratch.len() {
            return Err(BuildSliceWriteError::PayloadLen(
                etherparse::err::ValueTooBigError {
                    actual: total,
                    max_allowed: scratch.len(),
                    value_type: etherparse::err::ValueType::UdpPayloadLengthIpv4,
                },
            ));
        }
        scratch[..RipHeader::LEN].copy_from_slice(&self.rip_header.to_bytes());
        let mut offset = RipHeader::LEN;
        for entry in entries {
            scratch[offset..offset + RipV2Entry::LEN].copy_from_slice(&entry.to_bytes());
            offset += RipV2Entry::LEN;
        }
        self.inner.write_to_slice(buffer, &scratch[..total])
    }
}

/// Packet builder step for serializing a RIPng packet over IPv6 UDP with
/// automatic IPv6/UDP length and checksum calculation.
pub struct RipngPacketBuilder {
    inner: PacketBuilderStep<UdpHeader>,
    ripng_header: RipngHeader,
}

impl RipngPacketBuilder {
    /// Returns the total serialized size of the packet in bytes given the
    /// raw byte length of the RIPng entries payload.
    #[inline]
    pub fn size(&self, entries_payload_size: usize) -> usize {
        self.inner.size(RipngHeader::LEN + entries_payload_size)
    }

    /// Returns the total serialized size of the packet in bytes for
    /// `num_entries` 20-byte RIPng Route Table Entries.
    #[inline]
    pub fn size_for_entries(&self, num_entries: usize) -> usize {
        self.size(num_entries * RipngEntry::LEN)
    }

    /// Writes all headers (link, IPv6, UDP, RIPng) and raw `entries_payload` to `writer`.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write<T: std::io::Write + Sized>(
        self,
        writer: &mut T,
        entries_payload: &[u8],
    ) -> Result<(), BuildWriteError> {
        let mut combined = Vec::with_capacity(RipngHeader::LEN + entries_payload.len());
        combined.extend_from_slice(&self.ripng_header.to_bytes());
        combined.extend_from_slice(entries_payload);
        self.inner.write(writer, &combined)
    }

    /// Writes all headers and raw `entries_payload` to a [`Vec<u8>`].
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn write_to_vec(
        self,
        buffer: &mut Vec<u8>,
        entries_payload: &[u8],
    ) -> Result<(), BuildVecWriteError> {
        let mut combined = Vec::with_capacity(RipngHeader::LEN + entries_payload.len());
        combined.extend_from_slice(&self.ripng_header.to_bytes());
        combined.extend_from_slice(entries_payload);
        self.inner.write_to_vec(buffer, &combined)
    }

    /// Writes all headers and raw `entries_payload` into `buffer`, returning
    /// the number of bytes written.
    ///
    /// Note: When compiled without the `alloc` feature, the combined RIPng
    /// header + `entries_payload` length is limited to 1500 bytes (using a
    /// stack buffer). For larger MTU / jumbo-frame RIPng packets without
    /// `alloc`, use [`Self::write_to_slice_with_scratch`].
    pub fn write_to_slice(
        self,
        buffer: &mut [u8],
        entries_payload: &[u8],
    ) -> Result<usize, BuildSliceWriteError> {
        #[cfg(feature = "alloc")]
        {
            let mut combined = Vec::with_capacity(RipngHeader::LEN + entries_payload.len());
            combined.extend_from_slice(&self.ripng_header.to_bytes());
            combined.extend_from_slice(entries_payload);
            self.inner.write_to_slice(buffer, &combined)
        }
        #[cfg(not(feature = "alloc"))]
        {
            let mut scratch = [0u8; NO_STD_STACK_BUF_LEN];
            self.write_to_slice_with_scratch(buffer, &mut scratch, entries_payload)
        }
    }

    /// Writes all headers and raw `entries_payload` into `buffer` using a
    /// caller-supplied `scratch` buffer for the combined RIPng header + payload,
    /// returning the number of bytes written.
    ///
    /// `scratch` must be at least `RipngHeader::LEN + entries_payload.len()` bytes.
    /// This supports arbitrary MTU / jumbo-frame RIPng packets without heap
    /// allocation or the 1500-byte `no_alloc` stack limit.
    pub fn write_to_slice_with_scratch(
        self,
        buffer: &mut [u8],
        scratch: &mut [u8],
        entries_payload: &[u8],
    ) -> Result<usize, BuildSliceWriteError> {
        let total = RipngHeader::LEN + entries_payload.len();
        if total > scratch.len() {
            return Err(BuildSliceWriteError::PayloadLen(
                etherparse::err::ValueTooBigError {
                    actual: total,
                    max_allowed: scratch.len(),
                    value_type: etherparse::err::ValueType::UdpPayloadLengthIpv6,
                },
            ));
        }
        scratch[..RipngHeader::LEN].copy_from_slice(&self.ripng_header.to_bytes());
        scratch[RipngHeader::LEN..total].copy_from_slice(entries_payload);
        self.inner.write_to_slice(buffer, &scratch[..total])
    }

    /// Serializes typed RIPng entries and writes the full packet to `writer`.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write_entries<T: std::io::Write + Sized>(
        self,
        writer: &mut T,
        entries: &[RipngEntry],
    ) -> Result<(), BuildWriteError> {
        let mut payload = Vec::with_capacity(RipngHeader::LEN + entries.len() * RipngEntry::LEN);
        payload.extend_from_slice(&self.ripng_header.to_bytes());
        for entry in entries {
            payload.extend_from_slice(&entry.to_bytes());
        }
        self.inner.write(writer, &payload)
    }

    /// Serializes typed RIPng entries and writes the full packet to a [`Vec<u8>`].
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn write_entries_to_vec(
        self,
        buffer: &mut Vec<u8>,
        entries: &[RipngEntry],
    ) -> Result<(), BuildVecWriteError> {
        let mut payload = Vec::with_capacity(RipngHeader::LEN + entries.len() * RipngEntry::LEN);
        payload.extend_from_slice(&self.ripng_header.to_bytes());
        for entry in entries {
            payload.extend_from_slice(&entry.to_bytes());
        }
        self.inner.write_to_vec(buffer, &payload)
    }

    /// Serializes typed RIPng entries and writes the full packet into `buffer`.
    ///
    /// Note: Without the `alloc` feature, the RIPng payload is limited to 1500
    /// bytes. For larger MTU / jumbo-frame RIPng packets without `alloc`, use
    /// [`Self::write_entries_to_slice_with_scratch`].
    pub fn write_entries_to_slice(
        self,
        buffer: &mut [u8],
        entries: &[RipngEntry],
    ) -> Result<usize, BuildSliceWriteError> {
        #[cfg(feature = "alloc")]
        {
            let mut payload = Vec::with_capacity(RipngHeader::LEN + entries.len() * RipngEntry::LEN);
            payload.extend_from_slice(&self.ripng_header.to_bytes());
            for entry in entries {
                payload.extend_from_slice(&entry.to_bytes());
            }
            self.inner.write_to_slice(buffer, &payload)
        }
        #[cfg(not(feature = "alloc"))]
        {
            let mut scratch = [0u8; NO_STD_STACK_BUF_LEN];
            self.write_entries_to_slice_with_scratch(buffer, &mut scratch, entries)
        }
    }

    /// Serializes typed RIPng entries and writes the full packet into `buffer`
    /// using a caller-supplied `scratch` buffer of at least
    /// `RipngHeader::LEN + entries.len() * RipngEntry::LEN` bytes.
    pub fn write_entries_to_slice_with_scratch(
        self,
        buffer: &mut [u8],
        scratch: &mut [u8],
        entries: &[RipngEntry],
    ) -> Result<usize, BuildSliceWriteError> {
        let total = RipngHeader::LEN + entries.len() * RipngEntry::LEN;
        if total > scratch.len() {
            return Err(BuildSliceWriteError::PayloadLen(
                etherparse::err::ValueTooBigError {
                    actual: total,
                    max_allowed: scratch.len(),
                    value_type: etherparse::err::ValueType::UdpPayloadLengthIpv6,
                },
            ));
        }
        scratch[..RipngHeader::LEN].copy_from_slice(&self.ripng_header.to_bytes());
        let mut offset = RipngHeader::LEN;
        for entry in entries {
            scratch[offset..offset + RipngEntry::LEN].copy_from_slice(&entry.to_bytes());
            offset += RipngEntry::LEN;
        }
        self.inner.write_to_slice(buffer, &scratch[..total])
    }
}
