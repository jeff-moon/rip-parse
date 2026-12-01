use crate::{get_unchecked_be_u16, get_unchecked_be_u32, RIPV2_AFI_AUTH};
use etherparse::{
    err::{Layer, LenError},
    LenSource,
};

/// A RIPv2 Route Entry (RFC 2453 §4, 20 bytes, `address_family_identifier != 0xFFFF`).
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// | Address Family Identifier (2) |         Route Tag (2)         |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                        IP Address (4)                         |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                        Subnet Mask (4)                        |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                         Next Hop (4)                          |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                          Metric (4)                           |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RipV2RouteEntry {
    /// Address Family Identifier (`2` = IPv4, `0` = unspecified).
    pub address_family_identifier: u16,
    /// Route Tag (attribute assigned to a route, e.g. for EGP/BGP redistribution).
    pub route_tag: u16,
    /// Destination IPv4 address.
    pub ip_address: [u8; 4],
    /// Subnet mask applied to the IP address.
    pub subnet_mask: [u8; 4],
    /// Immediate next hop IPv4 address (`0.0.0.0` means originator of the RIP advertisement).
    pub next_hop: [u8; 4],
    /// Hop count metric (1..=16, where 16 is infinity).
    pub metric: u32,
}

impl RipV2RouteEntry {
    /// Serialized length of a RIPv2 Route Entry in bytes.
    pub const LEN: usize = 20;

    /// Serializes this route entry into its 20-byte on-the-wire representation.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let afi = self.address_family_identifier.to_be_bytes();
        let tag = self.route_tag.to_be_bytes();
        let metric = self.metric.to_be_bytes();
        [
            afi[0],
            afi[1],
            tag[0],
            tag[1],
            self.ip_address[0],
            self.ip_address[1],
            self.ip_address[2],
            self.ip_address[3],
            self.subnet_mask[0],
            self.subnet_mask[1],
            self.subnet_mask[2],
            self.subnet_mask[3],
            self.next_hop[0],
            self.next_hop[1],
            self.next_hop[2],
            self.next_hop[3],
            metric[0],
            metric[1],
            metric[2],
            metric[3],
        ]
    }

    /// Writes this route entry to the given writer.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write<T: std::io::Write + Sized>(&self, writer: &mut T) -> Result<(), std::io::Error> {
        writer.write_all(&self.to_bytes())
    }
}

/// A RIPv2 Authentication Entry (RFC 2453 §4.1 / RFC 4822, 20 bytes, `AFI == 0xFFFF`).
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |            0xFFFF             |    Authentication Type (2)    |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ~                      Authentication (16)                      ~
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RipV2AuthEntry {
    /// Authentication Type (`2` = Simple Password, `3` = Keyed Message Digest).
    pub authentication_type: u16,
    /// 16 bytes of authentication data (e.g. password or keyed digest header).
    pub authentication_data: [u8; 16],
}

impl RipV2AuthEntry {
    /// Serialized length of a RIPv2 Authentication Entry in bytes.
    pub const LEN: usize = 20;

    /// Serializes this authentication entry into its 20-byte on-the-wire representation.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let afi = RIPV2_AFI_AUTH.to_be_bytes();
        let auth_type = self.authentication_type.to_be_bytes();
        let mut out = [0u8; Self::LEN];
        out[0] = afi[0];
        out[1] = afi[1];
        out[2] = auth_type[0];
        out[3] = auth_type[1];
        out[4..20].copy_from_slice(&self.authentication_data);
        out
    }

    /// Writes this authentication entry to the given writer.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write<T: std::io::Write + Sized>(&self, writer: &mut T) -> Result<(), std::io::Error> {
        writer.write_all(&self.to_bytes())
    }
}

/// An owned RIPv2 entry (either a route entry or an authentication entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RipV2Entry {
    /// Standard RIPv2 route table entry.
    Route(RipV2RouteEntry),
    /// RIPv2 authentication entry (`AFI == 0xFFFF`).
    Authentication(RipV2AuthEntry),
}

impl RipV2Entry {
    /// Serialized length of any RIPv2 entry in bytes.
    pub const LEN: usize = 20;

    /// Reads a [`RipV2Entry`] from a slice, returning the entry and remaining bytes.
    pub fn from_slice(slice: &[u8]) -> Result<(RipV2Entry, &[u8]), LenError> {
        let (entry_slice, rest) = RipV2EntrySlice::from_slice(slice)?;
        Ok((entry_slice.to_header(), rest))
    }

    /// Serializes this entry into its 20-byte on-the-wire representation.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        match self {
            RipV2Entry::Route(r) => r.to_bytes(),
            RipV2Entry::Authentication(a) => a.to_bytes(),
        }
    }

    /// Writes this entry to the given writer.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write<T: std::io::Write + Sized>(&self, writer: &mut T) -> Result<(), std::io::Error> {
        writer.write_all(&self.to_bytes())
    }
}

/// Zero-copy slice of a 20-byte RIPv2 Route Entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipV2RouteEntrySlice<'a> {
    slice: &'a [u8],
}

impl<'a> RipV2RouteEntrySlice<'a> {
    #[inline]
    pub(crate) unsafe fn from_slice_unchecked(slice: &'a [u8]) -> RipV2RouteEntrySlice<'a> {
        debug_assert_eq!(slice.len(), RipV2RouteEntry::LEN);
        RipV2RouteEntrySlice { slice }
    }

    /// Address Family Identifier.
    #[inline]
    pub fn address_family_identifier(&self) -> u16 {
        // SAFETY: slice is guaranteed to be 20 bytes.
        unsafe { get_unchecked_be_u16(self.slice.as_ptr()) }
    }

    /// Route Tag.
    #[inline]
    pub fn route_tag(&self) -> u16 {
        // SAFETY: slice is guaranteed to be 20 bytes.
        unsafe { get_unchecked_be_u16(self.slice.as_ptr().add(2)) }
    }

    /// Destination IPv4 address.
    #[inline]
    pub fn ip_address(&self) -> [u8; 4] {
        [self.slice[4], self.slice[5], self.slice[6], self.slice[7]]
    }

    /// Subnet mask.
    #[inline]
    pub fn subnet_mask(&self) -> [u8; 4] {
        [self.slice[8], self.slice[9], self.slice[10], self.slice[11]]
    }

    /// Next hop IPv4 address.
    #[inline]
    pub fn next_hop(&self) -> [u8; 4] {
        [
            self.slice[12],
            self.slice[13],
            self.slice[14],
            self.slice[15],
        ]
    }

    /// Hop count metric.
    #[inline]
    pub fn metric(&self) -> u32 {
        // SAFETY: slice is guaranteed to be 20 bytes.
        unsafe { get_unchecked_be_u32(self.slice.as_ptr().add(16)) }
    }

    /// Decodes into an owned [`RipV2RouteEntry`].
    #[inline]
    pub fn to_header(&self) -> RipV2RouteEntry {
        RipV2RouteEntry {
            address_family_identifier: self.address_family_identifier(),
            route_tag: self.route_tag(),
            ip_address: self.ip_address(),
            subnet_mask: self.subnet_mask(),
            next_hop: self.next_hop(),
            metric: self.metric(),
        }
    }

    /// Returns the raw 20-byte slice of this entry.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}

/// Zero-copy slice of a 20-byte RIPv2 Authentication Entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipV2AuthEntrySlice<'a> {
    slice: &'a [u8],
}

impl<'a> RipV2AuthEntrySlice<'a> {
    #[inline]
    pub(crate) unsafe fn from_slice_unchecked(slice: &'a [u8]) -> RipV2AuthEntrySlice<'a> {
        debug_assert_eq!(slice.len(), RipV2AuthEntry::LEN);
        RipV2AuthEntrySlice { slice }
    }

    /// Authentication Type (`2` = Simple Password, `3` = Keyed Message Digest).
    #[inline]
    pub fn authentication_type(&self) -> u16 {
        // SAFETY: slice is guaranteed to be 20 bytes.
        unsafe { get_unchecked_be_u16(self.slice.as_ptr().add(2)) }
    }

    /// 16 bytes of authentication data.
    #[inline]
    pub fn authentication_data(&self) -> &'a [u8; 16] {
        self.slice[4..20].try_into().unwrap()
    }

    /// Decodes into an owned [`RipV2AuthEntry`].
    #[inline]
    pub fn to_header(&self) -> RipV2AuthEntry {
        RipV2AuthEntry {
            authentication_type: self.authentication_type(),
            authentication_data: *self.authentication_data(),
        }
    }

    /// Returns the raw 20-byte slice of this entry.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}

/// Zero-copy slice of a single 20-byte RIPv2 entry (route or authentication).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RipV2EntrySlice<'a> {
    /// Standard RIPv2 route table entry.
    Route(RipV2RouteEntrySlice<'a>),
    /// RIPv2 authentication entry (`AFI == 0xFFFF`).
    Authentication(RipV2AuthEntrySlice<'a>),
}

impl<'a> RipV2EntrySlice<'a> {
    /// Creates a slice from raw bytes without checking the length.
    ///
    /// # Safety
    ///
    /// `slice.len()` must be exactly [`RipV2Entry::LEN`] (20).
    #[inline]
    pub(crate) unsafe fn from_slice_unchecked(slice: &'a [u8]) -> RipV2EntrySlice<'a> {
        debug_assert_eq!(slice.len(), RipV2Entry::LEN);
        let afi = get_unchecked_be_u16(slice.as_ptr());
        if afi == RIPV2_AFI_AUTH {
            RipV2EntrySlice::Authentication(RipV2AuthEntrySlice::from_slice_unchecked(slice))
        } else {
            RipV2EntrySlice::Route(RipV2RouteEntrySlice::from_slice_unchecked(slice))
        }
    }

    /// Parses a single 20-byte RIPv2 entry from the start of `slice`.
    #[inline]
    pub fn from_slice(slice: &'a [u8]) -> Result<(RipV2EntrySlice<'a>, &'a [u8]), LenError> {
        if slice.len() < RipV2Entry::LEN {
            return Err(LenError {
                required_len: RipV2Entry::LEN,
                len: slice.len(),
                len_source: LenSource::Slice,
                layer: Layer::UdpPayload,
                layer_start_offset: 0,
            });
        }
        // SAFETY: slice[..20] has exact length 20.
        let entry = unsafe { Self::from_slice_unchecked(&slice[..RipV2Entry::LEN]) };
        Ok((entry, &slice[RipV2Entry::LEN..]))
    }

    /// Decodes into an owned [`RipV2Entry`].
    #[inline]
    pub fn to_header(&self) -> RipV2Entry {
        match self {
            RipV2EntrySlice::Route(r) => RipV2Entry::Route(r.to_header()),
            RipV2EntrySlice::Authentication(a) => RipV2Entry::Authentication(a.to_header()),
        }
    }

    /// Returns the raw 20-byte slice of this entry.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        match self {
            RipV2EntrySlice::Route(r) => r.slice(),
            RipV2EntrySlice::Authentication(a) => a.slice(),
        }
    }
}
