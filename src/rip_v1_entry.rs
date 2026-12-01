use crate::{get_unchecked_be_u16, get_unchecked_be_u32};
use etherparse::{
    err::{Layer, LenError},
    LenSource,
};

/// A RIPv1 Route Table Entry (RFC 1058 §3.1, 20 bytes).
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// | address family identifier (2) |       must be zero (2)        |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                        IP address (4)                         |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                       must be zero (4)                        |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                       must be zero (4)                        |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                          metric (4)                           |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RipV1Entry {
    /// Address Family Identifier (`2` = IPv4, `0` = unspecified for full table request).
    pub address_family_identifier: u16,
    /// Reserved bytes 2..4 (must be zero in RFC 1058).
    pub reserved_1: [u8; 2],
    /// Destination IPv4 address.
    pub ip_address: [u8; 4],
    /// Reserved bytes 8..12 (must be zero in RFC 1058).
    pub reserved_2: [u8; 4],
    /// Reserved bytes 12..16 (must be zero in RFC 1058).
    pub reserved_3: [u8; 4],
    /// Hop count metric (1..=16, where 16 is infinity).
    pub metric: u32,
}

impl RipV1Entry {
    /// Serialized length of a RIPv1 Route Table Entry in bytes.
    pub const LEN: usize = 20;

    /// Creates a new RIPv1 entry with reserved fields zeroed.
    #[inline]
    pub const fn new(
        address_family_identifier: u16,
        ip_address: [u8; 4],
        metric: u32,
    ) -> RipV1Entry {
        RipV1Entry {
            address_family_identifier,
            reserved_1: [0; 2],
            ip_address,
            reserved_2: [0; 4],
            reserved_3: [0; 4],
            metric,
        }
    }

    /// Reads a [`RipV1Entry`] from a slice, returning the entry and remaining bytes.
    pub fn from_slice(slice: &[u8]) -> Result<(RipV1Entry, &[u8]), LenError> {
        let (entry_slice, rest) = RipV1EntrySlice::from_slice(slice)?;
        Ok((entry_slice.to_header(), rest))
    }

    /// Serializes this entry into its 20-byte on-the-wire representation.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let afi = self.address_family_identifier.to_be_bytes();
        let metric = self.metric.to_be_bytes();
        [
            afi[0],
            afi[1],
            self.reserved_1[0],
            self.reserved_1[1],
            self.ip_address[0],
            self.ip_address[1],
            self.ip_address[2],
            self.ip_address[3],
            self.reserved_2[0],
            self.reserved_2[1],
            self.reserved_2[2],
            self.reserved_2[3],
            self.reserved_3[0],
            self.reserved_3[1],
            self.reserved_3[2],
            self.reserved_3[3],
            metric[0],
            metric[1],
            metric[2],
            metric[3],
        ]
    }

    /// Writes this entry to the given writer.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write<T: std::io::Write + Sized>(&self, writer: &mut T) -> Result<(), std::io::Error> {
        writer.write_all(&self.to_bytes())
    }
}

/// Zero-copy slice of a single 20-byte RIPv1 Route Table Entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipV1EntrySlice<'a> {
    slice: &'a [u8],
}

impl<'a> RipV1EntrySlice<'a> {
    /// Creates a slice from raw bytes without checking the length.
    ///
    /// # Safety
    ///
    /// `slice.len()` must be exactly [`RipV1Entry::LEN`] (20).
    #[inline]
    pub(crate) unsafe fn from_slice_unchecked(slice: &'a [u8]) -> RipV1EntrySlice<'a> {
        debug_assert_eq!(slice.len(), RipV1Entry::LEN);
        RipV1EntrySlice { slice }
    }

    /// Parses a single 20-byte RIPv1 entry from the start of `slice`.
    #[inline]
    pub fn from_slice(slice: &'a [u8]) -> Result<(RipV1EntrySlice<'a>, &'a [u8]), LenError> {
        if slice.len() < RipV1Entry::LEN {
            return Err(LenError {
                required_len: RipV1Entry::LEN,
                len: slice.len(),
                len_source: LenSource::Slice,
                layer: Layer::UdpPayload,
                layer_start_offset: 0,
            });
        }
        Ok((
            RipV1EntrySlice {
                slice: &slice[..RipV1Entry::LEN],
            },
            &slice[RipV1Entry::LEN..],
        ))
    }

    /// Address Family Identifier.
    #[inline]
    pub fn address_family_identifier(&self) -> u16 {
        // SAFETY: slice is guaranteed to be 20 bytes.
        unsafe { get_unchecked_be_u16(self.slice.as_ptr()) }
    }

    /// Reserved bytes 2..4.
    #[inline]
    pub fn reserved_1(&self) -> [u8; 2] {
        [self.slice[2], self.slice[3]]
    }

    /// Destination IPv4 address.
    #[inline]
    pub fn ip_address(&self) -> [u8; 4] {
        [self.slice[4], self.slice[5], self.slice[6], self.slice[7]]
    }

    /// Reserved bytes 8..12.
    #[inline]
    pub fn reserved_2(&self) -> [u8; 4] {
        [self.slice[8], self.slice[9], self.slice[10], self.slice[11]]
    }

    /// Reserved bytes 12..16.
    #[inline]
    pub fn reserved_3(&self) -> [u8; 4] {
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

    /// Decodes into an owned [`RipV1Entry`].
    #[inline]
    pub fn to_header(&self) -> RipV1Entry {
        RipV1Entry {
            address_family_identifier: self.address_family_identifier(),
            reserved_1: self.reserved_1(),
            ip_address: self.ip_address(),
            reserved_2: self.reserved_2(),
            reserved_3: self.reserved_3(),
            metric: self.metric(),
        }
    }

    /// Returns the raw 20-byte slice of this entry.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}
