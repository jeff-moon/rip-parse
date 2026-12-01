use crate::{get_unchecked_be_u16, RIPNG_METRIC_NEXT_HOP};
use etherparse::{
    err::{Layer, LenError},
    LenSource,
};

/// A RIPng Route Table Entry (RFC 2080 §2.1, 20 bytes).
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                                                               |
/// +                       IPv6 prefix (16)                        +
/// |                                                               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |         route tag (2)         | prefix len (1)|   metric (1)  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RipngEntry {
    /// 128-bit IPv6 destination prefix (or Next Hop address when `metric == 0xFF`).
    pub prefix: [u8; 16],
    /// Route Tag (must be 0 for Next Hop RTEs).
    pub route_tag: u16,
    /// Significant prefix length in bits (0..=128; must be 0 for Next Hop RTEs).
    pub prefix_len: u8,
    /// Hop count metric (1..=16, or `0xFF` for a Next Hop RTE per RFC 2080 §2.1.1).
    pub metric: u8,
}

impl RipngEntry {
    /// Serialized length of a RIPng Route Table Entry in bytes.
    pub const LEN: usize = 20;

    /// Returns `true` if this entry is a Next Hop RTE (`metric == 0xFF`).
    #[inline]
    pub const fn is_next_hop(&self) -> bool {
        self.metric == RIPNG_METRIC_NEXT_HOP
    }

    /// Reads a [`RipngEntry`] from a slice, returning the entry and remaining bytes.
    pub fn from_slice(slice: &[u8]) -> Result<(RipngEntry, &[u8]), LenError> {
        let (entry_slice, rest) = RipngEntrySlice::from_slice(slice)?;
        Ok((entry_slice.to_header(), rest))
    }

    /// Serializes this entry into its 20-byte on-the-wire representation.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let tag = self.route_tag.to_be_bytes();
        let mut out = [0u8; Self::LEN];
        out[0..16].copy_from_slice(&self.prefix);
        out[16] = tag[0];
        out[17] = tag[1];
        out[18] = self.prefix_len;
        out[19] = self.metric;
        out
    }

    /// Writes this entry to the given writer.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write<T: std::io::Write + Sized>(&self, writer: &mut T) -> Result<(), std::io::Error> {
        writer.write_all(&self.to_bytes())
    }
}

/// Zero-copy slice of a single 20-byte RIPng Route Table Entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipngEntrySlice<'a> {
    slice: &'a [u8],
}

impl<'a> RipngEntrySlice<'a> {
    /// Creates a slice from raw bytes without checking the length.
    ///
    /// # Safety
    ///
    /// `slice.len()` must be exactly [`RipngEntry::LEN`] (20).
    #[inline]
    pub(crate) unsafe fn from_slice_unchecked(slice: &'a [u8]) -> RipngEntrySlice<'a> {
        debug_assert_eq!(slice.len(), RipngEntry::LEN);
        RipngEntrySlice { slice }
    }

    /// Parses a single 20-byte RIPng entry from the start of `slice`.
    #[inline]
    pub fn from_slice(slice: &'a [u8]) -> Result<(RipngEntrySlice<'a>, &'a [u8]), LenError> {
        if slice.len() < RipngEntry::LEN {
            return Err(LenError {
                required_len: RipngEntry::LEN,
                len: slice.len(),
                len_source: LenSource::Slice,
                layer: Layer::UdpPayload,
                layer_start_offset: 0,
            });
        }
        Ok((
            RipngEntrySlice {
                slice: &slice[..RipngEntry::LEN],
            },
            &slice[RipngEntry::LEN..],
        ))
    }

    /// 128-bit IPv6 destination prefix (or Next Hop address when `is_next_hop()`).
    #[inline]
    pub fn prefix(&self) -> [u8; 16] {
        let mut p = [0u8; 16];
        p.copy_from_slice(&self.slice[0..16]);
        p
    }

    /// Route Tag.
    #[inline]
    pub fn route_tag(&self) -> u16 {
        // SAFETY: slice is guaranteed to be 20 bytes.
        unsafe { get_unchecked_be_u16(self.slice.as_ptr().add(16)) }
    }

    /// Significant prefix length in bits (0..=128).
    #[inline]
    pub fn prefix_len(&self) -> u8 {
        self.slice[18]
    }

    /// Hop count metric (`0xFF` indicates a Next Hop RTE).
    #[inline]
    pub fn metric(&self) -> u8 {
        self.slice[19]
    }

    /// Returns `true` if this entry is a Next Hop RTE (`metric == 0xFF`).
    #[inline]
    pub fn is_next_hop(&self) -> bool {
        self.metric() == RIPNG_METRIC_NEXT_HOP
    }

    /// Decodes into an owned [`RipngEntry`].
    #[inline]
    pub fn to_header(&self) -> RipngEntry {
        RipngEntry {
            prefix: self.prefix(),
            route_tag: self.route_tag(),
            prefix_len: self.prefix_len(),
            metric: self.metric(),
        }
    }

    /// Returns the raw 20-byte slice of this entry.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}
