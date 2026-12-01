use crate::{RipCommand, RipHeader, RipV2Entry, RipV2EntrySlice, RIP_VERSION_2};

/// Zero-copy slice of a RIPv2 packet (RFC 2453, 4-byte header + N * 20-byte entries).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipV2Slice<'a> {
    slice: &'a [u8],
}

impl<'a> RipV2Slice<'a> {
    /// Creates a RIPv2 slice without checking the length or version.
    ///
    /// # Safety
    ///
    /// `slice.len()` must be `>= RipHeader::LEN` (4) and `(slice.len() - 4) % 20 == 0`.
    #[inline]
    pub(crate) unsafe fn from_slice_unchecked(slice: &'a [u8]) -> RipV2Slice<'a> {
        debug_assert!(slice.len() >= RipHeader::LEN);
        debug_assert!((slice.len() - RipHeader::LEN) % RipV2Entry::LEN == 0);
        RipV2Slice { slice }
    }

    /// Returns the RIP command (e.g. [`RipCommand::REQUEST`] or [`RipCommand::RESPONSE`]).
    #[inline]
    pub fn command(&self) -> RipCommand {
        // SAFETY: slice has at least 4 bytes.
        RipCommand(unsafe { *self.slice.get_unchecked(0) })
    }

    /// Returns the reserved bytes (bytes 2..4 of the header).
    #[inline]
    pub fn reserved(&self) -> [u8; 2] {
        // SAFETY: slice has at least 4 bytes.
        unsafe { [*self.slice.get_unchecked(2), *self.slice.get_unchecked(3)] }
    }

    /// Decodes the 4-byte header into an owned [`RipHeader`].
    #[inline]
    pub fn to_header(&self) -> RipHeader {
        RipHeader {
            command: self.command(),
            version: RIP_VERSION_2,
            reserved: self.reserved(),
        }
    }

    /// Returns the number of 20-byte entries (route and/or auth) in this packet.
    #[inline]
    pub fn num_entries(&self) -> usize {
        self.payload().len() / RipV2Entry::LEN
    }

    /// Returns a zero-copy iterator over all RIPv2 entries (routes and authentication).
    #[inline]
    pub fn entries(&self) -> impl ExactSizeIterator<Item = RipV2EntrySlice<'a>> + 'a {
        self.payload()
            .chunks_exact(RipV2Entry::LEN)
            // SAFETY: chunks_exact(20) guarantees each chunk has length 20.
            .map(|chunk| unsafe { RipV2EntrySlice::from_slice_unchecked(chunk) })
    }

    /// Returns the payload bytes after the 4-byte RIP header.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        &self.slice[RipHeader::LEN..]
    }

    /// Returns the full slice of the RIPv2 packet.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}
