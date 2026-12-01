use crate::{RipCommand, RipHeader, RipV1Entry, RipV1EntrySlice, RIP_VERSION_1};

/// Zero-copy slice of a RIPv1 packet (RFC 1058, 4-byte header + N * 20-byte entries).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipV1Slice<'a> {
    slice: &'a [u8],
}

impl<'a> RipV1Slice<'a> {
    /// Creates a RIPv1 slice without checking the length or version.
    ///
    /// # Safety
    ///
    /// `slice.len()` must be `>= RipHeader::LEN` (4) and `(slice.len() - 4) % 20 == 0`.
    #[inline]
    pub(crate) unsafe fn from_slice_unchecked(slice: &'a [u8]) -> RipV1Slice<'a> {
        debug_assert!(slice.len() >= RipHeader::LEN);
        debug_assert!((slice.len() - RipHeader::LEN) % RipV1Entry::LEN == 0);
        RipV1Slice { slice }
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
            version: RIP_VERSION_1,
            reserved: self.reserved(),
        }
    }

    /// Returns the number of 20-byte Route Table Entries in this packet.
    #[inline]
    pub fn num_entries(&self) -> usize {
        self.payload().len() / RipV1Entry::LEN
    }

    /// Returns a zero-copy iterator over all RIPv1 Route Table Entries.
    #[inline]
    pub fn entries(&self) -> impl ExactSizeIterator<Item = RipV1EntrySlice<'a>> + 'a {
        self.payload()
            .chunks_exact(RipV1Entry::LEN)
            // SAFETY: chunks_exact(20) guarantees each chunk has length 20.
            .map(|chunk| unsafe { RipV1EntrySlice::from_slice_unchecked(chunk) })
    }

    /// Returns the payload bytes after the 4-byte RIP header.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        &self.slice[RipHeader::LEN..]
    }

    /// Returns the full slice of the RIPv1 packet.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}
