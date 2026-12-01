use crate::{RipCommand, RipHeader};

/// Zero-copy slice of a RIP packet with an unrecognized version byte.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipUnknownSlice<'a> {
    slice: &'a [u8],
}

impl<'a> RipUnknownSlice<'a> {
    /// Creates a slice from raw bytes without checking the length.
    ///
    /// # Safety
    ///
    /// `slice.len()` must be at least [`RipHeader::LEN`] (4).
    #[inline]
    pub(crate) unsafe fn from_slice_unchecked(slice: &'a [u8]) -> RipUnknownSlice<'a> {
        debug_assert!(slice.len() >= RipHeader::LEN);
        RipUnknownSlice { slice }
    }

    /// Returns the RIP command byte.
    #[inline]
    pub fn command(&self) -> RipCommand {
        // SAFETY: slice has at least 4 bytes.
        RipCommand(unsafe { *self.slice.get_unchecked(0) })
    }

    /// Returns the unrecognized version byte.
    #[inline]
    pub fn version(&self) -> u8 {
        // SAFETY: slice has at least 4 bytes.
        unsafe { *self.slice.get_unchecked(1) }
    }

    /// Returns bytes 2..4 of the header.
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
            version: self.version(),
            reserved: self.reserved(),
        }
    }

    /// Returns the bytes after the 4-byte RIP header.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        &self.slice[RipHeader::LEN..]
    }

    /// Returns the full slice of the packet.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}
