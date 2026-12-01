use crate::{RipCommand, RipHeader};

/// Zero-copy slice of a RIP packet with an unrecognized version byte.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipUnknownSlice<'a> {
    slice: &'a [u8],
}

impl<'a> RipUnknownSlice<'a> {
    /// Creates a slice from raw bytes already validated to have length >= [`RipHeader::LEN`].
    #[inline]
    pub(crate) fn from_validated_slice(slice: &'a [u8]) -> RipUnknownSlice<'a> {
        debug_assert!(slice.len() >= RipHeader::LEN);
        RipUnknownSlice { slice }
    }

    /// Returns the RIP command byte.
    #[inline]
    pub fn command(&self) -> RipCommand {
        RipCommand(self.slice[0])
    }

    /// Returns the unrecognized version byte.
    #[inline]
    pub fn version(&self) -> u8 {
        self.slice[1]
    }

    /// Returns bytes 2..4 of the header.
    #[inline]
    pub fn reserved(&self) -> [u8; 2] {
        [self.slice[2], self.slice[3]]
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
