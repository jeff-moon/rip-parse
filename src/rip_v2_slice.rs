use crate::{RipCommand, RipHeader, RipV2Entry, RipV2EntrySlice, RIP_VERSION_2};

/// Zero-copy slice of an RFC 4822 RIPv2 Authentication Data Trailer
/// (`0xFFFF`, `0x0001`, followed by variable-length authentication digest bytes).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipV2AuthTrailerSlice<'a> {
    slice: &'a [u8],
}

impl<'a> RipV2AuthTrailerSlice<'a> {
    /// Creates a trailer slice from bytes already validated to have length `>= 4`.
    #[inline]
    pub(crate) fn from_validated_slice(slice: &'a [u8]) -> RipV2AuthTrailerSlice<'a> {
        debug_assert!(slice.len() >= 4);
        RipV2AuthTrailerSlice { slice }
    }

    /// Address Family Identifier (`0xFFFF` per RFC 4822 §2.1).
    #[inline]
    pub fn address_family_identifier(&self) -> u16 {
        u16::from_be_bytes([self.slice[0], self.slice[1]])
    }

    /// Authentication Type (`1` = [`crate::RIPV2_AUTH_TYPE_DATA_TRAILER`] per RFC 4822 §2.1).
    #[inline]
    pub fn authentication_type(&self) -> u16 {
        u16::from_be_bytes([self.slice[2], self.slice[3]])
    }

    /// Variable-length authentication digest bytes after the 4-byte trailer header
    /// (e.g. 16 bytes for Keyed-MD5, 20 for HMAC-SHA-1, 32 for HMAC-SHA-256,
    /// 48 for HMAC-SHA-384, 64 for HMAC-SHA-512).
    #[inline]
    pub fn auth_data(&self) -> &'a [u8] {
        &self.slice[4..]
    }

    /// Returns the full slice of the trailer (including the 4-byte `0xFFFF`/`0x0001` header).
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}

/// Zero-copy slice of a RIPv2 packet (RFC 2453 / RFC 4822, 4-byte header +
/// N * 20-byte entries + optional variable-length RFC 4822 Authentication Data Trailer).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipV2Slice<'a> {
    slice: &'a [u8],
    /// Byte offset in `slice` where the 20-byte entries end.
    entries_end: usize,
    /// Byte offset in `slice` where the optional RFC 4822 trailer ends
    /// (equals `entries_end` when no trailer is present).
    trailer_end: usize,
}

impl<'a> RipV2Slice<'a> {
    /// Creates a RIPv2 slice without an RFC 4822 trailer from bytes already
    /// validated to have length `>= 4` and `(len - 4) % 20 == 0`.
    #[inline]
    pub(crate) fn from_validated_slice(slice: &'a [u8]) -> RipV2Slice<'a> {
        let len = slice.len();
        Self::from_validated_parts(slice, len, len)
    }

    /// Creates a RIPv2 slice with explicit entry and optional trailer boundaries.
    #[inline]
    pub(crate) fn from_validated_parts(
        slice: &'a [u8],
        entries_end: usize,
        trailer_end: usize,
    ) -> RipV2Slice<'a> {
        debug_assert!(slice.len() >= RipHeader::LEN);
        debug_assert_eq!(slice[1], RIP_VERSION_2);
        debug_assert!(entries_end >= RipHeader::LEN && entries_end <= slice.len());
        debug_assert!((entries_end - RipHeader::LEN) % RipV2Entry::LEN == 0);
        debug_assert!(trailer_end >= entries_end && trailer_end <= slice.len());
        debug_assert!(trailer_end == entries_end || trailer_end - entries_end >= 4);
        RipV2Slice {
            slice,
            entries_end,
            trailer_end,
        }
    }

    /// Returns the RIP command (e.g. [`RipCommand::REQUEST`] or [`RipCommand::RESPONSE`]).
    #[inline]
    pub fn command(&self) -> RipCommand {
        RipCommand(self.slice[0])
    }

    /// Returns the reserved bytes (bytes 2..4 of the header).
    #[inline]
    pub fn reserved(&self) -> [u8; 2] {
        [self.slice[2], self.slice[3]]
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

    /// Returns the number of 20-byte entries (route and/or authentication header)
    /// in this packet, excluding any trailing RFC 4822 Authentication Data Trailer.
    #[inline]
    pub fn num_entries(&self) -> usize {
        (self.entries_end - RipHeader::LEN) / RipV2Entry::LEN
    }

    /// Returns a zero-copy iterator over all 20-byte RIPv2 entries (routes and
    /// authentication header), excluding any trailing RFC 4822 Authentication Data Trailer.
    #[inline]
    pub fn entries(&self) -> impl ExactSizeIterator<Item = RipV2EntrySlice<'a>> + 'a {
        self.slice[RipHeader::LEN..self.entries_end]
            .chunks_exact(RipV2Entry::LEN)
            .map(|chunk| RipV2EntrySlice::from_array(chunk.try_into().unwrap()))
    }

    /// Returns the RFC 4822 Authentication Data Trailer if this packet uses
    /// keyed-digest authentication (`AFI == 0xFFFF`, `auth_type == 3`).
    #[inline]
    pub fn auth_trailer(&self) -> Option<RipV2AuthTrailerSlice<'a>> {
        if self.trailer_end > self.entries_end {
            Some(RipV2AuthTrailerSlice::from_validated_slice(
                &self.slice[self.entries_end..self.trailer_end],
            ))
        } else {
            None
        }
    }

    /// Returns the payload bytes after the 4-byte RIP header (including any
    /// RFC 4822 Authentication Data Trailer).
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
