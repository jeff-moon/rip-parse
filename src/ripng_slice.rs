use etherparse::{
    err::{Layer, LenError},
    LenSource, UdpSlice,
};

use crate::{RipCommand, RipngEntry, RipngEntrySlice, RipngHeader, RIPNG_VERSION_1};

/// Zero-copy slice of a RIPng version 1 packet (RFC 2080, IPv6 UDP port 521).
///
/// Consists of a 4-byte [`RipngHeader`] (`version == 1`) followed by zero or
/// more 20-byte [`RipngEntrySlice`] Route Table Entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipngV1Slice<'a> {
    slice: &'a [u8],
}

impl<'a> RipngV1Slice<'a> {
    /// Creates a RIPng v1 slice from bytes already validated to have length `>= 4`,
    /// `version == 1`, and `(len - 4) % 20 == 0`.
    #[inline]
    pub(crate) fn from_validated_slice(slice: &'a [u8]) -> RipngV1Slice<'a> {
        debug_assert!(slice.len() >= RipngHeader::LEN);
        debug_assert_eq!(slice[1], RIPNG_VERSION_1);
        debug_assert!((slice.len() - RipngHeader::LEN) % RipngEntry::LEN == 0);
        RipngV1Slice { slice }
    }

    /// Returns the RIPng command byte.
    #[inline]
    pub fn command(&self) -> RipCommand {
        RipCommand(self.slice[0])
    }

    /// Returns bytes 2..4 of the RIPng header.
    #[inline]
    pub fn reserved(&self) -> [u8; 2] {
        [self.slice[2], self.slice[3]]
    }

    /// Decodes the 4-byte header into an owned [`RipngHeader`].
    #[inline]
    pub fn to_header(&self) -> RipngHeader {
        RipngHeader {
            command: self.command(),
            version: RIPNG_VERSION_1,
            reserved: self.reserved(),
        }
    }

    /// Returns the number of 20-byte Route Table Entries in this packet.
    #[inline]
    pub fn num_entries(&self) -> usize {
        self.payload().len() / RipngEntry::LEN
    }

    /// Returns a zero-copy iterator over all RIPng Route Table Entries.
    #[inline]
    pub fn entries(&self) -> impl ExactSizeIterator<Item = RipngEntrySlice<'a>> + 'a {
        self.payload()
            .chunks_exact(RipngEntry::LEN)
            .map(|chunk| RipngEntrySlice::from_array(chunk.try_into().unwrap()))
    }

    /// Returns the payload bytes after the 4-byte RIPng header.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        &self.slice[RipngHeader::LEN..]
    }

    /// Returns the full slice of the RIPng packet.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}

/// Zero-copy slice of a RIPng packet with an unrecognized version byte (`version != 1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipngUnknownSlice<'a> {
    slice: &'a [u8],
}

impl<'a> RipngUnknownSlice<'a> {
    /// Creates a slice from raw bytes already validated to have length `>= 4`.
    #[inline]
    pub(crate) fn from_validated_slice(slice: &'a [u8]) -> RipngUnknownSlice<'a> {
        debug_assert!(slice.len() >= RipngHeader::LEN);
        RipngUnknownSlice { slice }
    }

    /// Returns the RIPng command byte.
    #[inline]
    pub fn command(&self) -> RipCommand {
        RipCommand(self.slice[0])
    }

    /// Returns the unrecognized version byte.
    #[inline]
    pub fn version(&self) -> u8 {
        self.slice[1]
    }

    /// Returns bytes 2..4 of the RIPng header.
    #[inline]
    pub fn reserved(&self) -> [u8; 2] {
        [self.slice[2], self.slice[3]]
    }

    /// Decodes the 4-byte header into an owned [`RipngHeader`].
    #[inline]
    pub fn to_header(&self) -> RipngHeader {
        RipngHeader {
            command: self.command(),
            version: self.version(),
            reserved: self.reserved(),
        }
    }

    /// Returns the payload bytes after the 4-byte RIPng header.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        &self.slice[RipngHeader::LEN..]
    }

    /// Returns the full slice of the packet.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        self.slice
    }
}

/// Zero-copy slice of a RIPng packet (RFC 2080, IPv6 UDP port 521), decoded
/// into one variant per RIPng version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RipngSlice<'a> {
    /// RIPng version 1 packet (`version == 1`).
    V1(RipngV1Slice<'a>),

    /// RIPng packet with an unrecognized version byte (`version != 1`).
    Unknown(RipngUnknownSlice<'a>),
}

impl<'a> RipngSlice<'a> {
    /// Creates a [`RipngSlice`] from the payload of an [`etherparse::UdpSlice`].
    #[inline]
    pub fn from_udp_slice(udp: &UdpSlice<'a>) -> Result<RipngSlice<'a>, LenError> {
        Self::from_slice(udp.payload())
    }

    /// Creates a [`RipngSlice`] from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`LenError`] if:
    /// * `slice.len() < 4` (too short for the RIPng header), or
    /// * `version == 1` and `(slice.len() - 4) % 20 != 0` (truncated Route Table Entry).
    #[inline]
    pub fn from_slice(slice: &'a [u8]) -> Result<RipngSlice<'a>, LenError> {
        if slice.len() < RipngHeader::LEN {
            return Err(LenError {
                required_len: RipngHeader::LEN,
                len: slice.len(),
                len_source: LenSource::Slice,
                layer: Layer::UdpPayload,
                layer_start_offset: 0,
            });
        }

        let version = slice[1];
        match version {
            RIPNG_VERSION_1 => {
                let rem = (slice.len() - RipngHeader::LEN) % RipngEntry::LEN;
                if rem != 0 {
                    return Err(LenError {
                        required_len: slice.len() + (RipngEntry::LEN - rem),
                        len: slice.len(),
                        len_source: LenSource::Slice,
                        layer: Layer::UdpPayload,
                        layer_start_offset: 0,
                    });
                }
                Ok(RipngSlice::V1(RipngV1Slice::from_validated_slice(slice)))
            }
            _ => Ok(RipngSlice::Unknown(
                RipngUnknownSlice::from_validated_slice(slice),
            )),
        }
    }

    /// Decodes the 4-byte header into an owned [`RipngHeader`].
    #[inline]
    pub fn header(&self) -> RipngHeader {
        match self {
            RipngSlice::V1(s) => s.to_header(),
            RipngSlice::Unknown(s) => s.to_header(),
        }
    }

    /// Returns the RIPng command byte.
    #[inline]
    pub fn command(&self) -> RipCommand {
        RipCommand(self.slice()[0])
    }

    /// Returns the RIPng version byte.
    #[inline]
    pub fn version(&self) -> u8 {
        self.slice()[1]
    }

    /// Returns bytes 2..4 of the RIPng header.
    #[inline]
    pub fn reserved(&self) -> [u8; 2] {
        let s = self.slice();
        [s[2], s[3]]
    }

    /// Returns the payload bytes after the 4-byte RIPng header.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        &self.slice()[RipngHeader::LEN..]
    }

    /// Returns the full slice of the RIPng packet.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        match self {
            RipngSlice::V1(s) => s.slice(),
            RipngSlice::Unknown(s) => s.slice(),
        }
    }
}
