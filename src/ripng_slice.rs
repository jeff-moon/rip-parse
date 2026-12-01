use etherparse::{
    err::{Layer, LenError},
    LenSource, UdpSlice,
};

use crate::{RipCommand, RipngEntry, RipngEntrySlice, RipngHeader};

/// Zero-copy slice of a RIPng packet (RFC 2080, IPv6 UDP port 521).
///
/// Consists of a 4-byte [`RipngHeader`] followed by zero or more 20-byte
/// [`RipngEntrySlice`] Route Table Entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipngSlice<'a> {
    slice: &'a [u8],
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
    /// Returns [`LenError`] if `slice.len() < 4` or `(slice.len() - 4) % 20 != 0`.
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

        Ok(RipngSlice { slice })
    }

    /// Decodes the 4-byte header into an owned [`RipngHeader`].
    #[inline]
    pub fn header(&self) -> RipngHeader {
        RipngHeader {
            command: self.command(),
            version: self.version(),
            reserved: self.reserved(),
        }
    }

    /// Returns the RIPng command byte.
    #[inline]
    pub fn command(&self) -> RipCommand {
        // SAFETY: from_slice guarantees at least 4 bytes.
        RipCommand(unsafe { *self.slice.get_unchecked(0) })
    }

    /// Returns the RIPng version byte.
    #[inline]
    pub fn version(&self) -> u8 {
        // SAFETY: from_slice guarantees at least 4 bytes.
        unsafe { *self.slice.get_unchecked(1) }
    }

    /// Returns bytes 2..4 of the RIPng header.
    #[inline]
    pub fn reserved(&self) -> [u8; 2] {
        // SAFETY: from_slice guarantees at least 4 bytes.
        unsafe { [*self.slice.get_unchecked(2), *self.slice.get_unchecked(3)] }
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
            // SAFETY: chunks_exact(20) guarantees each chunk has length 20.
            .map(|chunk| unsafe { RipngEntrySlice::from_slice_unchecked(chunk) })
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
