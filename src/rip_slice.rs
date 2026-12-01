use etherparse::{
    err::{Layer, LenError},
    LenSource, UdpSlice,
};

use crate::{
    RipCommand, RipHeader, RipUnknownSlice, RipV1Entry, RipV1Slice, RipV2Entry, RipV2Slice,
    RIP_VERSION_1, RIP_VERSION_2,
};

/// A zero-copy slice of an IPv4 RIP packet (RIPv1 RFC 1058 or RIPv2 RFC 2453),
/// decoded into one variant per RIP version.
///
/// For IPv6 RIPng (RFC 2080, UDP port 521), use [`crate::RipngSlice`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RipSlice<'a> {
    /// RIPv1 packet (`version == 1`).
    V1(RipV1Slice<'a>),

    /// RIPv2 packet (`version == 2`).
    V2(RipV2Slice<'a>),

    /// RIP packet with an unrecognized version byte.
    Unknown(RipUnknownSlice<'a>),
}

impl<'a> RipSlice<'a> {
    /// Creates a [`RipSlice`] from the payload of an [`etherparse::UdpSlice`].
    #[inline]
    pub fn from_udp_slice(udp: &UdpSlice<'a>) -> Result<RipSlice<'a>, LenError> {
        Self::from_slice(udp.payload())
    }

    /// Creates a [`RipSlice`] from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`LenError`] if:
    /// * `slice.len() < 4` (too short for the RIP header), or
    /// * for RIPv1 / RIPv2, `(slice.len() - 4)` is not a multiple of 20 bytes
    ///   (truncated Route Table Entry).
    #[inline]
    pub fn from_slice(slice: &'a [u8]) -> Result<RipSlice<'a>, LenError> {
        if slice.len() < RipHeader::LEN {
            return Err(LenError {
                required_len: RipHeader::LEN,
                len: slice.len(),
                len_source: LenSource::Slice,
                layer: Layer::UdpPayload,
                layer_start_offset: 0,
            });
        }

        // SAFETY: length >= 4.
        let version = unsafe { *slice.get_unchecked(1) };
        match version {
            RIP_VERSION_1 => {
                let rem = (slice.len() - RipHeader::LEN) % RipV1Entry::LEN;
                if rem != 0 {
                    return Err(LenError {
                        required_len: slice.len() + (RipV1Entry::LEN - rem),
                        len: slice.len(),
                        len_source: LenSource::Slice,
                        layer: Layer::UdpPayload,
                        layer_start_offset: 0,
                    });
                }
                // SAFETY: length >= 4 and (len - 4) % 20 == 0.
                Ok(RipSlice::V1(unsafe {
                    RipV1Slice::from_slice_unchecked(slice)
                }))
            }
            RIP_VERSION_2 => {
                let rem = (slice.len() - RipHeader::LEN) % RipV2Entry::LEN;
                if rem != 0 {
                    return Err(LenError {
                        required_len: slice.len() + (RipV2Entry::LEN - rem),
                        len: slice.len(),
                        len_source: LenSource::Slice,
                        layer: Layer::UdpPayload,
                        layer_start_offset: 0,
                    });
                }
                // SAFETY: length >= 4 and (len - 4) % 20 == 0.
                Ok(RipSlice::V2(unsafe {
                    RipV2Slice::from_slice_unchecked(slice)
                }))
            }
            // SAFETY: length >= 4.
            _ => Ok(RipSlice::Unknown(unsafe {
                RipUnknownSlice::from_slice_unchecked(slice)
            })),
        }
    }

    /// Decodes the 4-byte header into an owned [`RipHeader`].
    #[inline]
    pub fn header(&self) -> RipHeader {
        match self {
            RipSlice::V1(s) => s.to_header(),
            RipSlice::V2(s) => s.to_header(),
            RipSlice::Unknown(s) => s.to_header(),
        }
    }

    /// Returns the RIP command byte.
    #[inline]
    pub fn command(&self) -> RipCommand {
        // SAFETY: from_slice guarantees at least 4 bytes.
        RipCommand(unsafe { *self.slice().get_unchecked(0) })
    }

    /// Returns the RIP version byte.
    #[inline]
    pub fn version(&self) -> u8 {
        // SAFETY: from_slice guarantees at least 4 bytes.
        unsafe { *self.slice().get_unchecked(1) }
    }

    /// Returns bytes 2..4 of the RIP header.
    #[inline]
    pub fn reserved(&self) -> [u8; 2] {
        let s = self.slice();
        // SAFETY: from_slice guarantees at least 4 bytes.
        unsafe { [*s.get_unchecked(2), *s.get_unchecked(3)] }
    }

    /// Returns the payload bytes after the 4-byte RIP header.
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        &self.slice()[RipHeader::LEN..]
    }

    /// Returns the full slice of the RIP packet.
    #[inline]
    pub fn slice(&self) -> &'a [u8] {
        match self {
            RipSlice::V1(s) => s.slice(),
            RipSlice::V2(s) => s.slice(),
            RipSlice::Unknown(s) => s.slice(),
        }
    }
}
