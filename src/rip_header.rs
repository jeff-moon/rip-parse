use etherparse::{
    err::{Layer, LenError},
    LenSource,
};

use crate::RipCommand;

/// 4-byte common header of a RIPv1 / RIPv2 packet (RFC 1058 / RFC 2453).
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |  command (1)  |  version (1)  |       must be zero (2)        |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RipHeader {
    /// RIP command (`1` = Request, `2` = Response).
    pub command: RipCommand,
    /// RIP version (`1` = RIPv1, `2` = RIPv2).
    pub version: u8,
    /// Reserved bytes (must be `[0, 0]`).
    pub reserved: [u8; 2],
}

impl RipHeader {
    /// Serialized length of a [`RipHeader`] in bytes.
    pub const LEN: usize = 4;

    /// Constructs a new [`RipHeader`] with `reserved` set to `[0, 0]`.
    #[inline]
    pub const fn new(command: RipCommand, version: u8) -> RipHeader {
        RipHeader {
            command,
            version,
            reserved: [0, 0],
        }
    }

    /// Reads a [`RipHeader`] from a slice, returning the header and remaining payload bytes.
    pub fn from_slice(slice: &[u8]) -> Result<(RipHeader, &[u8]), LenError> {
        if slice.len() < Self::LEN {
            return Err(LenError {
                required_len: Self::LEN,
                len: slice.len(),
                len_source: LenSource::Slice,
                layer: Layer::UdpPayload,
                layer_start_offset: 0,
            });
        }

        let header = RipHeader {
            command: RipCommand(slice[0]),
            version: slice[1],
            reserved: [slice[2], slice[3]],
        };
        Ok((header, &slice[Self::LEN..]))
    }

    /// Serializes this header to its 4-byte on-the-wire representation.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        [
            self.command.0,
            self.version,
            self.reserved[0],
            self.reserved[1],
        ]
    }

    /// Writes this header to the given writer.
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    pub fn write<T: std::io::Write + Sized>(&self, writer: &mut T) -> Result<(), std::io::Error> {
        writer.write_all(&self.to_bytes())
    }
}
