use etherparse::{
    err::{Layer, LenError},
    LenSource,
};

use crate::{RipCommand, RIPNG_VERSION_1};

/// 4-byte header of a RIPng packet (RFC 2080 §2.1, UDP port 521).
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |  command (1)  |  version (1)  |       must be zero (2)        |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RipngHeader {
    /// RIPng command (`1` = Request, `2` = Response).
    pub command: RipCommand,
    /// RIPng version (1 per RFC 2080).
    pub version: u8,
    /// Reserved bytes (must be `[0, 0]`).
    pub reserved: [u8; 2],
}

impl RipngHeader {
    /// Serialized length of a [`RipngHeader`] in bytes.
    pub const LEN: usize = 4;

    /// Constructs a new [`RipngHeader`] with `version = 1` and `reserved = [0, 0]`.
    #[inline]
    pub const fn new(command: RipCommand) -> RipngHeader {
        RipngHeader {
            command,
            version: RIPNG_VERSION_1,
            reserved: [0, 0],
        }
    }

    /// Reads a [`RipngHeader`] from a slice, returning the header and remaining payload bytes.
    pub fn from_slice(slice: &[u8]) -> Result<(RipngHeader, &[u8]), LenError> {
        if slice.len() < Self::LEN {
            return Err(LenError {
                required_len: Self::LEN,
                len: slice.len(),
                len_source: LenSource::Slice,
                layer: Layer::UdpPayload,
                layer_start_offset: 0,
            });
        }

        let header = RipngHeader {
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
