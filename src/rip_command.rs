/// Command field in a RIP / RIPng header (byte 0).
#[derive(Copy, Clone, Default, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RipCommand(pub u8);

impl RipCommand {
    /// A request for the responding system to send all or part of its routing table.
    pub const REQUEST: RipCommand = RipCommand(1);

    /// A message containing all or part of the sender's routing table.
    pub const RESPONSE: RipCommand = RipCommand(2);
}
