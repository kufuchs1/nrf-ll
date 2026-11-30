//! HCI events in their wire form: the event code, the parameter length and
//! the parameters, little endian (Core, Vol 4, Part E, 5.4.4 and 7.7).

use crate::{
    link::{ConnectionParams, Info},
    pdu::Peer,
};

/// Longest event this side sends: the Command Complete event of Read Local
/// Supported Commands, with 70 octets.
pub const EVENT_MAX: usize = 72;

/// Event code: Disconnection Complete.
const DISCONNECTION_COMPLETE: u8 = 0x05;
/// Event code: Encryption Change (v1).
const ENCRYPTION_CHANGE: u8 = 0x08;
/// Event code: Read Remote Version Information Complete.
const REMOTE_VERSION_COMPLETE: u8 = 0x0C;
/// Event code: Command Complete.
const COMMAND_COMPLETE: u8 = 0x0E;
/// Event code: Command Status.
const COMMAND_STATUS: u8 = 0x0F;
/// Event code: Number Of Completed Packets.
const COMPLETED_PACKETS: u8 = 0x13;
/// Event code: Data Buffer Overflow.
const BUFFER_OVERFLOW: u8 = 0x1A;
/// Event code: Encryption Key Refresh Complete.
const KEY_REFRESH_COMPLETE: u8 = 0x30;
/// Event code: LE Meta event.
const LE_META: u8 = 0x3E;
/// Event code: Authenticated Payload Timeout Expired.
const PAYLOAD_TIMEOUT_EXPIRED: u8 = 0x57;
/// Event code: Encryption Change (v2).
const ENCRYPTION_CHANGE_V2: u8 = 0x59;

/// LE subevent: LE Connection Complete.
const LE_CONNECTION_COMPLETE: u8 = 0x01;
/// LE subevent: LE Connection Update Complete.
const LE_CONNECTION_UPDATE_COMPLETE: u8 = 0x03;
/// LE subevent: LE Read Remote Features Page 0 Complete.
const LE_REMOTE_FEATURES_COMPLETE: u8 = 0x04;
/// LE subevent: LE Long Term Key Request.
const LE_LTK_REQUEST: u8 = 0x05;
/// LE subevent: LE Remote Connection Parameter Request.
const LE_PARAMS_REQUEST: u8 = 0x06;
/// LE subevent: LE Data Length Change.
const LE_DATA_LENGTH_CHANGE: u8 = 0x07;
/// LE subevent: LE Enhanced Connection Complete (v1).
const LE_ENHANCED_CONNECTION_COMPLETE: u8 = 0x0A;
/// LE subevent: LE PHY Update Complete.
const LE_PHY_UPDATE_COMPLETE: u8 = 0x0C;
/// LE subevent: LE Advertising Set Terminated.
#[cfg(feature = "extended-advertising")]
const LE_ADVERTISING_SET_TERMINATED: u8 = 0x12;

/// Role in the connection complete events: peripheral.
const ROLE_PERIPHERAL: u8 = 0x01;
/// Address type of an identity the resolving list resolved: public identity
/// address. A random static identity is one more.
const RESOLVED_PUBLIC: u8 = 0x02;
/// The key size Encryption Change (v2) reports: the link layer always runs
/// with the full 16 octets of the session key.
const KEY_SIZE: u8 = 16;

/// One event, built in place.
#[derive(Clone, Copy)]
pub struct Packet {
    /// Event code, parameter length and parameters.
    bytes: [u8; EVENT_MAX],
    /// Octets used.
    len:   usize,
}

impl Packet {
    /// The event's octets: code, parameter length and parameters.
    pub const fn bytes(&self) -> &[u8] { self.bytes.get(..self.len).unwrap_or_default() }

    /// An LE Meta event with the subevent code `subevent`.
    const fn le(subevent: u8) -> Self { Self::new(LE_META).u8(subevent) }

    /// An event with the code `code` and no parameters yet.
    const fn new(code: u8) -> Self {
        let mut bytes = [0; EVENT_MAX];
        bytes[0] = code;
        Self { bytes, len: 2 }
    }

    /// Appends `octets`. An event never outgrows its buffer: the longest
    /// this module builds has 70 octets, and a command's return parameters
    /// are bounded by the commands that give them.
    const fn octets(mut self, octets: &[u8]) -> Self {
        let mut rest = octets;
        while let Some((&octet, tail)) = rest.split_first() {
            if let Some(slot) = self.bytes.get_mut(self.len) {
                *slot = octet;
                self.len = self.len.saturating_add(1);
            }
            rest = tail;
        }
        // The parameter length: everything after the code and itself.
        self.bytes[1] = self.len.saturating_sub(2).saturating_cast();
        self
    }

    /// Appends a 16-bit value.
    const fn u16(self, value: u16) -> Self { self.octets(&value.to_le_bytes()) }

    /// Appends an octet.
    const fn u8(self, value: u8) -> Self { self.octets(&[value]) }
}

/// The Command Complete event of `opcode` with the return parameters
/// `params`, which start with the status where the command has one. The
/// controller takes one command at a time (`Num_HCI_Command_Packets` 1).
pub const fn command_complete(opcode: u16, params: &[u8]) -> Packet {
    Packet::new(COMMAND_COMPLETE).u8(1).u16(opcode).octets(params)
}

/// The Command Status event of `opcode` with `status`.
pub const fn command_status(opcode: u16, status: u8) -> Packet {
    Packet::new(COMMAND_STATUS).u8(status).u8(1).u16(opcode)
}

/// Data Buffer Overflow of the ACL buffers.
pub const fn buffer_overflow() -> Packet { Packet::new(BUFFER_OVERFLOW).u8(0x01) }

/// Number Of Completed Packets for one handle.
pub const fn completed_packets(handle: u16, count: u16) -> Packet {
    Packet::new(COMPLETED_PACKETS).u8(1).u16(handle).u16(count)
}

/// LE Connection Complete or LE Enhanced Connection Complete (v1) for the
/// link `info` describes, under `handle`.
///
/// The peer address is the identity if the resolving list resolved the
/// central's address, as types 0x02 and 0x03 in the enhanced event and as
/// the identity's own type in the legacy one, which has no room for the
/// address on the air. The enhanced event carries our resolvable private
/// address, if the central connected to one, and the central's, if it was
/// resolved; zero otherwise (Core, Vol 4, Part E, 7.7.65.10).
pub const fn connection_complete(handle: u16, info: &Info, enhanced: bool) -> Packet {
    let (peer_type, peer) = match info.identity {
        Some(identity) if enhanced => (RESOLVED_PUBLIC.saturating_add(u8::from(identity.random)), identity),
        Some(identity) => (u8::from(identity.random), identity),
        None => (u8::from(info.peer.random), info.peer),
    };
    let head = Packet::le(if enhanced { LE_ENHANCED_CONNECTION_COMPLETE } else { LE_CONNECTION_COMPLETE })
        .u8(0)
        .u16(handle)
        .u8(ROLE_PERIPHERAL)
        .u8(peer_type)
        .octets(&peer.address);
    let with_addresses = if enhanced {
        let local = if is_private(info.local) { info.local.address } else { [0; 6] };
        let peer_rpa = if info.identity.is_some() { info.peer.address } else { [0; 6] };
        head.octets(&local).octets(&peer_rpa)
    } else {
        head
    };
    with_addresses.u16(info.params.interval).u16(info.params.latency).u16(info.params.timeout).u8(info.central_accuracy)
}

/// A connection complete event that reports a failure, such as the end of
/// high duty cycle directed advertising (Advertising Timeout, 0x3C): every
/// field but the status zero.
#[cfg(not(feature = "extended-advertising"))]
pub const fn connection_failed(status: u8, enhanced: bool) -> Packet {
    let event = Packet::le(if enhanced { LE_ENHANCED_CONNECTION_COMPLETE } else { LE_CONNECTION_COMPLETE }).u8(status);
    if enhanced { event.octets(&[0; 29]) } else { event.octets(&[0; 17]) }
}

/// LE Advertising Set Terminated of the set `set`: with status 0 for a
/// connection under `handle`, or with the error that ended the set.
#[cfg(feature = "extended-advertising")]
pub const fn set_terminated(status: u8, set: u8, handle: u16) -> Packet {
    Packet::le(LE_ADVERTISING_SET_TERMINATED).u8(status).u8(set).u16(handle).u8(0)
}

/// LE Connection Update Complete.
pub const fn connection_update(status: u8, handle: u16, params: ConnectionParams) -> Packet {
    Packet::le(LE_CONNECTION_UPDATE_COMPLETE)
        .u8(status)
        .u16(handle)
        .u16(params.interval)
        .u16(params.latency)
        .u16(params.timeout)
}

/// LE Data Length Change: transmit octets and time, receive octets and time.
pub const fn data_length(handle: u16, lengths: [u16; 4]) -> Packet {
    let [tx_octets, tx_time, rx_octets, rx_time] = lengths;
    Packet::le(LE_DATA_LENGTH_CHANGE).u16(handle).u16(tx_octets).u16(tx_time).u16(rx_octets).u16(rx_time)
}

/// Disconnection Complete.
pub const fn disconnection(handle: u16, reason: u8) -> Packet {
    Packet::new(DISCONNECTION_COMPLETE).u8(0).u16(handle).u8(reason)
}

/// Encryption Change, v1 or with the key size v2.
pub const fn encryption_change(status: u8, handle: u16, on: bool, v2: bool) -> Packet {
    let event =
        Packet::new(if v2 { ENCRYPTION_CHANGE_V2 } else { ENCRYPTION_CHANGE }).u8(status).u16(handle).u8(u8::from(on));
    if v2 { event.u8(KEY_SIZE) } else { event }
}

/// Whether `address` is a resolvable private address: random, with the two
/// most significant bits 0b01.
const fn is_private(address: Peer) -> bool {
    let [.., top] = address.address;
    address.random && top & 0xC0 == 0x40
}

/// Encryption Key Refresh Complete.
pub const fn key_refresh(status: u8, handle: u16) -> Packet { Packet::new(KEY_REFRESH_COMPLETE).u8(status).u16(handle) }

/// LE Long Term Key Request.
pub const fn ltk_request(handle: u16, rand: [u8; 8], ediv: u16) -> Packet {
    Packet::le(LE_LTK_REQUEST).u16(handle).octets(&rand).u16(ediv)
}

/// LE Remote Connection Parameter Request: interval range, latency and
/// timeout.
pub const fn params_request(handle: u16, fields: [u16; 4]) -> Packet {
    let [interval_min, interval_max, latency, timeout] = fields;
    Packet::le(LE_PARAMS_REQUEST).u16(handle).u16(interval_min).u16(interval_max).u16(latency).u16(timeout)
}

/// Authenticated Payload Timeout Expired.
pub const fn payload_timeout(handle: u16) -> Packet { Packet::new(PAYLOAD_TIMEOUT_EXPIRED).u16(handle) }

/// LE PHY Update Complete.
pub const fn phy_update(status: u8, handle: u16, tx: u8, rx: u8) -> Packet {
    Packet::le(LE_PHY_UPDATE_COMPLETE).u8(status).u16(handle).u8(tx).u8(rx)
}

/// LE Read Remote Features Page 0 Complete.
pub const fn remote_features(status: u8, handle: u16, features: [u8; 8]) -> Packet {
    Packet::le(LE_REMOTE_FEATURES_COMPLETE).u8(status).u16(handle).octets(&features)
}

/// Read Remote Version Information Complete: version, company identifier
/// and subversion as the central's `LL_VERSION_IND` carries them.
pub const fn remote_version(handle: u16, version: [u8; 5]) -> Packet {
    Packet::new(REMOTE_VERSION_COMPLETE).u8(0).u16(handle).octets(&version)
}
