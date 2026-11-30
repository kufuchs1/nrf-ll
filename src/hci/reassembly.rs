//! L2CAP reassembly towards the host: the fragments the link layer received
//! (LLID 0b10 start, 0b01 continuation) gathered into the PDU the L2CAP basic
//! header announces (Core, Vol 3, Part A, 3.1), which the host gets whole,
//! in as many ACL packets as its packet length asks for (Core, Vol 4, Part
//! E, 7.3.39), back to back.
//!
//! What does not make a PDU is dropped, never handed on: a start while a PDU
//! is gathered drops that PDU, a continuation without a start is dropped,
//! and so is a PDU longer than the transport gathers or than its header
//! announces. The link goes on: the host never sees a fragment sequence it
//! could take for a broken link. Zephyr's host drops a stray start or
//! continuation, and a PDU longer than its buffer or its header, the same
//! way (`conn.c` `bt_acl_recv`); `TrouBLE` ends the link on a stray start or
//! continuation (`host.rs` `handle_acl`, `l2cap/sar.rs`).
//!
//! A PDU whose fragments came under different key generations, which the
//! specification allows as the central only finishes its current LL PDU
//! before it starts the encryption (Core, Vol 6, Part B, 5.1.3.1), takes the
//! lowest: the host gets it as data received before the encryption event,
//! never as data of the new key, as nrf-ble's host took it.

use crate::{crypto, link::AclIn};

/// Longest data of one ACL packet for the host: `bt-hci`'s
/// `ExternalController` reads each packet into 259 octets, its header and
/// 255 octets of data.
pub const HOST_PACKET_MAX: usize = 255;
/// Longest ACL packet data every host gets, whatever it announced with Host
/// Buffer Size: as long as the longest fragment of the data length
/// extension, so a PDU the central sends in one fragment reaches the host
/// in one packet.
const HOST_PACKET_MIN: usize = 251;
/// The L2CAP basic header: length and channel.
const HEADER_LEN: usize = 4;

/// Where the gathering stands.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    /// A PDU waits for the host, or the rest of it.
    Complete,
    /// Fragments of a PDU came, not all of it yet.
    Gathering,
    /// Nothing gathered.
    Idle,
}

/// The PDU being gathered, or one complete that waits for the host: of up
/// to `PDU` octets with its basic header.
pub struct Reassembly<const PDU: usize> {
    /// The PDU's octets so far, header first.
    bytes:  [u8; PDU],
    /// Octets of the complete PDU the host already got.
    handed: usize,
    /// The lowest key generation its fragments came under.
    key:    u32,
    /// Octets gathered.
    len:    usize,
    /// Where the gathering stands.
    phase:  Phase,
}

impl<const PDU: usize> Reassembly<PDU> {
    /// Drops what was gathered and overwrites it: it may be data received
    /// encrypted, keys among it.
    pub fn clear(&mut self) {
        if let Some(used) = self.bytes.get_mut(..self.len) {
            crypto::wipe(used);
        }
        self.handed = 0;
        self.key = 0;
        self.len = 0;
        self.phase = Phase::Idle;
    }

    /// Whether a PDU whose key generation `keys`, the last the host learned
    /// of, covers is still gathered: an encryption event that announces
    /// the next key waits for it.
    pub const fn gathers(&self, keys: u32) -> bool { matches!(self.phase, Phase::Gathering) && self.key <= keys }

    /// Marks `octets` of the complete PDU handed over, as
    /// [`Self::next_packet`] gave them; once the last are, overwrites the
    /// PDU.
    pub fn handed(&mut self, octets: usize) {
        self.handed = self.handed.saturating_add(octets);
        if self.handed >= self.len {
            self.clear();
        }
    }

    /// Whether a complete PDU waits for the host: no fragment is taken until
    /// it is handed over or dropped.
    pub const fn is_complete(&self) -> bool { matches!(self.phase, Phase::Complete) }

    /// Nothing gathered.
    pub const fn new() -> Self { Self { bytes: [0; PDU], handed: 0, key: 0, len: 0, phase: Phase::Idle } }

    /// The next ACL packet of the complete PDU for a host that takes
    /// `host_acl` octets of data in one packet ([`packet_len`]): whether it
    /// is the PDU's first, and its octets; `None` while none waits.
    pub fn next_packet(&self, host_acl: u16) -> Option<(bool, &[u8])> {
        let end = self.handed.saturating_add(packet_len(host_acl)).min(self.len);
        let octets = self.bytes.get(self.handed..end).filter(|_| self.is_complete())?;
        Some((self.handed == 0, octets))
    }

    /// Takes a received fragment towards a PDU of at most `PDU` octets. A
    /// complete PDU must have been handed over or dropped before.
    pub fn push(&mut self, acl: &AclIn) {
        if acl.start() {
            // A start drops a PDU still gathered.
            self.clear();
            self.key = acl.key();
            self.phase = Phase::Gathering;
        } else if self.phase == Phase::Gathering {
            // A continuation of the PDU gathered: under a later key than
            // its start, the PDU stays data of the earlier one.
            self.key = self.key.min(acl.key());
        } else {
            // A continuation without a start.
            self.clear();
            return;
        }
        let data = acl.payload();
        let end = self.len.saturating_add(data.len());
        let Some(target) = self.bytes.get_mut(self.len..end) else {
            // Longer than the transport gathers.
            self.clear();
            return;
        };
        target.copy_from_slice(data);
        self.len = end;
        let Some(&[low, high, _, _]) = self.bytes.first_chunk::<HEADER_LEN>().filter(|_| end >= HEADER_LEN) else {
            // The header continues in the next fragment.
            return;
        };
        let expected = HEADER_LEN.saturating_add(usize::from(u16::from_le_bytes([low, high])));
        if expected > PDU || end > expected {
            // Longer than the transport gathers, or than its header
            // announces.
            self.clear();
        } else if end == expected {
            self.phase = Phase::Complete;
        } else {
            // More fragments to come.
        }
    }

    /// Whether a complete PDU waits whose key generation `keys`, the last
    /// the host learned of, covers.
    pub const fn ready(&self, keys: u32) -> bool { self.is_complete() && self.key <= keys }
}

/// The octets of ACL data in each packet for a host that announced
/// `host_acl` with Host Buffer Size, 0 for none: at least
/// [`HOST_PACKET_MIN`], at most [`HOST_PACKET_MAX`]. A PDU longer goes in
/// more packets.
pub const fn packet_len(host_acl: u16) -> usize { usize::from(host_acl).clamp(HOST_PACKET_MIN, HOST_PACKET_MAX) }
