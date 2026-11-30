//! L2CAP reassembly towards the host: the fragments the link layer received
//! (LLID 0b10 start, 0b01 continuation) gathered into the PDU the L2CAP basic
//! header announces (Core, Vol 3, Part A, 3.1), which the host gets whole in
//! one ACL packet.
//!
//! What does not make a PDU is dropped, never handed on: a start while a PDU
//! is gathered drops that PDU, a continuation without a start is dropped,
//! and so is a PDU longer than the host takes or than its header announces,
//! and one whose fragments came under different key generations. The link
//! goes on: the host never sees a fragment sequence it could take for a
//! broken link. Zephyr's host drops a stray start or continuation, and a PDU
//! longer than its buffer or its header, the same way (`conn.c`
//! `bt_acl_recv`); `TrouBLE` ends the link on a stray start or continuation
//! (`host.rs` `handle_acl`, `l2cap/sar.rs`).

use crate::{crypto, link::AclIn};

/// Longest PDU, with its basic header, that one ACL packet hands over:
/// `bt-hci`'s `ExternalController` reads each packet into 259 octets, its
/// header and 255 octets of data.
pub const PDU_MAX: usize = 255;
/// Longest PDU every host gets, whatever it announced with Host Buffer
/// Size: as long as the longest fragment of the data length extension, so a
/// PDU the central sends in one fragment always reaches the host.
const PDU_MIN_LIMIT: usize = 251;
/// The L2CAP basic header: length and channel.
const HEADER_LEN: usize = 4;

/// Where the gathering stands.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    /// A PDU waits for the host.
    Complete,
    /// Fragments of a PDU came, not all of it yet.
    Gathering,
    /// Nothing gathered.
    Idle,
}

/// The PDU being gathered, or one complete that waits for the host.
pub struct Reassembly {
    /// The PDU's octets so far, header first.
    bytes: [u8; PDU_MAX],
    /// The key generation its fragments came under.
    key:   u32,
    /// Octets gathered.
    len:   usize,
    /// Where the gathering stands.
    phase: Phase,
}

impl Reassembly {
    /// Drops what was gathered and overwrites it: it may be data received
    /// encrypted, keys among it.
    pub fn clear(&mut self) {
        if let Some(used) = self.bytes.get_mut(..self.len) {
            crypto::wipe(used);
        }
        self.key = 0;
        self.len = 0;
        self.phase = Phase::Idle;
    }

    /// Whether a complete PDU waits for the host: no fragment is taken until
    /// it is handed over or dropped.
    pub const fn is_complete(&self) -> bool { matches!(self.phase, Phase::Complete) }

    /// Nothing gathered.
    pub const fn new() -> Self { Self { bytes: [0; PDU_MAX], key: 0, len: 0, phase: Phase::Idle } }

    /// The complete PDU, header first, `None` while none waits.
    pub fn pdu(&self) -> Option<&[u8]> { self.bytes.get(..self.len).filter(|_| self.is_complete()) }

    /// Takes a received fragment towards a PDU of at most `limit` octets,
    /// the [`limit`] of the host. A complete PDU must have been handed over
    /// or dropped before.
    pub fn push(&mut self, acl: &AclIn, limit: usize) {
        if acl.start() {
            // A start drops a PDU still gathered.
            self.clear();
            self.key = acl.key();
            self.phase = Phase::Gathering;
        } else if self.phase != Phase::Gathering || acl.key() != self.key {
            // A continuation without a start, or one under another key than
            // the start: a PDU must not mix data the host learns of as
            // received before an encryption event with data received after
            // it.
            self.clear();
            return;
        } else {
            // A continuation of the PDU gathered.
        }
        let data = acl.payload();
        let end = self.len.saturating_add(data.len());
        let Some(target) = self.bytes.get_mut(self.len..end) else {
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
        if expected > limit || end > expected {
            // Longer than the host takes, or than its header announces.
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

/// The longest PDU the host gets when Host Buffer Size announced
/// `host_acl` octets of ACL data, 0 for none: at least [`PDU_MIN_LIMIT`],
/// at most [`PDU_MAX`]. The transport does not split a PDU for a host that
/// announced less, which still gets a PDU of one fragment.
pub const fn limit(host_acl: u16) -> usize { usize::from(host_acl).clamp(PDU_MIN_LIMIT, PDU_MAX) }
