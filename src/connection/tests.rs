//! Regression tests for the actual link state machine, without radio MMIO.

extern crate alloc;

/// The answer path against a central that follows the specification.
mod central;
/// Random and mutated PDUs from the central.
mod fuzz;
/// The central's unknown responses to procedures of ours.
mod unknown;

use super::{encryption::KeyLookup, *};
#[cfg(feature = "hci")] use crate::hci::Hci;
use crate::{
    channel::Hopping,
    link::{self, Epoch, Link, ParamRange},
    pdu::BUFFER_LEN,
};
use alloc::{vec, vec::Vec};
use core::{iter::from_fn, ops::RangeInclusive, pin::Pin};

/// The connection request of the tests' connections: `CONNECT_IND`
/// parameters, window offset 0 and size 1.
const REQUEST: ConnectInd = ConnectInd {
    access_address:   0x9A32_8370,
    channel_map:      [0xFF, 0xFF, 0xFF, 0xFF, 0x1F],
    crc_init:         1,
    csa2:             false,
    hop:              5,
    initiator:        [1; 6],
    initiator_random: false,
    interval:         12,
    latency:          0,
    sca:              0,
    sca_ppm:          500,
    timeout:          600,
    win_offset:       0,
    win_size:         1,
};

/// Our procedures an `LL_UNKNOWN_RSP` of the central ends, by the opcode of
/// the PDU it names.
const OURS: [u8; 5] = [OP_PERIPHERAL_FEATURE_REQ, OP_PHY_REQ, OP_LENGTH_REQ, OP_CONNECTION_PARAM_REQ, OP_PING_REQ];

/// The phases of the encryption start and pause procedures, in each of
/// which a refusal of the central (`LL_UNKNOWN_RSP`, `LL_REJECT_EXT_IND`,
/// `LL_REJECT_IND`), as the phase receives it, plain or encrypted, may end a
/// procedure of ours.
const TAKES_REFUSAL: [Phase; 7] = [
    Phase::AwaitingEntropy(KeyLookup { ediv: [0; 2], rand: [0; 8] }),
    Phase::AwaitingKey(KeyLookup { ediv: [0; 2], rand: [0; 8] }, true),
    Phase::Starting,
    Phase::AwaitingStartResponse,
    Phase::Pausing,
    Phase::AwaitingPauseResponse,
    Phase::Paused,
];

/// What a test sets up on a connection before the central's PDU comes.
type Prepare = fn(&mut Connection);

/// The steps of a connection that the tests take one at a time.
impl Connection {
    /// The acknowledgement of our PDU alone.
    fn acknowledge(&mut self, header: u8, _shared: &Shared) {
        if let (Some(acked), _) = self.ack_fast(header) {
            self.after_ack(acked);
        }
    }

    /// Prepares the next PDU and puts it on the air at once, as the first
    /// answer of a link does.
    fn load_next(&mut self, shared: &Shared) {
        self.prepare_next(shared);
        if self.abort.is_none() {
            if self.next_ready {
                self.commit_next();
            } else {
                self.commit_empty();
            }
        }
    }

    /// The steps of `Connection::respond` that need no radio: the room
    /// counted, the packet validated and taken, and the acknowledgement of
    /// ours with what it completes. Returns whether the packet was new.
    fn receive(&mut self, header: u8, len: u8, mic_ok: bool, address: u32, shared: &Shared) -> Option<bool> {
        self.prepare_room(shared);
        let decision = self.decide(Some((header, len, mic_ok)), At(address), false, shared)?;
        if let Some(acked) = decision.acked {
            self.after_ack(acked);
        }
        Some(!decision.duplicate)
    }
}

/// What the central's packets do at an event in these tests.
#[derive(Clone, Copy)]
enum Air {
    /// A packet with a CRC error.
    Corrupt,
    /// An empty PDU with a valid CRC.
    Heard,
    /// Nothing.
    Silent,
}

/// Fills the host's event queue.
fn fill(shared: &Shared) { while shared.try_push_event(Event::PayloadTimeout) {} }

/// Takes the events queued for the host and counts them.
fn queued(shared: &Shared) -> usize { from_fn(|| shared.take_event()).count() }

/// A new connection. It is built in a critical section, which a test that
/// changes the sleep clock all tests share holds meanwhile.
fn connection() -> Connection { critical_section::with(|_| new_connection()) }

fn new_connection() -> Connection { Connection::new(&REQUEST, 100, Setup::LEGACY) }

#[test]
fn the_transmit_window_and_the_phy_follow_the_setup() {
    let window = |link: &Connection| match link.expect {
        Expect::Window { start, size } => Some((start, size)),
        Expect::Anchor => None,
    };
    let phys = |link: &Connection| [link.phy, link.tx_phy, link.next_tx_phy];
    // After a CONNECT_IND: 1.25 ms after the end at 100 us, then the window
    // offset 0; one unit of 1.25 ms wide; LE 1M.
    let legacy = connection();
    assert_eq!(window(&legacy), Some((At(1350), Micros(1250))));
    assert!(phys(&legacy) == [Phy::M1; 3]);
    // Another delay, a window offset of 3 units and LE 2M.
    let setup = Setup { phy: Phy::M2, window_delay_us: 2500 };
    let request = ConnectInd { win_offset: 3, ..REQUEST };
    let other = critical_section::with(|_| Connection::new(&request, 100, setup));
    assert_eq!(window(&other), Some((At(6350), Micros(1250))));
    assert!(phys(&other) == [Phy::M2; 3]);
}

#[cfg(feature = "extended-advertising")]
#[test]
fn a_connection_from_an_aux_connect_req_starts_2_5_ms_later_with_csa2_on_the_secondary_phy() {
    use crate::{advertiser::extended::SECONDARY_PHYS, pdu::Peer};
    // The request as it comes on air: AUX_CONNECT_REQ from a public central
    // to a static random advertiser, ChSel 0 as it is reserved, window
    // offset 3 and size 1, interval 12, hop 5.
    let advertiser = Peer::new([1, 2, 3, 4, 5, 0xC6], true);
    let mut pdu = [0_u8; 36];
    pdu[0] = 0x05 | 0x80;
    pdu[1] = 34;
    pdu[2..8].copy_from_slice(&[1; 6]);
    pdu[8..14].copy_from_slice(&advertiser.address);
    pdu[14..18].copy_from_slice(&0x9A32_8370_u32.to_le_bytes());
    pdu[18] = 1;
    pdu[21] = 1;
    pdu[22..24].copy_from_slice(&3_u16.to_le_bytes());
    pdu[24] = 12;
    pdu[28..30].copy_from_slice(&600_u16.to_le_bytes());
    pdu[30..35].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0x1F]);
    pdu[35] = 5;
    let request = assert_some!(ConnectInd::parse_aux(&pdu, advertiser));
    assert!(request.csa2 && request.win_offset == 3);
    for phy in SECONDARY_PHYS {
        // The request ended at 100 us: the transmit window opens 2500 us
        // later plus 3 units of 1250 us, one unit wide.
        let link = critical_section::with(|_| Connection::new(&request, 100, Setup::aux(phy)));
        assert!(matches!(link.expect, Expect::Window { start: At(6350), size: Micros(1250) }));
        // Channel selection algorithm 2 from the access address, whatever
        // ChSel said: the identifier is its two halves XORed, 0x9A32 ^ 0x8370.
        assert!(matches!(link.hopping, Hopping::Csa2 { identifier: 0x1942 }));
        // Both ways on the secondary channel's PHY.
        assert!([link.phy, link.tx_phy, link.next_tx_phy] == [phy; 3]);
    }
    // A CONNECT_IND keeps the legacy setup: 1.25 ms, LE 1M.
    assert!(Setup::LEGACY.window_delay_us == 1250 && Setup::LEGACY.phy == Phy::M1);
    assert_eq!(Setup::aux(Phy::M1).window_delay_us, 2500);
}

#[test]
fn the_extended_advertising_feature_bit_follows_the_feature() {
    // Bit 12 (Core, Vol 6, Part B, 4.6): LE Extended Advertising, octet 1.
    assert_eq!(FEATURES[1] & 0x10 != 0, cfg!(feature = "extended-advertising"));
    // Bit 11: LE Coded, with the feature `coded-phy`.
    assert_eq!(FEATURES[1] & 0x08 != 0, cfg!(feature = "coded-phy"));
    // The rest of octet 1: LE 2M where the radio has it, CSA #2.
    assert_eq!(FEATURES[1] & !0x18, if cfg!(feature = "nrf51") { 0x40 } else { 0x41 });
}

#[test]
fn version_indication_is_queued_only_once_per_connection() {
    let mut link = connection();
    let version = [OP_VERSION_IND, 0x0B, 0, 0, 0, 0];
    link.handle_control(&version, false);
    assert_eq!(link.queue.len(), 1);
    assert_eq!(assert_some!(link.queue.front()).data[0], OP_VERSION_IND);
    link.queue.clear();
    for _ in 0_i32..10_i32 {
        link.handle_control(&version, false);
    }
    assert!(link.queue.is_empty());
    assert_eq!(link.abort, None);
}

#[test]
fn unanswered_control_procedures_end_the_link_despite_keepalives() {
    let shared = Shared::new();
    for procedure in 0_i32..3_i32 {
        let mut link = connection();
        link.establishment_deadline = None;
        match procedure {
            0_i32 => link.features_request = Request::Requested(At(1000)),
            1_i32 => link.phy_request = Request::Requested(At(1000)),
            _ => link.param_request = Some(At(1000)),
        }
        link.last_valid = At(999);
        link.start_procedures(At(999), &shared);
        assert_eq!(link.abort, None);
        link.start_procedures(At(1000), &shared);
        assert!(matches!(link.ended(At(1000)), Some(Ended::Error(ERROR_RESPONSE_TIMEOUT))));
    }
    let mut link = connection();
    link.features_request = Request::Requested(At(5));
    link.start_procedures(At(u32::MAX), &shared);
    assert_eq!(link.abort, None);
    link.start_procedures(At(5), &shared);
    assert_eq!(link.abort, Some(ERROR_RESPONSE_TIMEOUT));
}

#[test]
fn keepalive_packets_cannot_extend_a_local_disconnect_deadline() {
    let mut link = connection();
    link.establishment_deadline = None;
    link.terminate = Some((0x13, Termination::Queued));
    link.terminate_deadline = Some(At(1000));
    link.last_valid = At(999);
    assert!(link.ended(At(999)).is_none());
    assert!(matches!(link.ended(At(1000)), Some(Ended::Local(0x13))));
    link.terminate_deadline = Some(At(5));
    assert!(link.ended(At(u32::MAX)).is_none());
    assert!(matches!(link.ended(At(5)), Some(Ended::Local(0x13))));
}

#[test]
fn first_valid_packet_replaces_the_short_establishment_deadline() {
    let mut link = connection();
    let deadline = assert_some!(link.establishment_deadline);
    assert!(matches!(link.ended(deadline), Some(Ended::Error(ERROR_FAILED_TO_ESTABLISH))));
    assert_eq!(link.receive(Llid::Continuation.bits(), 0, true, 1000, &Shared::new()), Some(true));
    assert!(link.establishment_deadline.is_none());
    assert!(link.ended(deadline).is_none());
}

#[test]
fn before_the_first_packet_only_the_establishment_deadline_ends_the_link() {
    let shared = Shared::new();
    let mut link = connection();
    // A supervision timeout of two intervals, shorter than the six
    // intervals the central has for its first packet.
    link.timeout = link.interval.saturating_mul(2);
    let supervision = link.last_valid.after(link.timeout);
    let deadline = link.establishment_deadline.unwrap_or(At::ZERO);
    assert!(supervision.ahead_of(deadline).is_none());
    assert!(link.ended(supervision).is_none());
    assert!(link.ended(deadline.before(Micros(1))).is_none());
    assert!(matches!(link.ended(deadline), Some(Ended::Error(ERROR_FAILED_TO_ESTABLISH))));
    // A batch of skipped events would not stop at the supervision timeout
    // either.
    assert_eq!(link.next_deadline(link.last_valid, &shared), deadline);
    // From the first packet on the supervision timeout runs.
    let first = deadline.before(Micros(1000));
    assert_eq!(link.receive(Llid::Continuation.bits(), 0, true, first.0, &shared), Some(true));
    assert_eq!(link.next_deadline(first, &shared), first.after(link.timeout));
    assert!(link.ended(first.after(link.timeout).before(Micros(1))).is_none());
    assert!(matches!(link.ended(first.after(link.timeout)), Some(Ended::Lost)));
}

#[test]
fn encryption_deadline_is_not_refreshed_by_received_traffic() {
    let mut link = connection();
    link.establishment_deadline = None;
    link.procedure_deadline = Some(At(1000));
    link.last_valid = At(999);
    assert!(link.ended(At(999)).is_none());
    assert!(matches!(link.ended(At(1000)), Some(Ended::Error(ERROR_RESPONSE_TIMEOUT))));
    link.abort = Some(ERROR_MIC_FAILURE);
    assert!(matches!(link.ended(At(1000)), Some(Ended::Error(ERROR_MIC_FAILURE))));
}

#[test]
fn unsolicited_start_response_never_enables_encryption() {
    for encrypted in [false, true] {
        let mut link = connection();
        link.handle_control(&[OP_START_ENC_RSP], encrypted);
        assert!(link.encryption.phase == Phase::Plain);
        assert_eq!(link.abort, Some(ERROR_PDU_NOT_ALLOWED));
    }
}

#[test]
fn security_notification_survives_host_queue_pressure() {
    let full = Shared::new();
    fill(&full);
    let mut link = connection();
    link.encryption.phase = Phase::AwaitingStartResponse;
    link.handle_control(&[OP_START_ENC_RSP], true);
    link.process(&full);
    assert_eq!(link.encryption_change, Some((0, true, false)));
    let available = Shared::new();
    link.process(&available);
    assert_eq!(link.encryption_change, None);
    assert_eq!(available.take_event(), Some(Event::Encryption { on: true, refresh: false, status: 0 }));
    assert_eq!(queued(&available), 0);
}

#[test]
fn start_response_requires_an_encrypted_received_packet() {
    let mut link = connection();
    link.encryption.phase = Phase::AwaitingStartResponse;
    link.handle_control(&[OP_START_ENC_RSP], false);
    assert!(link.encryption.phase == Phase::AwaitingStartResponse);
    assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
}

#[test]
fn authenticated_start_response_completes_only_the_expected_procedure() {
    let mut link = connection();
    link.encryption.phase = Phase::AwaitingStartResponse;
    link.procedure_deadline = Some(At(1000));
    link.handle_control(&[OP_START_ENC_RSP], true);
    assert!(link.encryption.phase == Phase::Encrypted);
    assert_eq!(link.procedure_deadline, None);
    assert_eq!(link.abort, None);
}

#[test]
fn repeated_encryption_requests_cannot_reset_session_state() {
    let lookup = KeyLookup { ediv: [0; 2], rand: [0; 8] };
    for phase in [Phase::AwaitingKey(lookup, true), Phase::Starting, Phase::AwaitingStartResponse, Phase::Encrypted] {
        let mut link = connection();
        link.encryption.phase = phase;
        link.encryption.rx_counter = 42;
        link.handle_control(&[OP_ENC_REQ; 23], true);
        // Unexpected during the procedure, not allowed once it is over.
        let error = if phase == Phase::Encrypted { ERROR_PDU_NOT_ALLOWED } else { ERROR_MIC_FAILURE };
        assert_eq!(link.abort, Some(error));
        assert_eq!(link.encryption.rx_counter, 42);
    }
}

#[test]
fn bad_mic_cannot_acknowledge_acl_or_move_sequence_numbers() {
    let mut link = connection();
    link.encryption.phase = Phase::Encrypted;
    link.tx_kind = TxKind::Acl;
    let shared = Shared::new();
    assert_eq!(link.receive(Llid::Start.bits() | NESN, 5, false, 999, &shared), None);
    assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
    assert!(!link.seq.sn && !link.seq.nesn && !link.seq.received);
    assert_eq!(link.completed, 0);
    assert_eq!(link.last_valid, At(100));
}

#[test]
fn unverified_new_payloads_never_change_receive_sequence_state() {
    let shared = Shared::new();
    for header in 0..=u8::MAX {
        for len in 1..=u8::MAX {
            let mut link = connection();
            link.encryption.phase = Phase::Encrypted;
            link.tx_kind = TxKind::Acl;
            let result = link.receive(header, len, false, 999, &shared);
            assert_ne!(result, Some(true), "header={header:#x}, len={len}");
            assert!(!link.seq.nesn && !link.seq.received);
            let acknowledged = result == Some(false) && header & NESN != 0;
            assert_eq!(link.seq.sn, acknowledged);
            assert_eq!(link.completed, u16::from(acknowledged));
            // Only a retransmission keeps the link alive.
            assert_eq!(link.last_valid, At(if result == Some(false) { 999 } else { 100 }));
            assert_eq!(link.encryption.rx_counter, 0);
        }
    }
}

#[test]
fn encrypted_retransmission_acknowledges_tx_without_consuming_rx_nonce() {
    let mut link = connection();
    link.encryption.phase = Phase::Encrypted;
    link.seq.nesn = true;
    link.tx_kind = TxKind::Acl;
    assert_eq!(link.receive(Llid::Start.bits() | NESN, 5, false, 999, &Shared::new()), Some(false));
    assert_eq!(link.abort, None);
    assert!(link.seq.sn && link.seq.nesn && !link.seq.received);
    assert_eq!(link.completed, 1);
    // It shows the central is there, which keeps the link alive.
    assert_eq!(link.last_valid, At(999));
    assert!(link.payload_timer.is_none());
    assert_eq!(link.encryption.rx_counter, 0);
}

#[test]
fn new_authenticated_packet_acknowledges_acl() {
    let mut link = connection();
    link.encryption.phase = Phase::Encrypted;
    link.tx_kind = TxKind::Acl;
    assert_eq!(link.receive(Llid::Start.bits() | NESN, 5, true, 999, &Shared::new()), Some(true));
    assert!(link.seq.sn && link.seq.nesn && link.seq.received);
    assert_eq!(link.completed, 1);
    assert_eq!(link.last_valid, At(999));
}

#[test]
fn malformed_data_packets_fail_closed() {
    // Payloads up to the receive buffer's octets, whatever the negotiated
    // length; with a MIC no length field can exceed it. The reserved LLID is
    // dropped instead, but not past the length limit.
    let plain = ACL_MAX.strict_add(1);
    let sealed = plain.strict_add(MIC_LEN);
    for (header, octets, encrypted) in [(2, plain, false), (0, plain, false), (3, plain, false), (2, sealed, true)] {
        // A sealed length the length field cannot hold cannot arrive.
        let Ok(len) = u8::try_from(octets) else { continue };
        let mut link = connection();
        link.encryption.phase = if encrypted { Phase::Encrypted } else { Phase::Plain };
        assert_eq!(link.receive(header, len, true, 999, &Shared::new()), None);
        assert_eq!(link.abort, Some(ERROR_INVALID_PARAMETERS));
        assert!(!link.seq.received && !link.seq.sn && !link.seq.nesn);
    }
}

/// Receives the PDU of `header` and `payload` on `link` and processes it.
/// Returns whether it was taken as new.
fn receive_pdu(link: &mut Connection, header: u8, payload: &[u8], shared: &Shared) -> Option<bool> {
    let mut rx = PacketBuffer::ZERO;
    rx.0[0] = header;
    rx.0[1] = u8::try_from(payload.len()).ok()?;
    rx.0.get_mut(DATA_HEADER_LEN..DATA_HEADER_LEN.strict_add(payload.len()))?.copy_from_slice(payload);
    let taken = link.receive(header, rx.0[1], true, 999, shared)?;
    if link.seq.received {
        link.stash(&rx, false, shared);
    }
    link.process(shared);
    Some(taken)
}

/// A PDU without payload carries no MIC on an encrypted link, whatever its
/// LLID (Core, Vol 6, Part B, 2.4): a Start, a Control or a reserved one is
/// acknowledged and dropped like the empty PDU, as Zephyr's `isr_rx_pdu`
/// enqueues only a PDU with a payload. It uses no CCM counter, takes no room,
/// reaches neither the host nor the control procedures, and ends the link in
/// no encryption phase.
#[test]
fn pdus_without_payload_are_acknowledged_and_dropped_in_every_phase() {
    let lookup = KeyLookup { ediv: [0; 2], rand: [0; 8] };
    let phases = [
        Phase::Plain,
        Phase::Encrypted,
        Phase::AwaitingEntropy(lookup),
        Phase::AwaitingKey(lookup, true),
        Phase::AwaitingPauseResponse,
        Phase::AwaitingStartResponse,
        Phase::Paused,
        Phase::Pausing,
        Phase::Starting,
    ];
    for (index, phase) in phases.into_iter().enumerate() {
        for header in [0, Llid::Continuation.bits(), Llid::Start.bits(), Llid::Control.bits()] {
            let shared = Shared::new();
            let mut link = connection();
            link.encryption.phase = phase;
            link.encryption.rx_counter = 7;
            link.prepare_room(&shared);
            let room = (link.room.acl, link.room.control);
            let mut rx = PacketBuffer::ZERO;
            rx.0[0] = header;
            assert_eq!(link.receive(header, 0, false, 999, &shared), Some(true), "{index} {header}");
            assert_eq!(link.abort, None, "{index} {header}");
            assert!(link.seq.nesn && link.seq.received, "acknowledged");
            assert_eq!((link.room.acl, link.room.control), room, "takes no room");
            link.stash(&rx, phase.rx_on(), &shared);
            link.process(&shared);
            assert_eq!(link.abort, None, "{index} {header}");
            assert_eq!(link.encryption.rx_counter, 7);
            assert!(link.pending.is_empty() && link.queue.is_empty(), "{index} {header}");
            assert!(shared.take_acl_in().is_none(), "{index} {header}");
            assert!(link.encryption.phase == phase);
        }
    }
}

/// A Control PDU without payload changes nothing that follows: unlike one
/// with an opcode, it leaves the event open for the central's next packet.
#[test]
fn an_empty_control_pdu_keeps_the_event_open() {
    let shared = Shared::new();
    let mut link = connection();
    link.prepare_room(&shared);
    let decision = assert_some!(link.decide(Some((Llid::Control.bits() | MD, 0, true)), At(1000), true, &shared));
    assert!(decision.follow.more);
    assert_eq!(link.abort, None);
    // One with an opcode closes it.
    let mut other = connection();
    other.prepare_room(&shared);
    let closing = assert_some!(other.decide(Some((Llid::Control.bits() | MD, 1, true)), At(1000), true, &shared));
    assert!(!closing.follow.more);
}

/// Two data PDUs in one event fill the host's receive queue, so the next
/// event is prepared without room for data. The host's take of one wakes
/// the sleep before that event, which counts the room again.
#[test]
fn a_take_from_a_full_receive_queue_wakes_the_link_layer_for_its_room() {
    let shared = Shared::new();
    let mut link = connection();
    assert!(shared.push_acl_in(Llid::Start, &[1], 0));
    assert!(shared.push_acl_in(Llid::Continuation, &[2], 0));
    link.prepare_room(&shared);
    assert_eq!(link.room.acl, 0);
    assert!(!shared.take_wakeup());
    let mut acl = link::AclIn::EMPTY;
    assert!(matches!(Link::new(&shared).try_next(&mut acl), Some(link::Rx::Acl)));
    assert!(shared.take_wakeup(), "the take wakes the sleep before the event");
    link.prepare_room(&shared);
    assert_eq!(link.room.acl, 1);
    // A take from a queue that had room needs no wake.
    assert!(matches!(Link::new(&shared).try_next(&mut acl), Some(link::Rx::Acl)));
    assert!(!shared.take_wakeup());
}

#[test]
fn encrypted_payload_cannot_omit_mic() {
    for len in 1..=4 {
        let mut link = connection();
        link.encryption.phase = Phase::Encrypted;
        assert_eq!(link.receive(2, len, true, 999, &Shared::new()), None);
        assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
    }
}

#[test]
fn empty_packets_use_raw_header_instead_of_stale_ccm_output() {
    let mut link = connection();
    link.encryption.phase = Phase::Encrypted;
    link.rx_plain.bytes_mut().fill(0xFF);
    let mut rx = PacketBuffer::ZERO;
    rx.0[0] = Llid::Continuation.bits();
    let shared = Shared::new();
    assert_eq!(link.receive(rx.0[0], 0, true, 999, &shared), Some(true));
    link.stash(&rx, true, &shared);
    link.process(&shared);
    assert_eq!(link.encryption.rx_counter, 0);
    assert_eq!(link.abort, None);
    assert_eq!(link.stats.received, 1);
}

#[test]
fn tx_counter_exhaustion_cannot_wrap() {
    let mut link = connection();
    link.encryption.phase = Phase::Encrypted;
    link.encryption.tx_counter = crypto::COUNTER_LIMIT;
    link.enqueue(Llid::Control, &[OP_PING_RSP]);
    link.load_next(&Shared::new());
    assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
    assert_eq!(link.encryption.tx_counter, crypto::COUNTER_LIMIT);
}

#[test]
fn controls_require_exact_lengths_and_valid_parameters() {
    // A wrong length is answered as an unknown PDU.
    for payload in [&[OP_START_ENC_RSP, 0][..], &[OP_CHANNEL_MAP_IND, 1][..], &[OP_ENC_REQ][..]] {
        let opcode = *assert_some!(payload.first());
        let mut link = connection();
        link.handle_control(payload, false);
        assert_eq!(link.abort, None);
        assert_eq!(link.queue.front().copied().map(|queued| queued.data[..2] == [OP_UNKNOWN_RSP, opcode]), Some(true));
        assert!(link.channel_update.is_none() && link.encryption.phase == Phase::Plain);
    }
    // Unless an encryption procedure runs, which an answer would block: it
    // is unexpected there as any other PDU.
    let mut link = connection();
    link.encryption.phase = Phase::Starting;
    link.handle_control(&[OP_START_ENC_RSP, 0], false);
    assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
    assert!(link.queue.is_empty());
    link = connection();
    link.handle_control(&[OP_CHANNEL_MAP_IND, 0, 0, 0, 0, 0, 6, 0], false);
    assert_eq!(link.abort, Some(ERROR_INVALID_PARAMETERS));
    assert!(link.channel_update.is_none());
}

/// A channel map update whose reserved bits 37 to 39 are set takes the
/// channels it names, as one without them: the bits are ignored on receipt.
/// A guard of the behaviour since the reserved bits stopped ending the link:
/// clearing them from the received map changes nothing to observe here, as
/// [`UsedChannels::new`] reads only the 37 data channels and the link keeps
/// no raw map.
#[test]
fn a_channel_map_update_ignores_its_reserved_bits() {
    let mut link = connection();
    link.handle_control(&[OP_CHANNEL_MAP_IND, 3, 0, 0, 0, 0xE0, 10, 0], false);
    assert_eq!(link.abort, None);
    let (map, instant) = assert_some!(link.channel_update);
    assert_eq!(instant, 10);
    // Channel selection algorithm 2 hops over channels 0 and 1 only.
    let mut hopping = Hopping::csa2(0x9A32_8370);
    assert!((0..=u16::MAX).all(|counter| hopping.channel(&map, counter) <= 1));
}

#[test]
fn channel_map_instants_are_checked_across_counter_wrap() {
    assert!(future_instant(0xFFFE, 4));
    assert!(!future_instant(4, 0xFFFE));
    assert!(!future_instant(4, 4));
    assert!(!future_instant(0, 0x8000));
    assert!(!future_instant(0, 0x7FFF));
    assert!(future_instant(0, 0x7FFE));
    let mut link = connection();
    link.counter = 5;
    link.handle_control(&[OP_CHANNEL_MAP_IND, 3, 0, 0, 0, 0, 4, 0], false);
    assert_eq!(link.abort, Some(ERROR_INSTANT_PASSED));
}

#[test]
fn invalid_connection_updates_never_change_timing() {
    for params in [[0; 11], [1, 0, 0, 5, 0, 0, 0, 100, 0, 6, 0], [1, 0, 0, 12, 0, 0xFF, 0xFF, 100, 0, 6, 0]] {
        assert!(parse_update(&params).is_none());
    }
    assert!(parse_update(&[1, 0, 0, 12, 0, 30, 0, 0x58, 2, 6, 0]).is_some());
}

#[test]
fn control_queue_overflow_ends_instead_of_stranding_a_procedure() {
    let mut link = connection();
    for _ in 0..=QUEUE_LEN {
        link.enqueue(Llid::Control, &[OP_PING_RSP]);
    }
    assert_eq!(link.abort, Some(ERROR_RESPONSE_TIMEOUT));
}

#[test]
fn peripheral_latency_is_used_only_without_pending_work() {
    let mut link = connection();
    link.expect = Expect::Anchor;
    let shared = Shared::new();
    let now = 2_000_000;
    assert!(link.can_skip(At(now), &shared));
    link.enqueue(Llid::Control, &[OP_PING_RSP]);
    assert!(!link.can_skip(At(now), &shared));
    link.queue.clear();
    link.encryption.phase = Phase::Starting;
    assert!(!link.can_skip(At(now), &shared));
    link.encryption.phase = Phase::Plain;
    assert!(link.can_skip(At(now), &shared));
    link.phy_update = Some((Phy::M2, 10));
    assert!(!link.can_skip(At(now), &shared));
    link.phy_update = None;
    // Our ping waits for its response, which a central may send an event
    // after its acknowledgement.
    link.ping_request = Some(At(now + 40_000_000));
    assert!(!link.can_skip(At(now), &shared));
    link.ping_request = None;
    assert!(link.can_skip(At(now), &shared));
}

#[test]
fn window_widening_stops_at_half_the_interval_less_the_interframe_space() {
    let link = connection();
    assert_eq!(link.interval, Micros(15_000));
    assert_eq!(link.widening(Micros(1_000_000)), Micros(1016));
    assert_eq!(link.widening(Micros(60_000_000)), Micros(7350));
}

#[cfg(feature = "nrf51")]
#[test]
fn a_low_frequency_crystal_sets_the_sleep_clock_accuracy_of_the_link() {
    use crate::clock::LowFrequency;
    let (crystal, rc) = critical_section::with(|_| {
        chip::set_sleep_clock(LowFrequency::Crystal { ppm: 20 });
        let crystal = new_connection();
        chip::set_sleep_clock(LowFrequency::Rc);
        (crystal, new_connection())
    });
    assert_eq!(crystal.sca_ppm, 520);
    assert_eq!(crystal.widening(Micros(1_000_000)), Micros(536));
    assert_eq!(rc.sca_ppm, 1000);
    assert_eq!(rc.widening(Micros(1_000_000)), Micros(1016));
}

#[test]
fn central_controls_other_than_finishing_are_refused_while_encryption_starts() {
    for phase in [Phase::Starting, Phase::AwaitingStartResponse] {
        for payload in [&[OP_PING_REQ][..], &[OP_VERSION_IND, 9, 0, 0, 0, 0][..], &[0x0A][..]] {
            let mut link = connection();
            link.encryption.phase = phase;
            link.handle_control(payload, phase.rx_on());
            assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
            assert!(link.queue.is_empty());
        }
        let mut link = connection();
        link.encryption.phase = phase;
        link.handle_control(&[OP_TERMINATE_IND, 0x13], false);
        assert_eq!(link.abort, None);
        assert_eq!(link.terminated, Some(0x13));
    }
}

#[test]
fn a_pdu_loaded_in_plain_is_never_sealed_with_an_unassigned_counter() {
    let mut link = connection();
    link.enqueue(Llid::Control, &[OP_PING_RSP]);
    link.load_next(&Shared::new());
    assert!(!link.current().encrypted);
    // Encryption turning on must not change how the loaded PDU is resent.
    link.encryption.phase = Phase::Encrypted;
    assert!(!link.current().encrypted);
    assert_eq!(link.encryption.tx_counter, 0);
    link.enqueue(Llid::Control, &[OP_START_ENC_RSP]);
    link.load_next(&Shared::new());
    assert!(link.current().encrypted);
    assert_eq!(link.encryption.tx_counter, 1);
}

#[test]
fn a_failed_seal_ends_the_link_with_the_pdu_unsent_and_its_counter_unused() {
    let shared = Shared::new();
    shared.set_connected(true);
    for acl in [false, true] {
        let mut link = encrypted();
        link.encryption.tx_counter = 5;
        if acl {
            assert!(shared.queue_acl_for_test(&[7; 20]));
        } else {
            link.enqueue(Llid::Control, &[OP_PING_RSP]);
        }
        crypto::SEAL_FAILS.set(true);
        link.prepare_next(&shared);
        crypto::SEAL_FAILS.set(false);
        assert_eq!(link.abort, Some(ERROR_HARDWARE_FAILURE));
        assert!(!link.next_ready);
        // The central's acknowledgement in the same event sends an empty
        // PDU in its place.
        link.acknowledge(NESN, &shared);
        assert!(link.tx_kind == TxKind::Empty);
        assert!(!link.current().encrypted);
        assert_eq!(link.current().plain.0[1], 0);
        assert_eq!(link.encryption.tx_counter, 5);
        if acl {
            assert_eq!(link.acl.as_ref().map(|current| current.1), Some(0));
        } else {
            assert_eq!(link.queue.front().map(|queued| queued.data[0]), Some(OP_PING_RSP));
        }
    }
}

#[test]
fn a_failed_seal_in_the_event_closes_it() {
    for fails in [false, true] {
        let shared = Shared::new();
        shared.set_connected(true);
        let mut link = encrypted();
        link.enqueue(Llid::Control, &[OP_PING_RSP]);
        link.enqueue(Llid::Control, &[OP_PING_RSP]);
        link.enqueue(Llid::Control, &[OP_PING_RSP]);
        link.load_next(&shared);
        // The next PDU is sealed while ours goes out.
        crypto::SEAL_FAILS.set(fails);
        link.prepare_next(&shared);
        crypto::SEAL_FAILS.set(false);
        assert_eq!(link.abort.is_some(), fails);
        // The central's next packet acknowledges ours and has more: after
        // the failed seal our answer neither sets MD nor keeps the event
        // open. Without it, MD tells of the queued PDUs where the next is
        // prepared while ours goes out.
        link.prepare_room(&shared);
        let decision =
            assert_some!(link.decide(Some((Llid::Continuation.bits() | NESN | MD, 0, true)), At(1000), true, &shared));
        assert!(decision.acked.is_some());
        assert_eq!(decision.follow.md, !fails && chip::PREPARE_IN_EVENT);
        assert_eq!(decision.follow.more, !fails);
    }
}

/// Queued PDUs as `load_next` sends them until the queue is empty: their
/// first payload octet and whether each went out encrypted.
fn send_queue(link: &mut Connection, shared: &Shared) -> Vec<(u8, bool)> {
    let mut sent = Vec::new();
    while !link.queue.is_empty() {
        link.load_next(shared);
        sent.push((link.current().plain.0[DATA_HEADER_LEN], link.current().encrypted));
    }
    sent
}

#[test]
fn a_parameter_answer_waits_until_encryption_has_started() {
    for host_decides in [false, true] {
        let shared = if host_decides { Shared::with_all_events() } else { Shared::new() };
        shared.set_connected(true);
        let mut link = connection();
        link.handle_control(&parameter_request(OP_CONNECTION_PARAM_REQ), false);
        assert!(link.remote_request.is_some());
        if host_decides {
            link.drive_remote_request(At(0), &shared);
            assert_eq!(
                Link::new(&shared).reply_params(Epoch::for_test(1), Ok(ParamRange::new(12, 24, 4, 600))),
                Ok(())
            );
        }
        // Encryption starts before the answer went out.
        link.encryption.phase = Phase::Starting;
        link.enqueue(Llid::Control, &[OP_START_ENC_REQ]);
        link.drive_remote_request(At(10), &shared);
        assert_eq!(send_queue(&mut link, &shared), vec![(OP_START_ENC_REQ, false)]);
        link.exchanged(At(1000));
        assert!(link.encryption.phase == Phase::AwaitingStartResponse);
        // The central decrypts our PDUs now, which are still plain: the
        // answer still waits, also past the host's deadline.
        link.drive_remote_request(At(HOST_REPLY_US.0 + 10), &shared);
        assert!(link.queue.is_empty());
        link.handle_control(&[OP_START_ENC_RSP], true);
        link.drive_remote_request(At(HOST_REPLY_US.0 + 10), &shared);
        assert!(link.remote_request.is_none());
        assert_eq!(send_queue(&mut link, &shared), vec![(OP_START_ENC_RSP, true), (OP_CONNECTION_PARAM_RSP, true)]);
        assert_eq!(link.abort, None);
    }
}

#[test]
fn a_termination_waits_while_the_central_would_misread_it_and_its_deadline_runs() {
    for (phase, settled) in [
        (Phase::Starting, Phase::Encrypted),
        (Phase::AwaitingStartResponse, Phase::Encrypted),
        (Phase::Pausing, Phase::Paused),
        (Phase::AwaitingPauseResponse, Phase::Paused),
    ] {
        let shared = Shared::new();
        shared.set_connected(true);
        let prefetch = Prefetch::new();
        let mut link = connection();
        link.establishment_deadline = None;
        link.encryption.phase = phase;
        assert_eq!(Link::new(&shared).disconnect(Epoch::for_test(1), 0x13), Ok(()));
        link.drive_host(At(0), &shared, &prefetch);
        assert!(link.queue.is_empty());
        assert!(link.terminate == Some((0x13, Termination::Waiting)));
        // A procedure that stalls ends the link at the termination's
        // deadline, without it.
        let deadline = assert_some!(link.terminate_deadline);
        assert!(link.ended(deadline.before(Micros(1))).is_none());
        assert!(matches!(link.ended(deadline), Some(Ended::Local(0x13))));
        // Once the procedure is done the termination goes out, once, as
        // the central reads it.
        link.encryption.phase = settled;
        link.drive_host(At(10), &shared, &prefetch);
        link.drive_host(At(20), &shared, &prefetch);
        assert_eq!(send_queue(&mut link, &shared), vec![(OP_TERMINATE_IND, settled.tx_on())]);
        assert!(link.tx_kind == TxKind::Terminate);
        assert!(link.terminate == Some((0x13, Termination::Queued)));
    }
    // Before our start request is queued both ways are plain: the
    // termination goes out at once, ahead of it.
    for phase in [Phase::Plain, Phase::AwaitingKey(KeyLookup { ediv: [0; 2], rand: [0; 8] }, true)] {
        let shared = Shared::new();
        shared.set_connected(true);
        let mut link = connection();
        link.encryption.phase = phase;
        assert_eq!(Link::new(&shared).disconnect(Epoch::for_test(1), 0x13), Ok(()));
        link.drive_host(At(0), &shared, &Prefetch::new());
        assert_eq!(link.queue.front().map(|queued| queued.data[..2] == [OP_TERMINATE_IND, 0x13]), Some(true));
    }
}

#[test]
fn every_packet_to_send_keeps_the_s1_byte_zero() {
    let shared = Shared::new();
    shared.set_connected(true);
    let mut link = connection();
    link.slots.0.plain.0[2] = 0xFF;
    link.slots.1.plain.0[2] = 0xFF;
    link.load_next(&shared);
    assert_eq!(link.current().plain.0[..3], [Llid::Continuation.bits(), 0, 0]);
    link.slots.0.plain.0[2] = 0xFF;
    link.slots.1.plain.0[2] = 0xFF;
    link.enqueue(Llid::Control, &[OP_PING_RSP]);
    link.load_next(&shared);
    assert_eq!(link.current().plain.0[..3], [Llid::Control.bits(), 1, 0]);
    link.slots.0.plain.0[2] = 0xFF;
    link.slots.1.plain.0[2] = 0xFF;
    assert!(shared.queue_acl_for_test(&[7; 27]));
    link.load_next(&shared);
    assert_eq!(link.current().plain.0[..3], [Llid::Start.bits(), 27, 0]);
}

/// A connection with encryption on both ways.
fn encrypted() -> Connection {
    let mut link = connection();
    link.encryption.phase = Phase::Encrypted;
    link
}

#[test]
fn a_key_refresh_pauses_encryption_both_ways() {
    let mut link = encrypted();
    link.handle_control(&[OP_PAUSE_ENC_REQ], true);
    assert_eq!(link.abort, None);
    assert!(link.encryption.phase == Phase::Pausing);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PAUSE_ENC_RSP));
    // Our pause response went out encrypted; the central answers in plain.
    link.encryption.phase = Phase::AwaitingPauseResponse;
    link.handle_control(&[OP_PAUSE_ENC_RSP], false);
    assert_eq!(link.abort, None);
    assert!(link.encryption.phase == Phase::Paused);
    // A refresh now waits for a separate, single-use prefetched block.
}

#[test]
fn each_direction_turns_on_and_off_with_the_step_of_its_procedure() {
    let directions = |link: &Connection| (link.encryption.phase.rx_on(), link.encryption.phase.tx_on());
    let shared = Shared::new();
    let mut link = connection();
    assert_eq!(directions(&link), (false, false));
    // Our start request goes out in plain; the central's answer to it is
    // encrypted.
    link.encryption.phase = Phase::Starting;
    link.enqueue(Llid::Control, &[OP_START_ENC_REQ]);
    link.load_next(&shared);
    assert_eq!(directions(&link), (false, false));
    link.exchanged(At(1000));
    assert!(link.encryption.phase == Phase::AwaitingStartResponse);
    assert_eq!(directions(&link), (true, false));
    link.handle_control(&[OP_START_ENC_RSP], true);
    assert_eq!(directions(&link), (true, true));
    // Our pause response goes out encrypted; the central's answer to it is
    // plain.
    link.handle_control(&[OP_PAUSE_ENC_REQ], true);
    assert_eq!(directions(&link), (true, true));
    link.queue.clear();
    link.enqueue(Llid::Control, &[OP_PAUSE_ENC_RSP]);
    link.load_next(&shared);
    link.exchanged(At(2000));
    assert!(link.encryption.phase == Phase::AwaitingPauseResponse);
    assert_eq!(directions(&link), (false, true));
    link.handle_control(&[OP_PAUSE_ENC_RSP], false);
    assert_eq!(directions(&link), (false, false));
    assert_eq!(link.abort, None);
}

#[test]
fn a_pause_needs_an_encrypted_request_and_a_plain_answer() {
    let mut link = encrypted();
    link.handle_control(&[OP_PAUSE_ENC_REQ], false);
    assert_eq!(link.abort, Some(ERROR_PDU_NOT_ALLOWED));
    link = connection();
    link.handle_control(&[OP_PAUSE_ENC_REQ], true);
    assert_eq!(link.abort, Some(ERROR_PDU_NOT_ALLOWED));
    // An encrypted answer is unexpected while the pause runs.
    link = encrypted();
    link.encryption.phase = Phase::AwaitingPauseResponse;
    link.handle_control(&[OP_PAUSE_ENC_RSP], true);
    assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
    assert!(link.encryption.phase == Phase::AwaitingPauseResponse);
}

/// While encryption starts or pauses, the central may reject a procedure of
/// ours that crossed its request (taken as Zephyr's `ull_cp_rx` takes any
/// rejection; Core, Vol 6, Part B, 5.1.3.1 names only the unknown
/// response): the rejection ends our procedure, nothing answers it, and the
/// link and the encryption procedure go on, also where it comes plain on a
/// link that was encrypted before: while encryption pauses, and during a key
/// refresh until our `LL_START_ENC_REQ`, as the central answers after its
/// `LL_PAUSE_ENC_RSP`. A rejection of a procedure that does not run is as
/// unexpected as any other PDU there and ends the link with a MIC failure.
#[test]
fn a_rejection_of_our_procedure_is_taken_while_encryption_starts_or_pauses() {
    let param_rejections = [&[OP_REJECT_EXT_IND, OP_CONNECTION_PARAM_REQ, 0x3B][..], &[OP_REJECT_IND, 0x3B][..]];
    for phase in TAKES_REFUSAL {
        // Our parameter request, rejected either way.
        for rejection in param_rejections {
            let mut requested = connection();
            requested.encryption.phase = phase;
            requested.param_request = Some(At(1_000_000));
            requested.handle_control(rejection, phase.rx_on());
            assert_eq!(requested.abort, None);
            assert!(requested.queue.is_empty());
            assert!(requested.encryption.phase == phase);
            assert_eq!((requested.param_request, requested.param_status), (None, Some(0x3B)));
            // A rejection marks nothing as lacking.
            assert_eq!(requested.central_lacks, 0);
        }
        // Our PHY and feature requests.
        let mut link = connection();
        link.encryption.phase = phase;
        link.phy_request = Request::Requested(At(1_000_000));
        link.features_request = Request::Requested(At(1_000_000));
        link.handle_control(&[OP_REJECT_EXT_IND, OP_PHY_REQ, 0x1A], phase.rx_on());
        link.handle_control(&[OP_REJECT_EXT_IND, OP_PERIPHERAL_FEATURE_REQ, 0x1A], phase.rx_on());
        assert_eq!(link.abort, None);
        assert!(link.queue.is_empty());
        assert!(link.phy_request == Request::Done && link.features_request == Request::Done);
        // A rejection of nothing that runs, of the wrong length, or of the
        // central's own procedure.
        for (running, rejection) in [
            (false, &[OP_REJECT_EXT_IND, OP_PHY_REQ, 0x1A][..]),
            (false, &[OP_REJECT_IND, 0x3B][..]),
            (true, &[OP_REJECT_EXT_IND, OP_CONNECTION_PARAM_REQ][..]),
            (true, &[OP_REJECT_EXT_IND, OP_CONNECTION_PARAM_RSP, 0x3B][..]),
        ] {
            let mut stray = connection();
            stray.encryption.phase = phase;
            stray.param_request = running.then_some(At(1_000_000));
            stray.handle_control(rejection, phase.rx_on());
            assert_eq!(stray.abort, Some(ERROR_MIC_FAILURE));
            assert_eq!(stray.param_request.is_some(), running);
        }
    }
    // Plain on a link that was encrypted before, during a key refresh.
    let lookup = KeyLookup { ediv: [0; 2], rand: [0; 8] };
    for phase in [Phase::AwaitingEntropy(lookup), Phase::AwaitingKey(lookup, true), Phase::Starting] {
        for rejection in param_rejections {
            let mut plain = encrypted();
            plain.encryption.phase = phase;
            plain.encryption.procedure = Procedure::Refresh;
            plain.param_request = Some(At(1_000_000));
            plain.handle_control(rejection, false);
            assert_eq!(plain.abort, None);
            assert_eq!((plain.param_request, plain.param_status), (None, Some(0x3B)));
        }
    }
}

#[test]
fn while_paused_only_a_new_encryption_request_or_termination_is_accepted() {
    let mut link = encrypted();
    link.encryption.phase = Phase::Paused;
    link.handle_control(&[OP_FEATURE_REQ, 0, 0, 0, 0, 0, 0, 0, 0], false);
    assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
}

#[cfg(feature = "_nrf52")]
#[test]
fn a_symmetric_phy_update_takes_effect_at_its_instant() {
    let mut link = encrypted();
    link.handle_control(&[OP_PHY_UPDATE_IND, 2, 2, 10, 0], true);
    assert_eq!(link.abort, None);
    assert!(link.phy_update == Some((Phy::M2, 10)));
    link.counter = 10;
    link.apply_instants(&Shared::new());
    assert!(link.phy == Phy::M2);
    assert!(link.phy_update.is_none());
}

#[test]
fn phy_updates_without_a_change_asymmetric_or_coded_are_handled() {
    let mut link = encrypted();
    link.handle_control(&[OP_PHY_UPDATE_IND, 0, 0, 10, 0], true);
    assert_eq!(link.abort, None);
    assert!(link.phy_update.is_none());
    // Two PHYs at once name none; LE Coded is one only with the feature
    // `coded-phy`.
    let refused: &[(u8, u8)] = if cfg!(feature = "coded-phy") { &[(3, 3), (6, 4)] } else { &[(4, 4), (3, 3)] };
    for &(to_peripheral, to_central) in refused {
        link = encrypted();
        link.handle_control(&[OP_PHY_UPDATE_IND, to_peripheral, to_central, 10, 0], true);
        assert_eq!(link.abort, Some(ERROR_UNSUPPORTED_VALUE));
    }
    let phy = if chip::PHY_2M { 2 } else { 1 };
    link = encrypted();
    link.handle_control(&[OP_PHY_UPDATE_IND, phy, phy, 0, 0], true);
    assert_eq!(link.abort, Some(ERROR_INSTANT_PASSED));
}

#[cfg(feature = "nrf51")]
#[test]
fn without_2m_a_phy_update_to_it_ends_the_link() {
    let mut link = encrypted();
    link.handle_control(&[OP_PHY_UPDATE_IND, 2, 2, 10, 0], true);
    assert_eq!(link.abort, Some(ERROR_UNSUPPORTED_VALUE));
    assert!(link.phy_update.is_none());
}

#[cfg(feature = "nrf51")]
#[test]
fn without_2m_the_peripheral_never_asks_for_a_phy_and_refuses_the_central_request() {
    assert_eq!(FEATURES[1] & 0x01, 0);
    let shared = Shared::new();
    let mut link = encrypted();
    link.central_features = Some([0x1F, 1, 0, 0, 0, 0, 0, 0]);
    link.start_procedures(At(0), &shared);
    assert!(link.queue.is_empty());
    assert!(link.phy_request == Request::NotStarted);
    link.handle_control(&[OP_PHY_REQ, 3, 3], true);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[..2] == [OP_UNKNOWN_RSP, OP_PHY_REQ]), Some(true));
    assert!(link.phy_request == Request::NotStarted);
}

#[cfg(feature = "nrf51")]
#[test]
fn without_2m_a_host_phy_request_completes_at_once_on_le_1m() {
    let shared = Shared::with_all_events();
    let mut link = connection();
    link.host_phy = Some([1, 2]);
    link.preferred_phys = [1, 2];
    link.start_procedures(At(0), &shared);
    assert!(link.queue.is_empty());
    assert_eq!(link.phy_status, Some(STATUS_SUCCESS));
    link.service_queries(At(1), &shared);
    assert!(link.host_phy.is_none());
    assert_eq!(shared.take_event(), Some(Event::PhyUpdated { rx: 1, status: 0, tx: 1 }));
}

#[cfg(feature = "_nrf52")]
#[test]
fn the_peripheral_asks_for_2m_once_encrypted_and_answers_a_central_request() {
    let shared = Shared::new();
    let mut link = connection();
    link.central_features = Some([0x1F, 0, 0, 0, 0, 0, 0, 0]);
    link.start_procedures(At(0), &shared);
    assert!(link.queue.is_empty());
    // Once encrypted, a central with LE 2M gets our request.
    link = encrypted();
    link.central_features = Some([0x1F, 0x01, 0, 0, 0, 0, 0, 0]);
    link.start_procedures(At(0), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[..3] == [OP_PHY_REQ, 2, 2]), Some(true));
    link.handle_control(&[OP_UNKNOWN_RSP, OP_PHY_REQ], true);
    assert!(link.phy_request == Request::Done);
    link = encrypted();
    link.handle_control(&[OP_PHY_REQ, 3, 3], true);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[..3] == [OP_PHY_RSP, 2, 2]), Some(true));
    assert!(matches!(link.phy_request, Request::Requested(_)));
}

/// A central's `LL_PHY_REQ` is answered with an `LL_PHY_RSP` of our
/// preferences also when it names no PHY this side has, or none at all: the
/// central picks the PHYs from both (Core, Vol 6, Part B, 5.1.10).
#[test]
fn a_phy_request_without_a_phy_of_ours_gets_our_preferences() {
    // LE Coded's bit without the feature, a reserved bit, no bit.
    let unknown = if cfg!(feature = "coded-phy") { 0x08 } else { 0x04 };
    for [tx, rx] in [[unknown, unknown], [0x80, 0x80], [0, 0], [unknown, 0x01]] {
        let mut link = encrypted();
        link.preferred_phys = [2, 2];
        link.handle_control(&[OP_PHY_REQ, tx, rx], true);
        assert_eq!(link.abort, None);
        let answer = assert_some!(link.queue.front()).data;
        if chip::PHY_2M {
            assert_eq!(answer[..3], [OP_PHY_RSP, 2, 2]);
            assert!(matches!(link.phy_request, Request::Requested(_)));
        } else {
            assert_eq!(answer[..2], [OP_UNKNOWN_RSP, OP_PHY_REQ]);
        }
    }
}

#[cfg(feature = "coded-phy")]
#[test]
fn le_coded_is_a_feature_and_a_phy_the_peripheral_offers_and_takes() {
    assert_eq!(FEATURES[1] & FEATURE_CODED, 0x08);
    // A central that prefers LE Coded alone gets our preferences.
    let mut link = encrypted();
    link.preferred_phys = [4, 4];
    link.handle_control(&[OP_PHY_REQ, 4, 4], true);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[..3] == [OP_PHY_RSP, 4, 4]), Some(true));
    // Our own request names LE Coded as the host asked.
    let shared = Shared::new();
    link = encrypted();
    link.central_features = Some([0x1F, 0x08, 0, 0, 0, 0, 0, 0]);
    link.host_phy = Some([4, 4]);
    link.preferred_phys = [4, 4];
    link.start_procedures(At(0), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[..3] == [OP_PHY_REQ, 4, 4]), Some(true));
}

/// At the instant of a change to LE Coded the link receives in the mode of
/// S=8, which decodes either coding, sends with its own coding, moves its
/// anchor by the 336 us the access address event comes later after the
/// packet's start, and takes the least effective time of LE Coded, 2704 us,
/// each way.
#[cfg(feature = "coded-phy")]
#[test]
fn a_phy_update_to_le_coded_moves_the_anchor_and_the_least_time() {
    for (coding, transmit) in [(Coding::S8, Phy::CodedS8), (Coding::S2, Phy::CodedS2)] {
        let shared = Shared::with_all_events();
        let mut link = connection();
        link.set_coding(coding);
        link.anchor = At(10_000);
        link.handle_control(&[OP_PHY_UPDATE_IND, 4, 4, 10, 0], false);
        assert_eq!(link.abort, None);
        assert!(link.phy_update == Some((Phy::CodedS8, 10)));
        assert!(link.next_tx_phy == transmit);
        link.counter = 10;
        link.apply_instants(&shared);
        assert!(link.phy == Phy::CodedS8 && link.tx_phy == transmit);
        assert_eq!(link.anchor, At(10_336));
        assert_eq!(shared.take_event(), Some(Event::PhyUpdated { rx: 3, status: 0, tx: 3 }));
        assert_eq!(link.length.effective(), [27, 2704, 27, 2704]);
        // 27 octets with a MIC take exactly 2704 us with S=8; with S=2 the
        // octets bound the payload.
        link.encryption.phase = Phase::Encrypted;
        assert_eq!(link.tx_payload_max(), 27);
        // Back to LE 1M, the anchor and the least time return.
        link.handle_control(&[OP_PHY_UPDATE_IND, 1, 1, 20, 0], true);
        link.counter = 20;
        link.apply_instants(&shared);
        assert_eq!(link.anchor, At(10_000));
        assert_eq!(link.length.effective(), [27, 328, 27, 328]);
    }
}

/// At the instant of a change between LE 1M and LE 2M the anchor moves by
/// the 16 us the access address event comes earlier after the packet's
/// start on LE 2M, in every build, so that the next window still opens
/// where the central's packet starts. The nRF51 has no LE 2M.
#[cfg(feature = "_nrf52")]
#[test]
fn a_phy_update_between_le_1m_and_le_2m_moves_the_anchor() {
    let shared = Shared::with_all_events();
    let mut link = connection();
    link.establishment_deadline = None;
    link.expect = Expect::Anchor;
    link.anchor = At(10_000);
    link.handle_control(&[OP_PHY_UPDATE_IND, 2, 2, 10, 0], false);
    assert_eq!(link.abort, None);
    link.counter = 10;
    let before = link.window();
    link.apply_instants(&shared);
    assert!(link.phy == Phy::M2);
    assert_eq!(link.anchor, At(9_984));
    // The receiver is ready where it was on LE 1M: the radio starts later by
    // as much as it ramps up faster on LE 2M, and no later.
    let after = link.window();
    assert_eq!(after.enable, before.enable.after(ramp_up(Phy::M1)).before(ramp_up(Phy::M2)));
    // Back to LE 1M, the anchor returns.
    link.handle_control(&[OP_PHY_UPDATE_IND, 1, 1, 20, 0], false);
    link.counter = 20;
    link.apply_instants(&shared);
    assert!(link.phy == Phy::M1);
    assert_eq!(link.anchor, At(10_000));
}

/// A central that keeps the transmit PHY on LE Coded keeps this side's
/// coding.
#[cfg(feature = "coded-phy")]
#[test]
fn an_update_of_one_direction_keeps_the_coding_of_the_other() {
    let shared = Shared::with_all_events();
    let mut link = connection();
    link.set_coding(Coding::S2);
    link.handle_control(&[OP_PHY_UPDATE_IND, 0, 4, 10, 0], false);
    link.counter = 10;
    link.apply_instants(&shared);
    assert!(link.phy == Phy::M1 && link.tx_phy == Phy::CodedS2);
    link.handle_control(&[OP_PHY_UPDATE_IND, 2, 0, 20, 0], false);
    link.counter = 20;
    link.apply_instants(&shared);
    assert!(link.phy == Phy::M2 && link.tx_phy == Phy::CodedS2);
    assert_eq!(link.length.effective(), [27, 2704, 27, 328]);
}

/// A link that extended advertising on LE Coded starts receives on LE Coded,
/// sends with the advertising's coding, and opens its first receive window
/// 376 us before the earliest access address event. It listens 21 us longer
/// after the latest than on LE 1M, for the longer receive chain of S=8.
#[cfg(feature = "coded-phy")]
#[test]
fn a_link_that_starts_on_le_coded_keeps_the_coding_it_started_with() {
    for (start, kept) in [(Phy::CodedS8, Coding::S8), (Phy::CodedS2, Coding::S2)] {
        let setup = Setup { phy: start, window_delay_us: 3750 };
        let mut link = critical_section::with(|_| Connection::new(&REQUEST, 100, setup));
        link.set_coding(if kept == Coding::S8 { Coding::S2 } else { Coding::S8 });
        assert!(link.coding == kept && link.tx_phy == start && link.phy == Phy::CodedS8);
        assert_eq!(link.length.effective(), [27, 2704, 27, 2704]);
        // The window starts at 100 + 3750 us, one unit wide: the radio is
        // ready the widening, the ramp-up and the margin before it, and
        // listens until 376 us after its end, the widening and the tail of
        // LE Coded, 30 + 21 us.
        let window = link.window();
        let widening = link.widening(Micros(3850 + 1250 + 376 - 100));
        assert_eq!(window.enable, At(3850).before(widening).before(ramp_up(Phy::CodedS8)).before(RX_MARGIN_US));
        assert_eq!(RX_TAIL_CODED_US, Micros(51));
        assert_eq!(window.latest, At(3850 + 1250 + 376 + 51).after(widening));
    }
    let mut link = connection();
    link.set_coding(Coding::S2);
    assert!(link.coding == Coding::S2);
}

/// A link that LE Coded advertising started, with the preferences such a
/// link gets by default, answers a central that names every PHY with LE
/// Coded alone, so the central keeps it on LE Coded.
#[cfg(feature = "coded-phy")]
#[test]
fn a_link_started_on_le_coded_answers_a_request_for_every_phy_with_le_coded() {
    let shared = Shared::new();
    let setup = Setup { phy: Phy::CodedS8, window_delay_us: 3750 };
    let mut link = critical_section::with(|_| Connection::new(&REQUEST, 100, setup));
    link.set_preferred_phys(shared.preferred_phys_on(setup.phy));
    link.handle_control(&[OP_PHY_REQ, 7, 7], false);
    let answer = *assert_some!(link.queue.front());
    assert_eq!(answer.data[..3], [OP_PHY_RSP, 4, 4]);
}

/// The air time of an exchange on LE Coded: our longest answer twice and the
/// central's longest packet, 27 octets with S=8, with three interframe
/// spaces, each packet with the S1 octet in RAM counted, which errs on the
/// long side as on the other PHYs.
#[cfg(feature = "coded-phy")]
#[test]
fn the_exchange_on_le_coded_takes_the_coded_air_times() {
    let shared = Shared::with_all_events();
    let mut link = connection();
    link.handle_control(&[OP_PHY_UPDATE_IND, 4, 4, 10, 0], false);
    link.counter = 10;
    link.apply_instants(&shared);
    // The answer counts the longest payload this side may send.
    let answer = Phy::CodedS8.pdu_us(3 + link.tx_payload_max());
    assert_eq!(link.exchange_us(), Micros(answer * 2 + Phy::CodedS8.pdu_us(3 + 27) + 450));
}

/// A connection parameter request PDU: interval 12 to 24, latency 4,
/// timeout 600, no offsets.
fn parameter_request(code: u8) -> [u8; 24] {
    let mut pdu = [0xFF_u8; 24];
    pdu[..12].copy_from_slice(&[code, 12, 0, 24, 0, 4, 0, 0x58, 0x02, 0, 0, 0]);
    pdu
}

#[test]
fn a_central_parameter_request_is_accepted_or_rejected_when_invalid() {
    let mut link = encrypted();
    link.handle_control(&parameter_request(OP_CONNECTION_PARAM_REQ), true);
    assert_eq!(link.abort, None);
    // A host that did not enable the request event leaves it to the link
    // layer.
    link.drive_remote_request(At(0), &Shared::new());
    let response = *assert_some!(link.queue.front());
    assert_eq!(usize::from(response.len), 24);
    assert_eq!(response.data[0], OP_CONNECTION_PARAM_RSP);
    assert_eq!(response.data[1..24], parameter_request(OP_CONNECTION_PARAM_REQ)[1..]);
    let mut invalid = parameter_request(OP_CONNECTION_PARAM_REQ);
    invalid[1] = 30;
    link = encrypted();
    link.handle_control(&invalid, true);
    assert_eq!(
        link.queue
            .front()
            .copied()
            .map(|queued| queued.data[..3] == [OP_REJECT_EXT_IND, OP_CONNECTION_PARAM_REQ, ERROR_INVALID_PARAMETERS]),
        Some(true)
    );
}

#[test]
fn a_control_pdu_waits_unacknowledged_while_its_answer_finds_no_room() {
    let shared = Shared::new();
    let mut link = connection();
    // Answers the central has not acknowledged yet: with one entry left
    // for this side's own requests, room remains for one more answer.
    link.enqueue(Llid::Control, &[OP_PING_RSP]);
    link.enqueue(Llid::Control, &[OP_PING_RSP]);
    let header = |current: &Connection| {
        Llid::Control.bits() | if current.seq.nesn { SN } else { 0 } | if current.seq.sn { NESN } else { 0 }
    };
    let before = link.seq.nesn;
    assert_eq!(link.receive(header(&link), 1, true, 100, &shared), Some(true));
    assert_ne!(link.seq.nesn, before);
    link.enqueue(Llid::Control, &[OP_PING_RSP]);
    // Now none: the central's PDU is not acknowledged, and it sends it
    // again, instead of the queue overflowing and ending the link.
    let unchanged = link.seq.nesn;
    link.seq.received = false;
    assert_eq!(link.receive(header(&link), 1, true, 200, &shared), Some(true));
    assert_eq!(link.seq.nesn, unchanged);
    assert!(!link.seq.received);
    assert_eq!(link.abort, None);
}

/// The answers of the control PDUs that still wait for processing count
/// towards the queue as well: with one answer queued and two PDUs waiting,
/// [`QUEUE_RESERVE`] leaves no place for another. The event loop processes
/// every waiting PDU before it prepares the next event, so none waits there;
/// this guards a change that lets one outlive [`Connection::process`], and
/// fills the waiting PDUs by hand.
#[test]
fn control_pdus_waiting_for_processing_take_their_answers_places() {
    let shared = Shared::new();
    let mut link = connection();
    link.enqueue(Llid::Control, &[OP_PING_RSP]);
    for _ in 0_u8..2 {
        assert_some!(link.pending.push_mut()).bytes[0] = Llid::Control.bits();
    }
    link.prepare_room(&shared);
    assert_eq!(link.room.control, 0);
    let mut fewer = connection();
    fewer.enqueue(Llid::Control, &[OP_PING_RSP]);
    assert_some!(fewer.pending.push_mut()).bytes[0] = Llid::Control.bits();
    fewer.prepare_room(&shared);
    assert_eq!(fewer.room.control, 1);
}

/// A central that withholds its acknowledgements but keeps sending control
/// PDUs has them refused, not acknowledged, once the answers would fill
/// the queue but for its reserve: the link stays, and each PDU taken got
/// its answer.
#[test]
fn control_pdus_without_a_place_for_their_answer_are_not_acknowledged() {
    let shared = Shared::new();
    let mut link = connection();
    for _ in 0..10_u8 {
        // New from the central, acknowledging nothing of ours.
        let sn = if link.seq.nesn { SN } else { 0 };
        let nesn = if link.seq.sn { NESN } else { 0 };
        _ = receive_pdu(&mut link, Llid::Control.bits() | sn | nesn, &[OP_PING_REQ], &shared);
        assert_eq!(link.abort, None);
    }
    assert_eq!(link.queue.len(), QUEUE_LEN - QUEUE_RESERVE);
    // Taken, the central's next PDU goes again once a place is free.
    link.queue.drop_front();
    let before = link.seq.nesn;
    let sn = if link.seq.nesn { SN } else { 0 };
    _ = receive_pdu(&mut link, Llid::Control.bits() | sn, &[OP_PING_REQ], &shared);
    assert_ne!(link.seq.nesn, before);
    assert_eq!(link.queue.len(), QUEUE_LEN - QUEUE_RESERVE);
}

#[test]
fn a_central_parameter_request_with_a_periodicity_beyond_its_range_is_rejected() {
    // Interval_Max is 24: a periodicity of 24 is allowed, 25 is not.
    let mut request = parameter_request(OP_CONNECTION_PARAM_REQ);
    request[9] = 24;
    let mut link = encrypted();
    link.handle_control(&request, true);
    assert!(link.remote_request.is_some());
    request[9] = 25;
    link = encrypted();
    link.handle_control(&request, true);
    assert!(link.remote_request.is_none());
    assert_eq!(
        link.queue
            .front()
            .copied()
            .map(|queued| queued.data[..3] == [OP_REJECT_EXT_IND, OP_CONNECTION_PARAM_REQ, ERROR_INVALID_PARAMETERS]),
        Some(true)
    );
}

#[test]
fn a_parameter_response_from_the_central_is_unknown() {
    // Only a peripheral sends it: the central learns it is unknown, and the
    // link goes on.
    let mut link = encrypted();
    link.handle_control(&parameter_request(OP_CONNECTION_PARAM_RSP), true);
    assert_eq!(link.abort, None);
    assert_eq!(
        link.queue.front().copied().map(|queued| queued.data[..2] == [OP_UNKNOWN_RSP, OP_CONNECTION_PARAM_RSP]),
        Some(true)
    );
}

#[test]
fn the_host_asks_for_parameters_only_after_features_and_phy_and_learns_a_refusal() {
    let shared = Shared::new();
    let mut link = encrypted();
    link.start_procedures(At(0), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PERIPHERAL_FEATURE_REQ));
    link.queue.clear();
    link.handle_control(&[OP_FEATURE_RSP, 0x1F, 1, 0, 0, 0, 0, 0, 0], true);
    // LE Ping (bit 4) is not valid between controllers, and dropped.
    assert_eq!(link.central_features, Some([0x0F, 1, 0, 0, 0, 0, 0, 0]));
    link.start_procedures(At(0), &shared);
    if chip::PHY_2M {
        assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PHY_REQ));
        link.queue.clear();
        link.handle_control(&[OP_REJECT_EXT_IND, OP_PHY_REQ, 0x1A], true);
        assert!(link.phy_request == Request::Done);
    } else {
        assert!(link.queue.is_empty());
    }
    link.param_request = Some(At(1000));
    link.handle_control(&[OP_REJECT_EXT_IND, OP_CONNECTION_PARAM_REQ, 0x23], true);
    assert_eq!(link.param_status, Some(0x23));
    assert!(link.param_request.is_none());
}

#[test]
fn parameters_already_in_place_are_reported_without_a_procedure() {
    let shared = Shared::new();
    let mut link = encrypted();
    link.central_features = Some([0x1F, 1, 0, 0, 0, 0, 0, 0]);
    link.phy_request = Request::Done;
    let current = link.current_params();
    shared.request_params([current.interval, current.interval, current.latency, current.timeout]);
    link.start_procedures(At(0), &shared);
    assert!(link.queue.is_empty());
    assert!(link.param_request.is_none());
    assert_eq!(link.param_status, Some(STATUS_SUCCESS));
    shared.request_params([current.interval, current.interval, current.latency.wrapping_add(1), current.timeout]);
    link.param_status = None;
    link.start_procedures(At(0), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_CONNECTION_PARAM_REQ));
}

#[test]
fn the_feature_answer_keeps_only_the_shared_first_byte() {
    let mut link = encrypted();
    link.handle_control(&[OP_FEATURE_REQ, 0x01, 0xFF, 0, 0, 0, 0, 0, 0], true);
    let response = *assert_some!(link.queue.front());
    assert_eq!(response.data[..3], [OP_FEATURE_RSP, 0x01, FEATURES[1]]);
}

#[test]
fn the_host_learns_only_the_valid_and_used_features_of_the_central() {
    // Its request: bits not valid between controllers are dropped, and the
    // first byte holds the features both use.
    let mut link = encrypted();
    link.handle_control(&[OP_FEATURE_REQ, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], true);
    assert_eq!(link.central_features, Some([0x2F & FEATURES[0], 0xCF, 0x87, 0xF7, 0xEF, 0, 0, 0]));
    let response = *assert_some!(link.queue.front());
    assert_eq!(response.data[..3], [OP_FEATURE_RSP, FEATURES[0], FEATURES[1]]);
    // Its answer to ours has the used first byte already.
    let mut answered = encrypted();
    answered.handle_control(&[OP_FEATURE_RSP, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], true);
    assert_eq!(answered.central_features, Some([0x2F, 0xCF, 0x87, 0xF7, 0xEF, 0, 0, 0]));
}

#[test]
fn a_power_control_request_moves_the_power_and_reports_it() {
    let mut link = encrypted();
    link.handle_control(&[OP_POWER_CONTROL_REQ, 1, (-8_i8).cast_unsigned(), 0], true);
    let response = *assert_some!(link.queue.front());
    assert_eq!(response.data[0], OP_POWER_CONTROL_RSP);
    assert_eq!(response.data[2].cast_signed(), -8);
    assert_eq!(response.data[3].cast_signed(), -8);
    // Nothing measured yet: the acceptable reduction is unknown.
    assert_eq!(response.data[4], 0xFF);
    link = encrypted();
    link.handle_control(&[OP_POWER_CONTROL_REQ, 1, 100, 0], true);
    let limited = *assert_some!(link.queue.front());
    assert_eq!(limited.data[1], 0x02);
    assert_eq!(limited.data[3].cast_signed(), 4);
}

#[cfg(feature = "nrf52833")]
#[test]
fn a_power_request_stops_at_the_ceiling_the_firmware_chose() {
    let highest = *assert_some!(LEVELS_DBM.last());
    let mut link = encrypted();
    link.set_max_power(i8::MAX);
    link.handle_control(&[OP_POWER_CONTROL_REQ, 1, 0x7F, 0], true);
    let mut response = *assert_some!(link.queue.front());
    assert_eq!(response.data[..4], [OP_POWER_CONTROL_RSP, 0x02, highest.cast_unsigned(), highest.cast_unsigned()]);
    assert_eq!(highest, 8);
    // A lower ceiling is the maximum the central learns of.
    link = encrypted();
    link.set_max_power(1);
    link.handle_control(&[OP_POWER_CONTROL_REQ, 1, 3, 0], true);
    response = *assert_some!(link.queue.front());
    assert_eq!(response.data[..4], [OP_POWER_CONTROL_RSP, 0x02, 0, 0]);
}

#[test]
fn power_changes_are_announced_only_to_a_central_that_supports_them() {
    let shared = Shared::new();
    let mut link = encrypted();
    link.phy_request = Request::Done;
    link.features_request = Request::Done;
    link.central_features = Some([0x1F, 0, 0, 0, 0, 0, 0, 0]);
    link.power[0].on_loss();
    link.start_procedures(At(0), &shared);
    assert!(link.queue.is_empty());
    link.central_features = Some([0x1F, 0, 0, 0, 0x06, 0, 0, 0]);
    link.power_reporting = 1;
    link.start_procedures(At(0), &shared);
    // One level up from 0 dBm: +3 dBm on the nRF52832, +2 dBm on the
    // nRF52833, or +4 dBm, the ceiling, on the nRF51.
    let raised = LEVELS_DBM[DEFAULT_LEVEL + 1].cast_unsigned();
    let flags = if DEFAULT_LEVEL + 1 == link.power[0].top() { 0x02 } else { 0 };
    let indication = *assert_some!(link.queue.front());
    assert_eq!(indication.data[..5], [OP_POWER_CHANGE_IND, 1, flags, raised, raised]);
}

#[test]
fn the_peripheral_pings_before_the_authenticated_payload_timeout() {
    let shared = Shared::new();
    let mut link = encrypted();
    link.features_request = Request::Done;
    link.phy_request = Request::Done;
    link.payload_timer = Some((At(0), false));
    link.start_procedures(At(22_000_000), &shared);
    assert!(link.queue.is_empty());
    link.start_procedures(At(23_000_000), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PING_REQ));
    assert_eq!(link.payload_timer, Some((At(0), true)));
    // The encrypted answer restarts the timer.
    assert_eq!(link.receive(Llid::Control.bits() | NESN, 5, true, 23_100_000, &shared), Some(true));
    assert_eq!(link.payload_timer, Some((At(23_100_000), false)));
    link.queue.clear();
    link.start_procedures(At(53_200_000), &shared);
    assert_eq!(link.payload_timer, Some((At(53_200_000), false)));
}

#[test]
fn an_unanswered_ping_ends_the_link_after_the_procedure_timeout() {
    let shared = Shared::new();
    let mut link = encrypted();
    link.features_request = Request::Done;
    link.phy_request = Request::Done;
    link.payload_timer = Some((At(0), false));
    link.start_procedures(At(23_000_000), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PING_REQ));
    // Other authenticated traffic does not answer the ping, and no second
    // ping starts while it runs.
    assert_eq!(link.receive(Llid::Control.bits() | NESN, 5, true, 23_100_000, &shared), Some(true));
    link.queue.clear();
    link.start_procedures(At(46_000_000), &shared);
    assert!(link.queue.is_empty());
    assert!(link.abort.is_none());
    link.start_procedures(At(63_000_000), &shared);
    assert_eq!(link.abort, Some(ERROR_RESPONSE_TIMEOUT));
}

#[test]
fn a_ping_response_ends_the_ping_procedure() {
    let shared = Shared::new();
    let mut link = encrypted();
    link.ping_request = Some(At(1000));
    link.handle_control(&[OP_PING_RSP], true);
    assert!(link.ping_request.is_none());
    link.ping_request = Some(At(1000));
    link.handle_rejection(OP_UNKNOWN_RSP, &[OP_PING_REQ]);
    assert!(link.ping_request.is_none());
    link.start_procedures(At(2000), &shared);
    assert!(link.abort.is_none());
}

#[test]
fn an_expired_payload_timeout_waits_for_room_in_the_event_queue() {
    let shared = Shared::with_all_events();
    let mut link = encrypted();
    link.payload_timer = Some((At(0), true));
    fill(&shared);
    link.start_procedures(At(31_000_000), &shared);
    assert!(link.notifications.contains(&Some(Event::PayloadTimeout)));
    // It is not queued twice while it waits.
    link.payload_timer = Some((At(0), true));
    link.start_procedures(At(62_000_000), &shared);
    assert_eq!(link.notifications.iter().filter(|&&event| event == Some(Event::PayloadTimeout)).count(), 1);
}

#[test]
fn data_while_encryption_starts_or_pauses_ends_the_link_unacknowledged() {
    let phases = [
        Phase::AwaitingEntropy(KeyLookup { ediv: [0; 2], rand: [0; 8] }),
        Phase::AwaitingKey(KeyLookup { ediv: [0; 2], rand: [0; 8] }, true),
        Phase::Starting,
        Phase::AwaitingStartResponse,
        Phase::Pausing,
        Phase::AwaitingPauseResponse,
        Phase::Paused,
    ];
    for phase in phases {
        for llid in [Llid::Start, Llid::Continuation] {
            let mut link = connection();
            link.encryption.phase = phase;
            assert_eq!(link.receive(llid.bits(), 5, true, 999, &Shared::new()), None);
            assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
            assert!(!link.seq.nesn && !link.seq.received);
        }
        // Empty PDUs and control PDUs keep the procedure going.
        let mut link = connection();
        link.encryption.phase = phase;
        assert_eq!(link.receive(Llid::Continuation.bits(), 0, true, 999, &Shared::new()), Some(true));
        // Where received packets are encrypted, the opcode comes with its
        // four octet MIC.
        let len = if phase.rx_on() { 5 } else { 1 };
        link = connection();
        link.encryption.phase = phase;
        assert_eq!(link.receive(Llid::Control.bits(), len, true, 999, &Shared::new()), Some(true));
        assert_eq!(link.abort, None);
    }
}

#[test]
fn a_parameter_request_during_another_instant_is_a_transaction_collision() {
    let mut link = encrypted();
    link.phy_update = Some((Phy::M2, 10));
    link.next_tx_phy = Phy::M2;
    link.handle_control(&parameter_request(OP_CONNECTION_PARAM_REQ), true);
    assert_eq!(
        link.queue
            .front()
            .copied()
            .map(|queued| queued.data[..3] == [OP_REJECT_EXT_IND, OP_CONNECTION_PARAM_REQ, 0x2A]),
        Some(true)
    );
}

#[test]
fn a_retained_update_event_holds_off_no_update() {
    let params = Event::ParamsUpdated { params: ConnectionParams::new(12, 0, 600), status: 0 };
    let phy = Event::PhyUpdated { rx: 1, status: 0, tx: 1 };
    let channel_map = [OP_CHANNEL_MAP_IND, 0x0F, 0xF0, 0x00, 0xFF, 0x01, 10, 0];
    let phy_update = [OP_PHY_UPDATE_IND, 1, 1, 10, 0];
    // The earlier update ended at its instant; only its event waits for the
    // host (Core, Vol 6, Part B, 5.3).
    for retained in [params, phy] {
        let mut link = connection();
        link.notifications[0] = Some(retained);
        link.handle_control(&channel_map, false);
        assert_eq!(link.abort, None);
        assert!(link.channel_update.is_some());
        let mut update = connection();
        update.notifications[0] = Some(retained);
        update.handle_control(&update_to(24), false);
        assert_eq!(update.abort, None);
        assert!(update.param_update.is_some());
        let mut request = connection();
        request.notifications[0] = Some(retained);
        request.handle_control(&parameter_request(OP_CONNECTION_PARAM_REQ), false);
        assert!(request.remote_request.is_some() && request.queue.is_empty());
        let mut phys = connection();
        phys.notifications[0] = Some(retained);
        phys.handle_control(&phy_update, false);
        assert_eq!(phys.abort, None);
    }
}

/// Updates the central makes one after the other while the host is blocked
/// take one place each among the retained events: the newer event of a
/// kind replaces the older, and the host still gets one parameter event
/// per connection update, each with the parameters now in use.
#[test]
fn updates_while_the_host_is_blocked_coalesce_their_events() {
    let shared = Shared::with_all_events();
    fill(&shared);
    let mut link = connection();
    for (index, interval, to_central) in [(1_u8, 24_u8, 1_u8), (2, 36, 2), (3, 48, 1), (4, 60, 2)] {
        let instant = index.strict_mul(10);
        link.handle_control(&[OP_CONNECTION_UPDATE_IND, 1, 0, 0, interval, 0, 0, 0, 0x58, 2, instant, 0], false);
        link.counter = u16::from(instant);
        link.apply_instants(&shared);
        if chip::PHY_2M {
            link.handle_control(&[OP_PHY_UPDATE_IND, 2, to_central, instant.strict_add(5), 0], false);
        }
        link.counter = u16::from(instant.strict_add(5));
        link.apply_instants(&shared);
        link.handle_control(&[OP_LENGTH_REQ, 27 + index, 0, 0x48, 0x08, 27 + index, 0, 0x48, 0x08], false);
        link.drive_length(&shared);
        link.queue.clear();
        assert_eq!(link.abort, None);
        assert!(link.notifications.iter().flatten().count() <= 3);
    }
    // The host reads its events: four connection updates, the last
    // parameters and PHYs.
    while shared.take_event().is_some() {}
    let mut events = Vec::new();
    for _ in 0_i32..8_i32 {
        link.flush_notifications(&shared);
        events.extend(from_fn(|| shared.take_event()));
    }
    let last = ConnectionParams::new(60, 0, 600);
    let updates: Vec<_> = events.iter().filter(|event| event.is_params_update()).collect();
    assert_eq!(updates.len(), 4);
    assert!(updates.iter().all(|&&event| event == Event::ParamsUpdated { params: last, status: 0 }));
    let phys: Vec<_> =
        events.iter().filter(|event| matches!(event, Event::PhyUpdated { rx: _, status: _, tx: _ })).collect();
    if chip::PHY_2M {
        assert_eq!(phys.len(), 1);
        assert_eq!(**assert_some!(phys.first()), Event::PhyUpdated { rx: 2, status: 0, tx: 2 });
    }
    let lengths = events.iter().filter(|event| matches!(event, Event::DataLength(_))).count();
    assert!(lengths <= 1);
}

/// A blocked host can be owed every kind of event at once, the parameter
/// and PHY updates both from the central and as the outcome of its own
/// request: the link keeps all of them and the host gets them in order
/// once it reads again, where three places used to end the link.
#[test]
fn a_blocked_host_is_owed_every_kind_of_event_at_once() {
    let shared = Shared::with_all_events();
    fill(&shared);
    let mut link = connection();
    let params = ConnectionParams::new(24, 0, 600);
    let events = [
        Event::Connected(Epoch::for_test(1)),
        Event::DataLength([251, 2120, 251, 2120]),
        Event::ParamsUpdated { params, status: 0 },
        Event::ParamsUpdated { params, status: ERROR_UNACCEPTABLE_PARAMETERS },
        Event::PhyUpdated { rx: 1, status: 0, tx: 1 },
        Event::PhyUpdated { rx: 1, status: ERROR_UNSUPPORTED_FEATURE, tx: 1 },
        Event::PayloadTimeout,
        Event::ParamsRequested(ParamRange::new(12, 24, 4, 600)),
        Event::RemoteFeatures { features: [1; 8], status: 0 },
        Event::RemoteVersion([0x0D, 0x59, 0, 1, 0]),
    ];
    for event in events {
        link.notify(event, &shared);
        assert_eq!(link.abort, None);
    }
    // One more is beyond what the host can be owed.
    let mut beyond = connection();
    for event in events {
        beyond.notify(event, &shared);
    }
    beyond.notify(Event::RemoteFeatures { features: [0; 8], status: ERROR_FAILED_TO_ESTABLISH }, &shared);
    assert_eq!(beyond.abort, Some(ERROR_HARDWARE_FAILURE));
    while shared.take_event().is_some() {}
    let mut delivered = Vec::new();
    for _ in 0_i32..4_i32 {
        link.flush_notifications(&shared);
        delivered.extend(from_fn(|| shared.take_event()));
    }
    assert_eq!(delivered, events);
    assert!(link.notifications.iter().all(Option::is_none));
}

/// A connection update PDU to `interval` with the current latency and
/// timeout at instant 10.
fn update_to(interval: u8) -> [u8; 12] { [OP_CONNECTION_UPDATE_IND, 1, 0, 0, interval, 0, 0, 0, 0x58, 2, 10, 0] }

/// Applies the update due at instant 10 and returns how many events the
/// host got.
fn events_at_instant(link: &mut Connection) -> usize {
    let shared = Shared::with_all_events();
    link.counter = 10;
    link.apply_instants(&shared);
    queued(&shared)
}

/// A connection update resets the supervision timer at its instant (Core,
/// Vol 6, Part B, 5.1.1), as Zephyr does: a shorter timeout counts from the
/// instant's anchor, not from the last packet before it. A last packet after
/// that anchor keeps its time.
#[test]
fn a_connection_update_restarts_the_supervision_timer_at_its_instant() {
    let mut link = connection();
    link.establishment_deadline = None;
    link.anchor = At(10_000);
    link.last_valid = At(10_000);
    // Interval 12 units (15 ms) as before, timeout 100 ms, at event 10.
    link.handle_control(&[OP_CONNECTION_UPDATE_IND, 1, 0, 0, 12, 0, 0, 0, 10, 0, 10, 0], true);
    assert_eq!(link.abort, None);
    link.counter = 10;
    let instant = link.expected_anchor();
    assert_eq!(instant, At(10_000 + 10 * 15_000));
    link.apply_instants(&Shared::with_all_events());
    assert_eq!(link.timeout, Micros(100_000));
    assert_eq!(link.last_valid, instant);
    assert!(link.ended(instant.after(Micros(99_999))).is_none());
    assert!(matches!(link.ended(instant.after(Micros(100_000))), Some(Ended::Lost)));
    // An update whose instant's anchor, 15 ms after the last, comes before
    // the last packet leaves the timer to that packet.
    link.anchor = instant;
    link.anchor_counter = 10;
    link.last_valid = instant.after(Micros(30_000));
    link.handle_control(&[OP_CONNECTION_UPDATE_IND, 1, 0, 0, 12, 0, 0, 0, 10, 0, 11, 0], true);
    assert_eq!(link.abort, None);
    link.counter = 11;
    link.apply_instants(&Shared::with_all_events());
    assert!(link.param_update.is_none());
    assert_eq!(link.last_valid, instant.after(Micros(30_000)));
}

#[test]
fn the_host_learns_of_updates_that_change_something_or_that_it_asked_for() {
    let mut link = encrypted();
    link.handle_control(&update_to(24), true);
    assert_eq!(link.abort, None);
    assert_eq!(events_at_instant(&mut link), 1);
    assert_eq!(link.interval, Micros(24 * UNIT_1250_US));
    // The same parameters again: only the anchor moves.
    link = encrypted();
    link.handle_control(&update_to(12), true);
    assert_eq!(events_at_instant(&mut link), 0);
    // Unless they answer the host's request.
    link = encrypted();
    link.param_request = Some(At(1000));
    link.handle_control(&update_to(12), true);
    assert!(link.param_request.is_none());
    assert_eq!(events_at_instant(&mut link), 1);
}

#[test]
fn a_phy_update_to_the_current_phy_changes_nothing() {
    let mut link = encrypted();
    link.handle_control(&[OP_PHY_UPDATE_IND, 1, 1, 10, 0], true);
    assert_eq!(link.abort, None);
    assert!(link.phy_update.is_none());
}

#[test]
fn the_host_parameter_request_goes_out_on_a_link_that_is_never_encrypted() {
    let shared = Shared::new();
    let mut link = connection();
    link.central_features = Some([0x1F, 0, 0, 0, 0, 0, 0, 0]);
    shared.request_params([24, 40, 0, 600]);
    link.start_procedures(At(0), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_CONNECTION_PARAM_REQ));
    assert!(link.param_request.is_some());
    // Features and the PHY still wait for encryption.
    assert!(link.features_request == Request::NotStarted && link.phy_request == Request::NotStarted);
}

#[test]
fn a_finished_link_leaves_no_key_material_behind() {
    let mut link = encrypted();
    link.encryption.rx_config = [0xA5; CONFIG_LEN];
    link.encryption.tx_config = [0x5A; CONFIG_LEN];
    link.encryption.skd = [1; 16];
    link.encryption.iv = [2; 8];
    link.encryption.scratch = [3; SCRATCH_LEN];
    link.encryption.wipe();
    assert_eq!(link.encryption.rx_config, [0; CONFIG_LEN]);
    assert_eq!(link.encryption.tx_config, [0; CONFIG_LEN]);
    assert_eq!(link.encryption.skd, [0; 16]);
    assert_eq!(link.encryption.iv, [0; 8]);
    assert!(link.encryption.scratch.iter().all(|&byte| byte == 0));
}

#[test]
fn plain_duplicate_can_acknowledge_tx_without_delivering_rx_twice() {
    let mut link = connection();
    link.seq.nesn = true;
    link.tx_kind = TxKind::Acl;
    assert_eq!(link.receive(Llid::Start.bits() | NESN, 1, true, 999, &Shared::new()), Some(false));
    assert!(link.seq.sn && link.seq.nesn && !link.seq.received);
    assert_eq!(link.completed, 1);
}

#[cfg(feature = "_nrf52")]
#[test]
fn asymmetric_phy_update_keeps_both_directions_and_unchanged_fields() {
    for (receive, transmit) in [(1, 2), (2, 1)] {
        let mut link = connection();
        link.handle_control(&[OP_PHY_UPDATE_IND, receive, transmit, 10, 0], false);
        assert_eq!(link.abort, None);
        link.counter = 10;
        link.apply_instants(&Shared::new());
        assert_eq!(link.phy.hci(), receive);
        assert_eq!(link.tx_phy.hci(), transmit);
        link.handle_control(&[OP_PHY_UPDATE_IND, 0, 0, 20, 0], false);
        assert_eq!(link.phy.hci(), receive);
        assert_eq!(link.tx_phy.hci(), transmit);
    }
}

#[cfg(feature = "_nrf52")]
#[test]
fn host_notifications_survive_queue_pressure() {
    let full = Shared::with_all_events();
    fill(&full);
    let mut link = connection();
    link.notify(Event::Connected(Epoch::for_test(1)), &full);
    link.handle_control(&[OP_PHY_UPDATE_IND, 2, 2, 10, 0], false);
    assert_eq!(link.abort, None);
    link.counter = 10;
    link.apply_instants(&full);
    assert_eq!(link.notifications.iter().flatten().count(), 2);
    let available = Shared::with_all_events();
    link.flush_notifications(&available);
    assert!(link.notifications.iter().all(Option::is_none));
    assert_eq!(available.take_event(), Some(Event::Connected(Epoch::for_test(1))));
    assert_eq!(available.take_event(), Some(Event::PhyUpdated { rx: 2, status: 0, tx: 2 }));
    assert_eq!(queued(&available), 0);
}

#[cfg(feature = "nrf51")]
#[test]
fn power_requests_for_2m_are_refused_and_round_up_without_3_dbm() {
    let mut link = connection();
    link.handle_control(&[OP_POWER_CONTROL_REQ, 2, 0, 0], false);
    assert_eq!(assert_some!(link.queue.front()).data[..3], [
        OP_REJECT_EXT_IND,
        OP_POWER_CONTROL_REQ,
        ERROR_UNSUPPORTED_VALUE
    ]);
    link.queue.clear();
    link.handle_control(&[OP_POWER_CONTROL_REQ, 1, 3, 0], false);
    assert_eq!(tx_power(link.power[0].level()), 4);
}

/// A request with Delta 0 asks for no change (Core, Vol 6, Part B, 5.1.17):
/// it reports the level in use and sets no floor, so the own control still
/// steps down for a central close by.
#[test]
fn a_power_request_without_change_leaves_the_own_control_free() {
    let mut link = connection();
    link.handle_control(&[OP_POWER_CONTROL_REQ, 1, 0, 0], false);
    let response = *assert_some!(link.queue.front());
    assert_eq!(response.data[..4], [OP_POWER_CONTROL_RSP, 0, 0, LEVELS_DBM[DEFAULT_LEVEL].cast_unsigned()]);
    assert_eq!(link.power[0].level(), DEFAULT_LEVEL);
    // A central heard at -20 dBm: the first decision steps down.
    for _ in 0_u8..16 {
        link.power[0].on_packet(20);
    }
    assert_eq!(link.power[0].level(), DEFAULT_LEVEL - 1);
    // A request for a change still holds the level it moves to.
    link.handle_control(&[OP_POWER_CONTROL_REQ, 1, 0x7F, 0], false);
    let held = link.power[0].level();
    for _ in 0_u8..16 {
        link.power[0].on_packet(20);
    }
    assert_eq!(link.power[0].level(), held);
}

#[cfg(feature = "_nrf52")]
#[test]
fn power_requests_validate_phy_round_up_and_keep_independent_levels() {
    // LE Coded's 3 and 4 name a PHY with the feature `coded-phy` only.
    let refused: &[u8] = if cfg!(feature = "coded-phy") { &[0, 5, 8, 255] } else { &[0, 3, 4, 8, 255] };
    for &phy in refused {
        let mut link = connection();
        link.handle_control(&[OP_POWER_CONTROL_REQ, phy, 0, 0], false);
        assert_eq!(assert_some!(link.queue.front()).data[..3], [
            OP_REJECT_EXT_IND,
            OP_POWER_CONTROL_REQ,
            ERROR_UNSUPPORTED_VALUE
        ]);
    }
    let mut link = connection();
    link.handle_control(&[OP_POWER_CONTROL_REQ, 1, 0, 126], false);
    assert_eq!(assert_some!(link.queue.front()).data[2], ERROR_INVALID_PARAMETERS);
    link.queue.clear();
    link.handle_control(&[OP_POWER_CONTROL_REQ, 2, (-6_i8).cast_unsigned(), 0], false);
    assert_eq!(tx_power(link.power[0].level()), 0);
    assert_eq!(tx_power(link.power[1].level()), -4);
    link.queue.clear();
    link.handle_control(&[OP_POWER_CONTROL_REQ, 2, 0x7F, 0], false);
    assert_eq!(tx_power(link.power[1].level()), 4);
}

/// LE Coded with S=8 and with S=2 are the power control's PHYs 3 and 4,
/// each with a power of its own, and bits 2 and 3 of the PHYs whose changes
/// the central learns.
#[cfg(feature = "coded-phy")]
#[test]
fn each_coding_of_le_coded_has_a_power_control_of_its_own() {
    let mut link = connection();
    link.handle_control(&[OP_POWER_CONTROL_REQ, 3, (-6_i8).cast_unsigned(), 0], false);
    assert_eq!(assert_some!(link.queue.front()).data[0], OP_POWER_CONTROL_RSP);
    link.queue.clear();
    link.handle_control(&[OP_POWER_CONTROL_REQ, 4, 0x7F, 0], false);
    // -6 dBm rounds up to -4 dBm; the maximum stops at the ceiling.
    let powers = link.power.map(|control| tx_power(control.level()));
    assert_eq!(powers, [0, 0, -4, 4]);
    assert_eq!(link.power_reporting, 0b1100);
    // A change on S=2 is announced with bit 3.
    let shared = Shared::new();
    link = encrypted();
    link.phy_request = Request::Done;
    link.features_request = Request::Done;
    link.central_features = Some([0x1F, 0, 0, 0, 0x06, 0, 0, 0]);
    link.tx_phy = Phy::CodedS2;
    link.power_reporting = 0b1000;
    link.power[3].on_loss();
    link.start_procedures(At(0), &shared);
    let raised = LEVELS_DBM[DEFAULT_LEVEL + 1].cast_unsigned();
    let indication = *assert_some!(link.queue.front());
    assert_eq!(indication.data[..5], [OP_POWER_CHANGE_IND, 0b1000, 0, raised, raised]);
}

#[test]
fn host_remote_queries_work_without_encryption_and_version_is_sent_once() {
    let shared = Shared::with_all_events();
    let mut link = connection();
    shared.request_queries(3);
    link.service_queries(At(0), &shared);
    assert_eq!(assert_some!(link.queue.front()).data[0], OP_VERSION_IND);
    link.queue.clear();
    link.start_procedures(At(0), &shared);
    assert_eq!(assert_some!(link.queue.front()).data[0], OP_PERIPHERAL_FEATURE_REQ);
    link.queue.clear();
    link.handle_control(&[OP_VERSION_IND, 11, 1, 2, 3, 4], false);
    assert!(link.queue.is_empty());
    link.handle_control(&[OP_FEATURE_RSP, 31, 1, 0, 0, 0, 0, 0, 0], false);
    link.service_queries(At(10), &shared);
    assert_eq!(link.host_queries, 0);
    // LE Ping (bit 4) is not valid between controllers, and dropped.
    assert_eq!(shared.take_event(), Some(Event::RemoteFeatures { features: [15, 1, 0, 0, 0, 0, 0, 0], status: 0 }));
    assert_eq!(shared.take_event(), Some(Event::RemoteVersion([11, 1, 2, 3, 4])));
    assert_eq!(queued(&shared), 0);
}

#[cfg(feature = "_nrf52")]
#[test]
fn host_phy_request_completes_even_when_the_central_keeps_the_current_phy() {
    let shared = Shared::with_all_events();
    let mut link = connection();
    link.host_phy = Some([1, 2]);
    link.preferred_phys = [1, 2];
    link.start_procedures(At(0), &shared);
    assert_eq!(assert_some!(link.queue.front()).data[..3], [OP_PHY_REQ, 1, 2]);
    link.queue.clear();
    link.handle_control(&[OP_PHY_UPDATE_IND, 0, 0, 0, 0], false);
    assert_eq!(link.phy_status, Some(0));
    link.service_queries(At(1), &shared);
    assert!(link.host_phy.is_none());
    assert!(link.phy_status.is_none());
    assert_eq!(shared.take_event(), Some(Event::PhyUpdated { rx: 1, status: 0, tx: 1 }));
    assert_eq!(queued(&shared), 0);
}

#[test]
fn encryption_waits_without_rng_work_and_builds_the_prefetched_response() {
    use core::{
        future::Future as _,
        pin::pin,
        task::{Context, Waker},
    };
    let shared = Shared::with_all_events();
    shared.set_connected(true);
    let prefetch = Prefetch::new();
    let mut link = connection();
    let mut request = [0x11; 23];
    request[0] = OP_ENC_REQ;
    link.handle_control(&request, false);
    assert!(matches!(link.encryption.phase, Phase::AwaitingEntropy(_)));
    for _ in 0_i32..5_i32 {
        link.drive_encryption(At(0), &shared, &prefetch);
        assert!(link.queue.is_empty());
        assert_eq!(link.abort, None);
    }
    // Radio keepalives remain valid while the separate producer is pending.
    assert_eq!(link.receive(Llid::Continuation.bits(), 0, true, 200, &shared), Some(true));
    let mut worker = pin!(prefetch.run_with(async |bytes: &mut [u8]| bytes.fill(0x22)));
    assert!(worker.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
    link.drive_encryption(At(0), &shared, &prefetch);
    assert!(
        matches!(link.encryption.phase, Phase::AwaitingKey(lookup, _) if lookup == KeyLookup { ediv: [0x11; 2], rand: [0x11; 8] })
    );
    let response = *assert_some!(link.queue.front());
    assert_eq!(response.data[0], OP_ENC_RSP);
    assert_eq!(&response.data[1..13], &[0x22; 12]);
    assert_eq!(&link.encryption.skd[..8], &[0x11; 8]);
    assert_eq!(&link.encryption.skd[8..], &[0x22; 8]);
    assert_eq!(&link.encryption.iv[..4], &[0x11; 4]);
    assert_eq!(&link.encryption.iv[4..], &[0x22; 4]);
    assert!(prefetch.take().is_none());
}

#[test]
fn encryption_refresh_consumes_a_different_prefetched_block() {
    use core::{
        cell::Cell,
        future::Future as _,
        pin::pin,
        task::{Context, Waker},
    };
    let shared = Shared::new();
    let prefetch = Prefetch::new();
    let produced = Cell::new(0_u8);
    let mut worker = pin!(prefetch.run_with(async |bytes: &mut [u8]| {
        produced.set(produced.get() + 1);
        bytes.fill(produced.get());
    }));
    let mut context = Context::from_waker(Waker::noop());
    let mut link = connection();
    let mut request = [0x11; 23];
    request[0] = OP_ENC_REQ;
    assert!(worker.as_mut().poll(&mut context).is_pending());
    link.handle_control(&request, false);
    link.drive_encryption(At(0), &shared, &prefetch);
    assert_eq!(&assert_some!(link.queue.front()).data[1..13], &[1; 12]);
    assert!(worker.as_mut().poll(&mut context).is_pending());
    // Model the encrypted link after its pause handshake completed.
    link.encryption.phase = Phase::Paused;
    link.queue.clear();
    link.handle_control(&request, false);
    assert!(link.encryption.procedure == Procedure::Refresh);
    link.drive_encryption(At(0), &shared, &prefetch);
    assert_eq!(&assert_some!(link.queue.front()).data[1..13], &[2; 12]);
    assert_eq!(&link.encryption.iv[4..], &[2; 4]);
    assert!(prefetch.take().is_none());
}

#[test]
fn entropy_wait_preserves_response_deadline_and_accepts_termination() {
    let mut request = [0x11; 23];
    request[0] = OP_ENC_REQ;
    let mut link = connection();
    link.handle_control(&request, false);
    let deadline = assert_some!(link.procedure_deadline);
    link.last_valid = deadline.before(Micros(1));
    assert!(matches!(link.ended(deadline), Some(Ended::Error(ERROR_RESPONSE_TIMEOUT))));
    link = connection();
    link.handle_control(&request, false);
    link.handle_control(&[OP_TERMINATE_IND, 0x13], false);
    assert!(matches!(link.ended(At(101)), Some(Ended::Terminated(0x13))));
    assert!(link.queue.is_empty());
}

#[test]
fn a_first_start_without_a_key_is_rejected_without_an_encryption_change() {
    let lookup = KeyLookup { ediv: [0x34, 0x12], rand: [3; 8] };
    let shared = Shared::new();
    shared.set_connected(true);
    let prefetch = Prefetch::new();
    let mut link = connection();
    link.establishment_deadline = None;
    link.encryption.phase = Phase::AwaitingKey(lookup, false);
    link.drive_host(At(10), &shared, &prefetch);
    assert_eq!(shared.take_event(), Some(Event::LtkRequest { ediv: 0x1234, rand: [3; 8] }));
    assert_eq!(Link::new(&shared).ltk_reply(Epoch::for_test(1), None), Ok(()));
    link.drive_host(At(20), &shared, &prefetch);
    // `LL_REJECT_IND` with PIN or Key Missing, and the link goes on plain;
    // the host, which gave no key, hears of no Encryption Change.
    assert!(link.encryption.procedure == Procedure::First);
    assert!(link.encryption.phase == Phase::Plain);
    assert_eq!(link.procedure_deadline, None);
    assert!(link.encryption_change.is_none());
    assert_eq!(send_queue(&mut link, &shared), vec![(OP_REJECT_IND, false)]);
    assert_eq!(link.current().plain.0.get(DATA_HEADER_LEN.strict_add(1)), Some(&ERROR_KEY_MISSING));
    link.acknowledge(NESN, &shared);
    link.drive_host(At(30), &shared, &prefetch);
    assert_eq!(shared.take_event(), None);
}

/// A key refresh the host has no key for ends the link by the ACL
/// Termination procedure with PIN or Key Missing (Core, Vol 6, Part B,
/// 5.1.3.1): the termination goes out plain on the paused link, once, and
/// the host learns of it by its error code, also once the encryption
/// procedure's deadline passed.
#[test]
fn a_key_refresh_without_a_key_ends_the_link_with_its_termination() {
    let lookup = KeyLookup { ediv: [0x34, 0x12], rand: [3; 8] };
    for acknowledged in [false, true] {
        let shared = Shared::new();
        shared.set_connected(true);
        let prefetch = Prefetch::new();
        let mut link = connection();
        link.establishment_deadline = None;
        link.encryption.procedure = Procedure::Refresh;
        link.encryption.phase = Phase::AwaitingKey(lookup, false);
        link.drive_host(At(10), &shared, &prefetch);
        assert_eq!(shared.take_event(), Some(Event::LtkRequest { ediv: 0x1234, rand: [3; 8] }));
        assert_eq!(Link::new(&shared).ltk_reply(Epoch::for_test(1), None), Ok(()));
        // The central's LL_ENC_REQ started the procedure's 40 s, which
        // would run out before the termination's deadline after a slow
        // host.
        link.procedure_deadline = Some(At(25));
        link.drive_host(At(20), &shared, &prefetch);
        // The ACL Termination procedure, not a silent end: the link stays
        // paused, the termination goes out plain, as the central reads it,
        // once, and the procedure's deadline no longer bounds the link.
        assert_eq!(link.abort, None);
        assert!(link.procedure_deadline.is_none());
        assert!(link.encryption.phase == Phase::AwaitingKey(lookup, true));
        assert!(link.terminate == Some((ERROR_KEY_MISSING, Termination::Queued)));
        assert!(link.ended(At(30)).is_none());
        // A disconnection the host asks for now changes nothing.
        assert_eq!(Link::new(&shared).disconnect(Epoch::for_test(1), 0x13), Ok(()));
        link.drive_host(At(30), &shared, &prefetch);
        assert_eq!(send_queue(&mut link, &shared), vec![(OP_TERMINATE_IND, false)]);
        assert_eq!(link.current().plain.0.get(DATA_HEADER_LEN.strict_add(1)), Some(&ERROR_KEY_MISSING));
        assert!(link.tx_kind == TxKind::Terminate);
        assert_eq!(queued(&shared), 0);
        // Acknowledged or not, the host learns of it by its error code, not
        // as terminated by the local host.
        let deadline = assert_some!(link.terminate_deadline);
        let end = if acknowledged {
            link.acknowledge(NESN, &shared);
            At(40)
        } else {
            assert!(link.ended(deadline.before(Micros(1))).is_none());
            deadline
        };
        assert!(matches!(link.ended(end), Some(Ended::Error(ERROR_KEY_MISSING))));
    }
}

#[test]
fn a_retained_encryption_change_goes_out_before_the_next_key_request() {
    let shared = Shared::new();
    shared.set_connected(true);
    let prefetch = Prefetch::new();
    fill(&shared);
    // The first start completes while the host reads no events.
    let mut link = connection();
    link.encryption.phase = Phase::AwaitingStartResponse;
    link.handle_control(&[OP_START_ENC_RSP], true);
    link.process(&shared);
    assert_eq!(link.encryption_change, Some((0, true, false)));
    // The central pauses and refreshes the key, and the host makes room.
    link.encryption.phase = Phase::Paused;
    let mut request = [0x11; 23];
    request[0] = OP_ENC_REQ;
    link.handle_control(&request, false);
    assert!(link.encryption.procedure == Procedure::Refresh);
    let lookup = KeyLookup { ediv: [0x11; 2], rand: [0x11; 8] };
    link.encryption.phase = Phase::AwaitingKey(lookup, false);
    assert_eq!(shared.take_event(), Some(Event::PayloadTimeout));
    // The room is not the key request's while the outcome waits.
    link.drive_encryption(At(0), &shared, &prefetch);
    assert!(link.encryption.phase == Phase::AwaitingKey(lookup, false));
    assert!(from_fn(|| shared.take_event()).all(|event| event == Event::PayloadTimeout));
    // The first start goes out as such, and the refresh goes on.
    link.process(&shared);
    assert_eq!(link.encryption_change, None);
    assert!(link.encryption.procedure == Procedure::Refresh);
    link.drive_encryption(At(1), &shared, &prefetch);
    assert!(link.encryption.phase == Phase::AwaitingKey(lookup, true));
    // The host's key, as `drive_encryption` takes it, without the ECB.
    link.encryption.phase = Phase::AwaitingStartResponse;
    link.handle_control(&[OP_START_ENC_RSP], true);
    assert_eq!(link.encryption_change, Some((0, true, true)));
    link.process(&shared);
    let events: Vec<Event> = from_fn(|| shared.take_event()).collect();
    assert_eq!(events, vec![
        Event::Encryption { on: true, refresh: false, status: 0 },
        Event::LtkRequest { ediv: 0x1111, rand: [0x11; 8] },
        Event::Encryption { on: true, refresh: true, status: 0 },
    ]);
}

/// The key request of an encryption start waits behind a retained link
/// start: the host learns of the link first, also when its queue emptied
/// between the loop's flush and the request, as over a flash pause. The
/// transport, which has no link before the link's start, could not pass the
/// request on.
#[test]
fn the_key_request_follows_a_retained_link_start() {
    let shared = Shared::with_all_events();
    shared.set_connected(true);
    fill(&shared);
    let prefetch = Prefetch::new();
    let mut link = connection();
    link.notify(Event::Connected(Epoch::for_test(1)), &shared);
    assert!(link.notifications[0].is_some());
    let lookup = KeyLookup { ediv: [3; 2], rand: [4; 8] };
    link.encryption.phase = Phase::AwaitingKey(lookup, false);
    // Still full: neither goes out yet.
    link.drive_encryption(At(0), &shared, &prefetch);
    assert!(link.encryption.phase == Phase::AwaitingKey(lookup, false));
    assert!(from_fn(|| shared.take_event()).all(|event| event == Event::PayloadTimeout));
    link.drive_encryption(At(1), &shared, &prefetch);
    assert_eq!(shared.take_event(), Some(Event::Connected(Epoch::for_test(1))));
    assert_eq!(shared.take_event(), Some(Event::LtkRequest { ediv: 0x0303, rand: [4; 8] }));
    assert!(link.encryption.phase == Phase::AwaitingKey(lookup, true));
}

#[test]
fn while_the_host_looks_up_the_key_only_a_termination_is_accepted() {
    let lookup = KeyLookup { ediv: [0; 2], rand: [0; 8] };
    for procedure in [Procedure::First, Procedure::Refresh] {
        for requested in [false, true] {
            // A plain connection update, which would move the timing of a
            // link that waits for its key: not applied, and the link ends.
            let mut updated = connection();
            updated.encryption.procedure = procedure;
            updated.encryption.phase = Phase::AwaitingKey(lookup, requested);
            updated.handle_control(&update_to(24), false);
            assert_eq!(updated.abort, Some(ERROR_MIC_FAILURE));
            assert!(updated.param_update.is_none());
            assert!(updated.queue.is_empty());
            // Other PDUs alike, unknown ones and those of a wrong length too:
            // no answer goes in front of our start request.
            for payload in [&[OP_PING_REQ][..], &[OP_FEATURE_REQ, 0][..], &[0xF0][..], &[OP_TERMINATE_IND][..]] {
                let mut refused = connection();
                refused.encryption.phase = Phase::AwaitingKey(lookup, requested);
                refused.handle_control(payload, false);
                assert_eq!(refused.abort, Some(ERROR_MIC_FAILURE));
                assert!(refused.queue.is_empty());
            }
            // The central may end the link.
            let mut ending = connection();
            ending.encryption.phase = Phase::AwaitingKey(lookup, requested);
            ending.handle_control(&[OP_TERMINATE_IND, 0x13], false);
            assert_eq!(ending.abort, None);
            assert_eq!(ending.terminated, Some(0x13));
        }
    }
}

#[test]
fn data_of_one_event_goes_to_the_host_at_once_and_control_waits_for_the_event_end() {
    let shared = Shared::new();
    let mut link = connection();
    let mut rx = PacketBuffer::ZERO;
    let packets: [(u8, &[u8]); 3] =
        [(Llid::Start.bits(), &[0xA1]), (Llid::Start.bits() | SN, &[0xA2]), (Llid::Control.bits(), &[OP_PING_REQ])];
    for (header, payload) in packets {
        rx.0[0] = header;
        rx.0[1] = assert_ok!(u8::try_from(payload.len()));
        rx.0.get_mut(DATA_HEADER_LEN..DATA_HEADER_LEN + payload.len()).unwrap_or_default().copy_from_slice(payload);
        assert_eq!(link.receive(header, rx.0[1], true, 999, &shared), Some(true));
        assert!(link.seq.received);
        link.stash(&rx, false, &shared);
    }
    // Data reached the host in order; the control PDU waits.
    assert_eq!(shared.acl_room(), 0);
    assert!(link.pending.front().is_some());
    // The host has room for two packets, both taken: the next data packet is
    // not acknowledged and comes again.
    let nesn = link.seq.nesn;
    assert_eq!(link.receive(Llid::Start.bits() | SN, 1, true, 999, &shared), Some(true));
    assert!(!link.seq.received);
    assert_eq!(link.seq.nesn, nesn);
    // Empty packets need no room.
    link.seq.nesn = !link.seq.nesn;
    assert_eq!(link.receive(Llid::Continuation.bits(), 0, true, 999, &shared), Some(true));
    assert!(link.seq.received);
    rx.0[0] = Llid::Continuation.bits();
    rx.0[1] = 0;
    link.stash(&rx, false, &shared);
    link.process(&shared);
    assert_eq!(
        shared.take_acl_in().map(|acl| (acl.payload().first().copied(), acl.start(), acl.encrypted())),
        Some((Some(0xA1), true, false))
    );
    assert_eq!(
        shared.take_acl_in().map(|acl| (acl.payload().first().copied(), acl.start(), acl.encrypted())),
        Some((Some(0xA2), true, false))
    );
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PING_RSP));
    assert_eq!(link.stats.received, 4);
    assert!(link.pending.is_empty());
}

#[test]
fn a_pdu_with_the_reserved_llid_is_acknowledged_and_dropped() {
    let shared = Shared::new();
    let mut link = connection();
    let mut rx = PacketBuffer::ZERO;
    for (header, payload) in [(0_u8, &[0xA1_u8, 0xA2][..]), (SN, &[][..])] {
        rx.0[0] = header;
        rx.0[1] = assert_ok!(u8::try_from(payload.len()));
        rx.0.get_mut(DATA_HEADER_LEN..DATA_HEADER_LEN + payload.len()).unwrap_or_default().copy_from_slice(payload);
        let nesn = link.seq.nesn;
        assert_eq!(link.receive(header, rx.0[1], true, 999, &shared), Some(true));
        assert_eq!(link.abort, None);
        assert!(link.seq.received);
        assert_ne!(link.seq.nesn, nesn);
        // It takes no room at the host.
        assert_eq!(usize::from(link.room.acl), shared.acl_room());
        link.stash(&rx, false, &shared);
    }
    link.process(&shared);
    // Nothing reached the host or waits.
    assert!(shared.take_acl_in().is_none());
    assert!(link.pending.is_empty());
    assert!(link.queue.is_empty());
    // Encrypted with a valid MIC, a reserved one uses its packet counter.
    let mut sealed = encrypted();
    rx = PacketBuffer::ZERO;
    rx.0[1] = 5;
    sealed.rx_plain.bytes_mut()[..4].copy_from_slice(&[0, 1, 0, 0x42]);
    assert_eq!(sealed.receive(0, 5, true, 999, &shared), Some(true));
    sealed.stash(&rx, true, &shared);
    sealed.process(&shared);
    assert_eq!((sealed.abort, sealed.encryption.rx_counter), (None, 1));
    assert!(shared.take_acl_in().is_none() && sealed.queue.is_empty());
    // While encryption starts or pauses, one with a payload ends the link,
    // as data does there and as Zephyr does.
    let lookup = KeyLookup { ediv: [0; 2], rand: [0; 8] };
    for phase in [Phase::AwaitingKey(lookup, true), Phase::Paused] {
        let mut ending = connection();
        ending.encryption.phase = phase;
        _ = receive_pdu(&mut ending, 0, &[0x5A], &shared);
        assert_eq!(ending.abort, Some(ERROR_MIC_FAILURE));
        assert!(!ending.seq.nesn && ending.queue.is_empty() && shared.take_acl_in().is_none());
    }
}

/// Receives a control PDU of 40 octets with the opcode `opcode` on `link`
/// and processes it after the event.
#[cfg(feature = "data-length")]
fn receive_long_control(link: &mut Connection, opcode: u8, shared: &Shared) {
    let mut rx = PacketBuffer::ZERO;
    rx.0[0] = Llid::Control.bits();
    rx.0[1] = 40;
    rx.0[DATA_HEADER_LEN] = opcode;
    rx.0[DATA_HEADER_LEN + 1..DATA_HEADER_LEN + 40].fill(0x11);
    assert_eq!(link.receive(rx.0[0], 40, true, 999, shared), Some(true));
    link.stash(&rx, false, shared);
    link.process(shared);
}

#[cfg(feature = "data-length")]
#[test]
fn a_control_pdu_longer_than_27_octets_is_answered_after_its_acknowledgement() {
    let shared = Shared::new();
    // An unknown one, and a known one of the wrong length: answered as
    // unknown, and nothing of the known one is taken.
    for opcode in [0xF0, OP_FEATURE_REQ, OP_CONNECTION_PARAM_REQ, OP_TERMINATE_IND] {
        let mut link = connection();
        receive_long_control(&mut link, opcode, &shared);
        assert_eq!(link.abort, None);
        assert_eq!(link.queue.front().copied().map(|queued| queued.data[..2] == [OP_UNKNOWN_RSP, opcode]), Some(true));
        assert_eq!(link.queue.len(), 1);
        assert!(link.central_features.is_none() && link.remote_request.is_none() && link.terminated.is_none());
    }
    // While encryption pauses, where an answer would get in the way, both a
    // PDU the procedure allows, at the wrong length, and any other are
    // unexpected: the link ends with MIC Failure.
    for opcode in [OP_ENC_REQ, OP_PING_REQ] {
        let mut link = connection();
        link.encryption.phase = Phase::Paused;
        receive_long_control(&mut link, opcode, &shared);
        assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
        assert!(link.queue.is_empty());
        assert!(link.encryption.phase == Phase::Paused);
    }
}

#[test]
fn a_stashed_encrypted_packet_uses_its_counter_before_the_next_is_decrypted() {
    let shared = Shared::new();
    let mut link = connection();
    link.encryption.phase = Phase::Encrypted;
    let mut rx = PacketBuffer::ZERO;
    rx.0[0] = Llid::Start.bits();
    rx.0[1] = 5;
    link.rx_plain.bytes_mut()[..4].copy_from_slice(&[Llid::Start.bits(), 1, 0, 0x42]);
    assert_eq!(link.receive(rx.0[0], 5, true, 999, &shared), Some(true));
    link.stash(&rx, true, &shared);
    assert_eq!(link.encryption.rx_counter, 1);
    assert_eq!(
        shared.take_acl_in().map(|acl| (acl.payload().first().copied(), acl.encrypted())),
        Some((Some(0x42), true))
    );
}

#[test]
fn an_event_continues_only_while_another_exchange_fits_before_the_next() {
    let mut link = connection();
    // 27 octets without a MIC; the S1 byte in RAM is counted as well,
    // which errs on the long side.
    assert_eq!(link.exchange_us(), Micros(3 * (40 + 33 * 8) + 450));
    link.phy = Phy::M2;
    link.tx_phy = Phy::M2;
    assert_eq!(link.exchange_us(), Micros(3 * (24 + 33 * 4) + 450));
    // 251 octets with a MIC each way.
    if cfg!(feature = "data-length") {
        let mut long = connection();
        long.phy = Phy::M2;
        long.tx_phy = Phy::M2;
        long.length = DataLength::new(LENGTH_MAX);
        long.length.announced_tx = LENGTH_MAX;
        long.length.take_peer(&[251, 0, 0x48, 0x08, 251, 0, 0x48, 0x08]);
        long.encryption.phase = Phase::Encrypted;
        assert_eq!(long.exchange_us(), Micros(3 * (24 + 261 * 4) + 450));
    }
    link.phy = Phy::M1;
    // Interval, widening, address, ramp-up, margin and processing time.
    assert_eq!(link.close_by(At(0)), At(15_000 - 31 - 40 - ramp_up(Phy::M1).0 - 30 - 500));
}

#[test]
fn a_host_that_enabled_the_event_decides_on_a_central_parameter_request() {
    let shared = Shared::with_all_events();
    shared.set_connected(true);
    let mut link = encrypted();
    link.handle_control(&parameter_request(OP_CONNECTION_PARAM_REQ), true);
    link.drive_remote_request(At(0), &shared);
    assert!(link.queue.is_empty());
    assert!(link.notifications.iter().all(Option::is_none));
    let link_api = Link::new(&shared);
    let epoch = Epoch::for_test(1);
    assert_eq!(shared.take_event(), Some(Event::ParamsRequested(ParamRange::new(12, 24, 4, 600))));
    // The host offers 30 to 40 units, latency 2 and timeout 800.
    assert_eq!(link_api.reply_params(epoch, Ok(ParamRange::new(30, 40, 2, 800))), Ok(()));
    assert_eq!(link_api.reply_params(epoch, Err(0x3B)), Err(link::Error::Disallowed));
    link.drive_remote_request(At(1000), &shared);
    let response = *assert_some!(link.queue.front());
    assert_eq!(response.data[..9], [OP_CONNECTION_PARAM_RSP, 30, 0, 40, 0, 2, 0, 0x20, 0x03]);
    assert_eq!(response.data[9..24], parameter_request(OP_CONNECTION_PARAM_REQ)[9..]);
    assert!(link.remote_request.is_none());
}

#[test]
fn a_host_that_does_not_answer_has_the_request_rejected() {
    let shared = Shared::with_all_events();
    let mut link = encrypted();
    link.handle_control(&parameter_request(OP_CONNECTION_PARAM_REQ), true);
    link.drive_remote_request(At(0), &shared);
    link.drive_remote_request(At(HOST_REPLY_US.0 - 1), &shared);
    assert!(link.queue.is_empty());
    link.drive_remote_request(At(HOST_REPLY_US.0), &shared);
    assert_eq!(
        link.queue
            .front()
            .copied()
            .map(|queued| queued.data[..3] == [OP_REJECT_EXT_IND, OP_CONNECTION_PARAM_REQ, 0x3B]),
        Some(true)
    );
}

/// A connection parameter request that moves the anchor points of the
/// tests' links alone: intervals 6 to 12 (the longest the one in use),
/// latency 0, timeout 600, preferred periodicity 2, reference event 7 and
/// one offset, 3.
const fn anchor_request() -> [u8; 24] {
    [
        OP_CONNECTION_PARAM_REQ,
        6,
        0,
        12,
        0,
        0,
        0,
        0x58,
        0x02,
        2,
        7,
        0,
        3,
        0,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
        0xFF,
    ]
}

/// Polls the host's read of `hci` once: the code and first parameter octet
/// of the event it reads, `None` if nothing waits.
#[cfg(feature = "hci")]
fn host_event(hci: &Hci<'_>) -> Option<(u8, u8)> {
    use bt_hci::{ControllerToHostPacket, transport::Transport as _};
    use core::{
        pin::pin,
        task::{Context, Poll, Waker},
    };

    let mut buffer = [0; 64];
    let mut read = pin!(hci.read::<ControllerToHostPacket<'_>>(&mut buffer));
    match read.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(Ok(ControllerToHostPacket::Event(event))) => Some((event.kind.0, *event.data.first()?)),
        Poll::Ready(_) | Poll::Pending => None,
    }
}

/// A transport whose host unmasked the LE meta event with LE Connection
/// Complete, and with `requests` LE Remote Connection Parameter Request,
/// and knows of a link of the tests' parameters.
#[cfg(feature = "hci")]
fn host_with_link(shared: &Shared, requests: bool) -> Hci<'_> {
    use crate::pdu::Peer;
    use bt_hci::{
        cmd::{controller_baseband::SetEventMask, le::LeSetEventMask},
        param::{EventMask, LeEventMask},
        transport::Transport as _,
    };
    use core::{
        pin::pin,
        task::{Context, Poll, Waker},
    };

    let hci = Hci::new(shared);
    let le = LeEventMask::new().enable_le_conn_complete(true).enable_le_remote_conn_parameter_request(requests);
    for written in [
        pin!(hci.write(&SetEventMask::new(EventMask::new().enable_le_meta(true))))
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        pin!(hci.write(&LeSetEventMask::new(le))).as_mut().poll(&mut Context::from_waker(Waker::noop())),
    ] {
        assert!(matches!(written, Poll::Ready(Ok(()))));
    }
    // Both commands complete.
    assert_eq!(host_event(&hci), Some((0x0E, 1)));
    assert_eq!(host_event(&hci), Some((0x0E, 1)));
    shared.set_connected(true);
    let epoch = shared.set_info(
        (Peer::new([1; 6], false), None, Peer::new([2; 6], false), false),
        ConnectionParams::new(12, 0, 600),
        (5, false),
    );
    assert!(shared.try_push_event(Event::Connected(epoch)));
    assert_eq!(host_event(&hci), Some((0x3E, 0x01)));
    hci
}

#[test]
fn a_request_that_moves_the_anchor_points_alone_never_reaches_the_host() {
    for shared in [Shared::new(), Shared::with_all_events()] {
        shared.set_connected(true);
        let mut link = encrypted();
        link.handle_control(&anchor_request(), true);
        link.drive_remote_request(At(0), &shared);
        assert_eq!(shared.take_event(), None);
        assert!(link.notifications.iter().all(Option::is_none));
        assert!(link.remote_request.is_none() && link.remote_update.is_some());
        // The central may move the anchor points as it asked, on the
        // interval in use.
        let response = *assert_some!(link.queue.front());
        assert_eq!(usize::from(response.len), 24);
        assert_eq!(response.data[..9], [OP_CONNECTION_PARAM_RSP, 12, 0, 12, 0, 0, 0, 0x58, 0x02]);
        assert_eq!(response.data[9..24], anchor_request()[9..]);
    }
}

#[test]
fn a_request_that_changes_a_parameter_goes_to_a_host_that_decides() {
    // The longest interval, the latency and the timeout, each changed by one.
    for octet in [3, 5, 7] {
        let shared = Shared::with_all_events();
        shared.set_connected(true);
        let mut request = anchor_request();
        if let Some(changed) = request.get_mut(octet) {
            *changed = changed.wrapping_add(1);
        }
        let mut link = encrypted();
        link.handle_control(&request, true);
        link.drive_remote_request(At(0), &shared);
        assert!(link.queue.is_empty());
        assert!(matches!(shared.take_event(), Some(Event::ParamsRequested(_))));
    }
}

#[cfg(feature = "hci")]
#[test]
fn a_masked_host_has_only_changed_parameters_rejected() {
    for unmasked in [false, true] {
        let shared = Shared::new();
        let hci = host_with_link(&shared, unmasked);
        // Only the anchor points move: answered without the host, which
        // reads nothing, whatever it masked.
        let mut moved = encrypted();
        moved.handle_control(&anchor_request(), true);
        moved.drive_remote_request(At(0), &shared);
        assert_eq!(host_event(&hci), None);
        assert_eq!(
            moved.queue.front().map(|queued| queued.data[..5] == [OP_CONNECTION_PARAM_RSP, 12, 0, 12, 0]),
            Some(true)
        );
        // The latency changes: the host decides, and a host that masked the
        // event has the request rejected with Unsupported Remote Feature.
        let mut changed = encrypted();
        changed.handle_control(&parameter_request(OP_CONNECTION_PARAM_REQ), true);
        changed.drive_remote_request(At(0), &shared);
        if unmasked {
            // LE Remote Connection Parameter Request.
            assert_eq!(host_event(&hci), Some((0x3E, 0x06)));
            assert!(changed.queue.is_empty());
        } else {
            assert_eq!(host_event(&hci), None);
            changed.drive_remote_request(At(1000), &shared);
            let rejected = changed
                .queue
                .front()
                .map(|queued| queued.data[..3] == [OP_REJECT_EXT_IND, OP_CONNECTION_PARAM_REQ, 0x1A]);
            assert_eq!(rejected, Some(true));
        }
    }
}

#[test]
#[cfg(feature = "data-length")]
fn the_data_length_follows_both_sides_and_the_time_on_the_air() {
    let shared = Shared::with_all_events();
    let mut link = connection();
    assert_eq!(link.tx_payload_max(), 27);
    // The central receives and sends 251 octets in 2120 us.
    link.handle_control(&[OP_LENGTH_REQ, 251, 0, 0x48, 0x08, 251, 0, 0x48, 0x08], false);
    let response = *assert_some!(link.queue.front());
    // We receive 251 octets but send only what the host allowed so far. The
    // longest reception takes 2120 us on LE 1M, and with the feature
    // `coded-phy` 17040 us on LE Coded.
    let [rx0, rx1] = RX_TIME_MAX.to_le_bytes();
    assert_eq!(response.data[..9], [OP_LENGTH_RSP, 251, 0, rx0, rx1, 27, 0, 0x48, 0x01]);
    assert_eq!(link.length.effective(), [27, 328, 251, 2120]);
    link.drive_length(&shared);
    assert_eq!(link.length.reported, [27, 328, 251, 2120]);
    assert!(link.notifications.iter().all(Option::is_none));
    // Our response is acknowledged: the central knows we send 27 octets.
    link.length.offer_taken();
    // The host lets the link send 251 octets. Nothing longer goes out until
    // the central has been told, and has answered.
    shared.set_connected(true);
    assert_eq!(Link::new(&shared).set_data_length(Epoch::for_test(1), 251, 0x0848), Ok(()));
    link.drive_length(&shared);
    assert_eq!(link.length.local_tx, [251, 0x0848]);
    assert_eq!(link.tx_payload_max(), 27);
    let request = link.length.pdu(OP_LENGTH_REQ);
    assert_eq!(request, [OP_LENGTH_REQ, 251, 0, rx0, rx1, 251, 0, 0x48, 0x08]);
    assert_eq!(link.tx_payload_max(), 27);
    link.handle_control(&[OP_LENGTH_RSP, 251, 0, 0x48, 0x08, 251, 0, 0x48, 0x08], false);
    assert_eq!(link.tx_payload_max(), 251);
    // A host that lowers the length takes effect at once.
    link.length.local_tx = [100, 2120];
    assert_eq!(link.tx_payload_max(), 100);
    link.length.local_tx = LENGTH_MAX;
    // Encrypted on LE 1M, 2120 us still hold 251 octets with the MIC; a
    // central that receives in 1000 us gets at most 107.
    link.encryption.phase = Phase::Encrypted;
    assert_eq!(link.tx_payload_max(), 251);
    link.length.take_peer(&[251, 0, 0xE8, 0x03, 251, 0, 0x48, 0x08]);
    assert_eq!(link.tx_payload_max(), 1000_usize.strict_div(8) - 10 - 4);
    // On LE 2M the same time holds twice the octets, less the overhead.
    link.tx_phy = Phy::M2;
    assert_eq!(link.tx_payload_max(), 1000_usize.strict_div(4) - 11 - 4);
}

/// On LE Coded the effective time is at least 2704 us each way, which with
/// a MIC carries 27 octets with S=8 and 136 with S=2; a central that
/// receives 17040 us takes 251 octets with S=8. On LE 1M the time follows
/// both sides up to 17040 us too, as Core, Vol 6, Part B, 4.5.10 sets no
/// most there, and the octets bound the packets.
#[test]
#[cfg(all(feature = "data-length", feature = "coded-phy"))]
fn the_data_length_on_le_coded_follows_the_coded_time_on_the_air() {
    let shared = Shared::with_all_events();
    let mut link = encrypted();
    link.length.local_tx = LENGTH_MAX;
    link.length.offer_taken();
    link.length.announced_tx = LENGTH_MAX;
    // On LE 1M a central that takes 17040 us each way gets 17040 us, and
    // 251 octets.
    link.length.take_peer(&[251, 0, 0x90, 0x42, 251, 0, 0x90, 0x42]);
    assert_eq!(link.length.effective(), [251, 17_040, 251, 17_040]);
    assert_eq!(link.tx_payload_max(), 251);
    // The central receives 251 octets in 2120 us, as on LE 1M.
    link.length.take_peer(&[251, 0, 0x48, 0x08, 251, 0, 0x48, 0x08]);
    link.handle_control(&[OP_PHY_UPDATE_IND, 4, 4, 10, 0], true);
    link.counter = 10;
    link.apply_instants(&shared);
    assert_eq!(link.length.effective(), [251, 2704, 251, 2704]);
    assert_eq!(link.tx_payload_max(), 27);
    link.tx_phy = Phy::CodedS2;
    assert_eq!(link.tx_payload_max(), 136);
    // A central that receives the longest time on LE Coded.
    link.length.take_peer(&[251, 0, 0x90, 0x42, 251, 0, 0x90, 0x42]);
    assert_eq!(link.length.effective(), [251, 17_040, 251, 17_040]);
    assert_eq!(link.tx_payload_max(), 251);
    link.tx_phy = Phy::CodedS8;
    assert_eq!(link.tx_payload_max(), 251);
}

/// A link that starts on LE Coded starts with its initial effective times,
/// 2704 us each way (Core, Vol 6, Part B, 4.5.10): no change the host
/// learns of, as with Zephyr's `ull_dle_init`. The longest time this side
/// receives is the one it reports to the host as its maximum.
#[test]
#[cfg(feature = "coded-phy")]
fn a_link_started_on_le_coded_reports_no_data_length_change() {
    assert_eq!(LENGTH_MAX[1], RX_TIME_MAX);
    let shared = Shared::with_all_events();
    shared.set_connected(true);
    let setup = Setup { phy: Phy::CodedS8, window_delay_us: 3750 };
    let mut link = critical_section::with(|_| Connection::new(&REQUEST, 100, setup));
    assert_eq!(link.length.effective(), [27, 2704, 27, 2704]);
    link.drive_length(&shared);
    assert!(link.notifications.iter().all(Option::is_none));
    assert_eq!(queued(&shared), 0);
    // So with the host's suggested length, as the controller sets it.
    link.set_suggested_length(LENGTH_MAX);
    link.drive_length(&shared);
    assert!(link.notifications.iter().all(Option::is_none));
    assert_eq!(queued(&shared), 0);
    // A later change is reported: with the data length extension the
    // central may send longer, beyond 27 octets in 2704 us.
    link.length.take_peer(&[251, 0, 0x90, 0x42, 251, 0, 0x90, 0x42]);
    link.drive_length(&shared);
    assert_eq!(queued(&shared), usize::from(cfg!(feature = "data-length")));
}

/// While a PHY procedure may move this side's transmissions to LE Coded,
/// the PDUs it prepares fit the effective time there as well, 2704 us, 27
/// octets with a MIC with S=8: one still unacknowledged at the instant goes
/// out again with S=8. This holds from our `LL_PHY_RSP` that offers LE
/// Coded to a central that receives it, or our `LL_PHY_REQ` that names it,
/// until the instant, and ends with an update that leaves our transmit PHY
/// or a rejection of our request.
#[test]
#[cfg(all(feature = "data-length", feature = "coded-phy"))]
fn the_pdus_before_a_move_to_le_coded_fit_its_time() {
    let shared = Shared::with_all_events();
    shared.set_connected(true);
    let mut link = encrypted();
    link.length.local_tx = [251, 2120];
    link.length.announced_tx = [251, 2120];
    link.length.take_peer(&[251, 0, 0x48, 0x08, 251, 0, 0x48, 0x08]);
    link.preferred_phys = [7, 7];
    assert_eq!(link.tx_payload_max(), 251);
    // A central that receives on LE 1M and LE 2M alone cannot move us to LE
    // Coded.
    link.handle_control(&[OP_PHY_REQ, 7, 3], true);
    assert_eq!(link.phys_ahead, 0);
    assert_eq!(link.tx_payload_max(), 251);
    link.handle_control(&[OP_PHY_UPDATE_IND, 0, 0, 10, 0], true);
    send_queue(&mut link, &shared);
    // A central that receives LE Coded may: from our answer on, the host's
    // data goes out in fragments of 27 octets.
    link.handle_control(&[OP_PHY_REQ, 4, 4], true);
    assert_eq!(link.phys_ahead, Phy::CodedS8.bit());
    assert_eq!(link.tx_payload_max(), 27);
    assert_eq!(send_queue(&mut link, &shared).first().map(|&(opcode, _)| opcode), Some(OP_PHY_RSP));
    let data = [0x5A; 100];
    assert!(shared.queue_acl_for_test(&data));
    link.load_next(&shared);
    assert!(link.tx_kind == TxKind::AclPart);
    assert_eq!(link.current().plain.0[..DATA_HEADER_LEN], [Llid::Start.bits(), 27, 0]);
    // The update names LE Coded for our side: the restriction holds until
    // the instant, and after it the effective time of LE Coded bounds the
    // PDUs.
    link.handle_control(&[OP_PHY_UPDATE_IND, 0, 4, 10, 0], true);
    assert_eq!(link.phys_ahead, Phy::CodedS8.bit());
    assert_eq!(link.tx_payload_max(), 27);
    link.counter = 10;
    link.apply_instants(&shared);
    assert!(link.tx_phy == Phy::CodedS8 && link.phys_ahead == 0);
    assert_eq!(link.tx_payload_max(), 27);
    // Back on LE 1M, our own request that names LE Coded restricts the
    // PDUs until the central rejects it.
    link.handle_control(&[OP_PHY_UPDATE_IND, 0, 1, 20, 0], true);
    assert_eq!(link.phys_ahead, Phy::M1.bit());
    assert_eq!(link.tx_payload_max(), 27);
    link.counter = 20;
    link.apply_instants(&shared);
    assert_eq!(link.tx_payload_max(), 251);
    send_queue(&mut link, &shared);
    link.central_features = Some([0x1F, 0x08, 0, 0, 0, 0, 0, 0]);
    link.phy_request = Request::NotStarted;
    link.host_phy = Some([5, 5]);
    link.preferred_phys = [5, 5];
    link.start_procedures(At(0), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[..3] == [OP_PHY_REQ, 5, 5]), Some(true));
    assert_eq!(link.tx_payload_max(), 27);
    link.handle_control(&[OP_REJECT_EXT_IND, OP_PHY_REQ, ERROR_UNSUPPORTED_VALUE], true);
    assert_eq!(link.phys_ahead, 0);
    assert_eq!(link.tx_payload_max(), 251);
}

/// With S=2, LE Coded's least effective time, 2704 us, takes 136 octets
/// with a MIC, more than LE 1M takes in an effective time below about 1200
/// us: a central that receives 1064 us takes 119 there. A procedure that
/// offers both from LE 2M holds the PDUs to LE 1M's time as well, and one
/// that offers LE 1M or LE 2M while this side sends with S=2 holds them to
/// theirs: one still unacknowledged at the instant goes out again on the
/// PHY the update names (Core, Vol 6, Part B, 4.5.10).
#[test]
#[cfg(all(feature = "data-length", feature = "coded-phy"))]
fn the_pdus_before_a_move_from_or_to_le_coded_with_s2_fit_every_phy_ahead() {
    let shared = Shared::with_all_events();
    shared.set_connected(true);
    let mut link = encrypted();
    link.set_coding(Coding::S2);
    link.phy = Phy::M2;
    link.tx_phy = Phy::M2;
    link.length.local_tx = LENGTH_MAX;
    link.length.announced_tx = LENGTH_MAX;
    link.length.take_peer(&[251, 0, 0x28, 0x04, 251, 0, 0x28, 0x04]);
    link.preferred_phys = [7, 7];
    let on_1m = 1064_usize.strict_div(8) - 10 - 4;
    assert_eq!(on_1m, 119);
    assert_eq!(payload_within(Phy::CodedS2, CODED_TIME_MIN, 251, true), 136);
    assert_eq!(link.tx_payload_max(), 251);
    // From LE 2M, a central that receives LE 1M and LE Coded may move us to
    // either.
    link.handle_control(&[OP_PHY_REQ, 5, 5], true);
    assert_eq!(link.phys_ahead, Phy::M1.bit() | Phy::CodedS2.bit());
    assert_eq!(link.tx_payload_max(), on_1m);
    link.handle_control(&[OP_PHY_UPDATE_IND, 0, 4, 10, 0], true);
    assert_eq!(link.phys_ahead, Phy::CodedS2.bit());
    assert_eq!(link.tx_payload_max(), 136);
    link.counter = 10;
    link.apply_instants(&shared);
    assert!(link.tx_phy == Phy::CodedS2 && link.phys_ahead == 0);
    assert_eq!(link.tx_payload_max(), 136);
    // From LE Coded with S=2, LE 1M and LE 2M are ahead.
    send_queue(&mut link, &shared);
    link.handle_control(&[OP_PHY_REQ, 3, 3], true);
    assert_eq!(link.phys_ahead, Phy::M1.bit() | Phy::M2.bit());
    assert_eq!(link.tx_payload_max(), on_1m);
    link.handle_control(&[OP_PHY_UPDATE_IND, 0, 2, 20, 0], true);
    // LE 2M takes 251 octets in 1064 us.
    assert_eq!(link.phys_ahead, Phy::M2.bit());
    assert_eq!(link.tx_payload_max(), 136);
    link.counter = 20;
    link.apply_instants(&shared);
    assert!(link.tx_phy == Phy::M2 && link.phys_ahead == 0);
    assert_eq!(link.tx_payload_max(), 251);
}

/// While a PHY procedure may move this side's transmissions from LE 2M to
/// LE 1M, the PDUs it prepares fit the effective time on LE 1M as well: one
/// still unacknowledged at the instant goes out again there, and the
/// effective time stays (Core, Vol 6, Part B, 4.5.10). A central that
/// receives 1064 us takes 251 octets with a MIC on LE 2M and 119 on LE 1M.
/// This holds from our `LL_PHY_RSP` or `LL_PHY_REQ` that offers LE 1M until
/// the instant, and ends with an update that keeps us on LE 2M or a
/// rejection of our request. Without the data length extension 27 octets
/// fit either PHY.
#[cfg(feature = "_nrf52")]
#[test]
fn the_pdus_before_a_move_from_le_2m_to_le_1m_fit_its_time() {
    let shared = Shared::with_all_events();
    shared.set_connected(true);
    let mut link = encrypted();
    link.phy = Phy::M2;
    link.tx_phy = Phy::M2;
    link.length.local_tx = LENGTH_MAX;
    link.length.announced_tx = LENGTH_MAX;
    link.length.take_peer(&[251, 0, 0x28, 0x04, 251, 0, 0x48, 0x08]);
    link.preferred_phys = [3, 3];
    let (on_2m, on_1m) =
        if cfg!(feature = "data-length") { (251, 1064_usize.strict_div(8) - 10 - 4) } else { (27, 27) };
    assert_eq!(on_1m, 119.min(ACL_MAX));
    assert_eq!(link.tx_payload_max(), on_2m);
    // A central that receives on LE 2M alone cannot move us to LE 1M.
    link.handle_control(&[OP_PHY_REQ, 3, 2], true);
    assert_eq!(link.phys_ahead, 0);
    link.handle_control(&[OP_PHY_UPDATE_IND, 0, 0, 10, 0], true);
    send_queue(&mut link, &shared);
    // One that receives on LE 1M may: from our answer on, the PDUs fit LE
    // 1M until the instant, and after it.
    link.handle_control(&[OP_PHY_REQ, 1, 1], true);
    assert_eq!(link.phys_ahead, Phy::M1.bit());
    assert_eq!(link.tx_payload_max(), on_1m);
    link.handle_control(&[OP_PHY_UPDATE_IND, 1, 1, 10, 0], true);
    assert_eq!(link.phys_ahead, Phy::M1.bit());
    assert_eq!(link.tx_payload_max(), on_1m);
    link.counter = 10;
    link.apply_instants(&shared);
    assert!(link.tx_phy == Phy::M1 && link.phys_ahead == 0);
    assert_eq!(link.tx_payload_max(), on_1m);
    // A move to LE 2M is a move to a faster PHY: nothing is held.
    send_queue(&mut link, &shared);
    link.handle_control(&[OP_PHY_REQ, 2, 2], true);
    assert_eq!(link.phys_ahead, 0);
    link.handle_control(&[OP_PHY_UPDATE_IND, 2, 2, 20, 0], true);
    link.counter = 20;
    link.apply_instants(&shared);
    assert_eq!(link.tx_payload_max(), on_2m);
    // An update that keeps us on LE 2M ends the hold at once.
    send_queue(&mut link, &shared);
    link.handle_control(&[OP_PHY_REQ, 3, 3], true);
    assert_eq!(link.phys_ahead, Phy::M1.bit());
    link.handle_control(&[OP_PHY_UPDATE_IND, 1, 2, 30, 0], true);
    assert_eq!(link.phys_ahead, 0);
    assert_eq!(link.tx_payload_max(), on_2m);
    link.counter = 30;
    link.apply_instants(&shared);
    // Our own request that offers LE 1M holds until the central rejects it.
    send_queue(&mut link, &shared);
    link.central_features = Some([0x1F, 0x01, 0, 0, 0, 0, 0, 0]);
    link.phy_request = Request::NotStarted;
    link.host_phy = Some([1, 1]);
    link.preferred_phys = [1, 1];
    link.start_procedures(At(0), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[..3] == [OP_PHY_REQ, 1, 1]), Some(true));
    assert_eq!(link.phys_ahead, Phy::M1.bit());
    assert_eq!(link.tx_payload_max(), on_1m);
    link.handle_control(&[OP_REJECT_EXT_IND, OP_PHY_REQ, ERROR_UNSUPPORTED_VALUE], true);
    assert_eq!(link.phys_ahead, 0);
    assert_eq!(link.tx_payload_max(), on_2m);
}

#[test]
#[cfg(feature = "data-length")]
fn host_data_is_sent_in_fragments_the_central_receives() {
    let shared = Shared::new();
    shared.set_connected(true);
    let mut link = connection();
    let mut data = [0; ACL_MAX];
    for (index, byte) in data.iter_mut().enumerate() {
        *byte = assert_ok!(u8::try_from(index));
    }
    assert!(shared.queue_acl_for_test(&data[..60]));
    link.load_next(&shared);
    assert!(link.tx_kind == TxKind::AclPart);
    assert_eq!(link.current().plain.0[..3], [Llid::Start.bits(), 27, 0]);
    assert_eq!(link.current().plain.0[3..30], data[..27]);
    link.load_next(&shared);
    assert!(link.tx_kind == TxKind::AclPart);
    assert_eq!(link.current().plain.0[..3], [Llid::Continuation.bits(), 27, 0]);
    assert_eq!(link.current().plain.0[3..30], data[27..54]);
    link.load_next(&shared);
    assert!(link.tx_kind == TxKind::Acl);
    assert_eq!(link.current().plain.0[..3], [Llid::Continuation.bits(), 6, 0]);
    assert_eq!(link.current().plain.0[3..9], data[54..60]);
    // Only the last fragment completes the host's packet.
    link.tx_kind = TxKind::AclPart;
    link.acknowledge(NESN, &shared);
    assert_eq!(link.completed, 0);
}

#[test]
#[cfg(feature = "data-length")]
fn the_link_asks_for_a_longer_data_length_only_when_the_host_allows_it() {
    let shared = Shared::new();
    let mut link = encrypted();
    link.features_request = Request::Done;
    link.phy_request = Request::Done;
    link.central_features = Some([0x3F, 0, 0, 0, 0, 0, 0, 0]);
    link.start_procedures(At(0), &shared);
    assert!(link.queue.is_empty());
    link.length.local_tx = LENGTH_MAX;
    link.start_procedures(At(0), &shared);
    let [rx0, rx1] = RX_TIME_MAX.to_le_bytes();
    let [tx0, tx1] = LENGTH_MAX[1].to_le_bytes();
    assert_eq!(
        link.queue
            .front()
            .copied()
            .map(|queued| queued.data[..9] == [OP_LENGTH_REQ, 251, 0, rx0, rx1, 251, 0, tx0, tx1]),
        Some(true)
    );
    assert!(matches!(link.length_request, Request::Requested(_)));
    link.handle_control(&[OP_LENGTH_RSP, 251, 0, 0x48, 0x08, 251, 0, 0x48, 0x08], true);
    assert!(link.length_request == Request::Done);
    assert_eq!(link.length.effective(), [251, 2120, 251, 2120]);
}

#[test]
#[cfg(feature = "data-length")]
fn a_length_response_takes_effect_once_acknowledged_and_an_unknown_one_ends_the_attempts() {
    let shared = Shared::new();
    let mut link = connection();
    link.length = DataLength::new(LENGTH_MAX);
    link.handle_control(&[OP_LENGTH_REQ, 251, 0, 0x48, 0x08, 251, 0, 0x48, 0x08], false);
    link.queue.clear();
    assert_eq!(link.tx_payload_max(), 27);
    link.current_mut().plain.0[DATA_HEADER_LEN] = OP_LENGTH_RSP;
    link.tx_kind = TxKind::Control;
    link.acknowledge(NESN, &shared);
    assert_eq!(link.tx_payload_max(), 251);
    // A central that does not know the procedure is not asked again.
    link = encrypted();
    link.features_request = Request::Done;
    link.phy_request = Request::Done;
    link.length.local_tx = LENGTH_MAX;
    link.start_procedures(At(0), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_LENGTH_REQ));
    link.queue.clear();
    link.handle_rejection(OP_UNKNOWN_RSP, &[OP_LENGTH_REQ]);
    link.start_procedures(At(0), &shared);
    assert!(link.queue.is_empty());
    assert_eq!(link.tx_payload_max(), 27);
}

#[test]
fn a_partly_sent_host_packet_keeps_the_event_open_and_latency_off() {
    let shared = Shared::new();
    shared.set_connected(true);
    let mut link = connection();
    link.expect = Expect::Anchor;
    let now = 2_000_000;
    assert!(link.can_skip(At(now), &shared));
    assert!(shared.queue_acl_for_test(&[7; ACL_MAX]));
    // One octet of it went out; the rest waits for the next fragment.
    link.acl = shared.next_acl_out().map(|packet| (packet, 1));
    assert!(!shared.has_acl_out());
    assert!(!link.can_skip(At(now), &shared));
}

#[test]
fn an_answered_central_parameter_request_holds_own_procedures_until_its_update() {
    let shared = Shared::new();
    let mut link = encrypted();
    link.features_request = Request::Done;
    link.handle_control(&parameter_request(OP_CONNECTION_PARAM_REQ), true);
    link.drive_remote_request(At(0), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_CONNECTION_PARAM_RSP));
    link.queue.clear();
    // The PHY request waits for the central's update.
    link.start_procedures(At(1000), &shared);
    assert!(link.queue.is_empty());
    // A central that never sends it ends the link like any procedure.
    link.start_procedures(At(PROCEDURE_TIMEOUT_US.0), &shared);
    assert_eq!(link.abort, Some(ERROR_RESPONSE_TIMEOUT));
}

#[test]
fn a_central_rejecting_our_parameter_response_ends_its_procedure() {
    let shared = Shared::new();
    let mut link = encrypted();
    link.features_request = Request::Done;
    link.handle_control(&parameter_request(OP_CONNECTION_PARAM_REQ), true);
    link.drive_remote_request(At(0), &shared);
    assert!(link.remote_update.is_some());
    link.handle_control(&[OP_REJECT_EXT_IND, OP_CONNECTION_PARAM_RSP, ERROR_INVALID_PARAMETERS], true);
    assert!(link.remote_update.is_none());
    link.queue.clear();
    link.start_procedures(At(PROCEDURE_TIMEOUT_US.0), &shared);
    assert_eq!(link.abort, None);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), chip::PHY_2M.then_some(OP_PHY_REQ));
}

#[test]
fn a_host_update_sent_with_the_answer_completes_once_the_central_update_is_in_place() {
    let shared = Shared::with_all_events();
    shared.set_connected(true);
    let host = Link::new(&shared);
    let epoch = Epoch::for_test(1);
    let mut link = encrypted();
    link.features_request = Request::Done;
    link.phy_request = Request::Done;
    link.handle_control(&parameter_request(OP_CONNECTION_PARAM_REQ), true);
    link.drive_remote_request(At(0), &shared);
    assert!(matches!(shared.take_event(), Some(Event::ParamsRequested(_))));
    // A host that asks for the central's range while it answers, then
    // replies. The central's periodicity is not repeated.
    let range = ParamRange::new(12, 24, 4, 600);
    assert_eq!(host.request_params(epoch, range), Ok(()));
    assert_eq!(host.reply_params(epoch, Ok(range)), Ok(()));
    link.drive_remote_request(At(10), &shared);
    let response = *assert_some!(link.queue.front());
    assert_eq!(response.data[..10], [OP_CONNECTION_PARAM_RSP, 12, 0, 24, 0, 4, 0, 0x58, 0x02, 0]);
    link.queue.clear();
    // Nothing of ours starts while the central's update is pending.
    link.start_procedures(At(20), &shared);
    assert!(link.queue.is_empty());
    // The central's update: interval 20 units, latency 4, timeout 600, at
    // event 6. At its instant the merged command completes, once.
    link.handle_control(&[OP_CONNECTION_UPDATE_IND, 1, 0, 0, 20, 0, 4, 0, 0x58, 0x02, 6, 0], true);
    assert!(link.remote_update.is_none());
    link.counter = 6;
    link.apply_instants(&shared);
    assert_eq!(
        shared.take_event(),
        Some(Event::ParamsUpdated { params: ConnectionParams::new(20, 4, 600), status: STATUS_SUCCESS })
    );
    assert_eq!(shared.take_event(), None);
    assert_eq!(shared.take_merged_updates(), 0);
}

#[test]
fn a_merged_host_update_completes_with_the_central_rejection() {
    let shared = Shared::with_all_events();
    shared.set_connected(true);
    let host = Link::new(&shared);
    let epoch = Epoch::for_test(1);
    let mut link = encrypted();
    link.handle_control(&parameter_request(OP_CONNECTION_PARAM_REQ), true);
    link.drive_remote_request(At(0), &shared);
    _ = shared.take_event();
    let range = ParamRange::new(12, 24, 4, 600);
    assert_eq!(host.request_params(epoch, range), Ok(()));
    assert_eq!(host.reply_params(epoch, Ok(range)), Ok(()));
    link.drive_remote_request(At(10), &shared);
    link.handle_control(&[OP_REJECT_EXT_IND, OP_CONNECTION_PARAM_RSP, ERROR_INVALID_PARAMETERS], true);
    link.drive_remote_request(At(20), &shared);
    assert!(matches!(shared.take_event(), Some(Event::ParamsUpdated { status: ERROR_INVALID_PARAMETERS, params: _ })));
    assert_eq!(shared.take_event(), None);
}

#[test]
fn owed_update_complete_events_wait_for_room_instead_of_being_dropped() {
    let shared = Shared::with_all_events();
    let mut link = connection();
    fill(&shared);
    let params = link.current_params();
    link.complete_updates(3, STATUS_SUCCESS, params, &shared);
    assert_eq!(link.notifications.iter().flatten().count(), 1);
    assert_eq!(link.updates_owed.0, 2);
    // The host reads its events: the rest follows in order.
    let mut updates = 0;
    for _ in 0_i32..8_i32 {
        while let Some(event) = shared.take_event() {
            updates += usize::from(matches!(event, Event::ParamsUpdated { params: _, status: _ }));
        }
        link.flush_notifications(&shared);
    }
    assert_eq!(updates, 3);
    assert_eq!(link.updates_owed.0, 0);
    assert!(link.notifications.iter().all(Option::is_none));
}

#[test]
#[cfg(not(feature = "data-length"))]
fn without_the_data_length_feature_the_link_stays_at_27_octets() {
    assert_eq!(FEATURES[0] & FEATURE_DATA_LENGTH, 0);
    let mut link = connection();
    link.handle_control(&[OP_LENGTH_REQ, 251, 0, 0x48, 0x08, 251, 0, 0x48, 0x08], false);
    let response = *assert_some!(link.queue.front());
    // The longest reception takes 328 us on LE 1M, and with the feature
    // `coded-phy` 2704 us, 0x0A90, on LE Coded with S=8, which the link
    // announces. The effective receive time is then the central's 2120 us,
    // the less of the two (Core, Vol 6, Part B, 4.5.10); 27 octets stay.
    let [rx_time0, rx_time1] = if cfg!(feature = "coded-phy") { [0x90, 0x0A] } else { [0x48, 0x01] };
    assert_eq!(response.data[..9], [OP_LENGTH_RSP, 27, 0, rx_time0, rx_time1, 27, 0, 0x48, 0x01]);
    let rx_time = if cfg!(feature = "coded-phy") { 2120 } else { 328 };
    assert_eq!(link.length.effective(), [27, 328, 27, rx_time]);
    assert_eq!(link.tx_payload_max(), 27);
}

/// A connection with latency 30 on the current anchor at counter 1000.
fn latent(csa2: bool) -> Connection {
    let mut link = connection();
    if csa2 {
        link.hopping = Hopping::csa2(0x9A32_8370);
    }
    link.latency = 30;
    link.expect = Expect::Anchor;
    link.anchor = At(5_000_000);
    link.anchor_counter = 1000;
    link.counter = 1000;
    link.last_valid = link.anchor;
    link.establishment_deadline = None;
    link.hold_until = None;
    link
}

/// The loop top of one event: instants, then the channel.
fn loop_top(link: &mut Connection, shared: &Shared) -> u8 {
    link.apply_instants(shared);
    link.hopping.channel(&link.map, link.counter)
}

#[test]
fn a_batch_of_skipped_events_ends_as_the_event_by_event_loop() {
    for csa2 in [false, true] {
        for instant in [1001_u16, 1015, 1029, 1030, 1031] {
            let shared = Shared::new();
            let (mut one, mut batch) = (latent(csa2), latent(csa2));
            let [instant0, instant1] = instant.to_le_bytes();
            for link in [&mut one, &mut batch] {
                link.handle_control(&[OP_CHANNEL_MAP_IND, 0x0F, 0xF0, 0x00, 0xFF, 0x01, instant0, instant1], false);
                assert_eq!(link.abort, None);
            }
            // Event by event.
            loop {
                _ = loop_top(&mut one, &shared);
                if one.skipped >= one.latency {
                    break;
                }
                one.skipped += 1;
                one.stats.skipped += 1;
                one.counter = one.counter.wrapping_add(1);
            }
            // One batch.
            _ = loop_top(&mut batch, &shared);
            let listen = batch.listen_counter();
            batch.skip_to(listen, &shared);
            _ = loop_top(&mut batch, &shared);
            assert_eq!(
                (one.counter, one.skipped, one.stats.skipped),
                (batch.counter, batch.skipped, batch.stats.skipped)
            );
            assert_eq!(batch.counter, 1030);
            assert_eq!(one.channel_update.is_none(), batch.channel_update.is_none());
            for _ in 0_i32..40_i32 {
                one.counter = one.counter.wrapping_add(1);
                batch.counter = batch.counter.wrapping_add(1);
                assert_eq!(loop_top(&mut one, &shared), loop_top(&mut batch, &shared));
            }
        }
    }
}

#[test]
fn the_start_of_a_later_event_matches_its_window() {
    let mut link = latent(false);
    for offset in [0_u16, 1, 29, 30, 499] {
        let counter = 1000_u16.wrapping_add(offset);
        let start = link.enable_at(counter);
        link.counter = counter;
        assert_eq!(link.window().enable, start);
    }
    // Across the counter and time wrap.
    link = latent(true);
    link.anchor = At(u32::MAX - 20_000);
    link.anchor_counter = u16::MAX - 1;
    for offset in [0_u16, 1, 2, 3, 31] {
        let counter = link.anchor_counter.wrapping_add(offset);
        let start = link.enable_at(counter);
        link.counter = counter;
        assert_eq!(link.window().enable, start);
    }
}

#[test]
fn the_first_event_after_a_time_is_found_without_walking_every_event() {
    for (latency, anchor) in [(30_u16, 5_000_000_u32), (499, u32::MAX - 100_000)] {
        let mut link = latent(false);
        link.latency = latency;
        link.anchor = At(anchor);
        let last = link.listen_counter();
        let first = link.enable_at(link.counter);
        let end = link.enable_at(last).after(Micros(20_000));
        let mut time = first.before(Micros(20_000));
        while time != end {
            let mut brute = link.counter;
            while brute != last && link.enable_at(brute).reached_by(time) {
                brute = brute.wrapping_add(1);
            }
            assert_eq!(link.first_after(link.counter, last, time), brute, "time {}", time.0);
            time = time.after(Micros(997));
            if end.since(time) < Micros(997) {
                break;
            }
        }
    }
}

#[test]
fn a_batch_stops_at_the_first_event_the_loop_top_would_end_the_link_at() {
    let shared = Shared::new();
    let mut link = latent(false);
    // The supervision deadline falls between the starts of events 1012
    // and 1013.
    link.timeout = link.enable_at(1012).since(link.last_valid).saturating_add(Micros(1));
    let now = link.anchor.after(Micros(1000));
    let deadline = link.next_deadline(now, &shared);
    assert_eq!(deadline, link.last_valid.after(link.timeout));
    let last = link.listen_counter().wrapping_sub(1);
    let stop = link.first_after(link.counter, last, deadline.before(Micros(1)));
    assert_eq!(stop, 1013);
    assert!(deadline.reached_by(link.enable_at(stop)));
    assert!(!deadline.reached_by(link.enable_at(stop - 1)));
    // Waking there passes 1000 to 1013; the loop top at 1014 finds it.
    let next = link.first_after(link.counter, link.listen_counter(), link.enable_at(stop));
    assert_eq!(next, 1014);
    assert!(matches!(link.ended(link.enable_at(stop)), Some(Ended::Lost)));
}

#[test]
fn a_ping_point_or_a_reply_deadline_ends_a_batch_early() {
    let shared = Shared::new();
    let mut link = latent(false);
    link.timeout = Micros(32_000_000);
    let now = link.anchor;
    link.payload_timer = Some((now, false));
    // Not the ping's due point, which an event listened at anyway takes,
    // but its latest: twice 31 events of 15 ms before the timeout.
    let timeout = shared.payload_timeout();
    assert_eq!(
        link.ping_window(timeout),
        (Micros(timeout.0 - timeout.0.strict_div(4)), Micros(timeout.0 - 2 * 31 * 15_000))
    );
    assert_eq!(link.next_deadline(now, &shared), now.after(Micros(timeout.0 - 930_000)));
    // A timeout too short for that: the due point.
    shared.set_payload_timeout_for_test(100);
    assert_eq!(link.next_deadline(now, &shared), now.after(Micros(750_000)));
    link.payload_timer = Some((now, true));
    link.features_request = Request::Requested(now.after(Micros(1234)));
    assert_eq!(link.next_deadline(now, &shared), now.after(Micros(1234)));
}

#[test]
fn the_progress_deadline_covers_the_longest_sleep_the_latency_allows() {
    let shared = Shared::new();
    let mut link = latent(false);
    // 400 ms, latency 38 and 32 s: 39 intervals of 15.6 s are within half
    // the supervision timeout, as the specification asks.
    link.interval = Micros(400_000);
    link.latency = 38;
    link.timeout = Micros(32_000_000);
    let now = link.enable_at(link.counter).before(Micros(1000));
    assert!(link.skips(now, &shared));
    // One sleep up to the start of the last skipped event, 37 intervals
    // on: longer than the usual progress deadline.
    let (until, seconds) = link.batch_sleep(now, &shared);
    assert_eq!(until, link.batch_until(now, &shared));
    assert_eq!(until, link.enable_at(1037));
    let sleep = until.ahead_of(now).unwrap_or_default();
    assert!(sleep > Micros(PROGRESS_SECONDS * 1_000_000));
    // The deadline the loop arms before it covers the sleep and the usual
    // deadline after it, in whole seconds.
    assert_eq!(seconds, progress_seconds(sleep));
    assert_eq!(seconds, 15 + PROGRESS_SECONDS);
    assert!(Micros(seconds * 1_000_000) >= sleep.saturating_add(Micros(PROGRESS_SECONDS * 1_000_000)));
    assert_eq!(progress_seconds(Micros::ZERO), PROGRESS_SECONDS);
    assert_eq!(progress_seconds(Micros(1)), PROGRESS_SECONDS + 1);
    assert_eq!(progress_seconds(Micros(u32::MAX)), 4295 + PROGRESS_SECONDS);
}

#[test]
fn the_statistics_log_keeps_its_pace_after_long_sleeps() {
    let shared = Shared::new();
    let mut link = connection();
    let due = link.report_at;
    // Logged on time: the next one interval later.
    link.report(due, CrystalStats { late: 0, lead: Micros(900) }, &shared);
    assert_eq!(link.report_at, due.after(REPORT_INTERVAL_US));
    // Logged at an event 16 s after it was due, after a long run of
    // skipped events: the next one an interval after that, not 4 s before
    // it, where it would fall behind by 6 s with each such sleep.
    let late = link.report_at.after(Micros(16_000_000));
    link.report(late, CrystalStats { late: 0, lead: Micros(900) }, &shared);
    assert_eq!(link.report_at, late.after(REPORT_INTERVAL_US));
    // So many sleeps never leave it far enough behind that the wrapping
    // clock takes it as ahead.
    let mut now = link.report_at;
    for _ in 0..1000_u16 {
        now = now.after(Micros(16_000_000));
        assert!(link.report_at.reached_by(now));
        let reported = link.report_at;
        link.report(now, CrystalStats { late: 0, lead: Micros(900) }, &shared);
        assert!(link.report_at.ahead_of(now).is_some() && link.report_at != reported);
    }
    // Logged less than an interval late: one interval on from the due
    // time; a whole interval late: one interval on from then.
    assert_eq!(next_report(At(100), At(100 + REPORT_INTERVAL_US.0 - 1)), At(100 + REPORT_INTERVAL_US.0));
    assert_eq!(next_report(At(100), At(100 + REPORT_INTERVAL_US.0)), At(100 + 2 * REPORT_INTERVAL_US.0));
}

#[test]
fn a_host_wakeup_inside_a_batch_listens_at_the_first_event_still_ahead() {
    let link = latent(false);
    let listen = link.listen_counter();
    // Between the starts of events 1005 and 1006.
    let time = link.enable_at(1005).after(Micros(10));
    assert_eq!(link.first_after(link.counter, listen, time), 1006);
    // Before the first start: the current event.
    assert_eq!(link.first_after(link.counter, listen, link.enable_at(1000).before(Micros(1))), 1000);
}

#[test]
fn no_event_is_skipped_in_the_first_second_of_a_link() {
    let shared = Shared::new();
    let mut link = connection();
    link.expect = Expect::Anchor;
    link.latency = 30;
    // The connection request ended at 100 us.
    assert!(!link.can_skip(At(100 + LATENCY_HOLD_START_US - 1), &shared));
    assert!(link.can_skip(At(100 + LATENCY_HOLD_START_US), &shared));
    // The loop forgets a hold that ran out, so the time cannot wrap into it.
    link.drive_host(At(100 + LATENCY_HOLD_START_US), &shared, &Prefetch::new());
    assert!(link.hold_until.is_none());
}

#[test]
fn a_received_payload_holds_the_latency_off_for_a_while() {
    let shared = Shared::new();
    let mut link = latent(false);
    let now = link.anchor;
    assert!(link.can_skip(now, &shared));
    // An empty PDU holds nothing.
    let mut rx = PacketBuffer::ZERO;
    rx.0[0] = Llid::Continuation.bits();
    assert_eq!(link.receive(rx.0[0], 0, true, now.0, &shared), Some(true));
    link.stash(&rx, false, &shared);
    assert!(link.can_skip(now, &shared));
    // A payload holds for 200 ms, longer than 8 events of 15 ms.
    rx.0[0] = Llid::Start.bits() | SN;
    rx.0[1] = 1;
    assert_eq!(link.receive(rx.0[0], 1, true, now.0, &shared), Some(true));
    link.stash(&rx, false, &shared);
    assert!(!link.can_skip(now.after(Micros(LATENCY_HOLD_US - 1)), &shared));
    assert!(link.can_skip(now.after(Micros(LATENCY_HOLD_US)), &shared));
    // With a long interval, 8 events are longer than 200 ms.
    let mut slow = latent(false);
    slow.interval = Micros(100_000);
    slow.hold_latency_from(now);
    assert!(!slow.can_skip(now.after(Micros(8 * 100_000 - 1)), &shared));
    assert!(slow.can_skip(now.after(Micros(8 * 100_000)), &shared));
    // A later hold never shortens a longer one.
    slow.interval = Micros(15_000);
    slow.hold_latency_from(now);
    assert!(!slow.can_skip(now.after(Micros(8 * 100_000 - 1)), &shared));
}

#[test]
fn an_acknowledged_payload_of_ours_holds_the_latency_off_too() {
    let shared = Shared::new();
    let mut link = latent(false);
    let now = link.anchor;
    link.tx_kind = TxKind::Control;
    link.last_valid = now;
    link.acknowledge(NESN, &shared);
    assert!(link.tx_kind == TxKind::Empty);
    assert!(!link.can_skip(now.after(Micros(LATENCY_HOLD_US - 1)), &shared));
    assert!(link.can_skip(now.after(Micros(LATENCY_HOLD_US)), &shared));
    // The acknowledgement of an empty PDU holds nothing.
    let mut quiet = latent(false);
    quiet.last_valid = now;
    quiet.acknowledge(NESN, &shared);
    assert!(quiet.can_skip(now, &shared));
}

#[test]
fn the_host_can_hold_the_latency_off() {
    let shared = Shared::new();
    let link = latent(false);
    Link::new(&shared).hold_latency(true);
    assert!(!link.can_skip(link.anchor, &shared));
    Link::new(&shared).hold_latency(false);
    assert!(link.can_skip(link.anchor, &shared));
}

#[test]
fn encrypted_data_is_marked_before_the_host_learns_of_the_encryption() {
    let full = Shared::new();
    fill(&full);
    let mut link = connection();
    link.encryption.phase = Phase::AwaitingStartResponse;
    link.handle_control(&[OP_START_ENC_RSP], true);
    link.process(&full);
    // The encryption change waits for room; data arrives meanwhile.
    assert_eq!(link.encryption_change, Some((0, true, false)));
    let mut rx = PacketBuffer::ZERO;
    rx.0[0] = Llid::Start.bits();
    rx.0[1] = 5;
    link.rx_plain.bytes_mut()[..4].copy_from_slice(&[Llid::Start.bits(), 1, 0, 0x42]);
    assert_eq!(link.receive(rx.0[0], 5, true, 999, &full), Some(true));
    link.stash(&rx, true, &full);
    let acl = assert_some!(full.take_acl_in());
    assert!(acl.encrypted());
    assert!(!queued_encryption(&full));
}

/// Polls `future` once: its output, `None` if it blocks.
fn poll_once<F>(future: Pin<&mut F>) -> Option<F::Output>
where
    F: Future,
{
    use core::task::{Context, Poll, Waker};
    match future.poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// Every outcome the connection held back for want of room in the event
/// queue reaches the host before the link's end: retained notifications, an
/// encryption change, owed parameter updates and the outcome of the host's
/// own parameter request, in this order.
#[test]
fn held_outcomes_reach_the_host_before_the_end_of_the_link() {
    use core::pin::pin;

    let lengths = Event::DataLength([27, 328, 27, 328]);
    let encrypted = Event::Encryption { on: true, refresh: false, status: 0 };
    let empty = Shared::new();
    let mut link = connection();
    link.encryption_change = Some((0, true, false));
    link.notifications[0] = Some(lengths);
    assert_eq!(poll_once(pin!(link.flush_after_disconnect(&empty))), Some(true));
    assert!(link.encryption_change.is_none());
    assert_eq!(empty.take_event(), Some(lengths));
    assert_eq!(empty.take_event(), Some(encrypted));
    assert_eq!(empty.take_event(), None);

    // So does the outcome of the host's own parameter request that waited
    // for room, after the parameter updates owed to it.
    let mut asked = connection();
    asked.param_status = Some(ERROR_UNSUPPORTED_FEATURE);
    asked.updates_owed = (1, STATUS_SUCCESS, asked.current_params());
    assert_eq!(poll_once(pin!(asked.flush_after_disconnect(&empty))), Some(true));
    assert!(asked.param_status.is_none());
    let params = asked.current_params();
    assert_eq!(empty.take_event(), Some(Event::ParamsUpdated { params, status: STATUS_SUCCESS }));
    assert_eq!(empty.take_event(), Some(Event::ParamsUpdated { params, status: ERROR_UNSUPPORTED_FEATURE }));
    assert_eq!(empty.take_event(), None);

    // With the queue full the flush waits for room, and the change still
    // comes before the flush ends, after the retained notification.
    let full = Shared::new();
    fill(&full);
    let mut refreshed = connection();
    refreshed.encryption_change = Some((0, true, true));
    refreshed.notifications[0] = Some(lengths);
    let mut flush = pin!(refreshed.flush_after_disconnect(&full));
    assert_eq!(poll_once(flush.as_mut()), None);
    assert_eq!(full.take_event(), Some(Event::PayloadTimeout));
    assert_eq!(poll_once(flush.as_mut()), None);
    assert_eq!(full.take_event(), Some(Event::PayloadTimeout));
    assert_eq!(poll_once(flush.as_mut()), Some(true));
    let rest: Vec<Event> = from_fn(|| full.take_event()).collect();
    assert_eq!(
        rest.get(rest.len().saturating_sub(2)..),
        Some(&[lengths, Event::Encryption { on: true, refresh: true, status: 0 }][..])
    );
}

/// Whether the host's queue holds an encryption event.
fn queued_encryption(shared: &Shared) -> bool {
    from_fn(|| shared.take_event())
        .any(|event| matches!(event, Event::Encryption { on: true, refresh: _, status: _ }))
}

#[test]
fn data_waits_while_the_host_has_not_got_the_start_of_the_link() {
    let full = Shared::new();
    fill(&full);
    let mut link = connection();
    link.notify(Event::Connected(Epoch::for_test(1)), &full);
    assert_eq!(link.receive(Llid::Start.bits(), 1, true, 999, &full), Some(true));
    assert!(!link.seq.received);
    // Once the event is through, the central's next attempt is taken.
    _ = queued(&full);
    link.flush_notifications(&full);
    assert_eq!(link.receive(Llid::Start.bits(), 1, true, 999, &full), Some(true));
    assert!(link.seq.received);
}

#[test]
fn acknowledged_host_packets_are_counted_for_the_host() {
    let shared = Shared::new();
    shared.set_connected(true);
    let link_api = Link::new(&shared);
    let epoch = Epoch::for_test(1);
    assert_ok!(link_api.try_send(epoch, true, &[1]));
    let mut link = connection();
    link.load_next(&shared);
    assert!(link.tx_kind == TxKind::Acl);
    assert_eq!(link_api.in_flight(epoch), 1);
    link.acknowledge(NESN, &shared);
    link.process(&shared);
    assert_eq!(link_api.in_flight(epoch), 0);
    assert_eq!(link_api.acked(), 1);
}

/// The event the run loop listens at next from the current one: the
/// current, or the last that the peripheral latency lets it skip to, by the
/// loop's own condition.
fn listens_at(link: &Connection, shared: &Shared) -> u16 {
    if link.skips(link.expected_anchor(), shared) { link.listen_counter() } else { link.counter }
}

/// Listens at the current event as the run loop does, through
/// `Connection::listening` and `Connection::listened`, with the radio's part
/// replaced by `air`, a packet whose access address ends 40 us after the
/// event's anchor, then moves to the next event. That the run loop calls the
/// two around its exchange is not covered here: the host tests cannot run
/// the loop with its clock and radio.
fn listen_with(link: &mut Connection, shared: &Shared, air: Air) {
    let address = link.expected_anchor().after(Micros(40));
    let heard_before = link.listening();
    match air {
        Air::Corrupt => assert!(link.decide(None, address, false, shared).is_some()),
        Air::Heard => assert!(link.receive(Llid::Continuation.bits(), 0, true, address.0, shared).is_some()),
        Air::Silent => {},
    }
    link.listened(heard_before);
    link.counter = link.counter.wrapping_add(1);
}

#[test]
fn after_an_event_that_heard_nothing_every_event_is_listened_at_until_the_central_is_heard() {
    let shared = Shared::new();
    let mut link = latent(false);
    // An event that heard the central: the latency applies after it.
    listen_with(&mut link, &shared, Air::Heard);
    assert_eq!(listens_at(&link, &shared), 1031);
    // One that heard nothing, or only a packet with a CRC error: the next
    // event is listened at, and so is every one after it that hears
    // nothing.
    link = latent(false);
    for (counter, air) in (1000..1006_u16).zip([Air::Silent, Air::Corrupt].into_iter().cycle()) {
        assert_eq!(link.counter, counter);
        listen_with(&mut link, &shared, air);
        assert_eq!(listens_at(&link, &shared), counter + 1);
    }
    // The first event that hears it again lets the latency resume.
    listen_with(&mut link, &shared, Air::Heard);
    assert_eq!(listens_at(&link, &shared), 1007 + 30);
}

/// Runs the link's events from the current one as the run loop decides
/// them, with the central out of reach at the events of `fade`, until the
/// first event after the fade that hears it. `break_latency` is whether an
/// event that heard nothing makes the loop listen at the next (as
/// `Connection::listened` does); without, a miss leaves the latency to skip
/// again. Returns that event, or `None` if the supervision timeout ended the
/// link first.
fn ride_out(link: &mut Connection, shared: &Shared, fade: RangeInclusive<u16>, break_latency: bool) -> Option<u16> {
    loop {
        if link.ended(link.expected_anchor()).is_some() {
            return None;
        }
        let listen = listens_at(link, shared);
        if listen != link.counter {
            link.skip_to(listen, shared);
            continue;
        }
        let counter = link.counter;
        let heard = !fade.contains(&counter);
        listen_with(link, shared, if heard { Air::Heard } else { Air::Silent });
        if !break_latency {
            // A miss leaves the latency to skip again.
            link.skipped = 0;
        }
        if heard && counter > *fade.end() {
            return Some(counter);
        }
    }
}

#[test]
fn a_supervision_timeout_of_a_few_latencies_survives_a_fade_over_a_listened_event() {
    // 15 ms, a latency of 30 and a timeout of 1 s, just above the 930 ms the
    // specification asks for at least. The central is heard at event 1000,
    // then out of reach for 480 ms from event 1031, the next one listened at.
    let shared = Shared::new();
    let fade = 1031..=1062_u16;
    let mut link = latent(false);
    link.timeout = Micros(1_000_000);
    // Event 1000 is listened at, as after a payload.
    link.skipped = link.latency;
    // Listening at every event after the miss hears it at 1063, 945 ms after
    // the last packet.
    assert_eq!(ride_out(&mut link, &shared, fade.clone(), true), Some(1063));
    // Skipping the whole latency again after the miss listened at 1062
    // only, and would at 1093: 1.4 s without a packet.
    let mut before = latent(false);
    before.timeout = Micros(1_000_000);
    before.skipped = before.latency;
    assert_eq!(ride_out(&mut before, &shared, fade, false), None);
}

#[test]
fn host_data_queued_while_the_crystal_starts_goes_out_where_the_chip_has_the_time() {
    use crate::clock::RESTART_EARLY_US;

    // The nRF52 chips prepare it once TIMER0 restarted; the nRF51 leaves it
    // for the next event until its setup time is measured.
    assert_eq!(chip::PREPARE_AFTER_RESTART, cfg!(feature = "_nrf52"));
    // That a crystal up to 70 us late still leaves the time is checked at
    // compile time, beside PREPARE_LATE_US.
    let shared = Shared::new();
    shared.set_connected(true);
    let packet = [1_u8, 2, 3];
    for (restart, start, on_time) in [
        // TIMER0 restarted on time, or an RTC tick early.
        (1000_u32, 1000 + SETUP_US, true),
        (1000, 1000 + SETUP_US + RESTART_EARLY_US, true),
        // The crystal came up 70 us late.
        (1070, 1000 + SETUP_US, true),
        // Too late for it: the data waits for the next event.
        (1000, 1000 + PREPARE_LATE_US.0, false),
    ] {
        let prepares = on_time && chip::PREPARE_AFTER_RESTART;
        let mut link = connection();
        link.start_slots(&shared);
        link.prepare_next(&shared);
        link.prepare_room(&shared);
        assert!(!link.next_ready);
        // Without anything from the host, nothing is prepared again.
        assert!(!link.prepare_after_restart(false, || At(restart), At(start), &shared));
        assert!(shared.queue_acl_for_test(&packet));
        assert_eq!(link.prepare_after_restart(false, || At(restart), At(start), &shared), prepares);
        assert_eq!(link.next_ready, prepares);
        if prepares {
            // The central's acknowledgement at the event sends it.
            let decision =
                assert_some!(link.decide(Some((Llid::Continuation.bits() | NESN, 0, true)), At(start), true, &shared));
            assert!(decision.acked.is_some());
            assert!(link.tx_kind == TxKind::Acl);
            assert_eq!(link.current().plain.0.get(DATA_HEADER_LEN..DATA_HEADER_LEN + packet.len()), Some(&packet[..]));
        } else {
            // The next event's preparation takes it; on the nRF51 the
            // host's signal is left for the sleep before it.
            assert_eq!(shared.take_wakeup(), !chip::PREPARE_AFTER_RESTART);
            link.prepare_next(&shared);
            assert!(link.next_ready);
        }
        while shared.next_acl_out().is_some() {}
    }
}

#[test]
fn host_data_that_woke_the_sleep_too_late_to_prepare_still_goes_out_where_the_chip_has_the_time() {
    // The sleep's last part, with TIMER0 running and the event less than
    // 3 ms ahead, waits on a timer and on the host's signal until
    // `SETUP_US` before the start. The run loop passes a wake that
    // `prepare_after_wake` refused on to `prepare_after_restart`, as the
    // wait took the signal. These are the two calls of the loop, which the
    // host tests cannot run with its clock, so the loop's passing of the
    // refusal from one to the other is not covered here.
    let shared = Shared::new();
    shared.set_connected(true);
    let packet = [4_u8, 5, 6];
    let start = 10_000_u32;
    for woken in [SETUP_US + PREPARE_AGAIN_US.0 - 1, 400, SETUP_US + 32] {
        let mut link = connection();
        link.start_slots(&shared);
        link.prepare_next(&shared);
        link.prepare_room(&shared);
        assert!(shared.queue_acl_for_test(&packet));
        // The sleep's wait takes the signal.
        assert!(shared.take_wakeup());
        let refused = !link.prepare_after_wake(At(start - woken), At(start), &shared);
        assert!(refused && !link.next_ready);
        // TIMER0's time for the event, `SETUP_US` before it: the chip that
        // prepares then takes the data, queued before the time the host was
        // told; the nRF51, which does not, told the host an earlier time.
        let prepared = link.prepare_after_restart(refused, || At(start - SETUP_US), At(start), &shared);
        assert_eq!(prepared, chip::PREPARE_AFTER_RESTART);
        assert_eq!(link.next_ready, chip::PREPARE_AFTER_RESTART);
        #[cfg(feature = "event-timing")]
        assert_eq!(Micros(woken) > queue_lead(Micros::ZERO), chip::PREPARE_AFTER_RESTART);
        while shared.next_acl_out().is_some() {}
    }
}

#[cfg(feature = "event-timing")]
#[test]
fn the_host_learns_how_long_before_an_event_its_data_is_due() {
    use crate::clock::RESTART_EARLY_US;
    for crystal in [300_u32, 800, 1500, 2500] {
        let lead = queue_lead(Micros(crystal));
        if chip::PREPARE_AFTER_RESTART {
            // Until TIMER0 restarts, an RTC tick early at most; the
            // preparation after it then still has its time.
            assert_eq!(lead, Micros(SETUP_US + RESTART_EARLY_US));
            assert!(lead.saturating_sub(Micros(RESTART_EARLY_US)) >= PREPARE_LATE_US);
        } else {
            // Until the crystal starts, when the sleep stops listening for
            // the host; the sleep woken by then prepares again in time.
            assert_eq!(lead, Micros(SETUP_US + RESTART_EARLY_US + crystal));
            assert!(lead > SETUP.saturating_add(PREPARE_AGAIN_US));
        }
    }
}

#[test]
fn the_host_gets_the_counters_of_the_link_with_the_largest_drift_and_how_it_ended() {
    let shared = Shared::new();
    let counters = Link::new(&shared);
    let mut link = connection();
    // The clock had counted 7 late crystals before the link.
    link.late_start = 7;
    link.reported.1 = 7;
    link.stats.events = 1200;
    link.stats.skipped = 300;
    link.stats.missed = 12;
    link.stats.crc_errors = 3;
    link.stats.received = 40;
    link.stats.retx = 2;
    link.drift = (-40_i32, Micros(60));
    link.report(link.report_at, CrystalStats { late: 9, lead: Micros(900) }, &shared);
    let reported = counters.counters();
    assert_eq!(
        (reported.events, reported.skipped, reported.missed, reported.crc_errors, reported.received),
        (1200, 300, 12, 3, 40)
    );
    assert_eq!((reported.retransmissions, reported.late_crystal, reported.crystal_lead_us), (2, 2, 900));
    assert_eq!((reported.drift_us, reported.widening_us, reported.end), (-40_i32, 60, None));
    // The log's drift starts again at each report; the host's stays the
    // largest of the link.
    assert_eq!(link.drift, NO_DRIFT);
    link.drift = (25_i32, Micros(50));
    link.report(link.report_at, CrystalStats { late: 9, lead: Micros(898) }, &shared);
    assert_eq!((counters.counters().drift_us, counters.counters().widening_us), (-40_i32, 60));
    // The end counts the drift since the last report too.
    link.drift = (70_i32, Micros(80));
    link.publish_counters(CrystalStats { late: 10, lead: Micros(998) }, Ended::Lost.link_end(), &shared);
    let ended = counters.counters();
    assert_eq!((ended.drift_us, ended.widening_us, ended.late_crystal, ended.crystal_lead_us), (70_i32, 80, 3, 998));
    assert_eq!(ended.end, Some(End::Timeout));
    assert_eq!(ended.end.map(End::reason), Some(0x08));
}

#[test]
fn an_event_whose_radio_start_came_late_is_missed_like_one_not_heard() {
    let shared = Shared::new();
    let counters = Link::new(&shared);
    let mut link = latent(false);
    link.latency = 0;
    let before = link.window();
    let expected = link.enable_at(link.counter);
    assert_eq!(before.enable, expected);
    // The receiver's start passed before it was armed, or never came: the
    // exchange gives up and returns no anchor, as the run loop then takes
    // it.
    for _ in 0_i32..3_i32 {
        let heard_before = link.listening();
        link.count_late_start();
        link.note_miss(5, link.window());
        link.listened(heard_before);
        link.counter = link.counter.wrapping_add(1);
    }
    // No anchor came: the anchor and the supervision timeout stay where
    // the last packet put them, and each event counts as missed.
    assert_eq!((link.anchor, link.anchor_counter, link.last_valid), (At(5_000_000), 1000, At(5_000_000)));
    assert_eq!((link.stats.missed, link.stats.late_starts), (3, 3));
    // The window of the next event widens for the time since that anchor.
    let after = link.window();
    let nominal = link.anchor.after(link.interval.wrapping_mul(3));
    assert!(nominal.since(after.enable) > link.anchor.since(before.enable));
    // Late starts until the supervision timeout end the link as lost, as
    // events not heard do.
    assert!(link.ended(link.last_valid.after(link.timeout).before(Micros(1))).is_none());
    assert!(matches!(link.ended(link.last_valid.after(link.timeout)), Some(Ended::Lost)));
    link.report(link.report_at, CrystalStats { late: 0, lead: Micros(900) }, &shared);
    assert_eq!((counters.counters().late_starts, counters.counters().missed), (3, 3));
}

#[test]
fn a_transmit_window_whose_radio_start_came_late_moves_to_the_next_event() {
    let mut link = connection();
    let window = match link.expect {
        Expect::Window { start, size } => Some((start, size)),
        Expect::Anchor => None,
    };
    let (start, size) = assert_some!(window, "a new link expects its transmit window");
    let first = link.window();
    link.count_late_start();
    let channel = link.hopping.channel(&link.map, link.counter);
    link.note_miss(channel, first);
    link.counter = link.counter.wrapping_add(1);
    // The window moves one interval on, the same size, and the link has
    // not started: the establishment deadline still runs.
    assert!(
        matches!(link.expect, Expect::Window { start: moved, size: same } if moved == start.after(link.interval) && same == size)
    );
    assert!(link.establishment_deadline.is_some());
    // Its start moves on with it, less the widening that grew meanwhile.
    let moved = link.window().enable.since(first.enable);
    assert!(moved < link.interval && moved > Micros::ZERO);
}

/// A central that sends nothing is listened for at six transmit windows,
/// events 0 to 5, as Zephyr counts them down: the miss of the sixth ends the
/// link rather than opening a seventh window at the establishment deadline.
#[test]
fn a_link_that_hears_nothing_in_six_transmit_windows_fails_to_establish() {
    let mut link = connection();
    let deadline = assert_some!(link.establishment_deadline);
    for event in 0_u16..6_u16 {
        assert_eq!(link.abort, None, "event {event}");
        let window = link.window();
        let channel = link.hopping.channel(&link.map, link.counter);
        link.note_miss(channel, window);
        link.counter = link.counter.wrapping_add(1);
    }
    assert_eq!(link.abort, Some(ERROR_FAILED_TO_ESTABLISH));
    // The window that would come next starts at the deadline.
    assert!(matches!(link.expect, Expect::Window { start, size: _ } if start == deadline));
    assert!(
        link.ended(deadline.before(link.interval))
            .is_some_and(|ended| matches!(ended, Ended::Error(ERROR_FAILED_TO_ESTABLISH)))
    );
}

/// An event skipped because the crystal ran too late for its radio start
/// moves the transmit window still expected with the counter: the window of
/// the next event lies one interval later, on that event's channel, and a
/// skipped window counts among the six before the link fails to establish.
/// A window left behind would be listened at on the next event's channel,
/// one interval early, for every event after.
#[test]
fn a_skipped_event_moves_the_transmit_window_with_the_counter() {
    let mut link = connection();
    let deadline = assert_some!(link.establishment_deadline);
    let start = match link.expect {
        Expect::Window { start, size: _ } => start,
        Expect::Anchor => At(0),
    };
    assert_ne!(start, At(0), "a new link expects its transmit window");
    // The loop top leaves a window whose start passed to the miss path, and
    // a late crystal skips it only once its start passed.
    let enable = link.window().enable;
    assert!(!link.skip_passed(enable, enable.after(Micros(1)), false));
    assert!(!link.skip_passed(enable, At(enable.0.wrapping_sub(1)), true));
    assert_eq!((link.counter, link.stats.skipped), (0, 0));
    assert!(link.skip_passed(enable, enable, true));
    assert_eq!((link.counter, link.stats.skipped), (1, 1));
    assert!(matches!(link.expect, Expect::Window { start: next, size: _ } if next == start.after(link.interval)));
    // Skipped or missed, events 0 to 5 are the six windows.
    for event in 1_u16..6_u16 {
        assert_eq!(link.abort, None, "event {event}");
        if event & 1 == 0 {
            link.skip_event();
        } else {
            let window = link.window();
            let channel = link.hopping.channel(&link.map, link.counter);
            link.note_miss(channel, window);
            link.counter = link.counter.wrapping_add(1);
        }
    }
    assert_eq!(link.abort, Some(ERROR_FAILED_TO_ESTABLISH));
    assert!(matches!(link.expect, Expect::Window { start: next, size: _ } if next == deadline));
    // Once the anchor is known, a skip moves only the counter.
    let mut anchored = latent(false);
    let expect = anchored.window_at(anchored.counter.wrapping_add(1));
    let passed = anchored.window().enable;
    assert!(anchored.skip_passed(passed, passed, false));
    assert!(matches!(anchored.expect, Expect::Anchor));
    assert_eq!(anchored.window().enable, expect.enable);
}

#[test]
fn an_event_of_the_central_s_packet_cleared_by_the_rearming_is_told_by_its_capture() {
    let ours = At(10_000);
    // Our answer's own access address came before its END: nothing erased.
    assert!(!erased(ours, At(9_700), false));
    // The central's access address came 190 us after our END, and its
    // event is gone: the rearming erased it.
    assert!(erased(ours, At(10_190), false));
    // Its event still set: it came after the rearming, and is waited for.
    assert!(!erased(ours, At(10_190), true));
    // Unchanged capture, the END of our answer itself: nothing erased.
    assert!(!erased(ours, ours, false));
    // Across the wrap of the clock.
    assert!(erased(At(0xFFFF_FF00), At(0x0000_0010), false));
    assert!(!erased(At(0x0000_0010), At(0xFFFF_FF00), false));
}

#[test]
fn an_answer_that_did_not_go_out_is_no_loss_of_the_path() {
    let shared = Shared::new();
    let mut link = connection();
    link.start_slots(&shared);
    link.prepare_room(&shared);
    let level = for_phy_mut(&mut link.power, link.tx_phy).level();
    // The answer was decided and taken, but its start came too late.
    let first = assert_some!(link.decide(Some((Llid::Continuation.bits(), 0, true)), At(1000), true, &shared));
    link.after_answer(first, &PacketBuffer::ZERO, (None, false, Micros(0)), &shared);
    link.unsent_answer();
    assert!(link.late_answer);
    // The central did not hear it and sends its packet again, which
    // acknowledges nothing of ours: a retransmission, and no step up of the
    // transmit power.
    let again = assert_some!(link.decide(Some((Llid::Continuation.bits(), 0, true)), At(2000), true, &shared));
    assert!(again.nacked && again.duplicate);
    link.after_answer(again, &PacketBuffer::ZERO, (None, false, Micros(0)), &shared);
    assert_eq!(for_phy_mut(&mut link.power, link.tx_phy).level(), level);
    assert_eq!(link.stats.retx, 1);
}

#[test]
fn each_end_but_a_reset_names_how_the_link_ended() {
    assert_eq!(Ended::Lost.link_end(), Some(End::Timeout));
    assert_eq!(Ended::Terminated(0x13).link_end(), Some(End::Remote(0x13)));
    assert_eq!(Ended::Local(0x13).link_end(), Some(End::Local(0x13)));
    assert_eq!(Ended::Error(0x22).link_end(), Some(End::Error(0x22)));
    assert_eq!(Ended::Reset.link_end(), None);
}

#[test]
fn a_reception_into_a_tx_slot_is_counted_and_cleared() {
    let shared = Shared::new();
    let mut link = connection();
    link.start_slots(&shared);
    link.check_slots::<true>();
    assert_eq!(link.stats.slot_overruns, 0);
    if DATA_BUFFER_LEN < BUFFER_LEN {
        // A long packet received into the sealed buffer of the second slot.
        link.slots.1.sealed.0[..BUFFER_LEN].fill(0xA5);
        link.check_slots::<true>();
        assert_eq!(link.stats.slot_overruns, 1);
        assert!(link.slots.1.sealed.0[DATA_BUFFER_LEN..].iter().all(|&byte| byte == 0));
        link.check_slots::<true>();
        assert_eq!(link.stats.slot_overruns, 1);
    }
}

/// Puts our procedure that sent `opcode` on `link` as waiting for the
/// central's answer until 40 s, as `start_procedures` and `check_payload`
/// start them; the feature exchange and the PHY request for the host.
fn start_ours(link: &mut Connection, opcode: u8) {
    let deadline = At(PROCEDURE_TIMEOUT_US.0);
    match opcode {
        OP_PERIPHERAL_FEATURE_REQ => {
            link.host_queries = QUERY_FEATURES;
            link.features_request = Request::Requested(deadline);
        },
        OP_PHY_REQ => {
            link.host_phy = Some([2, 2]);
            link.phy_request = Request::Requested(deadline);
        },
        OP_LENGTH_REQ => link.length_request = Request::Requested(deadline),
        OP_CONNECTION_PARAM_REQ => link.param_request = Some(deadline),
        _ => link.ping_request = Some(deadline),
    }
}

/// Delivers the central's control PDU `payload` through the receive path,
/// encrypted where the phase receives encrypted packets and acknowledging
/// nothing of ours, and processes it as after the event. Returns whether
/// the packet was taken.
fn deliver_control(link: &mut Connection, payload: &[u8], shared: &Shared) -> bool {
    let encrypted = link.encryption.phase.rx_on();
    let len = u8::try_from(payload.len()).unwrap_or(u8::MAX);
    let header = Llid::Control.bits() | if link.seq.nesn { SN } else { 0 } | if link.seq.sn { NESN } else { 0 };
    let mut rx = PacketBuffer::ZERO;
    rx.0[0] = header;
    rx.0[1] = if encrypted { len.strict_add(crypto::MIC_LEN) } else { len };
    // What the CCM decrypted, or the packet itself.
    let plain = if encrypted { link.rx_plain.bytes_mut().as_mut_slice() } else { rx.0.as_mut_slice() };
    for (target, &byte) in plain.iter_mut().zip([header, len, 0].iter().chain(payload)) {
        *target = byte;
    }
    let taken = link.receive(header, rx.0[1], true, 999, shared) == Some(true) && link.seq.received;
    if taken {
        link.stash(&rx, encrypted, shared);
    }
    link.process(shared);
    taken
}

#[test]
fn an_unknown_response_to_our_feature_exchange_ends_it_while_encryption_starts() {
    use core::{
        future::Future as _,
        pin::pin,
        task::{Context, Waker},
    };
    let mut request = [0x11; 23];
    request[0] = OP_ENC_REQ;
    // The central's unknown response comes while the host looks up the key,
    // while our start request waits to go out, both plain, or once it went
    // out, encrypted.
    for step in 0_i32..3_i32 {
        let shared = Shared::new();
        shared.set_connected(true);
        let prefetch = Prefetch::new();
        let mut worker = pin!(prefetch.run_with(async |bytes: &mut [u8]| bytes.fill(0x22)));
        let mut link = connection();
        link.establishment_deadline = None;
        // The host asks for the central's features: our request goes out.
        link.host_queries = QUERY_FEATURES;
        link.start_procedures(At(0), &shared);
        assert!(matches!(link.features_request, Request::Requested(_)));
        assert_eq!(send_queue(&mut link, &shared), vec![(OP_PERIPHERAL_FEATURE_REQ, false)]);
        // The central starts encryption before it answers.
        assert!(deliver_control(&mut link, &request, &shared));
        assert!(worker.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
        link.drive_host(At(10), &shared, &prefetch);
        assert!(matches!(link.encryption.phase, Phase::AwaitingKey(_, true)));
        assert_eq!(send_queue(&mut link, &shared), vec![(OP_ENC_RSP, false)]);
        let deadline = assert_some!(link.procedure_deadline);
        let unknown = |peripheral: &mut Connection, phase: Phase| {
            assert!(peripheral.encryption.phase == phase);
            assert!(deliver_control(peripheral, &[OP_UNKNOWN_RSP, OP_PERIPHERAL_FEATURE_REQ], &shared));
            peripheral.drive_host(At(20), &shared, &prefetch);
            assert_eq!(peripheral.abort, None);
            assert!(peripheral.features_request == Request::Done);
            assert_eq!(peripheral.host_queries & QUERY_FEATURES, 0);
            // Nothing is answered, and the encryption goes on as before.
            assert!(peripheral.encryption.phase == phase);
            assert_eq!(peripheral.procedure_deadline, Some(deadline));
        };
        if step == 0_i32 {
            unknown(&mut link, Phase::AwaitingKey(KeyLookup { ediv: [0x11; 2], rand: [0x11; 8] }, true));
            assert!(link.queue.is_empty());
        }
        // The host's key, as `drive_encryption` takes it, without the ECB and
        // the CCM, which the host tests lack.
        link.encryption.phase = Phase::Starting;
        link.enqueue(Llid::Control, &[OP_START_ENC_REQ]);
        if step == 1_i32 {
            unknown(&mut link, Phase::Starting);
        }
        assert_eq!(send_queue(&mut link, &shared), vec![(OP_START_ENC_REQ, false)]);
        link.exchanged(At(1000));
        if step == 2_i32 {
            unknown(&mut link, Phase::AwaitingStartResponse);
            assert!(link.queue.is_empty());
        }
        // The central's start response completes the encryption.
        assert!(deliver_control(&mut link, &[OP_START_ENC_RSP], &shared));
        assert_eq!(link.abort, None);
        assert!(link.encryption.phase == Phase::Encrypted);
        assert_eq!(link.procedure_deadline, None);
        assert_eq!(send_queue(&mut link, &shared), vec![(OP_START_ENC_RSP, true)]);
        // The host learns that the central does not know the feature exchange,
        // between the key request and the encryption.
        let events: Vec<Event> = from_fn(|| shared.take_event()).collect();
        assert_eq!(events, vec![
            Event::LtkRequest { ediv: 0x1111, rand: [0x11; 8] },
            Event::RemoteFeatures { features: [0; 8], status: ERROR_UNSUPPORTED_FEATURE },
            Event::Encryption { on: true, refresh: false, status: 0 },
        ]);
        // Its deadline went with it, and it is not asked again; the next
        // procedure of ours, if any, starts.
        link.start_procedures(At(PROCEDURE_TIMEOUT_US.0), &shared);
        assert_eq!(link.abort, None);
        assert!(link.features_request == Request::Done);
        assert_ne!(link.queue.front().map(|queued| queued.data[0]), Some(OP_PERIPHERAL_FEATURE_REQ));
    }
}

#[test]
fn an_unknown_response_ends_our_procedure_alike_with_and_without_an_encryption_procedure() {
    let phases = [Phase::Plain, Phase::Encrypted].into_iter().chain(TAKES_REFUSAL);
    for phase in phases {
        for opcode in OURS {
            let shared = Shared::new();
            shared.set_connected(true);
            let mut link = connection();
            link.establishment_deadline = None;
            link.encryption.phase = phase;
            let deadline = (!phase.is_idle()).then_some(At(1_000_000));
            link.procedure_deadline = deadline;
            start_ours(&mut link, opcode);
            assert!(deliver_control(&mut link, &[OP_UNKNOWN_RSP, opcode], &shared));
            assert_eq!(link.abort, None);
            assert!(link.queue.is_empty());
            assert!(link.encryption.phase == phase);
            assert_eq!(link.procedure_deadline, deadline);
            // Our procedure ended, and its deadline with it.
            assert!(!link.refuses_ours(OP_UNKNOWN_RSP, &[opcode]));
            link.service_queries(At(1), &shared);
            link.start_procedures(At(PROCEDURE_TIMEOUT_US.0), &shared);
            assert_eq!(link.abort, None);
            // The host learns of it as of any failure of the procedure.
            let expected = match opcode {
                OP_PERIPHERAL_FEATURE_REQ => {
                    Some(Event::RemoteFeatures { features: [0; 8], status: ERROR_UNSUPPORTED_FEATURE })
                },
                OP_PHY_REQ => Some(Event::PhyUpdated {
                    rx:     link.phy.hci(),
                    status: ERROR_UNSUPPORTED_FEATURE,
                    tx:     link.tx_phy.hci(),
                }),
                OP_CONNECTION_PARAM_REQ => {
                    Some(Event::ParamsUpdated { params: link.current_params(), status: ERROR_UNSUPPORTED_FEATURE })
                },
                _ => None,
            };
            assert_eq!(shared.take_event(), expected);
            assert_eq!(queued(&shared), 0);
            assert_eq!(link.length.unsupported, opcode == OP_LENGTH_REQ);
            assert!(link.host_phy.is_none() && link.host_queries == 0);
            if !phase.is_idle() {
                // Data still ends the link unacknowledged.
                let header = Llid::Start.bits() | if link.seq.nesn { SN } else { 0 };
                assert_eq!(link.receive(header, 5, true, 999, &shared), None);
                assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
            }
        }
    }
}

/// Delivers the central's `LL_UNKNOWN_RSP` naming our `opcode` as the
/// current phase receives it, and checks that it ended our procedure, the
/// data length or the PHY request, and left the link and the encryption
/// procedure as they were.
fn assert_unknown_taken(link: &mut Connection, opcode: u8, shared: &Shared) {
    let (phase, queued) = (link.encryption.phase, link.queue.len());
    assert!(deliver_control(link, &[OP_UNKNOWN_RSP, opcode], shared));
    assert_eq!(link.abort, None);
    assert!(link.encryption.phase == phase);
    assert!(!link.refuses_ours(OP_UNKNOWN_RSP, &[opcode]));
    assert_eq!(link.length.unsupported, opcode == OP_LENGTH_REQ);
    assert_eq!(link.phy_status.is_some(), opcode == OP_PHY_REQ);
    assert_eq!(link.queue.len(), queued);
}

#[test]
fn an_unknown_response_that_ends_nothing_of_ours_ends_the_link_while_encryption_runs() {
    for phase in TAKES_REFUSAL {
        // A procedure of ours that does not run, our version indication
        // once its exchange is over, a PDU of the encryption procedure, a
        // response to our running procedure of the wrong length, and one to
        // a procedure the central already answered.
        let cases: [(&[u8], Prepare); 5] = [
            (&[OP_UNKNOWN_RSP, OP_PHY_REQ], |_| {}),
            (&[OP_UNKNOWN_RSP, OP_VERSION_IND], |link| link.version_request = Request::Done),
            (&[OP_UNKNOWN_RSP, OP_START_ENC_REQ], |link| start_ours(link, OP_PERIPHERAL_FEATURE_REQ)),
            (&[OP_UNKNOWN_RSP, OP_PERIPHERAL_FEATURE_REQ, 0], |link| start_ours(link, OP_PERIPHERAL_FEATURE_REQ)),
            (&[OP_UNKNOWN_RSP, OP_PERIPHERAL_FEATURE_REQ], |link| link.features_request = Request::Done),
        ];
        for (payload, setup) in cases {
            let shared = Shared::new();
            let mut link = connection();
            link.encryption.phase = phase;
            setup(&mut link);
            let before = (link.features_request, link.version_request, link.phy_request);
            assert!(deliver_control(&mut link, payload, &shared));
            assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
            assert!(link.queue.is_empty());
            assert!(link.encryption.phase == phase);
            assert!((link.features_request, link.version_request, link.phy_request) == before);
            assert!(link.feature_error.is_none() && link.phy_status.is_none());
        }
    }
}

#[test]
fn during_a_key_refresh_a_plain_unknown_response_ends_our_procedure_as_an_encrypted_one() {
    use core::{
        future::Future as _,
        pin::pin,
        task::{Context, Waker},
    };
    let mut request = [0x11; 23];
    request[0] = OP_ENC_REQ;
    // Our request went out under encryption. The central's unknown response
    // comes plain once our pause response went out, while paused, while the
    // host looks up the key, or while our start request waits; or encrypted
    // under the new key once our start request went out. Either way it ends
    // our procedure, and the refresh goes on.
    for opcode in [OP_LENGTH_REQ, OP_PHY_REQ] {
        for step in 0_i32..5_i32 {
            let shared = Shared::new();
            shared.set_connected(true);
            let prefetch = Prefetch::new();
            let mut worker = pin!(prefetch.run_with(async |bytes: &mut [u8]| bytes.fill(0x22)));
            let mut link = encrypted();
            link.establishment_deadline = None;
            start_ours(&mut link, opcode);
            // The central pauses encryption.
            assert!(deliver_control(&mut link, &[OP_PAUSE_ENC_REQ], &shared));
            assert_eq!(send_queue(&mut link, &shared), vec![(OP_PAUSE_ENC_RSP, true)]);
            link.exchanged(At(1000));
            assert!(link.encryption.phase == Phase::AwaitingPauseResponse);
            if step == 0_i32 {
                assert_unknown_taken(&mut link, opcode, &shared);
            }
            assert!(deliver_control(&mut link, &[OP_PAUSE_ENC_RSP], &shared));
            assert!(link.encryption.phase == Phase::Paused);
            if step == 1_i32 {
                assert_unknown_taken(&mut link, opcode, &shared);
            }
            // And starts it again with a new key.
            assert!(deliver_control(&mut link, &request, &shared));
            assert!(link.encryption.procedure == Procedure::Refresh);
            assert!(worker.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
            link.drive_host(At(10), &shared, &prefetch);
            assert!(matches!(link.encryption.phase, Phase::AwaitingKey(_, true)));
            assert_eq!(send_queue(&mut link, &shared), vec![(OP_ENC_RSP, false)]);
            if step == 2_i32 {
                assert_unknown_taken(&mut link, opcode, &shared);
            }
            // The host's key, as `drive_encryption` takes it.
            link.encryption.phase = Phase::Starting;
            link.enqueue(Llid::Control, &[OP_START_ENC_REQ]);
            if step == 3_i32 {
                assert_unknown_taken(&mut link, opcode, &shared);
            }
            assert_eq!(send_queue(&mut link, &shared), vec![(OP_START_ENC_REQ, false)]);
            link.exchanged(At(2000));
            assert!(link.encryption.phase == Phase::AwaitingStartResponse);
            if step == 4_i32 {
                assert_unknown_taken(&mut link, opcode, &shared);
            }
            // The refresh completes, with our procedure ended.
            assert!(!link.refuses_ours(OP_UNKNOWN_RSP, &[opcode]));
            assert!(deliver_control(&mut link, &[OP_START_ENC_RSP], &shared));
            assert_eq!(link.abort, None);
            assert!(link.encryption.phase == Phase::Encrypted);
            assert_eq!(send_queue(&mut link, &shared), vec![(OP_START_ENC_RSP, true)]);
        }
    }
}

#[cfg(feature = "_nrf52")]
#[test]
fn a_rejection_of_our_crossed_phy_request_ends_only_ours() {
    let shared = Shared::with_all_events();
    let mut link = connection();
    link.host_phy = Some([2, 2]);
    #[cfg(not(feature = "coded-phy"))]
    link.set_preferred_phys([2, 2]);
    #[cfg(feature = "coded-phy")]
    link.set_preferred_phys([6, 6]);
    link.start_procedures(At(0), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PHY_REQ));
    link.queue.clear();
    // The central's request crosses ours and takes its place.
    link.handle_control(&[OP_PHY_REQ, 7, 7], false);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PHY_RSP));
    link.queue.clear();
    let ahead = link.phys_ahead;
    let payload = link.tx_payload_max();
    #[cfg(feature = "coded-phy")]
    assert_ne!(ahead, 0);
    // Its rejection of ours ends ours alone: the host learns of it, and the
    // central's procedure keeps its timeout and the PHY ahead, with its hold
    // on the PDUs' length.
    link.handle_control(&[OP_REJECT_EXT_IND, OP_PHY_REQ, 0x23], false);
    assert_eq!(link.abort, None);
    assert!(matches!(link.phy_request, Request::Requested(_)));
    assert_eq!(link.phy_status, Some(0x23));
    assert_eq!(link.phys_ahead, ahead);
    assert_eq!(link.tx_payload_max(), payload);
    link.service_queries(At(1), &shared);
    assert!(matches!(shared.take_event(), Some(Event::PhyUpdated { rx: _, status: 0x23, tx: _ })));
    // A central that never sends its update ends the link 40 s after its
    // request.
    let Request::Requested(deadline) = link.phy_request else { return };
    assert_eq!(deadline, link.last_valid.after(PROCEDURE_TIMEOUT_US));
    link.start_procedures(At(deadline.0.wrapping_sub(1)), &shared);
    assert_eq!(link.abort, None);
    link.start_procedures(deadline, &shared);
    assert_eq!(link.abort, Some(ERROR_RESPONSE_TIMEOUT));
}

/// The link layer's own PHY request, which the host did not ask for, is
/// ours as much as the host's: the central's rejection of it, crossing the
/// central's own `LL_PHY_REQ`, is taken also while encryption starts or
/// pauses, plain or encrypted, as Zephyr's `ull_cp_rx` hands any rejection
/// to the local procedure. It ends nothing of the central's procedure and
/// reaches no host; an unknown response naming `LL_PHY_REQ` still refuses
/// nothing of ours then, and ends the link there as any unexpected PDU.
#[cfg(feature = "_nrf52")]
#[test]
fn a_rejection_of_the_link_layer_s_own_crossed_phy_request_is_taken_while_encryption_runs() {
    for phase in TAKES_REFUSAL {
        let mut link = connection();
        link.encryption.phase = phase;
        link.phy_request = Request::Requested(At(1_000_000));
        link.phy_started_by = Side::Central;
        assert!(link.host_phy.is_none());
        link.handle_control(&[OP_REJECT_EXT_IND, OP_PHY_REQ, 0x23], phase.rx_on());
        assert_eq!(link.abort, None);
        assert!(link.encryption.phase == phase);
        assert!(link.queue.is_empty());
        assert!(matches!(link.phy_request, Request::Requested(_)));
        assert_eq!(link.phy_status, None);
        link.handle_control(&[OP_UNKNOWN_RSP, OP_PHY_REQ], phase.rx_on());
        assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
    }
}

/// A central whose features name neither LE 2M nor LE Coded, of those this
/// side has, does not support the PHY update procedure: it gets no
/// `LL_PHY_REQ`, and the host's request fails at once with Unsupported
/// Remote Feature, as in Zephyr's `ll_phy_req_send`. Unknown features count
/// as supported.
#[cfg(feature = "_nrf52")]
#[test]
fn a_central_without_le_2m_or_le_coded_gets_no_phy_request() {
    let shared = Shared::with_all_events();
    shared.set_connected(true);
    let mut link = encrypted();
    link.features_request = Request::Done;
    // LE Coded alone counts only where this side has it too.
    for (second, supported) in [(0x00, false), (0x01, true), (0x08, cfg!(feature = "coded-phy")), (0x09, true)] {
        link.central_features = Some([0x1F, second, 0, 0, 0, 0, 0, 0]);
        link.phy_request = Request::NotStarted;
        link.queue.clear();
        link.start_procedures(At(0), &shared);
        let requested = link.queue.front().is_some_and(|queued| queued.data[0] == OP_PHY_REQ);
        assert_eq!(requested, supported);
        assert_eq!(matches!(link.phy_request, Request::Requested(_)), supported);
    }
    link.central_features = Some([0x1F, 0, 0, 0, 0, 0, 0, 0]);
    link.phy_request = Request::NotStarted;
    link.queue.clear();
    link.host_phy = Some([2, 2]);
    link.preferred_phys = [2, 2];
    link.start_procedures(At(0), &shared);
    assert!(link.queue.is_empty());
    assert!(matches!(link.phy_request, Request::Done));
    assert_eq!(link.phy_status, Some(ERROR_UNSUPPORTED_FEATURE));
    link.service_queries(At(1), &shared);
    assert!(matches!(shared.take_event(), Some(Event::PhyUpdated { rx: 1, status: ERROR_UNSUPPORTED_FEATURE, tx: 1 })));
    assert!(link.host_phy.is_none());
    // Unknown features count as supported.
    link.central_features = None;
    link.features_request = Request::Done;
    link.phy_request = Request::NotStarted;
    link.start_procedures(At(2), &shared);
    assert!(matches!(link.phy_request, Request::Requested(_)));
}

#[cfg(feature = "_nrf52")]
#[test]
fn an_unknown_response_never_ends_the_centrals_phy_procedure() {
    let shared = Shared::new();
    shared.set_connected(true);
    let mut link = encrypted();
    // The host asked for a PHY too; the central's procedure takes the place
    // of ours, and with LE Coded may move ours onto it.
    link.host_phy = Some([2, 2]);
    #[cfg(feature = "coded-phy")]
    link.set_preferred_phys([6, 6]);
    link.handle_control(&[OP_PHY_REQ, 7, 7], true);
    assert!(matches!(link.phy_request, Request::Requested(_)));
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PHY_RSP));
    link.queue.clear();
    #[cfg(feature = "coded-phy")]
    let ahead = link.phys_ahead;
    #[cfg(feature = "coded-phy")]
    assert_ne!(ahead, 0);
    // An unknown response naming `LL_PHY_REQ` answers nothing of ours: it
    // is ignored, and the central's procedure goes on.
    assert!(deliver_control(&mut link, &[OP_UNKNOWN_RSP, OP_PHY_REQ], &shared));
    assert_eq!(link.abort, None);
    assert!(matches!(link.phy_request, Request::Requested(_)));
    assert!(link.phy_status.is_none());
    #[cfg(feature = "coded-phy")]
    assert_eq!(link.phys_ahead, ahead);
    link.service_queries(At(1), &shared);
    assert_eq!(queued(&shared), 0);
    // The central's update ends it, and the host learns of it once.
    link.handle_control(&[OP_PHY_UPDATE_IND, 0, 0, 10, 0], true);
    link.service_queries(At(2), &shared);
    let events: Vec<Event> = from_fn(|| shared.take_event()).collect();
    assert_eq!(events, vec![Event::PhyUpdated {
        rx:     link.phy.hci(),
        status: STATUS_SUCCESS,
        tx:     link.tx_phy.hci(),
    }]);
    // Once our encryption response is queued it is unexpected, and ends the
    // link.
    link = connection();
    link.handle_control(&[OP_PHY_REQ, 2, 2], false);
    assert!(matches!(link.phy_request, Request::Requested(_)));
    link.queue.clear();
    link.encryption.phase = Phase::AwaitingKey(KeyLookup { ediv: [0; 2], rand: [0; 8] }, true);
    assert!(deliver_control(&mut link, &[OP_UNKNOWN_RSP, OP_PHY_REQ], &shared));
    assert_eq!(link.abort, Some(ERROR_MIC_FAILURE));
    assert!(matches!(link.phy_request, Request::Requested(_)));
    assert!(link.phy_status.is_none());
}
