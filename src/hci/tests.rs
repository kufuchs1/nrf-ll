//! Tests of the HCI transport: commands written and events read through
//! `bt-hci`'s own types, as `ExternalController` writes and reads them, with
//! the link layer's side played by the test.

extern crate alloc;

/// Random and mutated packets from the host.
mod fuzz;

use super::*;
#[cfg(feature = "extended-advertising")]
use crate::link::Run;
use crate::{
    advertiser::Kind as AdvType,
    connection::FEATURES,
    link::{ACL_IN_BUFFERS, ACL_OUT_BUFFERS, ConnectionParams, LtkAnswer, OnAir, ParamRange},
    pdu::{Llid, Peer},
};
use alloc::{sync::Arc, task::Wake, vec, vec::Vec};
use bt_hci::{
    ControllerToHostPacket,
    cmd::{
        Cmd,
        controller_baseband::{HostBufferSize, Reset, SetEventMask, SetEventMaskPage2},
        info::{ReadBdAddr, ReadLocalSupportedCmds},
        le::{
            LeAddDeviceToResolvingList,
            LeConnUpdate,
            LeEnableEncryption,
            LeLongTermKeyRequestReply,
            LeReadBufferSize,
            LeReadLocalSupportedFeatures,
            LeReadResolvingListSize,
            LeRemoveDeviceFromResolvingList,
            LeSetAdvEnable,
            LeSetEventMask,
            LeSetRandomAddr,
            LeSetScanEnable,
        },
    },
    data::{AclBroadcastFlag, AclPacket, AclPacketBoundary},
    event::{Event as HciEvent, le::LeEvent},
    param::{
        AddrKind,
        BdAddr,
        ConnHandle,
        Duration,
        EncryptionEnabledLevel,
        EventMask,
        EventMaskPage2,
        LeEventMask,
        Status,
    },
};
#[cfg(feature = "extended-advertising")]
use bt_hci::{
    cmd::le::{LeClearAdvSets, LeRemoveAdvSet, LeSetAdvSetRandomAddr, LeSetExtAdvData, LeSetExtAdvEnable},
    param::{AdvHandle, AdvSet, Operation},
};
#[cfg(not(feature = "extended-advertising"))]
use bt_hci::{
    cmd::le::{LeSetAdvData, LeSetAdvParams},
    param::{AdvChannelMap, AdvFilterPolicy, AdvKind},
};
use core::{
    cell::Cell,
    future::Future,
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};
#[cfg(feature = "extended-advertising")]
use embassy_time::{Duration as Time, Instant};

/// The central's address on the air: a resolvable private address.
const CENTRAL_RPA: [u8; 6] = [1, 2, 3, 4, 5, 0x40];
/// The central's identity: a public address.
const CENTRAL: Peer = Peer::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66], false);
/// Our resolvable private address.
const LOCAL_RPA: [u8; 6] = [9, 8, 7, 6, 5, 0x50];
/// The parameters of LE Set Extended Advertising Parameters (v1) of the set
/// 0: connectable undirected from the set's random address (own address
/// type 0x01), 30 to 40 ms on all channels and LE 1M.
#[cfg(feature = "extended-advertising")]
const SET_PARAMS: [u8; 25] = [0, 1, 0, 0x30, 0, 0, 0x40, 0, 0, 7, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0];
/// The advertising set's random address.
#[cfg(feature = "extended-advertising")]
const SET_ADDRESS: [u8; 6] = [1, 2, 3, 4, 5, 0xC6];

/// What a packet the host reads is.
#[derive(Debug, Eq, PartialEq)]
enum Kind {
    /// ACL data with its handle and whether it starts a message.
    Acl(u16, bool),
    /// An event with its code.
    Event(u8),
}

/// A packet as the host writes it, whatever its octets: what
/// `ExternalController` never writes. `ACL` makes it an ACL packet, a
/// command otherwise.
struct Raw<const ACL: bool>(Vec<u8>);

impl<const ACL: bool> PacketToController for Raw<ACL> {
    const KIND: PacketKind = if ACL { PacketKind::AclData } else { PacketKind::Cmd };

    fn size(&self) -> usize { self.0.len() }

    fn write_hci<W>(&self, mut writer: W) -> Result<(), W::Error>
    where
        W: embedded_io::Write,
    {
        writer.write_all(&self.0)
    }

    async fn write_hci_async<W>(&self, mut writer: W) -> Result<(), W::Error>
    where
        W: embedded_io_async::Write,
    {
        writer.write_all(&self.0).await
    }
}

/// A packet as the host reads it: what it is, and its event parameters or
/// data.
#[derive(Debug, Eq, PartialEq)]
struct Read {
    /// What the packet is.
    kind:   Kind,
    /// Octets used.
    len:    usize,
    /// The event parameters or the data.
    octets: [u8; READ_MAX],
}

impl Read {
    /// The event code, `None` for data.
    const fn code(&self) -> Option<u8> { if let Kind::Event(code) = self.kind { Some(code) } else { None } }

    /// The event parameters or the data.
    fn octets(&self) -> &[u8] { self.octets.get(..self.len).unwrap_or_default() }
}

/// An ACL packet on the handle 0 with the PDU [`pdu`] of `octet`.
fn data(octet: u8) -> Read { whole(&pdu(octet)) }

/// The first parameter octets of the next event: code and parameters up to
/// four, `None` for data or nothing.
fn event_head<const PDU: usize>(hci: &Hci<'_, PDU>) -> Option<(u8, [u8; 4])> {
    let response = read(hci)?;
    let mut head = [0; 4];
    for (target, &octet) in head.iter_mut().zip(response.octets()) {
        *target = octet;
    }
    Some((response.code()?, head))
}

/// Runs `command` through `ExternalController`'s path: writes it and reads
/// its response, which must be the next packet. Returns its status and its
/// return parameters after the status, `None` without a response for the
/// command.
fn exec<C, const PDU: usize>(hci: &Hci<'_, PDU>, command: &C) -> Option<(u8, [u8; 70])>
where
    C: Cmd + PacketToController,
{
    if !write(hci, command) {
        return None;
    }
    let response = read(hci)?;
    let opcode = C::OPCODE.to_raw().to_le_bytes();
    let mut returned = [0; 70];
    let (&head, rest) = response.octets().split_first_chunk::<4>().unwrap_or((&[0; 4], &[]));
    match (response.code()?, head) {
        // Command Complete: one command allowed, the opcode, the status.
        (0x0E, [1, low, high, status]) if [low, high] == opcode => {
            returned.get_mut(..rest.len())?.copy_from_slice(rest);
            Some((status, returned))
        },
        // Command Status: the status, one command allowed, the opcode.
        (0x0F, [status, 1, low, high]) if [low, high] == opcode && rest.is_empty() => Some((status, returned)),
        _ => None,
    }
}

/// The L2CAP PDU with `payload` on the ATT channel: the basic header and
/// the payload.
fn l2cap(payload: &[u8]) -> Vec<u8> {
    let mut pdu = Vec::from(payload.len().saturating_cast::<u16>().to_le_bytes());
    pdu.extend([4, 0]);
    pdu.extend_from_slice(payload);
    pdu
}

/// An L2CAP PDU of one octet on the ATT channel.
const fn pdu(octet: u8) -> [u8; 5] { [1, 0, 4, 0, octet] }

/// Polls `future` once: its output, `None` if it blocks.
fn poll_once<F>(future: F) -> Option<F::Output>
where
    F: Future,
{
    let mut pinned = pin!(future);
    match pinned.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// The next packet the host reads, parsed by `bt-hci`, `None` if nothing
/// waits.
fn read<const PDU: usize>(hci: &Hci<'_, PDU>) -> Option<Read> {
    let mut buffer = [0; READ_MAX];
    let packet: ControllerToHostPacket<'_> = poll_once(hci.read(&mut buffer))?.ok()?;
    let mut octets = [0; READ_MAX];
    match packet {
        ControllerToHostPacket::Event(event) => {
            octets.get_mut(..event.data.len())?.copy_from_slice(event.data);
            Some(Read { kind: Kind::Event(event.kind.0), len: event.data.len(), octets })
        },
        ControllerToHostPacket::Acl(acl) => {
            let payload = acl.data();
            octets.get_mut(..payload.len())?.copy_from_slice(payload);
            let start = acl.boundary_flag() == AclPacketBoundary::FirstFlushable;
            Some(Read { kind: Kind::Acl(acl.handle().raw(), start), len: payload.len(), octets })
        },
        ControllerToHostPacket::Sync(_) | ControllerToHostPacket::Iso(_) => None,
    }
}

/// The status of the Command Complete event that answers the command of
/// `opcode` with the raw `params`, `None` without one.
fn raw_status(hci: &Hci<'_>, opcode: u16, params: &[u8]) -> Option<u8> {
    let response = poll_once(hci.command(opcode, Some(params)))??;
    match *response.bytes() {
        [0x0E, _, 1, low, high, status, ..] if u16::from_le_bytes([low, high]) == opcode => Some(status),
        _ => None,
    }
}

/// The status of `command`, `None` without a response for it.
fn status_of<C, const PDU: usize>(hci: &Hci<'_, PDU>, command: &C) -> Option<u8>
where
    C: Cmd + PacketToController,
{
    exec(hci, command).map(|(status, _)| status)
}

/// Writes `packet` as `ExternalController` does; returns false if the
/// write blocked or failed.
fn write<P, const PDU: usize>(hci: &Hci<'_, PDU>, packet: &P) -> bool
where
    P: PacketToController,
{
    poll_once(hci.write(packet)).is_some_and(|result| result.is_ok())
}

/// Passes the central's `fragments`, each with its LLID and key
/// generation, to the host as the link layer does, reading whenever the
/// receive queue is full; returns what the host read.
fn receive<const PDU: usize>(hci: &Hci<'_, PDU>, shared: &Shared, fragments: &[(Llid, &[u8], u32)]) -> Vec<Read> {
    let mut packets = Vec::new();
    for &(llid, payload, key) in fragments {
        let mut pushed = shared.push_acl_in(llid, payload, key);
        while !pushed {
            let packet = read(hci);
            let idle = packet.is_none();
            packets.extend(packet);
            pushed = shared.push_acl_in(llid, payload, key);
            assert!(pushed || !idle, "the receive queue stays full");
        }
    }
    while let Some(packet) = read(hci) {
        packets.push(packet);
    }
    packets
}

/// `pdu` in fragments of up to [`ACL_MAX`] octets under the key generation
/// `key`, as the central sends it.
fn split(pdu: &[u8], key: u32) -> Vec<(Llid, &[u8], u32)> {
    pdu.chunks(ACL_MAX)
        .enumerate()
        .map(|(index, chunk)| (if index == 0 { Llid::Start } else { Llid::Continuation }, chunk, key))
        .collect()
}

/// The ACL packets on the handle 0 with the PDU `pdu` in parts of up to
/// `len` octets: the first of an automatically flushable message and its
/// continuations.
fn packets(pdu: &[u8], len: usize) -> Vec<Read> {
    pdu.chunks(len).enumerate().map(|(index, chunk)| Read { kind: Kind::Acl(0, index == 0), ..whole(chunk) }).collect()
}

/// An ACL packet on the handle 0 with the whole PDU `pdu`: the first of an
/// automatically flushable message.
fn whole(pdu: &[u8]) -> Read {
    let mut octets = [0; READ_MAX];
    if let Some(target) = octets.get_mut(..pdu.len()) {
        target.copy_from_slice(pdu);
    }
    Read { kind: Kind::Acl(0, true), len: pdu.len(), octets }
}

/// Starts a link on the link layer's side, from the central's resolvable
/// private address resolved to its identity, to ours, and returns its
/// epoch.
fn connect(shared: &Shared) -> Epoch { connect_to(shared, Peer::new(LOCAL_RPA, true), true) }

/// [`connect`] to our address `local`, which the link layer generated if
/// `generated`.
fn connect_to(shared: &Shared, local: Peer, generated: bool) -> Epoch {
    shared.set_connected(true);
    let epoch = shared.set_info(
        (Peer::new(CENTRAL_RPA, true), Some(CENTRAL), local, generated),
        ConnectionParams::new(24, 4, 400),
        (5, false),
    );
    assert!(shared.try_push_event(Event::Connected(epoch)));
    epoch
}

/// The transport after the host's initialisation with the events
/// `TrouBLE` uses unmasked.
fn initialised(shared: &Shared) -> Hci<'_> { masked(Hci::new(shared)) }

/// `hci` with the events `TrouBLE` uses unmasked.
fn masked<const PDU: usize>(hci: Hci<'_, PDU>) -> Hci<'_, PDU> {
    let mask = EventMask::new()
        .enable_le_meta(true)
        .enable_disconnection_complete(true)
        .enable_encryption_change_v1(true)
        .enable_encryption_key_refresh_complete(true);
    assert_eq!(status_of(&hci, &SetEventMask::new(mask)), Some(SUCCESS));
    let le = LeEventMask::new()
        .enable_le_conn_complete(true)
        .enable_le_enhanced_conn_complete_v1(true)
        .enable_le_conn_update_complete(true)
        .enable_le_long_term_key_request(true)
        .enable_le_phy_update_complete(true)
        .enable_le_data_length_change(true);
    assert_eq!(status_of(&hci, &LeSetEventMask::new(le)), Some(SUCCESS));
    hci
}

/// The encryption event of a successful start, or with `refresh` of a key
/// refresh.
const fn encrypted(refresh: bool) -> Event { Event::Encryption { on: true, refresh, status: 0 } }

#[test]
fn the_controller_describes_itself_as_a_peripheral_without_a_public_address() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    let (buffer_status, buffer) = assert_some!(exec(&hci, &LeReadBufferSize::new()));
    assert_eq!(buffer_status, SUCCESS);
    let &[length_low, length_high, count, ..] = &buffer;
    assert_eq!(usize::from(u16::from_le_bytes([length_low, length_high])), ACL_MAX);
    assert_eq!(usize::from(count), ACL_OUT_BUFFERS);
    let (address_status, address) = assert_some!(exec(&hci, &ReadBdAddr::new()));
    assert_eq!((address_status, address.get(..6)), (SUCCESS, Some(&[0; 6][..])));
    let (features_status, features) = assert_some!(exec(&hci, &LeReadLocalSupportedFeatures::new()));
    // The link layer's features and LL Privacy, which the central never
    // learns of.
    let mut expected = FEATURES;
    if let Some(first) = expected.first_mut() {
        *first |= 0x40;
    }
    assert_eq!((features_status, features.get(..8)), (SUCCESS, Some(&expected[..])));
    let (commands_status, commands) = assert_some!(exec(&hci, &ReadLocalSupportedCmds::new()));
    assert_eq!(commands_status, SUCCESS);
    // Disconnect, LE Long Term Key Request Reply, LE Set PHY; no LE Create
    // Connection.
    assert_eq!(commands.first().map(|octet| octet & 0x20), Some(0x20));
    assert_eq!(commands.get(28).map(|octet| octet & 0x02), Some(0x02));
    assert_eq!(commands.get(35).map(|octet| octet & 0x40), Some(0x40));
    assert_eq!(commands.get(26).map(|octet| octet & 0x10), Some(0));
}

#[test]
fn central_and_observer_commands_are_unknown() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    assert_eq!(status_of(&hci, &LeSetScanEnable::new(true, false)), Some(UNKNOWN_COMMAND));
    // LE Enable Encryption, which only a central sends, with Command Status.
    let start = LeEnableEncryption::new(ConnHandle::new(0), [0; 8], 0, [0; 16]);
    assert_eq!(status_of(&hci, &start), Some(UNKNOWN_COMMAND));
}

#[test]
fn a_link_is_reported_with_its_addresses_and_ends_after_its_data() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert!(shared.push_acl_in(Llid::Start, &pdu(7), 0));
    let mut buffer = [0; READ_MAX];
    let packet = assert_ok!(assert_some!(poll_once(hci.read::<ControllerToHostPacket<'_>>(&mut buffer))));
    let event = assert_some!(match packet {
        ControllerToHostPacket::Event(event) => HciEvent::try_from(event).ok(),
        ControllerToHostPacket::Acl(_) | ControllerToHostPacket::Sync(_) | ControllerToHostPacket::Iso(_) => None,
    });
    let complete = assert_some!(if let HciEvent::Le(LeEvent::LeEnhancedConnectionComplete(complete)) = event {
        Some(complete)
    } else {
        None
    });
    assert_eq!(complete.status, Status::SUCCESS);
    assert_eq!(complete.handle, ConnHandle::new(0));
    // The identity as a resolved public address, and both private
    // addresses.
    assert_eq!(complete.peer_addr_kind, AddrKind::RESOLVABLE_PRIVATE_OR_PUBLIC);
    assert_eq!(complete.peer_addr, BdAddr::new(CENTRAL.address));
    assert_eq!(complete.local_resolvable_private_addr, BdAddr::new(LOCAL_RPA));
    assert_eq!(complete.peer_resolvable_private_addr, BdAddr::new(CENTRAL_RPA));
    assert_eq!(complete.conn_interval, Duration::from_u16(24));
    assert_eq!(complete.peripheral_latency, 4);
    assert_eq!(read(&hci), Some(data(7)));
    shared.set_connected(false);
    assert!(shared.try_push_event(Event::Disconnected(0x13)));
    assert_eq!(event_head(&hci), Some((0x05, [0, 0, 0, 0x13])));
    assert_eq!(read(&hci), None);
    // The handle is gone with the link.
    let key = LeLongTermKeyRequestReply::new(ConnHandle::new(0), [1; 16]);
    assert_eq!(status_of(&hci, &key), Some(UNKNOWN_CONNECTION));
}

/// Our address on the air is the local resolvable private address of LE
/// Enhanced Connection Complete only where the link layer generated it: the
/// random address the host set is reported as zero, also where it is a
/// resolvable private address of the host's own (Core, Vol 4, Part E,
/// 7.7.65.10).
#[test]
fn only_an_address_the_link_layer_generated_is_our_resolvable_private_address() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect_to(&shared, Peer::new(LOCAL_RPA, true), false);
    let packet = assert_some!(read(&hci));
    assert_eq!((packet.code(), packet.octets().first()), (Some(0x3E), Some(&0x0A)));
    // Subevent, status, handle, role, the peer's type and address, ours.
    assert_eq!(packet.octets().get(12..18), Some(&[0; 6][..]), "the host's address reported as ours");
    assert_eq!(packet.octets().get(18..24), Some(&CENTRAL_RPA[..]));
}

#[test]
fn data_received_before_the_encryption_comes_before_its_event_and_data_after_it_after() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    // An unencrypted write, then the encryption, then data under its key,
    // which may overtake an event that waited for room.
    assert!(shared.push_acl_in(Llid::Start, &pdu(1), 0));
    assert!(shared.try_push_event(encrypted(false)));
    assert_eq!(read(&hci), Some(data(1)));
    assert!(shared.push_acl_in(Llid::Start, &pdu(2), 1));
    assert_eq!(event_head(&hci), Some((0x08, [0, 0, 0, 1])));
    assert_eq!(read(&hci), Some(data(2)));
    assert_eq!(read(&hci), None);
}

/// The host's read of a fragment from the full receive queue wakes the link
/// layer, which prepared its next event without room for the central's
/// data and counts the room again before it.
#[test]
fn reading_from_a_full_receive_queue_wakes_the_link_layer() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    for octet in (1..).take(ACL_IN_BUFFERS) {
        assert!(shared.push_acl_in(Llid::Start, &pdu(octet), 0));
    }
    assert_eq!(shared.acl_room(), 0);
    _ = shared.take_wakeup();
    assert_eq!(read(&hci), Some(data(1)));
    assert!(shared.take_wakeup(), "the read woke the link layer");
    assert_eq!(read(&hci), Some(data(2)));
    // A read from a queue that had room needs no wake.
    assert!(!shared.take_wakeup());
}

#[test]
fn encrypted_data_waits_for_an_encryption_event_still_on_its_way() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    assert!(shared.push_acl_in(Llid::Start, &pdu(2), 1));
    assert_eq!(read(&hci), None);
    assert!(shared.try_push_event(encrypted(false)));
    assert_eq!(event_head(&hci), Some((0x08, [0, 0, 0, 1])));
    assert_eq!(read(&hci), Some(data(2)));
    // A key refresh: data under the old key before its event, under the new
    // one after it.
    assert!(shared.push_acl_in(Llid::Start, &pdu(3), 1));
    assert!(shared.try_push_event(encrypted(true)));
    assert!(shared.push_acl_in(Llid::Start, &pdu(4), 2));
    assert_eq!(read(&hci), Some(data(3)));
    assert_eq!(event_head(&hci), Some((0x30, [0, 0, 0, 0])));
    assert_eq!(read(&hci), Some(data(4)));
}

#[test]
fn data_of_a_key_whose_event_never_came_is_dropped_with_the_link() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    assert!(shared.push_acl_in(Llid::Start, &pdu(2), 1));
    assert_eq!(read(&hci), None);
    shared.set_connected(false);
    assert!(shared.try_push_event(Event::Disconnected(0x08)));
    assert_eq!(event_head(&hci), Some((0x05, [0, 0, 0, 0x08])));
    assert_eq!(read(&hci), None);
}

#[test]
fn data_waiting_for_a_key_never_holds_up_the_end_of_its_link() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    // Two fragments under a key whose event the link layer could not queue,
    // then the link ends: the link layer waits until the host read all data
    // before it reports the end.
    assert!(shared.push_acl_in(Llid::Start, &pdu(2), 1));
    assert!(shared.push_acl_in(Llid::Start, &pdu(3), 1));
    assert_eq!(read(&hci), None);
    shared.set_connected(false);
    assert_eq!(read(&hci), None);
    assert_eq!(shared.acl_room(), ACL_IN_BUFFERS);
    assert!(shared.try_push_event(Event::Disconnected(0x08)));
    assert_eq!(event_head(&hci), Some((0x05, [0, 0, 0, 0x08])));
}

#[test]
fn a_link_that_ended_before_its_start_was_read_is_still_reported_and_its_end() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    let le = LeEventMask::new().enable_le_enhanced_conn_complete_v1(true).enable_le_adv_set_terminated(true);
    assert_eq!(status_of(&hci, &LeSetEventMask::new(le)), Some(SUCCESS));
    #[cfg(feature = "extended-advertising")]
    hci.state.lock(|state| state.set = Some(3));
    // The link ends, by a supervision timeout, before the host read its
    // start: the host still learns that advertising stopped, then of the
    // end.
    connect(&shared);
    shared.set_connected(false);
    assert!(shared.try_push_event(Event::Disconnected(0x08)));
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    #[cfg(feature = "extended-advertising")]
    assert_eq!(event_head(&hci), Some((0x3E, [0x12, SUCCESS, 3, 0])));
    assert_eq!(event_head(&hci), Some((0x05, [0, 0, 0, 0x08])));
    assert_eq!(read(&hci), None);
    let key = LeLongTermKeyRequestReply::new(ConnHandle::new(0), [1; 16]);
    assert_eq!(status_of(&hci, &key), Some(UNKNOWN_CONNECTION));
}

#[test]
fn encryption_change_stays_v1_with_v2_unmasked_as_trouble_handles_v1_alone() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    let page2 = EventMaskPage2::new().enable_encryption_change_v2(true);
    assert_eq!(status_of(&hci, &SetEventMaskPage2::new(page2)), Some(SUCCESS));
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    assert!(shared.try_push_event(encrypted(false)));
    let mut buffer = [0; READ_MAX];
    let packet = assert_ok!(assert_some!(poll_once(hci.read::<ControllerToHostPacket<'_>>(&mut buffer))));
    let change = assert_some!(match packet {
        ControllerToHostPacket::Event(event) => {
            if let Ok(HciEvent::EncryptionChangeV1(change)) = HciEvent::try_from(event) { Some(change) } else { None }
        },
        ControllerToHostPacket::Acl(_) | ControllerToHostPacket::Sync(_) | ControllerToHostPacket::Iso(_) => None,
    });
    assert_eq!(change.enabled, EncryptionEnabledLevel::OnE0OrAesCcm);
}

#[test]
fn a_reader_already_waiting_wakes_for_a_command_response() {
    /// Counts the wakes of a reader.
    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }

        fn wake_by_ref(self: &Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
    }
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    let counter = Arc::new(Counter(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&counter));
    let mut context = Context::from_waker(&waker);
    let mut buffer = [0; READ_MAX];
    let mut reading = pin!(hci.read::<ControllerToHostPacket<'_>>(&mut buffer));
    assert!(reading.as_mut().poll(&mut context).is_pending());
    assert!(write(&hci, &SetEventMask::new(EventMask::new().enable_le_meta(true))));
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    assert!(reading.as_mut().poll(&mut context).is_ready());
}

#[test]
fn requests_of_a_link_the_host_does_not_know_of_are_refused_at_once() {
    let shared = Shared::new();
    // The default masks leave out the LE Meta event: the link is not
    // reported.
    let hci = Hci::new(&shared);
    connect(&shared);
    assert_eq!(read(&hci), None);
    assert!(shared.request_ltk([0; 8], [0; 2]));
    assert_eq!(read(&hci), None);
    assert_eq!(shared.take_ltk(), Some(LtkAnswer::Missing));
}

#[cfg(feature = "extended-advertising")]
#[test]
fn legacy_advertising_commands_are_disallowed_beside_extended_ones_but_disabling_succeeds() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    assert_eq!(status_of(&hci, &LeSetAdvEnable::new(false)), Some(SUCCESS));
    assert_eq!(status_of(&hci, &LeSetAdvEnable::new(true)), Some(DISALLOWED));
}

#[cfg(feature = "extended-advertising")]
#[test]
fn extended_advertising_data_is_taken_whole_up_to_its_largest_command() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    hci.state.lock(|state| state.set = Some(0));
    let data = [0xA5; 251];
    let set = |len: usize| {
        LeSetExtAdvData::new(AdvHandle::new(0), Operation::Complete, false, data.get(..len).unwrap_or_default())
    };
    // As much as the controller announces, whether or not ACL packets
    // are as long; more does not fit the set.
    assert_eq!(status_of(&hci, &set(66)), Some(SUCCESS));
    assert_eq!(status_of(&hci, &set(DATA_MAX)), Some(SUCCESS));
    assert_eq!(hci.state.lock(|state| state.adv_data.len), DATA_MAX);
    assert_eq!(status_of(&hci, &set(DATA_MAX + 1)), Some(MEMORY_FULL));
    assert_eq!(status_of(&hci, &set(251)), Some(MEMORY_FULL));
}

#[test]
fn the_zero_identity_with_only_a_local_key_gives_advertising_a_private_address() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    // `TrouBLE`'s entry before any bond: the zero public identity, no peer
    // key, the local key.
    let local = [0x5A; 16];
    let entry = LeAddDeviceToResolvingList::new(AddrKind::PUBLIC, BdAddr::new([0; 6]), [0; 16], local);
    assert_eq!(status_of(&hci, &entry), Some(SUCCESS));
    // A random address that is not static is no identity.
    let rpa = LeAddDeviceToResolvingList::new(AddrKind::RANDOM, BdAddr::new(CENTRAL_RPA), [1; 16], local);
    assert_eq!(status_of(&hci, &rpa), Some(INVALID_PARAMETERS));
    // A peer the list does not hold is unknown to its removal.
    let unknown = LeRemoveDeviceFromResolvingList::new(AddrKind::PUBLIC, BdAddr::new(CENTRAL.address));
    assert_eq!(status_of(&hci, &unknown), Some(UNKNOWN_CONNECTION));
    // Undirected advertising from a private address to the zero public
    // peer, as `TrouBLE` asks for it, makes its address with that key.
    let link = Link::new(&shared);
    assert_eq!(link.set_identity([1, 2, 3, 4, 5, 0xC6]), Ok(()));
    let params = AdvParams::new(AdvType::ConnectableUndirected).peer(Peer::new([0; 6], false)).private(true);
    let used = Cell::new(None);
    let on_air = |key: Option<[u8; 16]>| {
        used.set(key);
        OnAir {
            #[cfg(feature = "extended-advertising")]
            limits: None,
            own: Peer::new(LOCAL_RPA, true),
            #[cfg(feature = "directed-advertising")]
            target: Peer::new([0; 6], false),
        }
    };
    assert_eq!(link.advertise_with(&params, &[], &[], on_air), Ok(()));
    assert_eq!(used.get(), Some(local));
}

#[test]
fn the_resolving_list_takes_the_local_entry_and_eight_peers_and_reports_its_size() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    let (status, size) = assert_some!(exec(&hci, &LeReadResolvingListSize::new()));
    assert_eq!((status, size.first()), (SUCCESS, Some(&9)));
    let local = [0x5A; 16];
    let entry = LeAddDeviceToResolvingList::new(AddrKind::PUBLIC, BdAddr::new([0; 6]), [0; 16], local);
    assert_eq!(status_of(&hci, &entry), Some(SUCCESS));
    for index in 0..9_u8 {
        let peer = BdAddr::new([index, 1, 2, 3, 4, 5]);
        let add = LeAddDeviceToResolvingList::new(AddrKind::PUBLIC, peer, [index.wrapping_add(1); 16], local);
        let expected = if index < 8 { SUCCESS } else { MEMORY_FULL };
        assert_eq!(status_of(&hci, &add), Some(expected), "peer {index}");
    }
}

#[cfg(not(feature = "extended-advertising"))]
#[test]
fn legacy_advertising_parameters_out_of_range_are_refused_before_the_enable() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    // Interval minimum and maximum, connectable undirected from the
    // identity, no peer, the channels and the filter policy.
    let params = |[min, max]: [u16; 2], channels: u8, filter: u8| {
        let ([min_low, min_high], [max_low, max_high]) = (min.to_le_bytes(), max.to_le_bytes());
        [min_low, min_high, max_low, max_high, 0, 1, 0, 0, 0, 0, 0, 0, 0, channels, filter]
    };
    assert_eq!(raw_status(&hci, 0x2006, &params([0x30, 0x4000], 7, 0)), Some(SUCCESS));
    for (intervals, channels, filter) in
        [([0x1F, 0x30], 7, 0), ([0x30, 0x20], 7, 0), ([0x30, 0x4001], 7, 0), ([0x30, 0x30], 0, 0), ([0x30, 0x30], 7, 4)]
    {
        assert_eq!(raw_status(&hci, 0x2006, &params(intervals, channels, filter)), Some(INVALID_PARAMETERS));
    }
}

#[cfg(feature = "extended-advertising")]
#[test]
fn extended_advertising_parameters_are_checked_before_the_enable() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    // Connectable undirected from the identity, no peer: interval minimum
    // and maximum, the channels, the primary and the secondary PHY.
    let params = |[min, max]: [u32; 2], channels: u8, [primary, secondary]: [u8; 2]| {
        let ([min_low, min_mid, min_high, _], [max_low, max_mid, max_high, _]) = (min.to_le_bytes(), max.to_le_bytes());
        [
            0, 1, 0, min_low, min_mid, min_high, max_low, max_mid, max_high, channels, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            primary, 0, secondary, 0, 0,
        ]
    };
    let status = |intervals, channels, phys| raw_status(&hci, 0x2036, &params(intervals, channels, phys));
    assert_eq!(status([0x30, 0x40], 7, [1, 1]), Some(SUCCESS));
    // A range that reaches the link layer's is taken, whatever its maximum.
    assert_eq!(status([0x30, 0x01_0000], 7, [1, 1]), Some(SUCCESS));
    // A reversed range, or one beyond 10.24 s, is unsupported.
    assert_eq!(status([0x40, 0x30], 7, [1, 1]), Some(UNSUPPORTED));
    assert_eq!(status([0x4001, 0x5000], 7, [1, 1]), Some(UNSUPPORTED));
    // Out of the specification's ranges: no channel, too short an interval.
    assert_eq!(status([0x30, 0x40], 0, [1, 1]), Some(INVALID_PARAMETERS));
    assert_eq!(status([0x1F, 0x40], 7, [1, 1]), Some(INVALID_PARAMETERS));
    // LE 2M is no primary PHY, nor a secondary one on the nRF51.
    let primary_2m = if cfg!(feature = "coded-phy") { INVALID_PARAMETERS } else { UNSUPPORTED };
    assert_eq!(status([0x30, 0x40], 7, [2, 1]), Some(primary_2m));
    let secondary_2m = if cfg!(feature = "nrf51") { INVALID_PARAMETERS } else { SUCCESS };
    assert_eq!(status([0x30, 0x40], 7, [1, 2]), Some(secondary_2m));
}

#[test]
fn a_key_request_reaches_the_host_and_its_answer_the_link_layer() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    assert!(shared.request_ltk([1, 2, 3, 4, 5, 6, 7, 8], [0x34, 0x12]));
    let request = assert_some!(read(&hci));
    assert_eq!(request.code(), Some(0x3E));
    assert_eq!(request.octets(), [0x05, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0x34, 0x12]);
    let key = LeLongTermKeyRequestReply::new(ConnHandle::new(0), [0xAB; 16]);
    assert_eq!(status_of(&hci, &key), Some(SUCCESS));
    assert_eq!(shared.take_ltk(), Some(LtkAnswer::Key([0xAB; 16])));
    // A second answer has nothing to answer.
    assert_eq!(status_of(&hci, &key), Some(DISALLOWED));
}

#[test]
fn a_masked_key_request_is_refused_and_a_masked_parameter_request_rejected() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    let page1 = EventMask::new().enable_le_meta(true);
    assert_eq!(status_of(&hci, &SetEventMask::new(page1)), Some(SUCCESS));
    let mask = LeEventMask::new().enable_le_conn_complete(true);
    assert_eq!(status_of(&hci, &LeSetEventMask::new(mask)), Some(SUCCESS));
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    assert!(shared.request_ltk([0; 8], [0; 2]));
    assert_eq!(read(&hci), None);
    assert_eq!(shared.take_ltk(), Some(LtkAnswer::Missing));
    shared.ask_parameters();
    assert!(shared.try_push_event(Event::ParamsRequested(ParamRange::new(6, 12, 0, 300))));
    assert_eq!(read(&hci), None);
    assert_eq!(shared.take_parameter_reply(), Some(Err(UNSUPPORTED_REMOTE)));
}

#[test]
fn acknowledged_packets_complete_and_other_handles_are_dropped() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    let flags = (AclPacketBoundary::FirstNonFlushable, AclBroadcastFlag::PointToPoint);
    assert!(write(&hci, &AclPacket::new(ConnHandle::new(0), flags.0, flags.1, &[5, 0, 4, 0, 1])));
    assert!(shared.has_acl_out());
    assert_eq!(read(&hci), None);
    shared.acknowledged(1);
    assert_eq!(event_head(&hci), Some((0x13, [1, 0, 0, 1])));
    assert_eq!(read(&hci), None);
    assert!(shared.next_acl_out().is_some());
    assert!(write(&hci, &AclPacket::new(ConnHandle::new(5), flags.0, flags.1, &[1])));
    assert!(!shared.has_acl_out());
}

#[test]
fn data_beyond_the_credits_is_reported_only_where_the_host_unmasked_its_event() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    let flags = (AclPacketBoundary::FirstNonFlushable, AclBroadcastFlag::PointToPoint);
    let packet = AclPacket::new(ConnHandle::new(0), flags.0, flags.1, &[5, 0, 4, 0, 1]);
    let overflow = || {
        for _ in 0..=ACL_OUT_BUFFERS {
            assert!(write(&hci, &packet));
        }
        read(&hci)?.code()
    };
    // `TrouBLE`'s masks leave out Data Buffer Overflow.
    assert_eq!(overflow(), None);
    let mask = EventMask::new().enable_le_meta(true).enable_data_buffer_overflow(true);
    assert_eq!(status_of(&hci, &SetEventMask::new(mask)), Some(SUCCESS));
    assert_eq!(overflow(), Some(0x1A));
    assert_eq!(read(&hci), None);
}

#[test]
fn a_connection_update_needs_the_central_procedure() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    let update = LeConnUpdate::new(
        ConnHandle::new(0),
        Duration::from_u16(6),
        Duration::from_u16(12),
        0,
        Duration::from_u16(300),
        Duration::from_u16(0),
        Duration::from_u16(0),
    );
    // The central has not said it supports the procedure: the host then
    // asks over L2CAP.
    assert_eq!(status_of(&hci, &update), Some(UNSUPPORTED_REMOTE));
    shared.set_remote_features(0x02);
    assert_eq!(status_of(&hci, &update), Some(SUCCESS));
    assert_eq!(shared.take_param_request(), Some([6, 12, 0, 300]));
}

#[test]
fn a_reset_clears_the_masks_and_the_link() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    assert_eq!(raw_status(&hci, 0x0C33, &[0xFF, 0, 0, 1, 0, 0, 0]), Some(SUCCESS));
    assert_eq!(hci.state.lock(|state| state.host_acl), 0xFF);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    let command = Reset::new();
    let mut reset = pin!(hci.write(&command));
    let mut context = Context::from_waker(Waker::noop());
    assert!(reset.as_mut().poll(&mut context).is_pending());
    assert!(shared.take_reset());
    shared.complete_reset();
    assert!(reset.as_mut().poll(&mut context).is_ready());
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x0E));
    assert_eq!(hci.state.lock(|state| state.host_acl), 0);
    // The default event mask leaves the LE Meta event out: the link is not
    // reported, nor its end.
    connect(&shared);
    assert_eq!(read(&hci), None);
    shared.set_connected(false);
    assert!(shared.try_push_event(Event::Disconnected(0x13)));
    assert_eq!(read(&hci), None);
    // With it, the default LE mask reports the legacy event.
    assert_eq!(status_of(&hci, &SetEventMask::new(EventMask::new().enable_le_meta(true))), Some(SUCCESS));
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, head)| (code, head[0])), Some((0x3E, 0x01)));
}

#[cfg(not(feature = "extended-advertising"))]
#[test]
fn enabling_again_or_new_data_leaves_high_duty_directed_advertising_as_it_started() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    assert_eq!(status_of(&hci, &LeSetRandomAddr::new(BdAddr::new([1, 2, 3, 4, 5, 0xC6]))), Some(SUCCESS));
    let params = LeSetAdvParams::new(
        Duration::from_u16(0),
        Duration::from_u16(0),
        AdvKind::AdvDirectIndHigh,
        AddrKind::RANDOM,
        AddrKind::PUBLIC,
        BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
        AdvChannelMap::ALL,
        AdvFilterPolicy::Unfiltered,
    );
    assert_eq!(status_of(&hci, &params), Some(SUCCESS));
    assert_eq!(status_of(&hci, &LeSetAdvEnable::new(true)), Some(SUCCESS));
    // The link layer task starts the 1.28 s when it takes the advertising,
    // and starts them again whenever the settings change.
    assert_eq!(poll_once(shared.changed()), Some(()));
    // Neither enabling it again nor data it does not send changes them, so
    // the Advertising Timeout still comes 1.28 s after the first enable.
    assert_eq!(status_of(&hci, &LeSetAdvEnable::new(true)), Some(SUCCESS));
    assert_eq!(status_of(&hci, &LeSetAdvData::new(3, [2; 31])), Some(SUCCESS));
    assert_eq!(poll_once(shared.changed()), None);
    assert!(shared.advertising().is_some_and(|settings| settings.kind.is_high_duty()));
    // Once disabled, enabling starts it anew.
    assert_eq!(status_of(&hci, &LeSetAdvEnable::new(false)), Some(SUCCESS));
    assert_eq!(status_of(&hci, &LeSetAdvEnable::new(true)), Some(SUCCESS));
    assert_eq!(poll_once(shared.changed()), Some(()));
}

#[test]
fn a_command_longer_than_any_the_controller_takes_is_refused_under_its_opcode() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    // Set Event Mask with 255 parameter octets and one more: the packet is
    // cut to the largest the controller takes. Without extended advertising
    // its length octet then names more than it holds; with it, the 255
    // octets it names are all there, and the command takes its eight.
    let mut packet = vec![0x01, 0x0C, 0xFF];
    packet.resize(WRITE_MAX.strict_add(1), 0xFF);
    assert!(write(&hci, &Raw::<false>(packet)));
    let status = if cfg!(feature = "extended-advertising") { SUCCESS } else { INVALID_PARAMETERS };
    assert_eq!(event_head(&hci), Some((0x0E, [1, 0x01, 0x0C, status])));
    assert_eq!(read(&hci), None);
}

#[cfg(not(feature = "extended-advertising"))]
#[test]
fn an_unknown_command_longer_than_any_the_controller_takes_is_unknown() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    // LE Set Extended Advertising Data with 251 data octets, which a
    // controller without extended advertising does not serve: cut to the
    // largest packet it takes, it is still unknown, not malformed.
    let mut packet = vec![0x37, 0x20, 0xFF, 0, 3, 1, 251];
    packet.resize(258, 0xFF);
    assert!(write(&hci, &Raw::<false>(packet)));
    assert_eq!(event_head(&hci), Some((0x0E, [1, 0x37, 0x20, UNKNOWN_COMMAND])));
    assert_eq!(read(&hci), None);
}

#[test]
fn a_command_short_of_its_length_is_unknown_exactly_when_it_is_without_parameters() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    // The status of a response, Command Complete or Command Status.
    let status = |params: Option<&[u8]>, opcode: u16| match *poll_once(hci.command(opcode, params))??.bytes() {
        [0x0E, _, _, _, _, status, ..] | [0x0F, _, status, ..] => Some(status),
        _ => None,
    };
    // Every opcode of the groups the controller knows and of the vendor's
    // group, but Reset, which waits for the link, Host Number Of Completed
    // Packets, which has no response, and LE Rand, which reads the RNG.
    for opcode in (0x0400_u16..0x2400).chain(0xFC00..0xFC40) {
        if matches!(opcode, 0x0C03 | 0x0C35 | 0x2018) {
            continue;
        }
        let unknown = status(Some(&[]), opcode) == Some(UNKNOWN_COMMAND);
        let expected = if unknown { UNKNOWN_COMMAND } else { INVALID_PARAMETERS };
        assert_eq!(status(None, opcode), Some(expected), "opcode {opcode:#06X}");
    }
}

#[test]
fn a_command_has_the_parameters_its_length_octet_names() {
    let shared = Shared::new();
    let hci = Hci::new(&shared);
    let status = |packet: &[u8]| {
        assert!(write(&hci, &Raw::<false>(packet.to_vec())));
        let (code, [_, _, _, status]) = event_head(&hci)?;
        (code == 0x0E).then_some(status)
    };
    // Read BD_ADDR takes none: one named but missing is refused.
    assert_eq!(status(&[0x09, 0x10, 0]), Some(SUCCESS));
    assert_eq!(status(&[0x09, 0x10, 1]), Some(INVALID_PARAMETERS));
    // Set Event Mask takes eight: octets after the two named are no
    // parameters.
    assert_eq!(status(&[0x01, 0x0C, 8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]), Some(SUCCESS));
    assert_eq!(status(&[0x01, 0x0C, 2, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]), Some(INVALID_PARAMETERS));
    // Host Number Of Completed Packets has no response, whatever its length.
    assert_eq!(status(&[0x35, 0x0C, 5]), None);
}

#[test]
fn an_acl_packet_longer_than_any_the_controller_takes_is_dropped() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    // Handle 0, a first fragment, as one write: none of it may reach the
    // link, not even as an empty fragment.
    let mut packet = vec![0x00, 0x20];
    let len = WRITE_MAX.strict_sub(ACL_HEADER_LEN).strict_add(1);
    packet.extend(len.saturating_cast::<u16>().to_le_bytes());
    packet.resize(len.strict_add(ACL_HEADER_LEN), 1);
    assert!(write(&hci, &Raw::<true>(packet)));
    assert!(!shared.has_acl_out());
    assert_eq!(read(&hci), None);
}

#[test]
fn fragments_reach_the_host_as_one_pdu() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    // The header itself in two fragments.
    let message = l2cap(&[1, 2, 3, 4, 5, 6, 7]);
    let (head, rest) = message.split_at(2);
    let (middle, tail) = rest.split_at(4);
    let fragments = [(Llid::Start, head, 0), (Llid::Continuation, middle, 0), (Llid::Continuation, tail, 0)];
    assert_eq!(receive(&hci, &shared, &fragments), [whole(&message)]);
    // A PDU without payload is complete with its header.
    let empty = l2cap(&[]);
    assert_eq!(receive(&hci, &shared, &[(Llid::Start, &empty, 0)]), [whole(&empty)]);
}

#[test]
fn a_start_while_a_pdu_is_gathered_drops_that_pdu() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    let (first, second) = (l2cap(&[1; 6]), l2cap(&[2; 3]));
    let (head, tail) = first.split_at(5);
    // The first PDU's rest, after the second, has no start.
    let fragments = [(Llid::Start, head, 0), (Llid::Start, second.as_slice(), 0), (Llid::Continuation, tail, 0)];
    assert_eq!(receive(&hci, &shared, &fragments), [whole(&second)]);
    // The link goes on.
    assert_eq!(receive(&hci, &shared, &[(Llid::Start, &first, 0)]), [whole(&first)]);
}

#[test]
fn a_continuation_without_a_start_is_dropped() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    let message = l2cap(&[3; 4]);
    let fragments = [(Llid::Continuation, message.as_slice(), 0), (Llid::Start, message.as_slice(), 0)];
    assert_eq!(receive(&hci, &shared, &fragments), [whole(&message)]);
    // Nor does one after a complete PDU continue it.
    let after = [(Llid::Start, message.as_slice(), 0), (Llid::Continuation, &[5, 5][..], 0)];
    assert_eq!(receive(&hci, &shared, &after), [whole(&message)]);
}

#[test]
fn a_pdu_longer_than_its_header_announces_is_dropped() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    let message = l2cap(&[4; 2]);
    // In one fragment, and in two, with a continuation after the drop.
    let longer = [message.as_slice(), &[9]].concat();
    let fragments = [
        (Llid::Start, longer.as_slice(), 0),
        (Llid::Start, message.get(..5).unwrap_or_default(), 0),
        (Llid::Continuation, &[4, 9][..], 0),
        (Llid::Continuation, &[9][..], 0),
        (Llid::Start, message.as_slice(), 0),
    ];
    assert_eq!(receive(&hci, &shared, &fragments), [whole(&message)]);
}

#[test]
fn a_pdu_longer_than_a_packet_goes_in_packets_back_to_back() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    // PDUs of 251, 252, 255 and 256 octets with their headers.
    let [up_to_251, beyond_251, up_to_255, beyond_255] = [251, 252, 255, 256].map(|len| l2cap(&vec![5; len - 4]));
    let received = |pdu: &[u8]| receive(&hci, &shared, &split(pdu, 0));
    // Any host gets packets of 251 octets, also one that announced less.
    assert_eq!(received(&up_to_251), [whole(&up_to_251)]);
    assert_eq!(received(&beyond_251), packets(&beyond_251, 251));
    assert_eq!(raw_status(&hci, 0x0C33, &[27, 0, 0, 1, 0, 0, 0]), Some(SUCCESS));
    assert_eq!(received(&up_to_255), packets(&up_to_255, 251));
    // One that announced 255, as `TrouBLE` does, gets 255, the most
    // `ExternalController` takes.
    assert_eq!(status_of(&hci, &HostBufferSize::new(255, 0, 1, 0)), Some(SUCCESS));
    assert_eq!(received(&beyond_251), [whole(&beyond_251)]);
    assert_eq!(received(&up_to_255), [whole(&up_to_255)]);
    assert_eq!(status_of(&hci, &HostBufferSize::new(1000, 0, 1, 0)), Some(SUCCESS));
    assert_eq!(received(&up_to_255), [whole(&up_to_255)]);
    // Longer than the transport gathers by default: dropped.
    assert_eq!(received(&beyond_255), Vec::new());
    assert_eq!(received(&up_to_255), [whole(&up_to_255)]);
}

#[test]
fn a_transport_of_a_larger_size_gathers_longer_pdus_for_a_host_with_a_larger_pool() {
    let shared = Shared::new();
    let hci = masked(Hci::<512>::sized(&shared));
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    assert_eq!(status_of(&hci, &HostBufferSize::new(255, 0, 1, 0)), Some(SUCCESS));
    // An ATT write of 300 octets after an MTU of 508, as `TrouBLE` with a
    // pool of 512 octets agrees, the longest PDU it takes, and one longer.
    let [write, longest, beyond] = [307, 512, 513].map(|len| l2cap(&vec![6; len - 4]));
    let received = |pdu: &[u8]| receive(&hci, &shared, &split(pdu, 0));
    assert_eq!(received(&write), packets(&write, 255));
    assert_eq!(received(&longest), packets(&longest, 255));
    assert_eq!(received(&beyond), Vec::new());
    assert_eq!(received(&write), packets(&write, 255));
    // Each packet is one `bt-hci` reads, the first with the basic header.
    let lengths: Vec<usize> = received(&longest).iter().map(|packet| packet.len).collect();
    assert_eq!(lengths, [255, 255, 2]);
}

#[test]
fn a_pdu_straddling_an_encryption_event_reaches_the_host_before_it() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    let (before, after) = (l2cap(&[6; 4]), l2cap(&[7; 4]));
    let (head, tail) = before.split_at(5);
    // The start before the encryption started, the rest under its key, as
    // the central finishes only its current LL PDU before the encryption:
    // the event, and the events behind it, wait for the rest.
    assert!(shared.push_acl_in(Llid::Start, head, 0));
    assert_eq!(read(&hci), None);
    assert!(shared.try_push_event(encrypted(false)));
    assert!(shared.try_push_event(Event::PhyUpdated { rx: 1, status: SUCCESS, tx: 1 }));
    assert_eq!(read(&hci), None);
    let received = receive(&hci, &shared, &[(Llid::Continuation, tail, 1)]);
    assert_eq!(received.first(), Some(&whole(&before)));
    let codes: Vec<Option<u8>> = received.iter().skip(1).map(Read::code).collect();
    assert_eq!(codes, [Some(0x08), Some(0x3E)]);
    assert_eq!(receive(&hci, &shared, &[(Llid::Start, &after, 1)]), [whole(&after)]);
    // Across a key refresh, with all of it queued before the host reads.
    assert!(shared.push_acl_in(Llid::Start, head, 1));
    assert!(shared.try_push_event(encrypted(true)));
    assert!(shared.push_acl_in(Llid::Continuation, tail, 2));
    assert_eq!(read(&hci), Some(whole(&before)));
    assert_eq!(event_head(&hci), Some((0x30, [0, 0, 0, 0])));
    assert_eq!(read(&hci), None);
    // A start under the new key drops the PDU still gathered and lets the
    // event go.
    assert!(shared.push_acl_in(Llid::Start, head, 2));
    assert_eq!(read(&hci), None);
    assert!(shared.try_push_event(encrypted(true)));
    assert_eq!(read(&hci), None);
    let refreshed = receive(&hci, &shared, &[(Llid::Start, &after, 3), (Llid::Continuation, tail, 3)]);
    assert_eq!(refreshed.first().and_then(Read::code), Some(0x30));
    assert_eq!(refreshed.get(1..), Some(&[whole(&after)][..]));
    // The link's end drops it too, and lets the event go before the end.
    assert!(shared.push_acl_in(Llid::Start, head, 3));
    assert_eq!(read(&hci), None);
    assert!(shared.try_push_event(encrypted(true)));
    assert_eq!(read(&hci), None);
    shared.set_connected(false);
    assert!(shared.try_push_event(Event::Disconnected(0x13)));
    assert_eq!(event_head(&hci), Some((0x30, [0, 0, 0, 0])));
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x05));
    assert_eq!(read(&hci), None);
}

#[test]
fn whole_pdus_keep_the_encryption_event_between_the_data_before_and_after_it() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    connect(&shared);
    assert_eq!(event_head(&hci).map(|(code, _)| code), Some(0x3E));
    let (before, after) = (l2cap(&[1; 4]), l2cap(&[2; 4]));
    let ((before_head, before_tail), (after_head, after_tail)) = (before.split_at(3), after.split_at(6));
    assert!(shared.push_acl_in(Llid::Start, before_head, 0));
    assert!(shared.push_acl_in(Llid::Continuation, before_tail, 0));
    assert!(shared.try_push_event(encrypted(false)));
    assert_eq!(read(&hci), Some(whole(&before)));
    // The PDU after the event is complete before the host reads the event.
    assert!(shared.push_acl_in(Llid::Start, after_head, 1));
    assert!(shared.push_acl_in(Llid::Continuation, after_tail, 1));
    assert_eq!(event_head(&hci), Some((0x08, [0, 0, 0, 1])));
    assert_eq!(read(&hci), Some(whole(&after)));
    assert_eq!(read(&hci), None);
}

/// The transport with the extended advertising set 0 of connectable
/// undirected advertising from our identity, and LE Advertising Set
/// Terminated unmasked.
#[cfg(feature = "extended-advertising")]
fn with_set(shared: &Shared) -> Hci<'_> {
    let hci = initialised(shared);
    let le = LeEventMask::new().enable_le_enhanced_conn_complete_v1(true).enable_le_adv_set_terminated(true);
    assert_eq!(status_of(&hci, &LeSetEventMask::new(le)), Some(SUCCESS));
    assert_eq!(raw_status(&hci, 0x2036, &SET_PARAMS), Some(SUCCESS));
    assert_eq!(status_of(&hci, &set_address(SET_ADDRESS)), Some(SUCCESS));
    hci
}

/// LE Set Advertising Set Random Address of the set 0.
#[cfg(feature = "extended-advertising")]
fn set_address(address: [u8; 6]) -> LeSetAdvSetRandomAddr {
    LeSetAdvSetRandomAddr::new(AdvHandle::new(0), BdAddr::new(address))
}

/// LE Set Extended Advertising Enable of the set 0 with a duration in units
/// of 10 ms and a number of events.
#[cfg(feature = "extended-advertising")]
fn enable_set(hci: &Hci<'_>, duration: u16, events: u8) -> Option<u8> {
    let set = AdvSet {
        adv_handle:         AdvHandle::new(0),
        duration:           Duration::from_u16(duration),
        max_ext_adv_events: events,
    };
    status_of(hci, &LeSetExtAdvEnable::new(true, &[set]))
}

/// Runs `count` advertising events on the link layer's side from `now` on,
/// 100 ms apart, each ended without a connection, and passes on an end of
/// the advertising they reach. Returns the enable they ran under.
#[cfg(feature = "extended-advertising")]
fn advertise_events(shared: &Shared, now: Instant, count: u64) -> Option<Run> {
    let mut run = None;
    for index in 0..count {
        let at = now.saturating_add(Time::from_millis(index.saturating_mul(100)));
        let counted = shared.begin_advertising_event(at, Time::from_millis(3)).and_then(|begun| {
            run = Some(begun);
            shared.advertising_event_sent(begun)
        });
        if let Err(end) = counted {
            assert!(shared.try_push_event(end));
            break;
        }
    }
    run
}

/// The LE Advertising Set Terminated event the host reads next: status,
/// set, connection handle and completed events.
#[cfg(feature = "extended-advertising")]
fn set_terminated(hci: &Hci<'_>) -> Option<[u8; 5]> {
    let packet = read(hci)?;
    match *packet.octets() {
        [0x12, status, set, low, high, events] if packet.code() == Some(0x3E) => Some([status, set, low, high, events]),
        _ => None,
    }
}

/// A duration or a number of events of the extended advertising set ends it
/// with Advertising Timeout or Limit Reached, as LE Set Extended Advertising
/// Enable has them, with the events sent where the host limited their
/// number (Core, Vol 4, Part E, 7.8.56 and 7.7.65.18).
#[cfg(feature = "extended-advertising")]
#[test]
fn the_advertising_set_ends_after_its_duration_or_its_events() {
    let shared = Shared::new();
    let hci = with_set(&shared);
    let now = Instant::from_secs(10);
    // Three events within 5 s: the third ends the set.
    assert_eq!(enable_set(&hci, 500, 3), Some(SUCCESS));
    assert!(advertise_events(&shared, now, 3).is_some());
    assert_eq!(set_terminated(&hci), Some([LIMIT_REACHED, 0, 0, 0, 3]));
    assert!(shared.advertising().is_none() && !hci.state.lock(|state| state.adv_enabled));
    // 250 ms and no number of events: the fourth event, 300 ms after the
    // first, does not start, and no events are named.
    assert_eq!(enable_set(&hci, 25, 0), Some(SUCCESS));
    assert!(advertise_events(&shared, now, 4).is_some());
    assert_eq!(set_terminated(&hci), Some([ADVERTISING_TIMEOUT, 0, 0, 0, 0]));
    // The duration ends first: the events sent are named.
    assert_eq!(enable_set(&hci, 25, 10), Some(SUCCESS));
    assert!(advertise_events(&shared, now, 4).is_some());
    assert_eq!(set_terminated(&hci), Some([ADVERTISING_TIMEOUT, 0, 0, 0, 3]));
    assert_eq!(read(&hci).map(|packet| packet.kind), None);
    // Without limits the set runs on.
    assert_eq!(enable_set(&hci, 0, 0), Some(SUCCESS));
    assert!(advertise_events(&shared, now, 300).is_some());
    assert!(shared.advertising().is_some() && read(&hci).is_none());
}

/// Enabling the set again while it advertises starts its duration and its
/// events again with the new values (Core, Vol 4, Part E, 7.8.56); new
/// advertising data keeps them; disabling it ends it without Advertising
/// Set Terminated.
#[cfg(feature = "extended-advertising")]
#[test]
fn enabling_the_advertising_set_again_starts_its_limits_again() {
    let shared = Shared::new();
    let hci = with_set(&shared);
    let now = Instant::from_secs(10);
    assert_eq!(enable_set(&hci, 0, 2), Some(SUCCESS));
    assert!(advertise_events(&shared, now, 1).is_some());
    assert_eq!(enable_set(&hci, 0, 3), Some(SUCCESS));
    assert!(advertise_events(&shared, now, 2).is_some());
    assert!(read(&hci).is_none(), "the events before the enable counted");
    // New data while it runs: the count goes on.
    let data = LeSetExtAdvData::new(AdvHandle::new(0), Operation::Complete, false, &[2, 1, 6]);
    assert_eq!(status_of(&hci, &data), Some(SUCCESS));
    assert!(advertise_events(&shared, now, 1).is_some());
    assert_eq!(set_terminated(&hci), Some([LIMIT_REACHED, 0, 0, 0, 3]));
    // A duration from a new first event, not from the enable before.
    assert_eq!(enable_set(&hci, 25, 0), Some(SUCCESS));
    assert!(advertise_events(&shared, now, 2).is_some());
    assert_eq!(enable_set(&hci, 25, 0), Some(SUCCESS));
    let later = now.saturating_add(Time::from_millis(200));
    assert!(advertise_events(&shared, later, 3).is_some());
    assert!(read(&hci).is_none(), "the duration before the enable counted");
    // Disabled by the host, the set ends without the event.
    let off = LeSetExtAdvEnable::new(false, &[]);
    assert_eq!(status_of(&hci, &off), Some(SUCCESS));
    advertise_events(&shared, later, 10);
    assert!(read(&hci).is_none());
}

/// New data for a set the link layer ended, before the host read the end,
/// is kept for the next enable and does not start the set again: the host
/// learns of the end once, and the set stays off (Core, Vol 4, Part E,
/// 7.8.54), as in Zephyr's `ll_adv_aux_ad_data_set` (`ull_adv_aux.c`).
#[cfg(feature = "extended-advertising")]
#[test]
fn new_data_after_the_set_ended_does_not_start_it_again() {
    let shared = Shared::new();
    let hci = with_set(&shared);
    let now = Instant::from_secs(10);
    assert_eq!(enable_set(&hci, 0, 1), Some(SUCCESS));
    assert!(advertise_events(&shared, now, 1).is_some());
    assert!(shared.advertising().is_none(), "the set still runs");
    let complete: &[u8] = &[2, 1, 6];
    for (operation, octets) in [(Operation::Complete, complete), (Operation::Unchanged, &[])] {
        let update = LeSetExtAdvData::new(AdvHandle::new(0), operation, false, octets);
        assert_eq!(status_of(&hci, &update), Some(SUCCESS));
        assert!(shared.advertising().is_none(), "new data started the set again");
    }
    assert_eq!(set_terminated(&hci), Some([LIMIT_REACHED, 0, 0, 0, 1]));
    assert!(read(&hci).is_none());
    advertise_events(&shared, now, 300);
    assert!(shared.advertising().is_none() && !hci.state.lock(|state| state.adv_enabled));
    // The next enable takes the data.
    assert_eq!(enable_set(&hci, 0, 0), Some(SUCCESS));
    let settings = assert_some!(shared.advertising());
    assert_eq!(settings.data.get(..usize::from(settings.len)), Some(&[2, 1, 6][..]));
}

/// An end of the set the host did not read before it disabled the set, or
/// disabled and enabled it again, is not reported: the host disabled it
/// (Core, Vol 4, Part E, 7.7.65.18), and the enable that runs did not end.
#[cfg(feature = "extended-advertising")]
#[test]
fn an_end_of_the_set_before_the_host_disabled_it_is_not_reported() {
    let shared = Shared::new();
    let hci = with_set(&shared);
    let now = Instant::from_secs(10);
    let off = LeSetExtAdvEnable::new(false, &[]);
    assert_eq!(enable_set(&hci, 0, 1), Some(SUCCESS));
    assert!(advertise_events(&shared, now, 1).is_some());
    assert_eq!(status_of(&hci, &off), Some(SUCCESS));
    assert_eq!(enable_set(&hci, 0, 0), Some(SUCCESS));
    assert!(read(&hci).is_none(), "the end of the enable before was reported");
    assert!(shared.advertising().is_some() && hci.state.lock(|state| state.adv_enabled));
    // Enabled again without the disable, or only disabled.
    assert_eq!(enable_set(&hci, 0, 1), Some(SUCCESS));
    assert!(advertise_events(&shared, now, 1).is_some());
    assert_eq!(enable_set(&hci, 0, 2), Some(SUCCESS));
    assert!(read(&hci).is_none(), "the end of the enable before was reported");
    assert!(advertise_events(&shared, now, 2).is_some());
    assert_eq!(status_of(&hci, &off), Some(SUCCESS));
    assert!(read(&hci).is_none(), "an end was reported after the disable");
    // The end of the enable that runs is reported.
    assert_eq!(enable_set(&hci, 0, 2), Some(SUCCESS));
    assert!(advertise_events(&shared, now, 2).is_some());
    assert_eq!(set_terminated(&hci), Some([LIMIT_REACHED, 0, 0, 0, 2]));
}

/// LE Set Random Address sets the device's random address, which extended
/// advertising does not use: it succeeds while the set advertises, and the
/// set keeps its own random address, which a connectable set keeps while it
/// advertises (Core, Vol 4, Part E, 7.8.4 and 7.8.52).
#[cfg(feature = "extended-advertising")]
#[test]
fn the_device_s_random_address_leaves_the_advertising_set_s_own_alone() {
    let shared = Shared::new();
    let hci = with_set(&shared);
    let set = Peer::new(SET_ADDRESS, true);
    let device = LeSetRandomAddr::new(BdAddr::new([6, 5, 4, 3, 2, 0xC1]));
    assert_eq!(status_of(&hci, &device), Some(SUCCESS));
    assert_eq!(enable_set(&hci, 0, 0), Some(SUCCESS));
    let settings = assert_some!(shared.advertising());
    assert_eq!((settings.address, settings.own), (set, set), "not the set's address");
    assert_eq!(status_of(&hci, &device), Some(SUCCESS), "refused while the set advertises");
    assert_eq!(assert_some!(shared.advertising()).own, set);
    let other = [7, 7, 7, 7, 7, 0xC7];
    assert_eq!(status_of(&hci, &set_address(other)), Some(DISALLOWED));
    // Disabled, the set takes a new address, and the device's still
    // changes nothing.
    assert_eq!(status_of(&hci, &LeSetExtAdvEnable::new(false, &[])), Some(SUCCESS));
    assert_eq!(status_of(&hci, &set_address(other)), Some(SUCCESS));
    assert_eq!(status_of(&hci, &device), Some(SUCCESS));
    assert_eq!(enable_set(&hci, 0, 0), Some(SUCCESS));
    assert_eq!(assert_some!(shared.advertising()).own, Peer::new(other, true));
}

/// A removed or cleared advertising set takes its random address with it:
/// the set created anew advertises with own address type 0x01 only once the
/// host gave it an address, not from the old set's nor from the device's
/// (Core, Vol 4, Part E, 7.8.56).
#[cfg(feature = "extended-advertising")]
#[test]
fn a_removed_advertising_set_takes_its_random_address_with_it() {
    let shared = Shared::new();
    let hci = with_set(&shared);
    let device = LeSetRandomAddr::new(BdAddr::new([6, 5, 4, 3, 2, 0xC1]));
    assert_eq!(status_of(&hci, &device), Some(SUCCESS));
    assert_eq!(status_of(&hci, &LeClearAdvSets::new()), Some(SUCCESS));
    assert_eq!(raw_status(&hci, 0x2036, &SET_PARAMS), Some(SUCCESS));
    assert_eq!(enable_set(&hci, 0, 0), Some(INVALID_PARAMETERS));
    assert!(shared.advertising().is_none());
    assert_eq!(status_of(&hci, &set_address(SET_ADDRESS)), Some(SUCCESS));
    assert_eq!(enable_set(&hci, 0, 0), Some(SUCCESS));
    assert_eq!(assert_some!(shared.advertising()).own, Peer::new(SET_ADDRESS, true));
    // Not while it advertises; once disabled, a removal as well.
    assert_eq!(status_of(&hci, &LeRemoveAdvSet::new(AdvHandle::new(0))), Some(DISALLOWED));
    assert_eq!(status_of(&hci, &LeSetExtAdvEnable::new(false, &[])), Some(SUCCESS));
    assert_eq!(status_of(&hci, &LeRemoveAdvSet::new(AdvHandle::new(0))), Some(SUCCESS));
    assert_eq!(raw_status(&hci, 0x2036, &SET_PARAMS), Some(SUCCESS));
    assert_eq!(enable_set(&hci, 0, 0), Some(INVALID_PARAMETERS));
}

/// Own address type 0x02 or 0x03 with a local key in the resolving list
/// needs no random address of the set: its PDUs carry the private address
/// made with that key, also once a cleared set lost its address, and LE Set
/// Random Address alone is enough; own address type 0x01, and 0x03 without
/// a local key, still are refused with Invalid HCI Command Parameters
/// (0x12) (Core, Vol 4, Part E, 7.8.56).
#[cfg(feature = "extended-advertising")]
#[test]
fn a_set_with_a_local_key_advertises_without_a_random_address_of_its_own() {
    let shared = Shared::new();
    let hci = with_set(&shared);
    let device = LeSetRandomAddr::new(BdAddr::new([6, 5, 4, 3, 2, 0xC1]));
    assert_eq!(status_of(&hci, &device), Some(SUCCESS));
    assert_eq!(status_of(&hci, &LeClearAdvSets::new()), Some(SUCCESS));
    let params = |own: u8| {
        let mut params = SET_PARAMS;
        if let Some(octet) = params.get_mut(10) {
            *octet = own;
        }
        params
    };
    // No local key yet: 0x03 falls back to the set's address, which it has
    // not.
    assert_eq!(raw_status(&hci, 0x2036, &params(3)), Some(SUCCESS));
    assert_eq!(enable_set(&hci, 0, 0), Some(INVALID_PARAMETERS));
    let local = [0x5A; 16];
    let entry = LeAddDeviceToResolvingList::new(AddrKind::PUBLIC, BdAddr::new([0; 6]), [0; 16], local);
    assert_eq!(status_of(&hci, &entry), Some(SUCCESS));
    shared.cache_private_address_for_test(Peer::new(LOCAL_RPA, true), local);
    for own in [2, 3] {
        assert_eq!(raw_status(&hci, 0x2036, &params(own)), Some(SUCCESS));
        assert_eq!(enable_set(&hci, 0, 0), Some(SUCCESS), "own address type {own}");
        assert_eq!(assert_some!(shared.advertising()).own, Peer::new(LOCAL_RPA, true));
        assert_eq!(status_of(&hci, &LeSetExtAdvEnable::new(false, &[])), Some(SUCCESS));
    }
    assert_eq!(raw_status(&hci, 0x2036, &params(1)), Some(SUCCESS));
    assert_eq!(enable_set(&hci, 0, 0), Some(INVALID_PARAMETERS));
}

/// Own address type 0x03 with a local key in the resolving list needs no
/// random address of the device; 0x01 does (Core, Vol 4, Part E, 7.8.9).
#[cfg(not(feature = "extended-advertising"))]
#[test]
fn legacy_advertising_with_a_local_key_needs_no_random_address() {
    let shared = Shared::new();
    let hci = initialised(&shared);
    let local = [0x5A; 16];
    let entry = LeAddDeviceToResolvingList::new(AddrKind::PUBLIC, BdAddr::new([0; 6]), [0; 16], local);
    assert_eq!(status_of(&hci, &entry), Some(SUCCESS));
    shared.cache_private_address_for_test(Peer::new(LOCAL_RPA, true), local);
    let params = |own: AddrKind| {
        LeSetAdvParams::new(
            Duration::from_u16(0x30),
            Duration::from_u16(0x40),
            AdvKind::AdvInd,
            own,
            AddrKind::PUBLIC,
            BdAddr::new([0; 6]),
            AdvChannelMap::ALL,
            AdvFilterPolicy::Unfiltered,
        )
    };
    assert_eq!(status_of(&hci, &params(AddrKind::RANDOM)), Some(SUCCESS));
    assert_eq!(status_of(&hci, &LeSetAdvEnable::new(true)), Some(INVALID_PARAMETERS));
    assert_eq!(status_of(&hci, &params(AddrKind::RESOLVABLE_PRIVATE_OR_RANDOM)), Some(SUCCESS));
    assert_eq!(status_of(&hci, &LeSetAdvEnable::new(true)), Some(SUCCESS));
    assert_eq!(assert_some!(shared.advertising()).own, Peer::new(LOCAL_RPA, true));
}
