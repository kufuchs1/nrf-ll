//! Random and mutated packets from the host against the transport: commands
//! of every opcode the controller knows and of random ones, with random,
//! cut, lengthened and mutated parameters and wrong length octets, and ACL
//! packets with random handles, flags and length fields, while the link
//! layer's side starts and ends links, receives data and asks for keys.
//! Nothing may panic; every command gets exactly one Command Complete or
//! Command Status, which names it, every event parses, and the ACL packets
//! for the host hold whole L2CAP PDUs, each in packets back to back.

extern crate alloc;

use super::{super::*, Raw, connect, poll_once};
use crate::{
    link::{ACL_OUT_BUFFERS, ParamRange},
    pdu::Llid,
    test_rng::Rng,
};
use alloc::{vec, vec::Vec};
use bt_hci::{ControllerToHostPacket, data::AclPacketBoundary, event::Event as HciEvent};
use core::{
    pin::pin,
    task::{Context, Poll, Waker},
};

/// The steps of the run of each seed, about two thirds of them commands.
const STEPS: usize = 10_000;
/// Seeds of the run, each of [`STEPS`] steps.
const SEEDS: u64 = 6;
/// The opcodes of the commands the controller serves, and of LE Enable
/// Encryption, which it answers as unknown with Command Status; without LE
/// Encrypt and LE Rand, whose ECB and RNG are peripherals the PC lacks.
const KNOWN: [u16; 59] = [
    0x0406, 0x041D, 0x0C01, 0x0C03, 0x0C31, 0x0C33, 0x0C35, 0x0C63, 0x0C7B, 0x0C7C, 0x1001, 0x1002, 0x1003, 0x1009,
    0x1405, 0x2001, 0x2002, 0x2003, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x200F, 0x2010, 0x2011, 0x2012,
    0x2013, 0x2016, 0x2019, 0x201A, 0x201B, 0x201C, 0x2020, 0x2021, 0x2022, 0x2023, 0x2024, 0x2027, 0x2028, 0x2029,
    0x202A, 0x202D, 0x202E, 0x202F, 0x2030, 0x2031, 0x2032, 0x2035, 0x2036, 0x2037, 0x2038, 0x2039, 0x203A, 0x203B,
    0x203C, 0x203D, 0x204E,
];
/// Host Number Of Completed Packets, the one command without a response.
const HOST_COMPLETED_PACKETS: u16 = 0x0C35;
/// Reset, which waits for the link layer task.
const RESET: u16 = 0x0C03;
/// Opcodes whose commands the PC cannot run: LE Encrypt and LE Rand.
const SKIPPED: [u16; 2] = [0x2017, 0x2018];
/// Parameter octets that hit the edges of handles, lengths, counts and
/// flags.
const EDGES: [u8; 10] = [0, 1, 2, 3, 0x0E, 0x0F, 0x7F, 0x80, 0xFE, 0xFF];

/// Valid parameters of the commands that take the most, for the
/// mutations to start from.
fn corpus() -> Vec<(u16, Vec<u8>)> {
    let address = [1, 2, 3, 4, 5, 0xC6];
    let mut adv_params = vec![0x30, 0, 0x40, 0, 0, 1, 0];
    adv_params.extend(address);
    adv_params.extend([7, 0]);
    let mut adv_data = vec![3, 2, 1, 6];
    adv_data.resize(32, 0);
    let mut resolving = vec![0];
    resolving.extend(address);
    resolving.extend([0x11; 32]);
    let mut ext_params = vec![0, 0x13, 0, 0x30, 0, 0, 0x40, 0, 0, 7, 1, 0];
    ext_params.extend(address);
    ext_params.extend([0, 0x7F, 1, 0, 1, 0, 0]);
    let mut ext_data = vec![0, 3, 1, 31];
    ext_data.extend([0x22; 31]);
    let mut key = vec![0, 0];
    key.extend([0x33; 16]);
    Vec::from([
        (0x0C01, vec![0xFF; 8]),
        (0x2001, vec![0xFF; 8]),
        (0x0C63, vec![0xFF; 8]),
        (0x2005, address.to_vec()),
        (0x2006, adv_params),
        (0x2008, adv_data.clone()),
        (0x2009, adv_data),
        (0x200A, vec![1]),
        (0x0406, vec![0, 0, 0x13]),
        (0x201A, key),
        (0x201B, vec![0, 0]),
        (0x2013, vec![0, 0, 6, 0, 12, 0, 0, 0, 0x2C, 1, 0, 0, 0, 0]),
        (0x2020, vec![0, 0, 6, 0, 12, 0, 0, 0, 0x2C, 1, 0, 0, 0, 0]),
        (0x2021, vec![0, 0, 0x3B]),
        (0x2022, vec![0, 0, 251, 0, 0x48, 0x08]),
        (0x2024, vec![251, 0, 0x48, 0x08]),
        (0x2031, vec![0, 3, 3]),
        (0x2032, vec![0, 0, 0, 3, 3, 0, 0]),
        (0x2027, resolving),
        (0x204E, vec![0, 1, 2, 3, 4, 5, 6, 1]),
        (0x2036, ext_params),
        (0x2037, ext_data),
        (0x2035, vec![0, 1, 2, 3, 4, 5, 0xC6]),
        (0x2039, vec![1, 1, 0, 0, 0, 0]),
        (0x0C7C, vec![0, 0, 0xE8, 3]),
    ])
}

/// Changes `params` at random: octets set to random or edge values, a
/// handle-sized value set to an edge, cut, or lengthened.
fn mutate(rng: &mut Rng, params: &mut Vec<u8>) {
    for _ in 0..=rng.below(3) {
        let at = rng.below(params.len());
        match rng.below(5) {
            0 => {
                if let Some(octet) = params.get_mut(at) {
                    *octet = rng.byte();
                }
            },
            1 => {
                if let Some(octet) = params.get_mut(at) {
                    *octet = rng.pick(&EDGES);
                }
            },
            2 => {
                let value = rng.pick(&[0_u16, 0x0EFF, 0x0F00, 0x0FFF, 0xFFFF]).to_le_bytes();
                if let Some(target) = params.get_mut(at..at.saturating_add(2)) {
                    target.copy_from_slice(&value);
                }
            },
            3 => params.truncate(at),
            _ => {
                let more = rng.below(8).saturating_add(1);
                params.extend(rng.bytes(more));
            },
        }
    }
}

/// A random command: a corpus entry mutated, now and then under another
/// opcode, a known opcode with random parameters, or a random opcode, with
/// parameters up to beyond the longest the controller takes and, now and
/// then, a length octet that does not match them.
fn command(rng: &mut Rng, corpus: &[(u16, Vec<u8>)]) -> (u16, Vec<u8>) {
    let (opcode, params) = match rng.below(4) {
        0 | 1 => {
            let (base, mut params) = corpus.get(rng.below(corpus.len())).cloned().unwrap_or_default();
            mutate(rng, &mut params);
            (if rng.one_in(8) { rng.pick(&KNOWN) } else { base }, params)
        },
        2 => {
            let len = if rng.one_in(8) { rng.below(300) } else { rng.below(40) };
            (rng.pick(&KNOWN), rng.bytes(len))
        },
        _ => {
            let len = rng.below(40);
            (rng.word(), rng.bytes(len))
        },
    };
    let len = if rng.one_in(10) { rng.byte() } else { params.len().saturating_cast() };
    let [low, high] = opcode.to_le_bytes();
    let mut packet = vec![low, high, len];
    packet.extend(params);
    (opcode, packet)
}

/// Reads every packet that waits for the host: each event must parse, the
/// Command Complete and Command Status events among them, each allowing one
/// command packet, must name the opcodes `expected`, and the ACL packets
/// must hold whole L2CAP PDUs, each a first packet with its basic header and
/// the continuations up to the length it announces, back to back and of no
/// more octets than `ExternalController` reads.
fn read_all(hci: &Hci<'_>, expected: &[u16]) {
    let mut responses = Vec::new();
    // Octets still owed of the PDU whose first packet came.
    let mut owed = 0_usize;
    loop {
        let mut buffer = [0; READ_MAX];
        let Some(result) = poll_once(hci.read::<ControllerToHostPacket<'_>>(&mut buffer)) else { break };
        let packet = assert_ok!(result);
        if let ControllerToHostPacket::Acl(acl) = packet {
            let data = acl.data();
            assert!(!data.is_empty() && data.len() <= HOST_PACKET_MAX, "a packet of {} octets", data.len());
            if acl.boundary_flag() == AclPacketBoundary::FirstFlushable {
                assert_eq!(owed, 0, "a PDU cut short");
                let announced = data.first_chunk::<2>().map(|&length| usize::from(u16::from_le_bytes(length)));
                let total = assert_some!(announced, "no basic header: {data:?}").saturating_add(4);
                owed = assert_some!(total.checked_sub(data.len()), "longer than its header announces: {data:?}");
            } else {
                assert!(acl.boundary_flag() == AclPacketBoundary::Continuing, "neither first nor continuing");
                owed = assert_some!(owed.checked_sub(data.len()), "a continuation beyond its PDU: {data:?}");
            }
            continue;
        }
        assert_eq!(owed, 0, "a PDU parted by an event");
        let ControllerToHostPacket::Event(event) = packet else { continue };
        let (code, params) = (event.kind.0, event.data.to_vec());
        assert!(HciEvent::try_from(event).is_ok(), "an event that does not parse: {code:#04X} {params:?}");
        if matches!(code, 0x0E | 0x0F) {
            let opcode = match (code, params.as_slice()) {
                (0x0E, &[1, low, high, _, ..]) | (0x0F, &[_, 1, low, high]) => Some(u16::from_le_bytes([low, high])),
                _ => None,
            };
            responses.push(assert_some!(opcode, "a malformed response: {code:#04X} {params:?}"));
        }
    }
    assert_eq!(owed, 0, "a PDU cut short");
    assert_eq!(responses, expected, "the responses");
}

/// Writes `packet` and runs it to the end, playing the link layer task's
/// part in a reset.
fn run<const ACL: bool>(hci: &Hci<'_>, shared: &Shared, packet: &Raw<ACL>) {
    let mut written = pin!(hci.write(packet));
    let mut context = Context::from_waker(Waker::noop());
    let mut poll = || written.as_mut().poll(&mut context);
    if let Poll::Ready(result) = poll() {
        assert_ok!(result);
        return;
    }
    assert!(shared.take_reset(), "a write that waits for anything but a reset");
    shared.complete_reset();
    assert!(matches!(poll(), Poll::Ready(Ok(()))));
}

/// A random ACL packet of the host: mostly for the handle of the link with
/// a matching length field, else with a random handle, flags or length
/// field, and up to beyond the longest the controller takes.
fn acl(rng: &mut Rng) -> Raw<true> {
    let len = rng.below(ACL_MAX.saturating_add(8));
    let handle = if rng.one_in(4) { rng.word() } else { u16::try_from(rng.below(4)).unwrap_or(0) << 12_u16 };
    let field = if rng.one_in(6) { rng.word() } else { len.saturating_cast() };
    let mut packet = Vec::from(handle.to_le_bytes());
    packet.extend(field.to_le_bytes());
    packet.extend(rng.bytes(len));
    if rng.one_in(10) {
        packet.truncate(rng.below(packet.len()));
    }
    Raw(packet)
}

/// One random step of the link layer's side: a link starts or ends, data
/// comes from the central, the central asks for the key or for parameters,
/// the encryption starts, our data goes out and is acknowledged, and the
/// host's requests are taken.
fn link_layer(rng: &mut Rng, shared: &Shared, connected: &mut bool) {
    if !*connected {
        if rng.one_in(4) {
            connect(shared);
            *connected = true;
        }
        return;
    }
    // Every push may find the queue full: the host reads it after the step.
    match rng.below(9) {
        0 => {
            shared.set_connected(false);
            _ = shared.try_push_event(Event::Disconnected(rng.byte()));
            *connected = false;
        },
        1 | 2 => {
            let len = rng.below(ACL_MAX).saturating_add(1);
            let llid = if rng.one_in(2) { Llid::Start } else { Llid::Continuation };
            let mut payload = rng.bytes(len);
            // Half the starts announce a short PDU, and hold no more than it:
            // complete in one fragment or more, or cut short.
            if llid == Llid::Start && rng.one_in(2) {
                let announced = rng.below(60);
                payload.truncate(announced.saturating_add(4));
                if let Some(length) = payload.first_chunk_mut::<2>() {
                    *length = announced.saturating_cast::<u16>().to_le_bytes();
                }
            }
            _ = shared.push_acl_in(llid, &payload, u32::try_from(rng.below(3)).unwrap_or(0));
        },
        3 => _ = shared.request_ltk(rng.bytes(8).try_into().unwrap_or_default(), [rng.byte(), rng.byte()]),
        4 => {
            _ = shared.try_push_event(Event::Encryption { on: rng.one_in(2), refresh: rng.one_in(2), status: 0 });
        },
        5 => {
            shared.ask_parameters();
            _ = shared.try_push_event(Event::ParamsRequested(ParamRange::new(6, 12, 0, 300)));
        },
        6 => shared.acknowledged(u16::try_from(rng.below(ACL_OUT_BUFFERS.saturating_add(1))).unwrap_or(0)),
        7 => _ = shared.next_acl_out(),
        _ => shared.set_remote_features(rng.byte()),
    }
    _ = shared.take_ltk();
    _ = shared.take_parameter_reply();
    _ = shared.take_param_request();
    _ = shared.take_disconnect();
    _ = shared.take_phy_request();
    _ = shared.take_data_length();
}

/// Random and mutated commands and ACL packets, with the link layer's side
/// at random in between: every command gets exactly one Command Complete
/// or Command Status that names it, Host Number Of Completed Packets none,
/// an ACL packet none, and every event the host reads parses.
#[test]
fn random_and_mutated_host_packets_get_one_response_per_command() {
    let corpus = corpus();
    for seed in 1..=SEEDS {
        let mut rng = Rng::seeded(seed);
        let shared = Shared::new();
        let hci = Hci::new(&shared);
        let mut connected = false;
        for _ in 0..STEPS {
            link_layer(&mut rng, &shared, &mut connected);
            read_all(&hci, &[]);
            if rng.one_in(3) {
                run(&hci, &shared, &acl(&mut rng));
                read_all(&hci, &[]);
                continue;
            }
            let (opcode, packet) = command(&mut rng, &corpus);
            if SKIPPED.contains(&opcode) {
                continue;
            }
            run(&hci, &shared, &Raw::<false>(packet));
            if opcode == RESET {
                connected = false;
                shared.set_connected(false);
            }
            let expected: &[u16] = if opcode == HOST_COMPLETED_PACKETS { &[] } else { &[opcode] };
            read_all(&hci, expected);
        }
    }
}
