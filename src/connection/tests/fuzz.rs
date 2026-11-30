//! Random and mutated PDUs from the central against the link layer: every
//! control opcode with every length in every encryption phase straight into
//! `handle_control`, and whole connection events through `decide`,
//! `after_answer` and `process` with random headers, lengths and payloads,
//! while a host makes random requests through the link API and now and then
//! leaves its queues full. Nothing may panic, overflow or stop making
//! progress; the link may end.

extern crate alloc;

use super::{super::*, connection};
use crate::{
    link::{Epoch, Link, ParamRange},
    test_rng::Rng,
};
use alloc::vec::Vec;
use core::iter::repeat_with;

/// Rounds of each opcode, length and phase: about 190 000 control PDUs.
const CONTROL_ROUNDS: usize = 3;
/// Seeds of the run of whole events, each of [`EVENTS`] events.
const EVENT_SEEDS: u64 = 6;
/// Connection events of each seed.
const EVENTS: usize = 4000;
/// Parameter octets that hit the edges of lengths, counts and flags.
const EDGES: [u8; 9] = [0, 1, 2, 0x7F, 0x80, 0xFE, 0xFF, 0x06, 0x0C];
/// The opcodes the link layer knows, `LL_CONNECTION_UPDATE_IND` to
/// `LL_POWER_CHANGE_IND` and a few beyond.
const OPCODES: usize = 0x2A;

/// Every encryption phase, the key lookups with fixed values, the key
/// request reported to the host and not yet.
const fn phases() -> [Phase; 10] {
    let lookup = encryption::KeyLookup { ediv: [1, 2], rand: [3; 8] };
    [
        Phase::Plain,
        Phase::Encrypted,
        Phase::Paused,
        Phase::Pausing,
        Phase::Starting,
        Phase::AwaitingStartResponse,
        Phase::AwaitingPauseResponse,
        Phase::AwaitingEntropy(lookup),
        Phase::AwaitingKey(lookup, false),
        Phase::AwaitingKey(lookup, true),
    ]
}

/// Random parameters of `len` octets, with edge values and, half of the
/// time, an instant near the counter `counter`.
fn params(rng: &mut Rng, len: usize, counter: u16) -> Vec<u8> {
    let mut params: Vec<u8> =
        repeat_with(|| if rng.one_in(3) { rng.pick(&EDGES) } else { rng.byte() }).take(len).collect();
    if rng.one_in(2) && len >= 2 {
        let ahead = u16::try_from(rng.below(12)).unwrap_or(0);
        let instant = counter.wrapping_add(ahead).wrapping_sub(2).to_le_bytes();
        let at = rng.below(len.saturating_sub(1));
        if let Some(target) = params.get_mut(at..at.saturating_add(2)) {
            target.copy_from_slice(&instant);
        }
    }
    params
}

/// A control PDU of the opcode `code` with `len` random parameter octets.
fn control(rng: &mut Rng, code: u8, len: usize, counter: u16) -> Vec<u8> {
    let mut pdu = Vec::from([code]);
    pdu.extend(params(rng, len, counter));
    pdu
}

/// A random request of the host for the link, as the HCI transport makes
/// them, with random values; a refusal of the link API is no failure. The
/// host has no key: the session key needs the ECB, which the PC lacks.
fn host_request(rng: &mut Rng, shared: &Shared) {
    let api = Link::new(shared);
    let epoch = Epoch::for_test(1);
    let range = ParamRange::new(rng.word(), rng.word(), rng.word(), rng.word());
    _ = match rng.below(9) {
        0 => api.ltk_reply(epoch, None),
        1 => api.disconnect(epoch, rng.byte()),
        2 => api.set_phy(epoch, rng.one_in(2).then(|| rng.byte()), rng.one_in(2).then(|| rng.byte())),
        3 => api.set_data_length(epoch, rng.word(), rng.word()),
        4 => api.request_params(epoch, range),
        5 => api.reply_params(epoch, if rng.one_in(3) { Err(rng.byte()) } else { Ok(range) }),
        6 => api.read_remote_features(epoch),
        7 => api.read_remote_version(epoch),
        _ => api.set_payload_timeout(epoch, rng.word()),
    };
}

/// The steps around an event that need no radio, at `time`, with what the
/// host would take from the queues taken, all of it or, with `host` and by
/// its chance, nothing: a host that falls behind leaves both queues full.
fn settle(link: &mut Connection, shared: &Shared, (time, host): (u32, Option<&mut Rng>), prefetch: &entropy::Prefetch) {
    link.process(shared);
    link.flush_notifications(shared);
    link.start_procedures(At(time), shared);
    link.apply_instants(shared);
    link.drive_host(At(time), shared, prefetch);
    link.drive_remote_request(At(time), shared);
    link.prepare_next(shared);
    link.prepare_room(shared);
    if host.is_none_or(|rng| !rng.one_in(4)) {
        while shared.take_event().is_some() {}
        while shared.take_acl_in().is_some() {}
    }
}

/// Every opcode with every length up to the longest control PDU, in every
/// phase, with random and edge parameters, after up to two earlier PDUs,
/// straight into `handle_control` and then through the steps around the
/// next three events.
#[test]
fn every_control_opcode_length_and_phase_is_handled() {
    let mut rng = Rng::seeded(0x1234_5678);
    let shared = Shared::new();
    shared.set_connected(true);
    let prefetch = entropy::Prefetch::new();
    for phase in phases() {
        for code in 0..=u8::MAX {
            for len in 0..=CONTROL_PAYLOAD_MAX {
                for _ in 0..CONTROL_ROUNDS {
                    let mut link = connection();
                    link.encryption.phase = phase;
                    link.counter = rng.word();
                    for _ in 0..rng.below(3) {
                        let other = u8::try_from(rng.below(OPCODES)).unwrap_or(0);
                        let other_len = control_len(other).unwrap_or_else(|| rng.below(CONTROL_PAYLOAD_MAX));
                        let pdu = control(&mut rng, other, other_len, link.counter);
                        link.handle_control(&pdu, rng.one_in(2));
                    }
                    let pdu = control(&mut rng, code, len, link.counter);
                    link.handle_control(&pdu, rng.one_in(2));
                    for step in 0..3_u32 {
                        settle(&mut link, &shared, (step.wrapping_mul(7500), None), &prefetch);
                        link.counter = link.counter.wrapping_add(1);
                    }
                }
            }
        }
    }
}

/// A random packet of the central: its header octet at random, and no
/// payload, a control PDU of a known or random opcode, or random octets up to
/// beyond the longest payload.
fn packet(rng: &mut Rng, counter: u16) -> (u8, Vec<u8>) {
    let header = rng.byte();
    let payload = match rng.below(5) {
        0 => Vec::new(),
        1 | 2 => {
            let code = if rng.one_in(4) { rng.byte() } else { u8::try_from(rng.below(OPCODES)).unwrap_or(0) };
            let len = if rng.one_in(4) { rng.below(40) } else { control_len(code).unwrap_or(0) };
            control(rng, code, len, counter)
        },
        3 => {
            let len = rng.below(ACL_MAX.saturating_add(8));
            rng.bytes(len)
        },
        _ => {
            let len = rng.below(28);
            rng.bytes(len)
        },
    };
    (header, payload)
}

/// Writes the packet of `header`, length octet `len` and `payload` into
/// `buffer`, as much of the payload as fits.
fn write_packet(buffer: &mut [u8], header: u8, len: u8, payload: &[u8]) {
    buffer.fill(0);
    if let Some(head) = buffer.get_mut(..DATA_HEADER_LEN) {
        head.copy_from_slice(&[header, len, 0]);
    }
    let body = buffer.get_mut(DATA_HEADER_LEN..).unwrap_or_default();
    let fit = body.len().min(payload.len());
    if let (Some(target), Some(source)) = (body.get_mut(..fit), payload.get(..fit)) {
        target.copy_from_slice(source);
    }
}

/// One event of the central's random packets on `link` at `time`, up to
/// four exchanges.
fn exchange(link: &mut Connection, rng: &mut Rng, rx: &mut PacketBuffer, time: u32, shared: &Shared) {
    for _ in 0..4_u32 {
        let (mut header, mut payload) = packet(rng, link.counter);
        if !rng.one_in(5) {
            // A central that keeps to the sequence numbers, mostly with
            // the bits above MD clear.
            header &= !(SN | NESN);
            header |= if link.seq.nesn { SN } else { 0 } | if link.seq.sn { 0 } else { NESN };
            if !rng.one_in(8) {
                header &= !0x60;
            }
        }
        payload.truncate(usize::from(u8::MAX));
        let sealed = if link.encryption.phase.rx_on() && !payload.is_empty() {
            payload.len().saturating_add(MIC_LEN)
        } else {
            payload.len()
        };
        let len = if rng.one_in(10) { rng.byte() } else { u8::try_from(sealed).unwrap_or(u8::MAX) };
        write_packet(&mut rx.0, header, len, &payload);
        write_packet(link.rx_plain.bytes_mut(), header, u8::try_from(payload.len()).unwrap_or(u8::MAX), &payload);
        let packet = (!rng.one_in(10)).then_some((header, len, !rng.one_in(10)));
        let fits = rng.one_in(2);
        let Some(decision) = link.decide(packet, At(time), fits, shared) else { break };
        _ = link.answer_buffer(decision.follow.md);
        let timing = (Some(rng.byte()), rng.one_in(10), Micros(0));
        link.after_answer(decision, rx, timing, shared);
        if !decision.follow.more {
            break;
        }
    }
}

/// Whole events against a central that sends random packets, mostly in
/// sequence, with CRC and MIC failures, wrong length octets and late
/// answers, while the host queues data at random. A link that ends starts
/// again, in a random phase now and then.
#[test]
fn random_packets_of_the_central_keep_the_link_layer_sound() {
    for seed in 1..=EVENT_SEEDS {
        let mut rng = Rng::seeded(seed);
        let shared = Shared::new();
        shared.set_connected(true);
        let prefetch = entropy::Prefetch::new();
        let mut link = connection();
        link.start_slots(&shared);
        let mut time: u32 = 1000;
        let mut rx = PacketBuffer::ZERO;
        for _ in 0..EVENTS {
            if link.ended(At(time)).is_some() || link.terminated.is_some() || rng.one_in(500) {
                link = connection();
                if rng.one_in(2) {
                    let phases = phases();
                    link.encryption.phase = phases.get(rng.below(phases.len())).copied().unwrap_or(Phase::Plain);
                }
                link.start_slots(&shared);
            }
            if rng.one_in(3) {
                let len = rng.below(ACL_MAX).saturating_add(1);
                _ = shared.queue_acl_for_test(&rng.bytes(len));
            }
            if rng.one_in(6) {
                host_request(&mut rng, &shared);
            }
            link.prepare_next(&shared);
            link.prepare_room(&shared);
            exchange(&mut link, &mut rng, &mut rx, time, &shared);
            link.exchanged(At(time));
            settle(&mut link, &shared, (time, Some(&mut rng)), &prefetch);
            link.counter = link.counter.wrapping_add(1);
            time = time.wrapping_add(link.interval.0);
        }
    }
}
