//! Tests of the typed link API.

use super::*;
#[cfg(feature = "directed-advertising")]
use crate::test_aes;
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};

/// The output of `$future`, polled once, which must not block.
macro_rules! run {
    ($future:expr) => {
        assert_some!(poll_once($future), "operation unexpectedly blocked")
    };
}

/// The directed advertising type a host uses: high duty cycle with legacy
/// advertising, low duty cycle with extended advertising.
#[cfg(all(feature = "directed-advertising", not(feature = "extended-advertising")))]
const DIRECTED: Kind = Kind::DirectedHighDuty;
/// The directed advertising type a host uses: high duty cycle with legacy
/// advertising, low duty cycle with extended advertising.
#[cfg(all(feature = "directed-advertising", feature = "extended-advertising"))]
const DIRECTED: Kind = Kind::DirectedLowDuty;

/// The identity resolving key of the sample of the random address hash
/// function ah (Core, Vol 3, Part H, D.7), least significant octet first.
#[cfg(feature = "directed-advertising")]
const SAMPLE_IRK: [u8; 16] =
    [0x9B, 0x7D, 0x39, 0x0A, 0xA6, 0x10, 0x10, 0x34, 0x05, 0xAD, 0xC8, 0x57, 0xA3, 0x34, 0x02, 0xEC];

/// The sample's prand, least significant octet first.
#[cfg(feature = "directed-advertising")]
const SAMPLE_PRAND: [u8; 3] = [0x94, 0x81, 0x70];

/// The sample's resolvable private address: hash `0dfbaa` below prand.
#[cfg(feature = "directed-advertising")]
const SAMPLE_RPA: [u8; 6] = [0xAA, 0xFB, 0x0D, 0x94, 0x81, 0x70];

/// Starts a link and returns its epoch.
fn connect(shared: &Shared) -> Epoch {
    shared.set_connected(true);
    shared.set_info(
        (Peer::new([1, 2, 3, 4, 5, 0x40], true), None, Peer::new([9; 6], true), false),
        ConnectionParams::new(12, 0, 600),
        (0, false),
    )
}

/// Polls `future` once: its output, `None` if it blocks.
fn poll_once<F>(future: F) -> Option<F::Output>
where
    F: Future,
{
    let mut pinned = pin!(future);
    match pinned.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    }
}

#[test]
fn events_are_small_and_the_queue_holds_six() {
    assert!(size_of::<Event>() <= 12);
    let shared = Shared::new();
    for _ in 0..EVENT_QUEUE {
        assert!(shared.try_push_event(Event::PayloadTimeout));
    }
    assert!(!shared.try_push_event(Event::PayloadTimeout));
    assert_eq!(EVENT_QUEUE, 6);
}

#[test]
fn reset_waits_for_radio_shutdown_and_clears_old_queues() {
    let shared = Shared::new();
    connect(&shared);
    assert!(shared.try_push_event(Event::PayloadTimeout));
    assert!(shared.push_acl_in(Llid::Start, &[1], 0));
    let link = Link::new(&shared);
    let mut reset = pin!(link.reset());
    let mut context = Context::from_waker(Waker::noop());
    assert!(reset.as_mut().poll(&mut context).is_pending());
    assert!(shared.state.lock(|state| state.connected));
    assert!(shared.take_reset());
    shared.complete_reset();
    assert!(reset.as_mut().poll(&mut context).is_ready());
    let mut acl = AclIn::EMPTY;
    assert!(link.try_next(&mut acl).is_none());
    assert!(!shared.state.lock(|state| state.connected));
}

#[cfg(feature = "nrf52833")]
#[test]
fn the_transmit_power_ceiling_is_a_level_and_outlives_a_reset() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert_eq!(shared.max_power(), 4);
    assert_eq!(link.set_max_tx_power(-10), 0);
    assert_eq!(link.set_max_tx_power(3), 3);
    assert_eq!(link.set_max_tx_power(i8::MAX), 8);
    assert_eq!(shared.max_power(), 8);
    shared.complete_reset();
    assert_eq!(shared.max_power(), 8);
}

/// The ranges of the specification, which a host checks a range against
/// before it asks the central for it over L2CAP: an interval of 7.5 ms to
/// 4 s, the shortest first, and a supervision timeout longer than twice the
/// longest interval with the latency.
#[test]
fn a_parameter_range_is_valid_within_the_ranges_of_the_specification() {
    assert!(ParamRange::new(6, 12, 0, 100).is_valid());
    assert!(ParamRange::new(3200, 3200, 0, 3200).is_valid());
    assert!(!ParamRange::new(12, 6, 0, 100).is_valid());
    assert!(!ParamRange::new(5, 12, 0, 100).is_valid());
    assert!(!ParamRange::new(3200, 3201, 0, 3200).is_valid());
    assert!(ParamRange::new(40, 40, 318, 3200).is_valid());
    assert!(!ParamRange::new(40, 40, 319, 3200).is_valid());
}

#[test]
fn a_second_connection_update_waits_for_the_first_to_complete() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    shared.set_remote_features(0x02);
    let range = ParamRange::new(6, 12, 0, 100);
    assert_eq!(link.request_params(epoch, range), Ok(()));
    assert_eq!(link.request_params(epoch, range), Err(Error::Disallowed));
    assert_eq!(shared.take_param_request(), Some([6, 12, 0, 100]));
    shared.finish_param_request();
    assert_eq!(link.request_params(epoch, range), Ok(()));
    assert_eq!(link.request_params(epoch, ParamRange::new(12, 6, 0, 100)), Err(Error::Invalid));
    // A link that ends forgets the request, and refuses the old epoch.
    shared.set_connected(false);
    let next = connect(&shared);
    shared.set_remote_features(0x02);
    assert_eq!(link.request_params(epoch, range), Err(Error::Gone));
    assert_eq!(link.request_params(next, range), Ok(()));
}

#[test]
fn rssi_reports_the_link_average_or_nothing() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert_eq!(link.rssi(Epoch(1)), None);
    let epoch = connect(&shared);
    assert_eq!(link.rssi(epoch), None);
    shared.set_rssi(Some(-61_i32));
    assert_eq!(link.rssi(epoch), Some(-61));
    shared.set_connected(false);
    let next = connect(&shared);
    assert_eq!(link.rssi(epoch), None);
    assert_eq!(link.rssi(next), None);
}

#[test]
fn privacy_enable_mode_and_list_changes_are_enforced() {
    use crate::advertiser::privacy::RESOLVING_LIST_SIZE;

    let shared = Shared::new();
    let link = Link::new(&shared);
    let peer = Peer::new([1; 6], true);
    assert_eq!(link.add_peer(peer, [0; 16], [0; 16]), Ok(()));
    assert_eq!(link.set_privacy_mode(peer, true), Ok(()));
    assert_eq!(link.set_privacy_mode(Peer::new([2; 6], true), true), Err(Error::Invalid));
    assert_eq!(link.set_address_resolution(true), Ok(()));
    shared.state.lock(|state| state.adv_enabled = true);
    assert_eq!(link.clear_peers(), Err(Error::Disallowed));
    assert_eq!(link.set_address_resolution(false), Err(Error::Disallowed));
    shared.state.lock(|state| state.adv_enabled = false);
    assert_eq!(link.set_address_resolution(false), Ok(()));
    assert!(!shared.state.lock(|state| state.adv.resolution_enabled));
    for slot in 2..=assert_ok!(u8::try_from(RESOLVING_LIST_SIZE)) {
        assert_eq!(link.add_peer(Peer::new([slot; 6], true), [0; 16], [0; 16]), Ok(()));
    }
    assert_eq!(link.add_peer(Peer::new([0xEE; 6], true), [0; 16], [0; 16]), Err(Error::Full));
}

/// The constructors a host's tests build the link layer's values with
/// (feature `testing`) give what the link layer would hand over.
#[test]
fn the_test_constructors_build_what_the_link_layer_hands_over() {
    let fragment = AclIn::for_test(true, 2, &[1, 2, 3]);
    assert!(fragment.start() && fragment.encrypted() && fragment.key() == 2);
    assert_eq!(fragment.payload(), &[1, 2, 3]);
    let plain = AclIn::for_test(false, 0, &[0x5A; ACL_MAX + 1]);
    assert!(!plain.start() && !plain.encrypted());
    assert_eq!(plain.payload(), &[0x5A; ACL_MAX]);
    let (peer, identity, local) = (Peer::new([1; 6], true), Peer::new([2; 6], false), Peer::new([3; 6], true));
    let params = ConnectionParams::new(24, 0, 72);
    let info = Info::for_test(Epoch::for_test(7), peer, Some(identity), local, params);
    assert!(info.epoch == Epoch::for_test(7) && info.peer == peer && info.local == local);
    assert!(info.identity == Some(identity) && info.params == params);
    assert!(!info.directed && !info.local_generated && info.central_accuracy == 0);
}

#[test]
fn info_keeps_the_addresses_on_the_air_and_the_identity_apart() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert!(link.info().is_none());
    shared.set_connected(true);
    let on_air = Peer::new([1, 2, 3, 4, 5, 0x40], true);
    let identity = Peer::new([6; 6], false);
    let local = Peer::new([0xAA, 0xFB, 0x0D, 0x94, 0x81, 0x70], true);
    let epoch = shared.set_info((on_air, Some(identity), local, true), ConnectionParams::new(12, 0, 600), (5, true));
    let info = assert_some!(link.info());
    assert_eq!(info.epoch, epoch);
    assert!(info.peer == on_air && info.identity == Some(identity) && info.local == local && info.local_generated);
    assert_eq!(info.params, ConnectionParams::new(12, 0, 600));
    assert_eq!(info.central_accuracy, 5);
    assert!(info.directed);
    shared.set_connected(false);
    assert!(link.info().is_none());
}

#[cfg(feature = "_nrf52")]
#[test]
fn phy_requests_are_validated_and_one_runs_at_a_time() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    assert_eq!(link.set_phy(epoch, Some(1), Some(2)), Ok(()));
    assert_eq!(shared.take_phy_request(), Some([1, 2]));
    assert_eq!(link.set_phy(epoch, Some(1), Some(2)), Err(Error::Disallowed));
    shared.complete_query(QUERY_PHY);
    // LE Coded is a PHY only with the feature `coded-phy`.
    if cfg!(feature = "coded-phy") {
        assert_eq!(link.set_phy(epoch, Some(4), Some(2)), Ok(()));
        assert_eq!(shared.take_phy_request(), Some([4, 2]));
        shared.complete_query(QUERY_PHY);
    } else {
        assert_eq!(link.set_phy(epoch, Some(4), Some(2)), Err(Error::Unsupported));
    }
    assert_eq!(link.set_phy(epoch, Some(0), None), Err(Error::Invalid));
    // Reserved bits name no PHY this build has (Core, Vol 4, Part E, 7.8.49).
    assert_eq!(link.set_phy(epoch, Some(8), None), Err(Error::Unsupported));
    assert_eq!(link.set_default_phy(Some(1), Some(9)), Err(Error::Unsupported));
    assert_eq!(link.set_default_phy(None, None), Ok(()));
    // No preference names every PHY the build has.
    assert_eq!(shared.preferred_phys(), if cfg!(feature = "coded-phy") { [7, 7] } else { [3, 3] });
    assert_eq!(link.phy(epoch), Ok([1, 1]));
    assert_eq!(link.phy(Epoch(0)), Err(Error::Gone));
}

/// Links send on LE Coded with S=8 until the firmware asks for S=2, and
/// the coding holds across a reset.
#[cfg(feature = "coded-phy")]
#[test]
fn the_coding_of_new_links_is_s8_until_the_firmware_chooses() {
    use crate::radio::Coding;
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert!(shared.coding() == Coding::S8);
    link.set_coding(Coding::S2);
    assert!(shared.coding() == Coding::S2);
    shared.signal_reset();
    shared.complete_reset();
    assert!(shared.coding() == Coding::S2);
    link.set_coding(Coding::S8);
    assert!(shared.coding() == Coding::S8);
}

/// A link that starts on LE Coded prefers LE Coded alone until the host
/// sets the default preferences, which then hold for it as for any link,
/// until a reset; the other links take the default.
#[cfg(feature = "coded-phy")]
#[test]
fn a_link_that_starts_on_le_coded_prefers_it_until_the_host_chooses() {
    use crate::radio::Phy;
    let shared = Shared::new();
    let link = Link::new(&shared);
    for start in [Phy::CodedS8, Phy::CodedS2] {
        assert_eq!(shared.preferred_phys_on(start), [4, 4]);
    }
    assert_eq!(shared.preferred_phys_on(Phy::M1), [2, 2]);
    assert_eq!(shared.preferred_phys_on(Phy::M2), [2, 2]);
    assert_eq!(link.set_default_phy(Some(2), Some(2)), Ok(()));
    assert_eq!(shared.preferred_phys_on(Phy::CodedS8), [2, 2]);
    assert_eq!(link.set_default_phy(None, None), Ok(()));
    assert_eq!(shared.preferred_phys_on(Phy::CodedS2), [7, 7]);
    shared.signal_reset();
    shared.complete_reset();
    assert_eq!(shared.preferred_phys_on(Phy::CodedS8), [4, 4]);
}

#[cfg(feature = "nrf51")]
#[test]
fn without_2m_phy_requests_naming_2m_or_coded_are_unsupported() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    let preferred = shared.preferred_phys();
    for [tx, rx] in [[2, 1], [1, 2], [3, 1], [1, 3], [4, 1], [1, 4], [5, 5], [6, 6]] {
        assert_eq!(link.set_phy(epoch, Some(tx), Some(rx)), Err(Error::Unsupported));
        assert_eq!(link.set_default_phy(Some(tx), Some(rx)), Err(Error::Unsupported));
    }
    assert_eq!(link.set_default_phy(None, Some(2)), Err(Error::Unsupported));
    assert_eq!(shared.preferred_phys(), preferred);
    // Reserved bits are unsupported too.
    assert_eq!(link.set_phy(epoch, Some(8), Some(1)), Err(Error::Unsupported));
    assert_eq!(shared.take_phy_request(), None);
    // LE 1M alone, or no preference, is taken.
    assert_eq!(link.set_phy(epoch, Some(1), Some(1)), Ok(()));
    assert_eq!(shared.take_phy_request(), Some([1, 1]));
    assert_eq!(link.set_default_phy(Some(1), Some(1)), Ok(()));
    assert_eq!(shared.preferred_phys(), [1, 1]);
    assert_eq!(link.set_default_phy(None, Some(1)), Ok(()));
    assert_eq!(shared.preferred_phys(), [3, 1]);
}

#[test]
fn the_payload_timeout_belongs_to_a_live_link() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert_eq!(link.set_payload_timeout(Epoch(1), 100), Err(Error::Gone));
    assert_eq!(shared.payload_timeout(), Micros(u32::from(DEFAULT_PAYLOAD_TIMEOUT) * 10_000));
    let epoch = connect(&shared);
    assert_eq!(link.set_payload_timeout(epoch, 0), Err(Error::Invalid));
    assert_eq!(link.set_payload_timeout(epoch, 100), Ok(()));
    assert_eq!(shared.payload_timeout(), Micros(1_000_000));
    assert_eq!(link.payload_timeout(epoch), Ok(100));
}

#[test]
fn cached_private_address_survives_restarts_but_not_expiry_or_key_changes() {
    let shared = Shared::new();
    let address = Peer::new([1, 2, 3, 4, 5, 0x40], true);
    shared.state.lock(|state| {
        state.private_address = Some((address, [7; 16], Instant::from_secs(900)));
        assert_eq!(state.cached_address([7; 16], Instant::from_secs(3)), Some(address));
        assert_eq!(state.cached_address([7; 16], Instant::from_secs(899)), Some(address));
        assert!(state.cached_address([7; 16], Instant::from_secs(900)).is_none());
        assert!(state.cached_address([8; 16], Instant::from_secs(15)).is_none());
    });
}

#[test]
fn a_fragment_for_a_link_that_ended_cannot_enter_the_next_one() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    for _ in 0..ACL_OUT_BUFFERS {
        assert_eq!(link.try_send(epoch, true, &[42]), Ok(()));
    }
    assert_eq!(link.tx_room(), 0);
    assert_eq!(link.try_send(epoch, true, &[42]), Err(Error::Full));
    let mut pending = pin!(link.send(epoch, true, &[42]));
    let mut context = Context::from_waker(Waker::noop());
    assert!(pending.as_mut().poll(&mut context).is_pending());
    shared.set_connected(false);
    let next = connect(&shared);
    assert!(matches!(pending.as_mut().poll(&mut context), Poll::Ready(Err(Error::Gone))));
    assert!(shared.next_acl_out().is_none());
    assert_eq!(link.try_send(epoch, true, &[99]), Err(Error::Gone));
    assert_ok!(run!(link.send(next, true, &[99])));
    assert_eq!(assert_some!(shared.next_acl_out()).data[0], 99);
}

#[test]
fn oversized_fragments_are_refused_and_an_empty_one_continues() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    assert_eq!(link.try_send(epoch, true, &[0; ACL_MAX + 1]), Err(Error::Invalid));
    assert!(!shared.has_acl_out());
    assert_eq!(link.try_send(epoch, true, &[]), Ok(()));
    assert!(assert_some!(shared.next_acl_out()).llid == Llid::Continuation);
    assert_eq!(link.try_send(epoch, false, &[1]), Ok(()));
    assert!(assert_some!(shared.next_acl_out()).llid == Llid::Continuation);
    assert_eq!(link.try_send(epoch, true, &[1]), Ok(()));
    assert!(assert_some!(shared.next_acl_out()).llid == Llid::Start);
}

#[test]
fn in_flight_counts_queued_fragments_until_the_central_acknowledges_them() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    assert_eq!(link.in_flight(epoch), 0);
    assert_ok!(link.try_send(epoch, true, &[1]));
    assert_ok!(link.try_send(epoch, true, &[2]));
    assert_eq!(link.in_flight(epoch), 2);
    // Taken for the air, not yet acknowledged.
    assert!(shared.next_acl_out().is_some());
    assert_eq!(link.in_flight(epoch), 2);
    shared.acknowledged(1);
    assert_eq!(link.in_flight(epoch), 1);
    assert_eq!(link.acked(), 1);
    // A new link starts from nothing.
    shared.set_connected(false);
    assert_eq!(link.in_flight(epoch), 0);
    let next = connect(&shared);
    assert_eq!(link.in_flight(next), 0);
    assert_eq!(link.acked(), 0);
}

#[test]
fn taking_a_fragment_for_the_air_signals_room() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    let mut context = Context::from_waker(Waker::noop());
    let mut room = pin!(link.tx_room_changed());
    assert!(room.as_mut().poll(&mut context).is_pending());
    assert_ok!(link.try_send(epoch, true, &[1]));
    assert!(room.as_mut().poll(&mut context).is_pending());
    assert!(shared.next_acl_out().is_some());
    assert!(room.as_mut().poll(&mut context).is_ready());
    // The end of the link frees the queue too.
    let mut room_after_end = pin!(link.tx_room_changed());
    assert!(room_after_end.as_mut().poll(&mut context).is_pending());
    shared.set_connected(false);
    assert!(room_after_end.as_mut().poll(&mut context).is_ready());
}

#[test]
fn an_acknowledgement_signals_room() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    let mut context = Context::from_waker(Waker::noop());
    assert_ok!(link.try_send(epoch, true, &[1]));
    assert!(shared.next_acl_out().is_some());
    let mut room = pin!(link.tx_room_changed());
    assert!(room.as_mut().poll(&mut context).is_ready());
    // Fewer fragments in flight is room for the host's pacing too.
    let mut fewer_in_flight = pin!(link.tx_room_changed());
    assert!(fewer_in_flight.as_mut().poll(&mut context).is_pending());
    shared.acknowledged(0);
    assert!(fewer_in_flight.as_mut().poll(&mut context).is_pending());
    shared.acknowledged(1);
    assert!(fewer_in_flight.as_mut().poll(&mut context).is_ready());
    assert_eq!(link.in_flight(epoch), 0);
}

#[test]
fn a_key_reply_needs_its_link_and_a_pending_request() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    assert_eq!(link.ltk_reply(epoch, Some([0xAA; 16])), Err(Error::Disallowed));
    assert!(shared.request_ltk([3; 8], [0x34, 0x12]));
    assert_eq!(shared.take_event(), Some(Event::LtkRequest { ediv: 0x1234, rand: [3; 8] }));
    assert_eq!(link.ltk_reply(Epoch(0), Some([0xAA; 16])), Err(Error::Gone));
    assert!(shared.take_ltk().is_none());
    assert_eq!(link.ltk_reply(epoch, Some([0xAA; 16])), Ok(()));
    assert_eq!(shared.take_ltk(), Some(LtkAnswer::Key([0xAA; 16])));
    assert_eq!(link.ltk_reply(epoch, None), Err(Error::Disallowed));
    assert!(shared.request_ltk([0; 8], [0; 2]));
    assert_eq!(link.ltk_reply(epoch, None), Ok(()));
    assert_eq!(shared.take_ltk(), Some(LtkAnswer::Missing));
}

#[test]
fn a_key_reply_for_a_link_that_ended_has_no_effect_on_the_next() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let old = connect(&shared);
    // The central asks for encryption and leaves before the host answers.
    assert!(shared.request_ltk([0; 8], [0; 2]));
    shared.set_connected(false);
    assert_eq!(link.ltk_reply(old, Some([0xAA; 16])), Err(Error::Gone));
    // A new link asks for its own key: the old link's late answer goes
    // nowhere, the new link's answer is its key.
    let next = connect(&shared);
    assert!(shared.request_ltk([1; 8], [1; 2]));
    assert_eq!(link.ltk_reply(old, None), Err(Error::Gone));
    assert!(shared.take_ltk().is_none());
    assert_eq!(link.ltk_reply(next, Some([0xBB; 16])), Ok(()));
    assert_eq!(shared.take_ltk(), Some(LtkAnswer::Key([0xBB; 16])));
}

#[test]
fn the_link_layer_s_copy_of_a_key_reply_is_overwritten_once_taken_or_the_link_ends() {
    let key = |shared: &Shared| shared.state.lock(|state| state.ltk_key);
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    assert!(shared.request_ltk([0; 8], [0; 2]));
    assert_eq!(link.ltk_reply(epoch, Some([0xAA; 16])), Ok(()));
    assert_eq!(key(&shared), [0xAA; 16]);
    assert_eq!(shared.take_ltk(), Some(LtkAnswer::Key([0xAA; 16])));
    assert_eq!(key(&shared), [0; 16]);
    // A key the link layer never took: when the link ends, and on a reset.
    assert!(shared.request_ltk([0; 8], [0; 2]));
    assert_eq!(link.ltk_reply(epoch, Some([0xBB; 16])), Ok(()));
    shared.set_connected(false);
    assert_eq!(key(&shared), [0; 16]);
    assert!(shared.take_ltk().is_none());
    let next = connect(&shared);
    assert!(shared.request_ltk([0; 8], [0; 2]));
    assert_eq!(link.ltk_reply(next, Some([0xCC; 16])), Ok(()));
    shared.state.lock(HostState::forget_keys);
    assert_eq!(key(&shared), [0; 16]);
    assert!(shared.take_ltk().is_none());
}

#[test]
fn a_full_event_queue_does_not_authorize_an_unsolicited_key_reply() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    while shared.try_push_event(Event::PayloadTimeout) {}
    assert!(!shared.request_ltk([0; 8], [0; 2]));
    assert_eq!(link.ltk_reply(epoch, None), Err(Error::Disallowed));
}

#[test]
fn disconnect_reasons_and_links_are_checked() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert_eq!(link.disconnect(Epoch(1), 0x13), Err(Error::Gone));
    let epoch = connect(&shared);
    assert_eq!(link.disconnect(Epoch(0), 0x13), Err(Error::Gone));
    assert_eq!(link.disconnect(epoch, 0x16), Err(Error::Invalid));
    assert!(shared.take_disconnect().is_none());
    assert_eq!(link.disconnect(epoch, 0x13), Ok(()));
    assert_eq!(shared.take_disconnect(), Some(0x13));
}

#[test]
fn the_counters_of_a_link_stay_after_its_end_until_the_next_link_or_a_reset() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert_eq!(link.counters(), Counters::default());
    connect(&shared);
    let ended = Counters { events: 500, missed: 9, end: Some(End::Timeout), ..Counters::NONE };
    shared.set_counters(ended);
    assert_eq!(link.counters(), ended);
    // Read on the disconnection event, after the link ended.
    shared.set_connected(false);
    assert_eq!(link.counters(), ended);
    // The next link starts from nothing, before its first report.
    connect(&shared);
    assert_eq!(link.counters(), Counters::NONE);
    shared.set_counters(ended);
    shared.complete_reset();
    assert_eq!(link.counters(), Counters::NONE);
}

#[test]
fn each_end_gives_the_reason_of_its_disconnection_event() {
    assert_eq!(End::Timeout.reason(), 0x08);
    assert_eq!(End::Local(0x13).reason(), 0x16);
    assert_eq!(End::Remote(0x13).reason(), 0x13);
    assert_eq!(End::Error(0x3D).reason(), 0x3D);
}

#[test]
fn reset_forgets_keys_settings_and_the_link() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    assert_eq!(link.add_peer(Peer::new([1, 2, 3, 4, 5, 0xC6], true), [0x11; 16], [0x22; 16]), Ok(()));
    assert_eq!(link.set_payload_timeout(epoch, 100), Ok(()));
    assert_eq!(link.set_rpa_timeout(60), Ok(()));
    link.set_host_decides_params(true);
    link.hold_latency(true);
    shared.complete_reset();
    shared.state.lock(|state| {
        assert!(state.adv.resolving.is_empty());
        assert_eq!(state.payload_timeout, DEFAULT_PAYLOAD_TIMEOUT);
        assert_eq!(state.private_timeout, PRIVATE_ADDRESS_TIMEOUT);
        assert!(!state.connected);
        assert_ne!(state.epoch, epoch.0);
    });
    assert!(!shared.host_decides_parameters());
    assert!(!shared.latency_held());
}

#[test]
fn the_private_address_timeout_is_checked_and_kept() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    for seconds in [0, 0x0E11] {
        assert_eq!(link.set_rpa_timeout(seconds), Err(Error::Invalid));
    }
    assert_eq!(link.set_rpa_timeout(0x0E10), Ok(()));
    assert_eq!(shared.state.lock(|state| state.private_timeout), Duration::from_secs(3600));
}

#[test]
fn disconnect_drops_outgoing_data_and_requests_but_keeps_received_data() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    assert!(shared.push_acl_in(Llid::Start, &[1, 2, 3], 1));
    assert_ok!(link.try_send(epoch, true, &[0]));
    assert!(shared.request_ltk([0; 8], [0; 2]));
    assert_eq!(shared.take_event(), Some(Event::LtkRequest { ediv: 0, rand: [0; 8] }));
    assert_eq!(link.ltk_reply(epoch, Some([0xAA; 16])), Ok(()));
    shared.disconnect.signal(0x13);
    shared.data_length.signal([251, 2120]);
    shared.state.lock(|state| state.payload_timeout = 100);
    shared.set_connected(false);
    // Acknowledged data reaches the host before the disconnection, with its
    // encryption.
    let mut acl = AclIn::EMPTY;
    let Some(Rx::Acl) = ({
        let value = link.try_next(&mut acl);
        assert!(matches!(value, Some(Rx::Acl)), "the received fragment is kept");
        value
    }) else {
        return;
    };
    assert!(acl.start() && acl.encrypted() && acl.payload() == [1, 2, 3]);
    assert!(shared.next_acl_out().is_none());
    assert!(shared.take_ltk().is_none());
    assert!(shared.take_disconnect().is_none());
    assert!(shared.take_data_length().is_none());
    assert_eq!(shared.state.lock(|state| state.payload_timeout), DEFAULT_PAYLOAD_TIMEOUT);
    // A reset drops it.
    assert!(shared.push_acl_in(Llid::Start, &[1], 0));
    shared.complete_reset();
    assert!(link.try_next(&mut acl).is_none());
}

#[test]
fn a_connection_update_while_the_host_answers_a_central_request_is_part_of_the_answer() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    let range = ParamRange::new(6, 12, 0, 100);
    // Before the feature exchange a request is refused: the host uses the
    // L2CAP request.
    assert_eq!(link.request_params(epoch, range), Err(Error::UnsupportedRemote));
    // While the host answers a central's request it is part of the answer,
    // owed a completion when the central's procedure ends, also while an own
    // request of the host runs.
    shared.ask_parameters();
    assert_eq!(link.request_params(epoch, range), Ok(()));
    assert_eq!(link.request_params(epoch, range), Ok(()));
    assert!(shared.take_param_request().is_none());
    assert_eq!(shared.take_merged_updates(), 2);
    assert_eq!(shared.take_merged_updates(), 0);
    // Without a central's request a plain request needs the feature.
    assert_eq!(link.reply_params(epoch, Ok(range)), Ok(()));
    assert_eq!(link.reply_params(epoch, Ok(range)), Err(Error::Disallowed));
    assert_eq!(link.request_params(epoch, range), Err(Error::UnsupportedRemote));
}

#[test]
fn data_lengths_are_checked_and_limited_to_this_side() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert_eq!(link.set_suggested_length(26, 328), Err(Error::Invalid));
    assert_eq!(link.set_suggested_length(27, 327), Err(Error::Invalid));
    assert_eq!(link.set_suggested_length(27, 0x4291), Err(Error::Invalid));
    assert_eq!(link.set_suggested_length(27, 0x4290), Ok(()));
    assert_eq!(shared.suggested_length(), [27, LENGTH_MAX[1]]);
    assert_eq!(link.set_data_length(Epoch(1), 27, 328), Err(Error::Gone));
    let epoch = connect(&shared);
    assert_eq!(link.set_data_length(epoch, LENGTH_MAX[0] + 1, 328), Err(Error::Invalid));
    assert_eq!(link.set_data_length(epoch, LENGTH_MAX[0], 328), Ok(()));
    assert_eq!(shared.take_data_length(), Some([LENGTH_MAX[0], 328]));
}

#[test]
fn queries_run_one_at_a_time_per_kind() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert_eq!(link.read_remote_features(Epoch(1)), Err(Error::Gone));
    let epoch = connect(&shared);
    assert_eq!(link.read_remote_features(epoch), Ok(()));
    assert_eq!(link.read_remote_features(epoch), Err(Error::Disallowed));
    assert_eq!(link.read_remote_version(epoch), Ok(()));
    assert_eq!(shared.take_queries(), QUERY_FEATURES | QUERY_VERSION);
    shared.complete_query(QUERY_FEATURES);
    assert_eq!(link.read_remote_features(epoch), Ok(()));
}

#[test]
fn advertising_needs_an_identity_valid_parameters_and_no_link() {
    use crate::advertiser::DATA_MAX;
    #[cfg(feature = "extended-advertising")]
    use crate::radio::Phy;

    let shared = Shared::new();
    let link = Link::new(&shared);
    let params = AdvParams::new(Kind::ConnectableUndirected).interval(0x0030);
    assert_eq!(link.advertise(&params, &[2, 1, 6], &[]), Err(Error::Invalid));
    assert_eq!(link.set_identity([1, 2, 3, 4, 5, 0xC6]), Ok(()));
    assert_eq!(link.advertise(&params.interval(0x001F), &[], &[]), Err(Error::Invalid));
    assert_eq!(link.advertise(&params.channel_map(0), &[], &[]), Err(Error::Invalid));
    assert_eq!(link.advertise(&params, &[0; DATA_MAX + 1], &[]), Err(Error::Invalid));
    assert_eq!(link.advertise(&params, &[], &[0; 32]), Err(Error::Invalid));
    #[cfg(not(feature = "extended-advertising"))]
    let scan = [3, 9, 0x41, 0x42];
    // Extended advertising has no scan response.
    #[cfg(feature = "extended-advertising")]
    let scan = [];
    #[cfg(feature = "extended-advertising")]
    assert_eq!(link.advertise(&params, &[2, 1, 6], &[3]), Err(Error::Invalid));
    assert_eq!(link.advertise(&params, &[2, 1, 6], &scan), Ok(()));
    let settings = assert_some!(shared.advertising());
    assert_eq!(settings.own.address, [1, 2, 3, 4, 5, 0xC6]);
    assert_eq!(settings.interval, 0x30 * 625);
    assert_eq!(settings.data.get(..usize::from(settings.len)), Some(&[2, 1, 6][..]));
    #[cfg(not(feature = "extended-advertising"))]
    assert_eq!(settings.scan_data.get(..usize::from(settings.scan_len)), Some(&scan[..]));
    assert_eq!(link.set_identity([7; 6]), Err(Error::Disallowed));
    // Advertising again replaces the data.
    assert_eq!(link.advertise(&params, &[2, 1, 4], &[]), Ok(()));
    #[cfg(not(feature = "extended-advertising"))]
    assert_eq!(shared.advertising().map(|replaced| replaced.scan_len), Some(0));
    // Extended advertising takes 245 octets, directed 239: the target
    // takes the room of six; on the nRF51, whose radio sends 252 octets of
    // payload at most, 242 and 236.
    #[cfg(feature = "extended-advertising")]
    {
        let (undirected, directed_max) = if cfg!(feature = "nrf51") { (242, 236) } else { (245, 239) };
        let directed = AdvParams::new(Kind::DirectedLowDuty).interval(0x0030).peer(Peer::new([9; 6], false));
        let zeros = [0; 246];
        assert_eq!(link.advertise(&params, zeros.get(..=undirected).unwrap_or_default(), &[]), Err(Error::Invalid));
        assert_eq!(link.advertise(&params, zeros.get(..undirected).unwrap_or_default(), &[]), Ok(()));
        assert_eq!(link.advertise(&directed, zeros.get(..=directed_max).unwrap_or_default(), &[]), Err(Error::Invalid));
        assert_eq!(link.advertise(&directed, zeros.get(..directed_max).unwrap_or_default(), &[]), Ok(()));
        let directed_settings = assert_some!(shared.advertising());
        assert!(
            directed_settings.kind == Kind::DirectedLowDuty
                && usize::from(directed_settings.len) == directed_max
                && directed_settings.stale
        );
        // The secondary channel on LE 1M by default; LE 2M where the radio
        // has it, refused on the nRF51.
        assert!(directed_settings.secondary_phy == Phy::M1);
        let fast = params.secondary_phy(Phy::M2);
        if cfg!(feature = "nrf51") {
            assert_eq!(link.advertise(&fast, &[2, 1, 6], &[]), Err(Error::Invalid));
            assert!(assert_some!(shared.advertising()).secondary_phy == Phy::M1);
        } else {
            assert_eq!(link.advertise(&fast, &[2, 1, 6], &[]), Ok(()));
            assert!(assert_some!(shared.advertising()).secondary_phy == Phy::M2);
        }
        // With the feature `coded-phy` the primary channels go on LE Coded
        // too, not on LE 2M, and the interval grows to the event on LE
        // Coded: 0x0030 units are 30 ms, more than the 26 ms of the longest
        // event, 0x0020 units 20 ms, less, which grows to 42 units, 26.25 ms.
        #[cfg(feature = "coded-phy")]
        {
            let coded = params.primary_phy(Phy::CodedS8).secondary_phy(Phy::CodedS8);
            assert_eq!(link.advertise(&params.primary_phy(Phy::M2), &[2, 1, 6], &[]), Err(Error::Invalid));
            assert_eq!(
                link.advertise(&coded.interval(0x0030), zeros.get(..undirected).unwrap_or_default(), &[]),
                Ok(())
            );
            let long_range = assert_some!(shared.advertising());
            assert!(long_range.primary_phy == Phy::CodedS8 && long_range.secondary_phy == Phy::CodedS8);
            assert_eq!(long_range.interval, 30_000);
            assert_eq!(
                link.advertise(&coded.interval(0x0020), zeros.get(..undirected).unwrap_or_default(), &[]),
                Ok(())
            );
            assert_eq!(assert_some!(shared.advertising()).interval, 26_250);
        }
    }
    link.stop_advertising();
    assert!(shared.advertising().is_none());
    connect(&shared);
    assert_eq!(link.advertise(&params, &[], &[]), Err(Error::Disallowed));
}

/// The advertising set's renewal before an event, with extended
/// advertising: a draw only after a change, which also covers a change
/// during the draw, never back to the advertising data ID of the last
/// event, and none without advertising.
#[cfg(feature = "extended-advertising")]
#[test]
fn an_event_takes_the_advertising_set_only_once_it_is_renewed() {
    use core::cell::Cell;
    let shared = Shared::new();
    let link = Link::new(&shared);
    let draws = Cell::new(0_u8);
    // Each draw gives the DID 0x0ABC and the identifier 0x1234 plus the
    // number of draws so far.
    let counted = async |bytes: &mut [u8]| {
        draws.set(draws.get() + 1);
        bytes.copy_from_slice(&[0xBC, 0x0A, 0x34 + draws.get(), 0x12]);
    };
    // Not advertising: nothing to renew, no draw.
    assert!(run!(shared.renewed_advertising_with(counted)).is_none());
    assert_eq!(draws.get(), 0);
    // New advertising is stale: one draw renews it, and the event takes it.
    assert_eq!(link.set_identity([1, 2, 3, 4, 5, 0xC6]), Ok(()));
    let params = AdvParams::new(Kind::ConnectableUndirected).interval(0x0030);
    assert_eq!(link.advertise(&params, &[2, 1, 6], &[]), Ok(()));
    let settings = assert_some!(run!(shared.renewed_advertising_with(counted)));
    assert_eq!(draws.get(), 1);
    assert!(!settings.stale && settings.adi.did() == 0x0ABC && settings.aux_id == 0x1235);
    assert!(settings.last_used == settings.adi && assert_some!(shared.advertising()).last_used == settings.adi);
    // Unchanged: no draw.
    let again = assert_some!(run!(shared.renewed_advertising_with(counted)));
    assert!(again.adi == settings.adi && again.aux_id == settings.aux_id);
    assert_eq!(draws.get(), 1);
    // New data that changes again while the renewal draws: the renewal,
    // which comes after both, covers both, and the event gets the second
    // data with it. The draw gives the DID the last event took, 0x0ABC,
    // which moves on to 0x0ABD.
    assert_eq!(link.advertise(&params, &[2, 1, 4], &[]), Ok(()));
    let changing = async |bytes: &mut [u8]| {
        counted(bytes).await;
        assert_eq!(link.advertise(&params, &[2, 1, 5], &[]), Ok(()));
        assert!(assert_some!(shared.advertising()).stale);
    };
    let refreshed = assert_some!(run!(shared.renewed_advertising_with(changing)));
    assert_eq!(draws.get(), 2);
    assert!(!refreshed.stale && refreshed.adi.did() == 0x0ABD && refreshed.aux_id == 0x1236);
    assert_eq!(refreshed.data.get(..usize::from(refreshed.len)), Some(&[2, 1, 5][..]));
    assert_eq!(assert_some!(shared.advertising()).last_used.did(), 0x0ABD);
    // A connection, or advertising stopped: nothing, and no draw.
    assert_eq!(link.advertise(&params, &[2, 1, 6], &[]), Ok(()));
    link.stop_advertising();
    assert!(run!(shared.renewed_advertising_with(counted)).is_none());
    assert_eq!(link.advertise(&params, &[2, 1, 6], &[]), Ok(()));
    connect(&shared);
    assert!(run!(shared.renewed_advertising_with(counted)).is_none());
    assert_eq!(draws.get(), 2);
}

#[test]
fn the_accept_list_is_locked_while_advertising_filters_on_it() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    for slot in 0..assert_ok!(u8::try_from(ACCEPT_LIST_SIZE)) {
        assert_eq!(link.accept_list_add(Peer::new([slot; 6], false)), Ok(()));
    }
    assert_eq!(link.accept_list_add(Peer::new([0xEE; 6], false)), Err(Error::Full));
    assert_eq!(link.accept_list_remove(Peer::new([0; 6], false)), Ok(()));
    assert_eq!(link.set_identity([1, 2, 3, 4, 5, 0xC6]), Ok(()));
    let filtered = AdvParams::new(Kind::ConnectableUndirected).filter_policy(2);
    assert_eq!(link.advertise(&filtered, &[], &[]), Ok(()));
    assert_eq!(link.accept_list_clear(), Err(Error::Disallowed));
    link.stop_advertising();
    assert_eq!(link.accept_list_clear(), Ok(()));
}

#[test]
fn the_host_decides_on_parameter_requests_only_when_it_asks_to() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert!(!shared.host_decides_parameters());
    link.set_host_decides_params(true);
    assert!(shared.host_decides_parameters());
    let epoch = connect(&shared);
    assert_eq!(link.reply_params(epoch, Ok(ParamRange::new(6, 12, 0, 100))), Err(Error::Disallowed));
    shared.ask_parameters();
    assert_eq!(link.reply_params(epoch, Ok(ParamRange::new(12, 6, 0, 100))), Err(Error::Invalid));
    assert_eq!(link.reply_params(epoch, Err(0x3B)), Ok(()));
    assert_eq!(shared.take_parameter_reply(), Some(Err(0x3B)));
}

#[test]
fn next_returns_events_before_fragments_and_marks_the_fragment_read() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    assert!(shared.push_acl_in(Llid::Start, &[1], 0));
    assert!(shared.try_push_event(Event::Connected(epoch)));
    let mut acl = AclIn::EMPTY;
    assert!(matches!(run!(link.next(&mut acl)), Rx::Event(Event::Connected(connected)) if connected == epoch));
    let mut drained = pin!(shared.acl_in_drained());
    let mut context = Context::from_waker(Waker::noop());
    assert!(drained.as_mut().poll(&mut context).is_pending());
    assert!(matches!(run!(link.next(&mut acl)), Rx::Acl));
    assert!(acl.payload() == [1] && !acl.encrypted());
    assert!(drained.as_mut().poll(&mut context).is_ready());
}

#[cfg(feature = "event-timing")]
#[test]
fn the_next_connection_event_is_known_only_for_its_link_once_planned() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let epoch = connect(&shared);
    assert_eq!(link.next_connection_event(epoch), None);
    let at = Instant::from_secs(10);
    // The radio starts 5 ms after `at`; data is due 331 us before it.
    shared.set_next_event(at, 5000, Micros(331), Micros(15_000));
    let next = assert_some!(link.next_connection_event(epoch));
    assert_eq!(next.start, at + Duration::from_micros(5000));
    assert_eq!(next.queue_by, next.start - Duration::from_micros(331));
    assert_eq!(next.interval, Duration::from_micros(15_000));
    // Another link's epoch learns nothing.
    assert_eq!(link.next_connection_event(Epoch(epoch.0.wrapping_add(1))), None);
    // Nor does anyone once the link ended, or the next link before its first
    // event is planned.
    shared.set_connected(false);
    assert_eq!(link.next_connection_event(epoch), None);
    let next_link = connect(&shared);
    assert_eq!(link.next_connection_event(next_link), None);
}

#[cfg(feature = "event-timing")]
#[test]
fn a_planned_event_converts_to_the_host_time_both_ways() {
    let at = Instant::from_secs(10);
    let ahead = Planned { ahead: 2000, at, epoch: 0, interval: 7500, lead: 2000 }.resolve();
    assert_eq!(ahead.start, at + Duration::from_micros(2000));
    assert_eq!(ahead.queue_by, at);
    // An event planned late: its start passed already.
    let behind = Planned { ahead: -2000, at, epoch: 0, interval: 7500, lead: 300 }.resolve();
    assert_eq!(behind.start, at - Duration::from_micros(2000));
    assert!(behind.queue_by < behind.start);
    // Near the start of the host's time the times stop at it instead of
    // wrapping.
    let early =
        Planned { ahead: -2000, at: Instant::from_ticks(0), epoch: 0, interval: 7500, lead: 300 };
    assert_eq!(early.resolve().start, Instant::from_ticks(0));
    assert_eq!(early.resolve().queue_by, Instant::from_ticks(0));
}

/// Software AES-128 in place of the ECB.
#[cfg(feature = "directed-advertising")]
fn software(key: [u8; 16], block: [u8; 16]) -> [u8; 16] { test_aes::software(key, block) }

#[cfg(feature = "directed-advertising")]
#[test]
fn directed_advertising_from_a_private_address_targets_a_new_address_of_the_peer_s_key() {
    use crate::crypto::resolves_with;
    use core::cell::Cell;

    let shared = Shared::new();
    let link = Link::new(&shared);
    let central = Peer::new([1, 2, 3, 4, 5, 6], false);
    let local_irk = [0x5A; 16];
    let other = Peer::new([6; 6], false);
    let keyless = Peer::new([7; 6], false);
    assert_eq!(link.add_peer(other, [0x77; 16], [0x78; 16]), Ok(()));
    assert_eq!(link.add_peer(central, SAMPLE_IRK, local_irk), Ok(()));
    // The sample's prand gives the sample's address: made with the
    // central's key, not ours or another peer's, and random (RxAdd = 1).
    let sample = |bytes: &mut [u8]| bytes.copy_from_slice(&SAMPLE_PRAND);
    for kind in [DIRECTED, Kind::DirectedLowDuty] {
        let target = shared.directed_target_with((true, kind, central), sample, software);
        assert_eq!(target, Peer::new(SAMPLE_RPA, true));
        assert!(resolves_with(SAMPLE_IRK, target.address, software));
        assert!(!resolves_with(local_irk, target.address, software));
        assert!(!resolves_with([0x77; 16], target.address, software));
    }
    // Every call draws new random bytes, and so a new address.
    let draws = Cell::new(0_u8);
    let mut targets = [Peer::new([0; 6], false); 2];
    for target in &mut targets {
        let fill = |bytes: &mut [u8]| {
            draws.set(draws.get() + 1);
            bytes.fill(draws.get());
        };
        *target = shared.directed_target_with((true, DIRECTED, central), fill, software);
        assert!(target.random && resolves_with(SAMPLE_IRK, target.address, software));
    }
    assert_eq!(draws.get(), 2);
    assert_ne!(targets[0], targets[1]);
    // From the identity address, for undirected advertising, to a peer
    // without a key or one the list does not hold: the identity, and no
    // random bytes.
    assert_eq!(link.remove_peer(other), Ok(()));
    // Once removed, the peer is unknown (Core, Vol 4, Part E, 7.8.39).
    assert_eq!(link.remove_peer(other), Err(Error::Invalid));
    assert_eq!(link.add_peer(keyless, [0; 16], local_irk), Ok(()));
    for (private, kind, peer) in [
        (false, DIRECTED, central),
        (true, Kind::ConnectableUndirected, central),
        (true, DIRECTED, keyless),
        (true, DIRECTED, other),
        (true, DIRECTED, Peer::new(central.address, true)),
    ] {
        let no_draw = |_: &mut [u8]| draws.set(draws.get().strict_add(1));
        assert_eq!(shared.directed_target_with((private, kind, peer), no_draw, software), peer);
    }
    assert_eq!(draws.get(), 2, "no random bytes are needed");
}

/// With eight peers listed beside the local entry, directed advertising to
/// each targets an address of that peer's key, and of no other peer's, and
/// takes that peer's local key for our own address. Eight fit with the
/// feature `hci`.
#[cfg(all(feature = "directed-advertising", feature = "hci"))]
#[test]
fn directed_advertising_to_each_of_eight_peers_targets_an_address_of_its_key() {
    use crate::crypto::resolves_with;

    let shared = Shared::new();
    let link = Link::new(&shared);
    let peer = |index: u8| Peer::new([index, 1, 2, 3, 4, 5], false);
    let irk = |index: u8| [0x10_u8.wrapping_add(index); 16];
    let local = |index: u8| [0x40_u8.wrapping_add(index); 16];
    assert_eq!(link.add_peer(Peer::new([0; 6], false), [0; 16], [0x5A; 16]), Ok(()));
    for index in 0..8 {
        assert_eq!(link.add_peer(peer(index), irk(index), local(index)), Ok(()));
    }
    assert_eq!(link.add_peer(peer(8), irk(8), local(8)), Err(Error::Full));
    let fill = |bytes: &mut [u8]| bytes.fill(0x33);
    for index in 0..8 {
        let target = shared.directed_target_with((true, DIRECTED, peer(index)), fill, software);
        assert!(target.random && resolves_with(irk(index), target.address, software));
        for other in (0..8).filter(|&other| other != index) {
            assert!(!resolves_with(irk(other), target.address, software), "peer {index}, {other}");
        }
        let key = shared.state.lock(|state| state.adv.resolving.local_key(peer(index), true));
        assert_eq!(key, Some(local(index)));
    }
}

#[test]
fn a_listed_peer_added_again_keeps_its_entry_or_is_refused() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let peer = Peer::new([1; 6], false);
    // Whether a connection request from the peer's identity address is
    // accepted with address resolution: only in device privacy.
    let device_privacy = || {
        shared.state.lock(|state| {
            let mut settings = state.adv;
            settings.resolution_enabled = true;
            settings.accepts_connection_with(peer, |_, _| false)
        })
    };
    assert_eq!(link.add_peer(peer, [0x11; 16], [0x22; 16]), Ok(()));
    assert!(!device_privacy());
    assert_eq!(link.set_privacy_mode(peer, true), Ok(()));
    // The same keys again: success, and device privacy stays.
    assert_eq!(link.add_peer(peer, [0x11; 16], [0x22; 16]), Ok(()));
    assert!(device_privacy());
    // Other keys for it, or its key under another identity: refused.
    assert_eq!(link.add_peer(peer, [0x33; 16], [0x22; 16]), Err(Error::Invalid));
    assert_eq!(link.add_peer(peer, [0x11; 16], [0x44; 16]), Err(Error::Invalid));
    assert_eq!(link.add_peer(Peer::new([2; 6], false), [0x11; 16], [0x55; 16]), Err(Error::Invalid));
    // A zero key is no identity's own.
    assert_eq!(link.add_peer(Peer::new([3; 6], false), [0; 16], [0x22; 16]), Ok(()));
    assert!(device_privacy());
}

#[test]
fn advertising_whose_local_key_the_host_removed_moves_to_the_identity_address() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let peer = Peer::new([1; 6], false);
    let identity = Peer::new([1, 2, 3, 4, 5, 0xC6], true);
    let private = Peer::new([1, 2, 3, 4, 5, 0x40], true);
    assert_eq!(link.set_identity(identity.address), Ok(()));
    let params = AdvParams::new(Kind::ConnectableUndirected).interval(0x0030);
    for clear in [false, true] {
        link.stop_advertising();
        assert_eq!(link.add_peer(peer, [0x11; 16], [0x22; 16]), Ok(()));
        assert_eq!(link.advertise(&params, &[], &[]), Ok(()));
        // Running from the private address made with the key, as
        // `Link::advertise` with `AdvParams::private` leaves it.
        shared.state.lock(|state| {
            state.private_address = Some((private, [0x22; 16], Instant::from_secs(900)));
            state.adv.private = true;
            state.adv.set_own(private);
        });
        if clear {
            assert_eq!(link.clear_peers(), Ok(()));
        } else {
            assert_eq!(link.remove_peer(peer), Ok(()));
        }
        // No key is left to make or time an address with.
        shared.refresh_private_address_with(|| Instant::from_ticks(0), |_| private);
        shared.state.lock(|state| assert_eq!(state.adv.own, state.adv.address));
        assert_eq!(assert_some!(shared.advertising()).own, identity);
    }
}

#[test]
fn advertising_whose_local_key_the_host_removed_keeps_its_address_without_an_identity() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    let peer = Peer::new([1; 6], false);
    let private = Peer::new([1, 2, 3, 4, 5, 0x40], true);
    assert_eq!(link.add_peer(peer, [0x11; 16], [0x22; 16]), Ok(()));
    shared.cache_private_address_for_test(private, [0x22; 16]);
    // A local key makes the address, so no identity address is needed.
    let params = AdvParams::new(Kind::ConnectableUndirected).interval(0x0030).private(true);
    assert_eq!(link.advertise(&params, &[], &[]), Ok(()));
    assert_eq!(assert_some!(shared.advertising()).own, private);
    assert_eq!(link.remove_peer(peer), Ok(()));
    // Rather than the zero address, the last private address stays.
    shared.refresh_private_address_with(|| Instant::from_ticks(0), |_| private);
    assert_eq!(assert_some!(shared.advertising()).own, private);
    // Without the key, advertising from no address is refused.
    link.stop_advertising();
    assert_eq!(link.advertise(&params, &[], &[]), Err(Error::Invalid));
}

#[cfg(feature = "directed-advertising")]
#[test]
fn the_target_of_directed_advertising_moves_on_with_our_private_address() {
    use crate::crypto::resolves_with;
    use core::cell::Cell;

    let shared = Shared::new();
    let link = Link::new(&shared);
    let local_irk = [0x5A; 16];
    let central = Peer::new([1, 2, 3, 4, 5, 6], false);
    let keyless = Peer::new([7; 6], false);
    let unknown_local = Peer::new([8; 6], false);
    assert_eq!(link.set_identity([1, 2, 3, 4, 5, 0xC6]), Ok(()));
    assert_eq!(link.add_peer(central, SAMPLE_IRK, local_irk), Ok(()));
    assert_eq!(link.add_peer(keyless, [0; 16], local_irk), Ok(()));
    let params = AdvParams::new(DIRECTED).interval(0x0030).peer(central);
    assert_eq!(link.advertise(&params, &[], &[]), Ok(()));
    let (first_own, first_target) = (Peer::new([1; 6], true), Peer::new([2; 6], true));
    shared.state.lock(|state| {
        state.adv.private = true;
        state.adv.set_own(first_own);
        state.adv.set_target(first_target);
    });
    let draws = Cell::new(0_u8);
    let make = |key| {
        draws.set(draws.get().strict_add(1));
        new_private_address(key, |bytes: &mut [u8]| bytes.fill(draws.get()), software)
    };
    let seconds = Cell::new(10_u64);
    let now = || Instant::from_secs(seconds.get());
    let addresses = || shared.state.lock(|state| (state.adv.own, state.adv.target));
    // Our first private address: a new target with it, of the central's key.
    shared.refresh_private_address_with(now, make);
    let (own, target) = addresses();
    assert!(own != first_own && resolves_with(local_irk, own.address, software));
    assert!(target != first_target && target.random && resolves_with(SAMPLE_IRK, target.address, software));
    // Both stay until our address expires, then move on together.
    seconds.set(10 + PRIVATE_ADDRESS_TIMEOUT.as_secs() - 1);
    shared.refresh_private_address_with(now, make);
    assert_eq!(addresses(), (own, target));
    seconds.set(10 + PRIVATE_ADDRESS_TIMEOUT.as_secs());
    shared.refresh_private_address_with(now, make);
    let (next_own, next_target) = addresses();
    assert!(next_own != own && resolves_with(local_irk, next_own.address, software));
    assert!(next_target != target && resolves_with(SAMPLE_IRK, next_target.address, software));
    // A peer without a key in the list keeps its identity as the target.
    shared.state.lock(|state| {
        state.adv.peer = keyless;
        state.forget_address();
    });
    shared.refresh_private_address_with(now, make);
    assert_eq!(addresses().1, keyless);
    // From our identity address, for want of a local key, the central's
    // address moves on at the private address timeout from the first pass.
    assert_eq!(link.clear_peers(), Ok(()));
    assert_eq!(link.add_peer(central, SAMPLE_IRK, [0; 16]), Ok(()));
    assert_eq!(link.add_peer(unknown_local, [0x77; 16], [0; 16]), Ok(()));
    shared.state.lock(|state| state.adv.peer = central);
    shared.refresh_private_address_with(now, make);
    let (identity, timed) = addresses();
    assert!(identity == Peer::new([1, 2, 3, 4, 5, 0xC6], true) && resolves_with(SAMPLE_IRK, timed.address, software));
    seconds.set(seconds.get() + PRIVATE_ADDRESS_TIMEOUT.as_secs() - 1);
    shared.refresh_private_address_with(now, make);
    assert_eq!(addresses(), (identity, timed));
    seconds.set(seconds.get() + 1);
    shared.refresh_private_address_with(now, make);
    let (still, renewed) = addresses();
    assert!(still == identity && renewed != timed && resolves_with(SAMPLE_IRK, renewed.address, software));
}

/// Advertising with limits on the link layer's side: `link` advertises
/// connectable undirected with `limits`, and the returned time is a start of
/// an event for it.
#[cfg(feature = "extended-advertising")]
fn limited(link: Link<'_>, limits: AdvLimits) -> Instant {
    let params = AdvParams::new(Kind::ConnectableUndirected);
    assert_eq!(link.advertise_limited(&params, &[2, 1, 6], limits), Ok(()));
    Instant::from_secs(100)
}

/// The duration of advertising starts with its first event and ends it with
/// an Advertising Timeout: no event starts that would not end within it,
/// and the events are reported only where the host limited their number.
#[cfg(feature = "extended-advertising")]
#[test]
fn a_duration_ends_advertising_from_its_first_event_without_an_event_beyond_it() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert_eq!(link.set_identity([1, 2, 3, 4, 5, 0xC6]), Ok(()));
    let length = Duration::from_millis(3);
    // 100 ms from the first event, which comes a second after the enable.
    let first = limited(link, AdvLimits::NONE.duration(10));
    let run = assert_ok!(shared.begin_advertising_event(first, length));
    let deadline = first.saturating_add(Duration::from_millis(100));
    assert_eq!(shared.advertising_event_sent(run), Ok(Some(deadline)));
    // An event that ends with the duration starts; one that would end after
    // it does not, and ends the advertising.
    let last = deadline.checked_sub(length).unwrap_or(first);
    assert_eq!(shared.begin_advertising_event(last, length), Ok(run));
    assert_eq!(shared.advertising_event_sent(run), Ok(Some(deadline)));
    let late = last.saturating_add(Duration::from_millis(1));
    let ended = Event::AdvertisingLimit { events: 0, limit: AdvLimit::Duration, run };
    assert_eq!(shared.begin_advertising_event(late, length), Err(ended));
    assert!(shared.advertising().is_none(), "the advertising still runs");
    // With a number of events as well, the end names the events sent.
    let again = limited(link, AdvLimits::NONE.duration(10).max_events(5));
    let next = assert_ok!(shared.begin_advertising_event(again, length));
    assert!(next != run, "the enable is the one before");
    assert_eq!(shared.advertising_event_sent(next), Ok(Some(again.saturating_add(Duration::from_millis(100)))));
    let counted = Event::AdvertisingLimit { events: 1, limit: AdvLimit::Duration, run: next };
    assert_eq!(shared.begin_advertising_event(again.saturating_add(Duration::from_secs(1)), length), Err(counted));
}

/// A number of events ends advertising with Limit Reached after that many
/// events without a connection; an event of an earlier enable does not
/// count, and advertising without limits is never ended by them.
#[cfg(feature = "extended-advertising")]
#[test]
fn a_number_of_events_ends_advertising_after_the_events_of_its_own_enable() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert_eq!(link.set_identity([1, 2, 3, 4, 5, 0xC6]), Ok(()));
    let length = Duration::from_millis(3);
    let now = limited(link, AdvLimits::NONE);
    let unlimited = assert_ok!(shared.begin_advertising_event(now, length));
    for _ in 0_u32..300 {
        assert_eq!(shared.advertising_event_sent(unlimited), Ok(None));
    }
    assert!(shared.advertising().is_some(), "advertising without limits ended");
    let earlier = limited(link, AdvLimits::NONE.max_events(2));
    let run = assert_ok!(shared.begin_advertising_event(earlier, length));
    assert_eq!(shared.advertising_event_sent(run), Ok(None));
    // The host enables the set again during the second event: that event
    // counts towards neither enable.
    let now_again = limited(link, AdvLimits::NONE.max_events(2));
    assert_eq!(shared.advertising_event_sent(run), Ok(None));
    let current = assert_ok!(shared.begin_advertising_event(now_again, length));
    assert_eq!(shared.advertising_event_sent(current), Ok(None));
    assert!(shared.advertising().is_some(), "the advertising ended early");
    let reached = Event::AdvertisingLimit { events: 2, limit: AdvLimit::Events, run: current };
    assert_eq!(shared.advertising_event_sent(current), Err(reached));
    assert!(shared.advertising().is_none(), "the advertising still runs");
}

/// A change of the advertising that runs, such as new data, keeps its
/// limits and how far it got; advertising that starts again after it ended
/// has none of them.
#[cfg(feature = "extended-advertising")]
#[test]
fn a_change_of_limited_advertising_keeps_its_count_and_a_new_start_drops_it() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert_eq!(link.set_identity([1, 2, 3, 4, 5, 0xC6]), Ok(()));
    let length = Duration::from_millis(3);
    let params = AdvParams::new(Kind::ConnectableUndirected);
    let now = limited(link, AdvLimits::NONE.max_events(2));
    let run = assert_ok!(shared.begin_advertising_event(now, length));
    assert_eq!(shared.advertising_event_sent(run), Ok(None));
    assert_eq!(link.advertise(&params, &[2, 1, 4], &[]), Ok(()));
    let changed = assert_ok!(shared.begin_advertising_event(now, length));
    assert_eq!(changed, run);
    let reached = Event::AdvertisingLimit { events: 2, limit: AdvLimit::Events, run };
    assert_eq!(shared.advertising_event_sent(changed), Err(reached));
    // Stopped by the host, and started again without limits.
    let after = limited(link, AdvLimits::NONE.max_events(1));
    link.stop_advertising();
    assert_eq!(link.advertise(&params, &[2, 1, 6], &[]), Ok(()));
    let free = assert_ok!(shared.begin_advertising_event(after, length));
    assert_eq!(shared.advertising_event_sent(free), Ok(None));
    assert!(shared.advertising().is_some(), "the limits of the enable before still apply");
}

/// New data reaches advertising that runs and keeps its limits, but does not
/// start advertising that ended; an end the host has not taken when it
/// stops the advertising or starts it again does not reach it.
#[cfg(feature = "extended-advertising")]
#[test]
fn new_data_does_not_start_ended_advertising_and_a_stale_end_is_dropped() {
    let shared = Shared::new();
    let link = Link::new(&shared);
    assert_eq!(link.set_identity([1, 2, 3, 4, 5, 0xC6]), Ok(()));
    let length = Duration::from_millis(3);
    let mut acl = AclIn::EMPTY;
    assert_eq!(link.update_advertising(&[2, 1, 6], &[]), Ok(false));
    assert!(shared.advertising().is_none(), "new data started advertising");
    let now = limited(link, AdvLimits::NONE.max_events(2));
    let run = assert_ok!(shared.begin_advertising_event(now, length));
    assert_eq!(shared.advertising_event_sent(run), Ok(None));
    assert_eq!(link.update_advertising(&[2, 1, 4], &[]), Ok(true));
    assert_eq!(link.update_advertising(&[0; 300], &[]), Err(Error::Invalid));
    let reached = Event::AdvertisingLimit { events: 2, limit: AdvLimit::Events, run };
    assert_eq!(shared.advertising_event_sent(run), Err(reached), "new data dropped the count");
    assert!(shared.try_push_event(reached));
    assert_eq!(link.update_advertising(&[2, 1, 6], &[]), Ok(false));
    assert!(shared.advertising().is_none(), "new data started ended advertising");
    assert!(matches!(link.try_next(&mut acl), Some(Rx::Event(event)) if event == reached));
    // Started again, or stopped, before the end was taken.
    for stop in [false, true] {
        let again = limited(link, AdvLimits::NONE.max_events(1));
        let ended = assert_ok!(shared.begin_advertising_event(again, length));
        let end = assert_some!(shared.advertising_event_sent(ended).err());
        assert!(shared.try_push_event(end));
        if stop {
            link.stop_advertising();
        } else {
            limited(link, AdvLimits::NONE);
        }
        assert!(link.try_next(&mut acl).is_none(), "an end of advertising stopped or started again");
    }
}

/// Directed advertising from a private address that started before a local
/// key was listed sends from our identity. A local key that `Link::add_peer`
/// brings moves it to a private address, and to a new target in the same
/// step: the target made while we sent from our identity would otherwise
/// tie our first private address to it. The target is made with the peer's
/// key as the list holds it once the call added it.
#[cfg(feature = "directed-advertising")]
#[test]
fn a_local_key_added_while_directed_advertising_runs_renews_the_target_with_our_address() {
    use crate::crypto::resolves_with;
    use core::cell::Cell;

    let shared = Shared::new();
    let link = Link::new(&shared);
    let local_irk = [0x5A; 16];
    let new_irk = [0x6B; 16];
    let central = Peer::new([1, 2, 3, 4, 5, 6], false);
    let other = Peer::new([7; 6], false);
    assert_eq!(link.set_identity([1, 2, 3, 4, 5, 0xC6]), Ok(()));
    assert_eq!(link.add_peer(central, SAMPLE_IRK, [0; 16]), Ok(()));
    let params = AdvParams::new(DIRECTED).interval(0x0030).peer(central);
    assert_eq!(link.advertise(&params, &[], &[]), Ok(()));
    let first_target = Peer::new([2; 6], true);
    let identity = shared.state.lock(|state| {
        state.adv.private = true;
        state.adv.resolution_enabled = false;
        state.adv.set_target(first_target);
        state.adv.own
    });
    assert_eq!(identity, shared.state.lock(|state| state.adv.address));
    let draws = Cell::new(0_u8);
    let make = |key| {
        draws.set(draws.get().strict_add(1));
        new_private_address(key, |bytes: &mut [u8]| bytes.fill(draws.get()), software)
    };
    let addresses = || shared.state.lock(|state| (state.adv.own, state.adv.target));
    // Back on our identity, with the list cleared and the first target.
    let restart = || {
        assert_eq!(link.clear_peers(), Ok(()));
        shared.state.lock(|state| {
            let address = state.adv.address;
            state.adv.set_own(address);
            state.adv.set_target(first_target);
        });
    };
    // Another peer's entry brings the local key: our address and the target,
    // of the central's key in the list, move on together.
    assert_eq!(link.add_peer_with(other, [0; 16], local_irk, || Instant::from_secs(1), make), Ok(()));
    let (own, target) = addresses();
    assert!(own != identity && resolves_with(local_irk, own.address, software));
    assert!(target != first_target && target.random && resolves_with(SAMPLE_IRK, target.address, software));
    assert_eq!(draws.get(), 2);
    // The central's own entry brings the local key: the target is made with
    // the central's key it brings too.
    restart();
    assert_eq!(link.add_peer_with(central, new_irk, local_irk, || Instant::from_secs(2), make), Ok(()));
    let (_, renewed) = addresses();
    assert!(renewed != target && resolves_with(new_irk, renewed.address, software));
    // Without a key of the central's, the target is its identity.
    restart();
    assert_eq!(link.add_peer_with(central, [0; 16], local_irk, || Instant::from_secs(3), make), Ok(()));
    assert_eq!(addresses().1, central);
    // Undirected advertising keeps its target, and an address that is
    // private already makes nothing.
    restart();
    shared.state.lock(|state| state.adv.kind = Kind::ConnectableUndirected);
    let before = draws.get();
    assert_eq!(link.add_peer_with(other, [0; 16], local_irk, || Instant::from_secs(4), make), Ok(()));
    assert_eq!(addresses().1, first_target);
    assert_eq!(draws.get(), before.strict_add(1));
    assert_eq!(link.add_peer_with(central, [0; 16], local_irk, || Instant::from_secs(5), make), Ok(()));
    assert_eq!(draws.get(), before.strict_add(1));
}
