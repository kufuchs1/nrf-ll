//! The central's `LL_UNKNOWN_RSP` to a procedure of ours: it completes that
//! procedure with Unsupported Remote Feature (0x1A) on an idle link and while
//! encryption starts or pauses, as Zephyr's `ull_cp_rx` hands it to the local
//! procedure, and the central is not asked for the procedure again on the
//! link. One that names nothing of ours that runs ends the link while
//! encryption starts or pauses, as any other PDU not allowed there, and so
//! does a plain one on a link that was encrypted before.

use super::{super::*, connection, encrypted, queued};
use crate::link::{self, Epoch, Link, ParamRange};

/// The deadline of a procedure of ours that runs.
const DEADLINE: At = At(40_000_000);

/// Every encryption phase, the idle ones first, the key lookups with fixed
/// values.
const fn phases() -> [Phase; 9] {
    let lookup = encryption::KeyLookup { ediv: [1, 2], rand: [3; 8] };
    [
        Phase::Plain,
        Phase::Encrypted,
        Phase::AwaitingEntropy(lookup),
        Phase::AwaitingKey(lookup, true),
        Phase::Starting,
        Phase::AwaitingStartResponse,
        Phase::Pausing,
        Phase::AwaitingPauseResponse,
        Phase::Paused,
    ]
}

/// Whether the central's packets come plain in `phase` on a link that was
/// encrypted before: a refusal there is not authenticated and ends the link
/// as any other PDU the pause does not expect.
const fn plain_after_encryption(phase: Phase) -> bool { matches!(phase, Phase::AwaitingPauseResponse | Phase::Paused) }

/// A connection in `phase` whose procedure of ours, named by its request's
/// opcode `opcode` and started by `start`, runs and the central now answers
/// as unknown, as `phase` receives it. Returns the connection after the
/// answer, which nothing may answer in turn and which leaves the encryption
/// procedure as it was. Where the answer comes plain on a link that was
/// encrypted before, it ends the link and leaves our procedure running, and
/// `None` is returned.
fn answered_as_unknown(phase: Phase, opcode: u8, start: fn(&mut Connection)) -> Option<Connection> {
    let mut link = connection();
    link.encryption.phase = phase;
    start(&mut link);
    link.handle_control(&[OP_UNKNOWN_RSP, opcode], phase.rx_on());
    assert!(link.queue.is_empty(), "{opcode:#04x}: nothing answers it");
    assert!(link.encryption.phase == phase, "{opcode:#04x}: the encryption procedure goes on");
    if plain_after_encryption(phase) {
        assert_eq!(link.abort, Some(ERROR_MIC_FAILURE), "{opcode:#04x}");
        assert!(link.refuses_ours(OP_UNKNOWN_RSP, &[opcode]), "{opcode:#04x}: ours still runs");
        assert_eq!(link.central_lacks, 0);
        return None;
    }
    Some(link)
}

/// Each kind of procedure of ours ends with 0x1A where it reports, in every
/// phase that takes the answer, idle or while encryption starts or pauses,
/// and is marked so that it is not asked again.
#[test]
fn an_unknown_response_ends_our_procedure_with_unsupported_remote_feature_in_every_phase() {
    for phase in phases() {
        if let Some(phy) = answered_as_unknown(phase, OP_PHY_REQ, |link| {
            link.phy_request = Request::Requested(DEADLINE);
            link.host_phy = Some([1, 1]);
        }) {
            assert_eq!(phy.abort, None);
            assert!(phy.phy_request == Request::Done);
            assert_eq!(phy.phy_status, Some(ERROR_UNSUPPORTED_FEATURE));
            assert_eq!(phy.central_lacks, LACKS_PHY_UPDATE);
        }

        if let Some(features) = answered_as_unknown(phase, OP_PERIPHERAL_FEATURE_REQ, |link| {
            link.features_request = Request::Requested(DEADLINE);
            link.host_queries = QUERY_FEATURES;
        }) {
            assert_eq!(features.abort, None);
            assert!(features.features_request == Request::Done);
            assert_eq!(features.feature_error, Some(ERROR_UNSUPPORTED_FEATURE));
            assert_eq!(features.central_lacks, LACKS_FEATURE_EXCHANGE);
        }

        if let Some(params) =
            answered_as_unknown(phase, OP_CONNECTION_PARAM_REQ, |link| link.param_request = Some(DEADLINE))
        {
            assert_eq!(params.abort, None);
            assert_eq!((params.param_request, params.param_status), (None, Some(ERROR_UNSUPPORTED_FEATURE)));
            assert_eq!(params.central_lacks, LACKS_PARAM_REQUESTS);
        }

        if let Some(length) =
            answered_as_unknown(phase, OP_LENGTH_REQ, |link| link.length_request = Request::Requested(DEADLINE))
        {
            assert_eq!(length.abort, None);
            assert!(length.length_request == Request::Done);
            assert!(length.length.unsupported);
        }

        // LE Ping ends, and is asked again when it is due.
        if let Some(ping) = answered_as_unknown(phase, OP_PING_REQ, |link| link.ping_request = Some(DEADLINE)) {
            assert_eq!(ping.abort, None);
            assert!(ping.ping_request.is_none());
            assert_eq!(ping.central_lacks, 0);
        }

        // Every link layer has the version exchange.
        if let Some(version) =
            answered_as_unknown(phase, OP_VERSION_IND, |link| link.version_request = Request::Requested(DEADLINE))
        {
            assert_eq!(version.abort, Some(ERROR_PDU_NOT_ALLOWED));
        }
    }
}

/// An unknown response that names nothing of ours that runs, or that has
/// the wrong length, ends the link while encryption starts or pauses, with
/// a MIC failure as any other PDU not allowed there. On an idle link it
/// changes nothing, also of a procedure that never started, and one of the
/// wrong length is answered as unknown.
#[test]
fn an_unknown_response_naming_nothing_of_ours_ends_the_link_only_while_encryption_starts_or_pauses() {
    let opcodes = [
        OP_CONNECTION_PARAM_REQ,
        OP_LENGTH_REQ,
        OP_PERIPHERAL_FEATURE_REQ,
        OP_PHY_REQ,
        OP_PING_REQ,
        OP_VERSION_IND,
        OP_ENC_REQ,
        OP_FEATURE_RSP,
        0xFF,
    ];
    for phase in phases() {
        for opcode in opcodes {
            let mut stray = connection();
            stray.encryption.phase = phase;
            // Our version exchange is over.
            stray.version_request = Request::Done;
            stray.handle_control(&[OP_UNKNOWN_RSP, opcode], phase.rx_on());
            assert!(stray.queue.is_empty());
            assert_eq!(stray.central_lacks, 0);
            assert!(stray.param_status.is_none() && stray.phy_status.is_none() && stray.feature_error.is_none());
            // Nothing that never started is marked as done.
            assert!(stray.features_request == Request::NotStarted && stray.phy_request == Request::NotStarted);
            assert!(stray.length_request == Request::NotStarted && !stray.length.unsupported);
            if phase.is_idle() {
                assert_eq!(stray.abort, None, "{opcode:#04x}");
            } else {
                assert_eq!(stray.abort, Some(ERROR_MIC_FAILURE), "{opcode:#04x}");
            }
        }
        // The wrong length, while our PHY request runs.
        let mut long = connection();
        long.encryption.phase = phase;
        long.phy_request = Request::Requested(DEADLINE);
        long.handle_control(&[OP_UNKNOWN_RSP, OP_PHY_REQ, 0], phase.rx_on());
        assert!(matches!(long.phy_request, Request::Requested(_)));
        if phase.is_idle() {
            assert_eq!(long.abort, None);
            assert_eq!(
                long.queue.front().copied().map(|queued| queued.data[..2] == [OP_UNKNOWN_RSP, OP_UNKNOWN_RSP]),
                Some(true)
            );
        } else {
            assert_eq!(long.abort, Some(ERROR_MIC_FAILURE));
            assert!(long.queue.is_empty());
        }
    }
}

/// After the central answered our PHY request as unknown, the host's next
/// PHY request completes at once with 0x1A and nothing is sent; a rejection
/// alone leaves the procedure to the next request.
#[cfg(feature = "_nrf52")]
#[test]
fn a_phy_update_the_central_does_not_know_is_not_asked_again() {
    for (refusal, lacks) in
        [(&[OP_UNKNOWN_RSP, OP_PHY_REQ][..], true), (&[OP_REJECT_EXT_IND, OP_PHY_REQ, 0x23][..], false)]
    {
        let shared = Shared::with_all_events();
        shared.set_connected(true);
        let api = Link::new(&shared);
        let epoch = Epoch::for_test(1);
        let mut link = encrypted();
        link.central_features = Some([0x1F, 0x01, 0, 0, 0, 0, 0, 0]);
        link.features_request = Request::Done;
        link.start_procedures(At(0), &shared);
        assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PHY_REQ));
        link.queue.clear();
        link.handle_control(refusal, true);
        link.start_procedures(At(1000), &shared);
        assert!(link.queue.is_empty());
        assert_eq!(api.set_phy(epoch, Some(1), Some(1)), Ok(()));
        link.service_queries(At(2000), &shared);
        link.start_procedures(At(2000), &shared);
        if lacks {
            assert!(link.queue.is_empty());
            assert_eq!(
                shared.take_event(),
                Some(Event::PhyUpdated { rx: 1, status: ERROR_UNSUPPORTED_FEATURE, tx: 1 })
            );
            assert_eq!(queued(&shared), 0);
            // The request completed: the host may ask again.
            assert_eq!(api.set_phy(epoch, Some(1), Some(1)), Ok(()));
        } else {
            assert_eq!(link.queue.front().copied().map(|queued| queued.data[..3] == [OP_PHY_REQ, 1, 1]), Some(true));
            assert_eq!(queued(&shared), 0);
        }
    }
}

/// After the central answered our feature exchange as unknown, the host's
/// next query completes at once with 0x1A and nothing is sent; features the
/// central sends later answer it.
#[test]
fn a_feature_exchange_the_central_does_not_know_is_not_asked_again() {
    let shared = Shared::with_all_events();
    shared.set_connected(true);
    let api = Link::new(&shared);
    let epoch = Epoch::for_test(1);
    let mut link = encrypted();
    link.start_procedures(At(0), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PERIPHERAL_FEATURE_REQ));
    link.queue.clear();
    link.handle_control(&[OP_UNKNOWN_RSP, OP_PERIPHERAL_FEATURE_REQ], true);
    // Nobody asked: nothing to report.
    link.service_queries(At(1000), &shared);
    assert_eq!(queued(&shared), 0);
    assert_eq!(api.read_remote_features(epoch), Ok(()));
    link.service_queries(At(2000), &shared);
    link.start_procedures(At(2000), &shared);
    assert!(link.queue.front().is_none_or(|queued| queued.data[0] != OP_PERIPHERAL_FEATURE_REQ));
    assert_eq!(
        shared.take_event(),
        Some(Event::RemoteFeatures { features: [0; 8], status: ERROR_UNSUPPORTED_FEATURE })
    );
    assert_eq!(queued(&shared), 0);
    assert_eq!(api.read_remote_features(epoch), Ok(()));
    // The central's own exchange tells the features, the first octet those
    // both use.
    link.queue.clear();
    link.handle_control(&[OP_FEATURE_REQ, 0x0F, 0, 0, 0, 0, 0, 0, 0], true);
    link.service_queries(At(3000), &shared);
    let used = 0x0F & FEATURES[0];
    assert_eq!(shared.take_event(), Some(Event::RemoteFeatures { features: [used, 0, 0, 0, 0, 0, 0, 0], status: 0 }));
}

/// After the central answered our connection parameter request as unknown,
/// the host learns 0x1A, and `Link::request_params` refuses the next
/// request, for which the host uses the L2CAP request; one made before the
/// link layer published that completes at once with 0x1A.
#[test]
fn a_parameter_request_the_central_does_not_know_is_not_asked_again() {
    let shared = Shared::with_all_events();
    shared.set_connected(true);
    let api = Link::new(&shared);
    let epoch = Epoch::for_test(1);
    let range = ParamRange::new(24, 40, 0, 600);
    let mut link = encrypted();
    link.central_features = Some([0x1F, 0, 0, 0, 0, 0, 0, 0]);
    link.features_request = Request::Done;
    link.phy_request = Request::Done;
    link.start_procedures(At(0), &shared);
    assert_eq!(api.request_params(epoch, range), Ok(()));
    link.start_procedures(At(0), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_CONNECTION_PARAM_REQ));
    link.queue.clear();
    link.handle_control(&[OP_UNKNOWN_RSP, OP_CONNECTION_PARAM_REQ], true);
    link.report_parameters(&shared);
    assert!(matches!(shared.take_event(), Some(Event::ParamsUpdated { params: _, status: ERROR_UNSUPPORTED_FEATURE })));
    // Asked before the link layer published what the central lacks.
    assert_eq!(api.request_params(epoch, range), Ok(()));
    link.start_procedures(At(1000), &shared);
    assert!(link.queue.is_empty());
    link.report_parameters(&shared);
    assert!(matches!(shared.take_event(), Some(Event::ParamsUpdated { params: _, status: ERROR_UNSUPPORTED_FEATURE })));
    assert_eq!(api.request_params(epoch, range), Err(link::Error::UnsupportedRemote));
    assert_eq!(queued(&shared), 0);
}

/// LE Ping is asked again once it is due after an unknown response, which
/// itself was an authenticated packet.
#[test]
fn le_ping_is_asked_again_after_an_unknown_response() {
    let shared = Shared::new();
    let mut link = encrypted();
    link.features_request = Request::Done;
    link.phy_request = Request::Done;
    link.payload_timer = Some((At(0), false));
    link.check_payload(At(29_000_000), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PING_REQ));
    link.queue.clear();
    link.handle_control(&[OP_UNKNOWN_RSP, OP_PING_REQ], true);
    assert!(link.ping_request.is_none());
    // The unknown response came with a valid MIC.
    link.payload_timer = Some((At(29_000_000), false));
    link.check_payload(At(58_000_000), &shared);
    assert_eq!(link.queue.front().copied().map(|queued| queued.data[0]), Some(OP_PING_REQ));
}
