//! Peripheral side of a connection: connection events, acknowledgement, link
//! encryption and the LL control procedures a central starts.

/// The state of the link encryption and of its start and pause procedures.
mod encryption;

/// Async, single-use encryption response entropy.
mod entropy;

/// The control PDU queue and the two transmit slots.
mod transmit;

/// What the receptions came to, for the 10 s log.
mod reception;

#[cfg(feature = "event-timing")]
use crate::clock::RESTART_EARLY_US;
#[cfg(feature = "coded-phy")]
use crate::radio::Coding;
use crate::{
    advertiser::Setup,
    channel::{Hopping, UsedChannels},
    chip,
    clock::{At, Clock, CrystalStats, Micros, SETUP, SETUP_US},
    crypto::{self, CONFIG_LEN, SCRATCH_LEN},
    health,
    link::{
        ACL_MAX,
        AclOut,
        ConnectionParams,
        Counters,
        End,
        Event,
        LATENCY_HOLD_EVENTS,
        LATENCY_HOLD_START_US,
        LATENCY_HOLD_US,
        LENGTH_DEFAULT,
        LENGTH_MAX,
        LtkAnswer,
        ParamRange,
        QUERY_FEATURES,
        QUERY_PHY,
        QUERY_VERSION,
        Shared,
    },
    maintenance,
    pdu::{ConnectInd, LLID_MASK, Llid, NESN, ParamCheck, SN, concat_into, field, used_channel_map, valid_channel_map},
    power_control::{DEFAULT_LEVEL, LEVELS_DBM, PowerControl},
    radio::{PacketBuffer, Phy, Radio, TURNAROUND_IN_ANSWER, Turn, Turnaround},
};
use core::{iter, mem};
use embassy_futures::select::{Either, select};
use encryption::{Encryption, Phase, Procedure};
use entropy::Prefetch;
use reception::Reception;
use transmit::Ring;

/// Largest payload of a queued PDU.
const CONTROL_PAYLOAD_MAX: usize = 27;
/// Data PDU header in RAM: header, length and the RFU byte the CCM needs.
const DATA_HEADER_LEN: usize = 3;
/// Size of a data PDU buffer with the longest payload and a MIC.
const DATA_BUFFER_LEN: usize = DATA_HEADER_LEN.strict_add(ACL_MAX).strict_add(MIC_LEN);
/// Error code: MIC failure.
const ERROR_MIC_FAILURE: u8 = 0x3D;
/// Error code: PIN or key missing.
const ERROR_KEY_MISSING: u8 = 0x06;
/// Error code: unsupported remote feature.
const ERROR_UNSUPPORTED_FEATURE: u8 = 0x1A;
/// Error code: invalid link layer parameters.
const ERROR_INVALID_PARAMETERS: u8 = 0x1E;
/// Error code: controller hardware failure.
const ERROR_HARDWARE_FAILURE: u8 = 0x03;
/// Error code: link layer response timeout.
const ERROR_RESPONSE_TIMEOUT: u8 = 0x22;
/// Status of a request that succeeded.
const STATUS_SUCCESS: u8 = 0x00;
/// Error code: PDU not allowed in the current procedure.
const ERROR_PDU_NOT_ALLOWED: u8 = 0x24;
/// Error code: instant passed.
const ERROR_INSTANT_PASSED: u8 = 0x28;
/// Error code: unsupported link layer parameter value.
const ERROR_UNSUPPORTED_VALUE: u8 = 0x20;
/// Error code: connection failed to be established, no packet from the
/// central within six connection events.
const ERROR_FAILED_TO_ESTABLISH: u8 = 0x3E;
/// Error: unacceptable connection parameters.
const ERROR_UNACCEPTABLE_PARAMETERS: u8 = 0x3B;
/// Time the host gets to answer a central's connection parameter request,
/// well within the central's procedure timeout.
const HOST_REPLY_US: Micros = Micros(30_000_000);
/// Maximum time allowed for an encryption procedure.
const PROCEDURE_TIMEOUT_US: Micros = Micros(40_000_000);
/// Places for host notifications retained while the host's event queue is
/// full: one for each event a blocked host can be owed at once. A blocked
/// host starts no procedure, so each kind is owed at most once from the
/// central's side and once as the outcome of a request the host made
/// before it blocked, and [`Event::supersedes`] keeps a newer event of a
/// kind and status in the older one's place. That is the link's start,
/// the data length, the payload timeout, the central's parameter request
/// and the remote features and version once each, and the parameter and
/// PHY updates twice each: ten. The link ends with Hardware Failure only
/// if more come all the same.
const RETAINED_EVENTS: usize = 10;
/// Supported link layer features.
///
/// LE encryption, the connection parameters request procedure, the extended
/// reject indication, the peripheral-initiated feature exchange and LE ping
/// (bits 0 to 4), the LE 2M PHY (bit 8) where the radio has it, the LE Coded
/// PHY (bit 11) with the feature `coded-phy`, LE extended advertising (bit
/// 12) with the feature `extended-advertising`, channel
/// selection algorithm 2 (bit 14) and LE power control (bits 33 and 34).
pub const FEATURES: [u8; 8] = [
    0x1F | if cfg!(feature = "data-length") { FEATURE_DATA_LENGTH } else { 0 },
    if chip::PHY_2M { 0x40 | FEATURE_2M } else { 0x40 }
        | if cfg!(feature = "coded-phy") { FEATURE_CODED } else { 0 }
        | if cfg!(feature = "extended-advertising") { FEATURE_EXTENDED_ADVERTISING } else { 0 },
    0,
    0,
    0x06,
    0,
    0,
    0,
];
/// Feature bits valid from controller to controller (Core, Vol 6, Part B,
/// 4.6), Zephyr's `LL_FEAT_BIT_MASK_VALID`: the others are ignored on receipt.
const FEATURES_VALID: u64 = 0xEF_F787_CF2F;
/// Feature bit in the first octet: LE data packet length extension.
const FEATURE_DATA_LENGTH: u8 = 0x20;
/// Feature bit in the first octet: the connection parameters request
/// procedure.
const FEATURE_PARAM_REQUESTS: u8 = 0x02;
/// A procedure of ours the central answered as unknown, in
/// [`Connection::central_lacks`]: the connection parameters request.
const LACKS_PARAM_REQUESTS: u8 = 0x01;
/// The same: the peripheral-initiated feature exchange.
const LACKS_FEATURE_EXCHANGE: u8 = 0x02;
/// The same: the PHY update procedure.
const LACKS_PHY_UPDATE: u8 = 0x04;
/// Feature bit in the second octet: the LE 2M PHY (bit 8).
const FEATURE_2M: u8 = 0x01;
/// Feature bit in the second octet: the LE Coded PHY (bit 11).
const FEATURE_CODED: u8 = 0x08;
/// Feature bit in the second octet: LE extended advertising (bit 12).
const FEATURE_EXTENDED_ADVERTISING: u8 = 0x10;
/// Longest time on the air of a data PDU the specification allows.
const LENGTH_TIME_MAX: u16 = 17_040;
/// Longest time on the air this side receives a data PDU in: that of
/// [`LENGTH_MAX`]'s octets on LE 1M.
#[cfg(not(feature = "coded-phy"))]
const RX_TIME_MAX: u16 = LENGTH_MAX[1];
/// Longest time on the air this side receives a data PDU in: that of
/// [`LENGTH_MAX`]'s octets on LE Coded with S=8, 2704 us for 27 octets and
/// 17040 us for 251, as Zephyr's `dle_max_time_get` offers to a central
/// with LE Coded, on every PHY.
#[cfg(feature = "coded-phy")]
const RX_TIME_MAX: u16 = coded_time(LENGTH_MAX[0]);
/// The least effective time on the air of LE Coded, each way: 2704 us, 27
/// octets with a MIC with S=8 (Core, Vol 6, Part B, 4.5.10; Zephyr's
/// `PDU_DC_PAYLOAD_TIME_MIN_CODED`).
#[cfg(feature = "coded-phy")]
const CODED_TIME_MIN: u16 = coded_time(LENGTH_DEFAULT[0]);
/// Length of a message integrity check: [`crypto::MIC_LEN`] as an index.
const MIC_LEN: usize = usize::from(crypto::MIC_LEN);
/// Connection parameter change at an instant.
const OP_CONNECTION_UPDATE_IND: u8 = 0x00;
/// Channel map change at an instant.
const OP_CHANNEL_MAP_IND: u8 = 0x01;
/// Connection termination.
const OP_TERMINATE_IND: u8 = 0x02;
/// Encryption request.
const OP_ENC_REQ: u8 = 0x03;
/// Encryption response.
const OP_ENC_RSP: u8 = 0x04;
/// Start of encryption request.
const OP_START_ENC_REQ: u8 = 0x05;
/// Start of encryption response.
const OP_START_ENC_RSP: u8 = 0x06;
/// Answer to an unsupported control PDU.
const OP_UNKNOWN_RSP: u8 = 0x07;
/// Feature exchange request from the central.
const OP_FEATURE_REQ: u8 = 0x08;
/// Feature exchange response.
const OP_FEATURE_RSP: u8 = 0x09;
/// Version exchange.
const OP_VERSION_IND: u8 = 0x0C;
/// Request to pause encryption for a key refresh.
const OP_PAUSE_ENC_REQ: u8 = 0x0A;
/// Answer to [`OP_PAUSE_ENC_REQ`], from both sides.
const OP_PAUSE_ENC_RSP: u8 = 0x0B;
/// Rejection of a procedure.
const OP_REJECT_IND: u8 = 0x0D;
/// Request to change the transmit power, with the sender's.
const OP_POWER_CONTROL_REQ: u8 = 0x23;
/// Answer to [`OP_POWER_CONTROL_REQ`].
const OP_POWER_CONTROL_RSP: u8 = 0x24;
/// Report of a change of the own transmit power.
const OP_POWER_CHANGE_IND: u8 = 0x25;
/// Feature exchange started by the peripheral.
const OP_PERIPHERAL_FEATURE_REQ: u8 = 0x0E;
/// Connection parameter request, from either side.
const OP_CONNECTION_PARAM_REQ: u8 = 0x0F;
/// Answer to [`OP_CONNECTION_PARAM_REQ`].
const OP_CONNECTION_PARAM_RSP: u8 = 0x10;
/// Rejection of a procedure, naming its opcode.
const OP_REJECT_EXT_IND: u8 = 0x11;
/// Ping request.
const OP_PING_REQ: u8 = 0x12;
/// Ping response.
const OP_PING_RSP: u8 = 0x13;
/// Data length request.
const OP_LENGTH_REQ: u8 = 0x14;
/// Data length response.
const OP_LENGTH_RSP: u8 = 0x15;
/// PHY preferences, starting the PHY update procedure.
const OP_PHY_REQ: u8 = 0x16;
/// PHY preferences answering [`OP_PHY_REQ`].
const OP_PHY_RSP: u8 = 0x17;
/// PHY change at an instant.
const OP_PHY_UPDATE_IND: u8 = 0x18;
/// PHYs this side prefers for both directions: LE 2M where the radio has
/// it.
const PREFERRED_PHYS: u8 = if chip::PHY_2M { 0x02 } else { 0x01 };
/// Interval of the connection statistics log.
const REPORT_INTERVAL_US: Micros = Micros(10_000_000);
/// Time the radio executor gets to make progress around a connection event
/// before [`health::healthy`] turns false, in seconds, on top of a planned
/// sleep through skipped events ([`progress_seconds`]).
const PROGRESS_SECONDS: u32 = 10;
/// No received anchor yet since the last report: no deviation, no widening.
const NO_DRIFT: (i32, Micros) = (0, Micros::ZERO);
/// Header bit: more data follows.
const MD: u8 = 0x10;
/// Queued PDUs.
const QUEUE_LEN: usize = 4;
/// Places of the queue that answers to the central's control PDUs leave
/// free, for a PDU this side queues on its own: our `LL_START_ENC_REQ`
/// behind the `LL_ENC_RSP` that answered the central's request, the
/// termination the host asks for, or the deferred answer to a parameter
/// request. A central that withholds its acknowledgements but keeps
/// sending control PDUs has them refused before the queue fills up
/// ([`Connection::prepare_room`]); the queue ending the link when it is
/// full anyway ([`Connection::enqueue`]) is the last resort.
const QUEUE_RESERVE: usize = 1;
/// Extra listening before the earliest expected packet.
const RX_MARGIN_US: Micros = Micros(30);
/// Extra listening after the latest expected access address.
const RX_TAIL_US: Micros = Micros(30);
/// Extra listening after the latest expected access address on LE Coded,
/// 51 us: [`RX_TAIL_US`] and the 21 us, rounded up, by which the receive
/// chain of S=8, 29.6 us, is longer than that of LE 1M, 9.4 us. The access
/// address event comes the receive chain's delay after the bits on the
/// air, and the tail leaves about 20 us beyond LE 1M's. Zephyr's
/// `lll_peripheral.c` adds the delay of the receive PHY with S=8 to the
/// timeout of the first packet: `hcto += radio_rx_chain_delay_get(lll->phy_rx,
/// PHY_FLAGS_S8);`.
#[cfg(feature = "coded-phy")]
const RX_TAIL_CODED_US: Micros = Micros(
    RX_TAIL_US.0.strict_add(chip::rx_chain_ns(Phy::CodedS8).strict_sub(chip::rx_chain_ns(Phy::M1)).div_ceil(1000)),
);
/// Microseconds per 10 ms unit.
const UNIT_10MS_US: u32 = 10_000;
/// Microseconds per 1.25 ms unit.
const UNIT_1250_US: u32 = 1250;
/// Version exchange payload: Bluetooth 5.2, the first with LE power
/// control, no company, subversion 0.
pub(crate) const VERSION: [u8; 5] = [0x0B, 0xFF, 0xFF, 0x00, 0x00];
/// Fixed part of the window widening in microseconds.
const WIDENING_FIXED_US: Micros = Micros(16);
/// Interframe space.
const T_IFS_US: Micros = Micros(150);
/// Time left before the next event for processing the packets of this one.
const EVENT_GUARD_US: Micros = Micros(500);
/// Received control PDUs held for processing after the event.
const RX_SLOTS: usize = 3;
/// Connection events whose first exchange is logged, from the first.
const TRACE_EVENTS: u16 = 8;
/// Control PDUs sent or acknowledged per event that the log shows.
const TRACE_CONTROLS: usize = 4;
/// Time preparing the next PDU again may take, copy and sealing included,
/// after the host woke the sleep before an event, on top of [`SETUP_US`].
const PREPARE_AGAIN_US: Micros = Micros(200);
/// Time that has to remain until the radio's start for preparing the next
/// PDU once TIMER0 restarted for the event, where the chip does
/// ([`chip::PREPARE_AFTER_RESTART`]): the preparation, 100 us, and the
/// radio's setup after it, 100 us. TIMER0 restarts [`SETUP_US`] before the
/// start, so a crystal that comes up more than about 100 us after the
/// restart leaves the data for the next event.
const PREPARE_LATE_US: Micros = Micros(200);
// A crystal up to 70 us late still leaves the time.
const _: () =
    assert!(SETUP_US >= PREPARE_LATE_US.0.strict_add(70), "a crystal up to 70 us late no longer leaves the time");
/// Acceptable power reduction when no packet has been measured yet.
const UNKNOWN_REDUCTION: u8 = 0xFF;
/// Error code: different transaction collision, another procedure with an
/// instant runs.
const ERROR_DIFFERENT_TRANSACTION: u8 = 0x2A;
/// Offset field of a connection parameter request without a preference.
const NO_OFFSET: [u8; 2] = [0xFF, 0xFF];
/// PHYs with a power control of their own: LE 1M and LE 2M, and with the
/// feature `coded-phy` LE Coded with S=8 and with S=2, the PHYs of the power
/// control procedures (Core, Vol 6, Part B, 2.4.2.31).
const POWER_PHYS: usize = if cfg!(feature = "coded-phy") { 4 } else { 2 };

/// Why a connection ended.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum Ended {
    /// A controller error ended the link immediately.
    Error(u8),
    /// The host terminated the connection with this error code.
    Local(u8),
    /// The supervision timeout expired.
    Lost,
    /// The host reset the controller; no disconnection event is emitted.
    Reset,
    /// The central terminated the connection with this error code.
    Terminated(u8),
}

impl Ended {
    /// How the link ended as [`Counters::end`] gives it, `None` after a
    /// reset.
    pub(crate) const fn link_end(self) -> Option<End> {
        match self {
            Self::Error(code) => Some(End::Error(code)),
            Self::Local(code) => Some(End::Local(code)),
            Self::Lost => Some(End::Timeout),
            Self::Reset => None,
            Self::Terminated(code) => Some(End::Remote(code)),
        }
    }
}

/// Counters of a connection.
#[derive(Clone, Copy, Default)]
#[non_exhaustive]
pub struct Stats {
    /// Our PDUs the central acknowledged.
    pub acked:             u32,
    /// Of [`Self::acked`], those with a payload.
    pub acked_data:        u32,
    /// Longest time from the END of a received packet until the answer to
    /// an acknowledgement was in place, in microseconds.
    pub answer_ack_us_max: u32,
    /// Longest time from the END of a received packet until the answer was
    /// in place, in microseconds: the radio reads it about 140 us after the
    /// END on the nRF51.
    pub answer_us_max:     u32,
    /// Packets received with a CRC error.
    pub crc_errors:        u32,
    /// Connection events.
    pub events:            u32,
    /// Acknowledgements answered with an empty PDU although more of ours
    /// waited, as nothing was prepared: a second acknowledgement in one
    /// event where only one PDU is prepared per event.
    pub fallback:          u32,
    /// Answers to an acknowledgement in place only after the radio started
    /// sending: it sent our previous PDU again, with its previous flags.
    pub late_ack:          u32,
    /// Answers without an acknowledgement in place only after the radio
    /// started sending: our PDU went out with its previous flags.
    pub late_noack:        u32,
    /// Radio starts and turnarounds that were set up only after their
    /// time, by a CPU held up past them (interrupt latency, a flash
    /// operation, a long critical section), or that did not come: the
    /// receiver's start at an event, our answer, or the reception after it.
    /// Each counts as that packet lost: an event whose receiver did not
    /// start is missed ([`Self::missed`]), and one whose answer or later
    /// packet did not go ends there.
    pub late_starts:       u32,
    /// Connection events without a packet from the central.
    pub missed:            u32,
    /// Longest preparation of the next PDU between events, copy and
    /// sealing, in microseconds.
    pub prepare_us_max:    u32,
    /// New data PDUs received.
    pub received:          u32,
    /// Packets the central sent again that we had taken: it missed our
    /// answer, or our answer came late. A packet refused for lack of room
    /// comes again as a new one and is not counted.
    pub retx:              u32,
    /// Of [`Self::retx`], those that acknowledged our PDU: the central heard
    /// an answer of ours that did not acknowledge its packet. Each late
    /// answer without an acknowledgement to a packet we took is followed by
    /// one, as the radio sent our PDU with its previous flags (see
    /// [`Self::late_noack`]); only a count beyond `late_noack` points to an
    /// answer the central did not take, such as an echo of its packet.
    pub retx_with_ack:     u32,
    /// Longest time from TIMER0's restart before an event, [`SETUP_US`]
    /// ahead of the radio's start, until that start was programmed, in
    /// microseconds: a late crystal or restart and the radio's setup, and on
    /// the nRF52 chips the preparation of data the host queued while the
    /// crystal started. What it leaves of `SETUP_US` bounds what may still run
    /// after the restart, such as that preparation on the nRF51.
    pub setup_us_max:      u32,
    /// Connection events skipped with peripheral latency.
    pub skipped:           u32,
    /// Receptions the radio wrote into a TX slot, past the longest PDU it
    /// holds: the radio pointed at the slot when a reception started.
    pub slot_overruns:     u32,
}

impl Stats {
    /// Logs the counters of the interframe space answers, after `label`.
    #[cfg(feature = "defmt")]
    #[inline]
    pub fn log_answers(&self, label: defmt::Str) {
        info!(
            "{=istr}: {} retx ({} with ack), {} acked ({} data), {} late ({} on ack), answer max {} us (ack {} us), {} fallback, prepare max {} us, setup max {} us",
            label,
            self.retx,
            self.retx_with_ack,
            self.acked,
            self.acked_data,
            self.late_ack.wrapping_add(self.late_noack),
            self.late_ack,
            self.answer_us_max,
            self.answer_ack_us_max,
            self.fallback,
            self.prepare_us_max,
            self.setup_us_max
        );
    }
}

/// A procedure this side starts once.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Request {
    /// Asked, or answered or refused by the central: nothing more to do.
    Done,
    /// Not asked yet.
    NotStarted,
    /// Asked; the central answers until the deadline.
    Requested(At),
}

/// The side that started a procedure.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Side {
    /// The central.
    Central,
    /// This side.
    Peripheral,
}

/// Who started a termination of this side.
#[derive(Clone, Copy)]
enum Initiator {
    /// The host, with HCI Disconnect: the link ends as terminated by the
    /// local host.
    Host,
    /// The link layer itself: the link ends with the termination's error
    /// code.
    LinkLayer,
}

/// How far the termination of this side got.
#[derive(Clone, Copy, Eq)]
#[derive_const(PartialEq)]
enum Termination {
    /// The central acknowledged our `LL_TERMINATE_IND`.
    Acknowledged,
    /// Our `LL_TERMINATE_IND` is queued or on the air.
    Queued,
    /// Not queued yet: an encryption procedure keeps it back
    /// ([`Phase::consistent`]).
    Waiting,
}

/// Where the next packet from the central is expected.
#[derive(Clone, Copy)]
enum Expect {
    /// At the anchor `interval` after the last one.
    Anchor,
    /// Within a transmit window: start time of the first packet, and size.
    Window {
        /// Earliest packet start.
        start: At,
        /// Window length.
        size:  Micros,
    },
}

/// Data length extension (Core, Vol 6, Part B, 4.5.10): the longest payload
/// in octets and its time on the air in microseconds, each way.
#[derive(Clone, Copy)]
struct DataLength {
    /// What the central knows this side may send: the defaults until an
    /// `LL_LENGTH_RSP` of ours was acknowledged or the central answered our
    /// `LL_LENGTH_REQ`. Longer packets than announced are never sent.
    announced_tx: [u16; 2],
    /// What the host lets this side send.
    local_tx:     [u16; 2],
    /// What this side offered in its last `LL_LENGTH_REQ` or `LL_LENGTH_RSP`,
    /// until the central took it.
    offered_tx:   Option<[u16; 2]>,
    /// What the central receives, as it said.
    peer_rx:      [u16; 2],
    /// What the central sends, as it said.
    peer_tx:      [u16; 2],
    /// Effective values last reported to the host: transmit octets and
    /// time, receive octets and time.
    reported:     [u16; 4],
    /// The least effective time each way, transmit and receive, on the PHY
    /// of that direction ([`time_floor`]).
    #[cfg(feature = "coded-phy")]
    time_floor:   [u16; 2],
    /// Whether the central answered our `LL_LENGTH_REQ` as unknown.
    unsupported:  bool,
}

impl DataLength {
    /// Effective transmit octets and time and receive octets and time.
    #[cfg(not(feature = "coded-phy"))]
    const fn effective(&self) -> [u16; 4] {
        let [default_octets, default_time] = LENGTH_DEFAULT;
        let [max_octets, max_time] = LENGTH_MAX;
        // A host that lowers its length takes effect at once: shorter packets
        // are always allowed.
        [
            self.local_tx[0].min(self.announced_tx[0]).min(self.peer_rx[0]),
            self.local_tx[1].min(self.announced_tx[1]).min(self.peer_rx[1]).max(default_time),
            max_octets.min(self.peer_tx[0]).max(default_octets),
            max_time.min(self.peer_tx[1]).max(default_time),
        ]
    }

    /// Effective transmit octets and time and receive octets and time, each
    /// time at least the least of its direction's PHY ([`Self::time_floor`]),
    /// as Core, Vol 6, Part B, 4.5.10 computes them, and Zephyr's
    /// `ull_dle_update_eff_tx` and `ull_dle_update_eff_rx`: `MAX(MIN(local,
    /// remote), min_eff_time)`.
    #[cfg(feature = "coded-phy")]
    const fn effective(&self) -> [u16; 4] {
        let [default_octets, _] = LENGTH_DEFAULT;
        let [max_octets, _] = LENGTH_MAX;
        let [tx_floor, rx_floor] = self.time_floor;
        // A host that lowers its length takes effect at once: shorter packets
        // are always allowed.
        [
            self.local_tx[0].min(self.announced_tx[0]).min(self.peer_rx[0]),
            self.tx_time(tx_floor),
            max_octets.min(self.peer_tx[0]).max(default_octets),
            RX_TIME_MAX.min(self.peer_tx[1]).max(rx_floor),
        ]
    }

    /// The defaults until the procedure ran, with what the host lets this
    /// side send.
    const fn new(local_tx: [u16; 2]) -> Self {
        let [octets, time] = LENGTH_DEFAULT;
        Self {
            announced_tx: LENGTH_DEFAULT,
            local_tx,
            offered_tx: None,
            peer_rx: LENGTH_DEFAULT,
            peer_tx: LENGTH_DEFAULT,
            reported: [octets, time, octets, time],
            #[cfg(feature = "coded-phy")]
            time_floor: [time_floor(Phy::M1); 2],
            unsupported: false,
        }
    }

    /// Makes the values this side offered effective: the central answered
    /// our request, or acknowledged our response.
    const fn offer_taken(&mut self) {
        if let Some(offered) = self.offered_tx.take() {
            self.announced_tx = offered;
        }
    }

    /// The payload of `LL_LENGTH_REQ` and `LL_LENGTH_RSP`: the longest
    /// supported reception and what this side may send, which becomes
    /// effective once the central took it.
    fn pdu(&mut self, code: u8) -> [u8; 9] {
        self.offered_tx = Some(self.local_tx);
        let [max_octets, _] = LENGTH_MAX;
        let max_time = RX_TIME_MAX;
        let [tx_octets, tx_time] = self.local_tx;
        let [[max_octets0, max_octets1], [max_time0, max_time1], [tx_octets0, tx_octets1], [tx_time0, tx_time1]] =
            [max_octets, max_time, tx_octets, tx_time].map(u16::to_le_bytes);
        [code, max_octets0, max_octets1, max_time0, max_time1, tx_octets0, tx_octets1, tx_time0, tx_time1]
    }

    /// Takes the central's values from its `LL_LENGTH_REQ` or `LL_LENGTH_RSP`,
    /// within the specification's range.
    fn take_peer(&mut self, params: &[u8]) {
        let Some([rx_octets0, rx_octets1, rx_time0, rx_time1, tx_octets0, tx_octets1, tx_time0, tx_time1]) =
            field::<8>(params, 0)
        else {
            return;
        };
        let rx_octets = u16::from_le_bytes([rx_octets0, rx_octets1]);
        let rx_time = u16::from_le_bytes([rx_time0, rx_time1]);
        let tx_octets = u16::from_le_bytes([tx_octets0, tx_octets1]);
        let tx_time = u16::from_le_bytes([tx_time0, tx_time1]);
        let [default_octets, default_time] = LENGTH_DEFAULT;
        let octets = |value: u16| value.clamp(default_octets, LENGTH_MAX[0]);
        let time = |value: u16| value.clamp(default_time, LENGTH_TIME_MAX);
        self.peer_rx = [octets(rx_octets), time(rx_time)];
        self.peer_tx = [octets(tx_octets), time(tx_time)];
    }

    /// Effective transmit time on a PHY whose least effective time is
    /// `floor`.
    #[cfg(feature = "coded-phy")]
    const fn tx_time(&self, floor: u16) -> u16 {
        self.local_tx[1].min(self.announced_tx[1]).min(self.peer_rx[1]).max(floor)
    }
}

/// A central's connection parameter request waiting for an answer.
#[derive(Clone, Copy)]
struct RemoteRequest {
    /// Whether the host was asked, and until when it may answer.
    asked:  Option<At>,
    /// The request's parameters, whose offsets the response repeats.
    params: [u8; 23],
}

impl RemoteRequest {
    /// Whether the request moves the anchor points alone: its longest
    /// interval, its latency and its timeout are those in `current`, and
    /// only its periodicity, reference event and offsets ask for anything.
    /// Such a request never goes to the host (Core, Vol 6, Part B, 5.1.7.2);
    /// Zephyr compares the same fields (`cu_have_params_changed` in
    /// `ull_llcp_conn_upd.c`).
    const fn anchor_only(&self, current: ConnectionParams) -> bool {
        let [_, _, max0, max1, latency0, latency1, timeout0, timeout1, ..] = self.params;
        u16::from_le_bytes([max0, max1]) == current.interval
            && u16::from_le_bytes([latency0, latency1]) == current.latency
            && u16::from_le_bytes([timeout0, timeout1]) == current.timeout
    }

    /// The interval range, latency and timeout the central asks for: the
    /// first four fields, each least significant octet first.
    fn range(&self) -> ParamRange {
        // Read as one value: the eight octets bound one by one made
        // `drive_host` about 110 bytes larger.
        let (&octets, _) = self.params.split_array_ref::<8>();
        let fields = u64::from_le_bytes(octets);
        ParamRange::new(
            fields.truncate(),
            fields.unbounded_shr(16).truncate(),
            fields.unbounded_shr(32).truncate(),
            fields.unbounded_shr(48).truncate(),
        )
    }
}

/// A PDU of ours the central acknowledged, as the answer within the
/// interframe space saw it.
#[derive(Clone, Copy)]
struct Acked {
    /// Its kind.
    kind:   TxKind,
    /// Its first payload octet: the opcode of a control PDU.
    opcode: u8,
}

/// The answer to a packet from the central, as decided within the
/// interframe space, for the work after it.
#[derive(Clone, Copy)]
struct Decision {
    /// Our PDU the packet acknowledged, if it did.
    acked:     Option<Acked>,
    /// The central's header, if the packet had a valid CRC.
    central:   Option<u8>,
    /// Whether the packet was one the central sent before.
    duplicate: bool,
    /// Whether the acknowledgement was answered with an empty PDU although
    /// more of ours waited.
    fallback:  bool,
    /// What follows the answer.
    follow:    Follow,
    /// Whether the packet left our PDU unacknowledged on a link that
    /// already received, which counts as a loss for the power control.
    nacked:    bool,
}

/// What follows an answer within the interframe space.
#[derive(Clone, Copy)]
struct Follow {
    /// The MD flag of the answer.
    md:   bool,
    /// Whether the event goes on after the answer.
    more: bool,
}

/// The acknowledgement scheme of the link (Core, Vol 6, Part B, 4.5.9),
/// as the interframe space reads it.
#[derive(Clone, Copy)]
struct Sequence {
    /// Next expected sequence number.
    nesn:     bool = false,
    /// Whether the received PDU is new and has to be processed.
    received: bool = false,
    /// Sequence number of the PDU on the air.
    sn:       bool = false,
}

/// Largest times since the last report, in microseconds.
#[derive(Clone, Copy, Default)]
struct Peaks {
    /// Answer in place after the END.
    answer:     Micros,
    /// Answer to an acknowledgement in place after the END.
    answer_ack: Micros,
    /// Preparation of the next PDU.
    prepare:    Micros,
}

/// Room for new packets from the central, counted before the event, so the
/// answer need not ask the host.
#[derive(Clone, Copy)]
struct Room {
    /// Data PDUs the host can take: none while it waits for the link's
    /// start.
    acl:     u8,
    /// Control PDUs that can wait for processing after the event and whose
    /// answers find room in the queue towards the air.
    control: u8,
}

/// A received PDU in plain text, waiting to be processed.
#[derive(Clone, Copy)]
struct Pending {
    /// Header and payload.
    bytes:     [u8; DATA_HEADER_LEN.strict_add(CONTROL_PAYLOAD_MAX)],
    /// Whether it came encrypted.
    encrypted: bool,
}

/// A PDU waiting to be sent.
#[derive(Clone, Copy)]
struct Queued {
    /// Payload.
    data: [u8; CONTROL_PAYLOAD_MAX],
    /// Payload length.
    len:  u8,
    /// Logical link identifier.
    llid: Llid,
}

/// Kind of the PDU being sent.
#[derive(Clone, Copy, Eq)]
#[derive_const(PartialEq)]
enum TxKind {
    /// The last fragment of ACL data from the host.
    Acl,
    /// A fragment of ACL data from the host with more to follow.
    AclPart,
    /// LL control PDU.
    Control,
    /// Empty PDU.
    Empty,
    /// Termination requested by the host.
    Terminate,
}

/// A data PDU in RAM as the radio and the CCM read it: header, length, the
/// S1 byte, payload and MIC, in the first [`DATA_BUFFER_LEN`] octets. A whole
/// [`PacketBuffer`], as the radio points at it while a reception may start
/// (see [`Connection::exchange`]).
type Packet = PacketBuffer;

/// Where a prepared PDU comes from, which committing it takes it from.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Source {
    /// A fragment of the host's packet in [`Connection::acl`], ending at
    /// octet `end`, the packet's last if `last`.
    Acl {
        /// Octets of the packet sent with this fragment.
        end:  u8,
        /// Whether the fragment ends the packet.
        last: bool,
    },
    /// Nothing: an empty PDU.
    Empty,
    /// The first PDU of the control queue.
    Queue,
}

/// A PDU to send, in plain text and, on an encrypted link, sealed.
#[derive(Clone, Copy)]
struct TxSlot {
    /// Whether [`Self::sealed`] goes on the air: set when it is prepared, so
    /// a retransmission keeps the packet counter it was given, or stays
    /// plain.
    encrypted: bool,
    /// Kind of the PDU.
    kind:      TxKind,
    /// The PDU in plain text; the header flags are patched here when it
    /// goes out plain.
    plain:     Packet,
    /// The PDU as the CCM sealed it; the header flags are patched here when
    /// it goes out encrypted.
    sealed:    Packet,
    /// Where it comes from.
    source:    Source,
}

/// Control PDUs this side committed or the central acknowledged in an
/// event, and the first exchange of the event, kept for the log after it.
#[derive(Clone, Copy, Default)]
struct Trace {
    /// Opcodes of control PDUs committed (`true`) or acknowledged
    /// (`false`), in order.
    controls: [(bool, u8); TRACE_CONTROLS],
    /// Number of entries in [`Self::controls`].
    count:    u8,
    /// The first exchange: the central's header, ours, and whether ours
    /// came too late.
    first:    Option<(u8, u8, bool)>,
}

/// Connection parameters taking effect at an instant.
#[derive(Clone, Copy)]
struct Update {
    /// Event counter at which they take effect.
    instant:    u16,
    /// New interval.
    interval:   Micros,
    /// New peripheral latency in events.
    latency:    u16,
    /// New parameters in link layer units.
    params:     ConnectionParams,
    /// Whether the update answers a request of the host, which then learns
    /// of it even without a change.
    requested:  bool,
    /// New supervision timeout.
    timeout:    Micros,
    /// Transmit window offset.
    win_offset: Micros,
    /// Transmit window size.
    win_size:   Micros,
}

/// What an answer within the interframe space came to
/// ([`Connection::respond`]).
#[derive(Clone, Copy)]
struct Answered {
    /// Whether the answer was in place only after the radio had started
    /// sending it.
    late:   bool,
    /// Whether the event goes on after the answer.
    more:   bool,
    /// How the turnaround after the answer went. On the nRF51 the answer
    /// sets it; on the nRF52 chips the exchange does, once TIMER1 started
    /// the answer, and it is [`Turn::InTime`] here.
    turned: Turn,
}

/// The receive window of an event: when the radio starts, and the latest
/// time at which the central's access address can arrive.
#[derive(Clone, Copy)]
struct Window {
    /// Radio start.
    enable: At,
    /// Latest time of the access address.
    latest: At,
}

/// An established connection.
pub struct Connection {
    /// Fatal controller error; no further packets may be sent.
    abort:                  Option<u8> = None,
    /// The host's ACL packet being sent in fragments, and its octets sent.
    acl:                    Option<(AclOut, u8)>,
    /// Access address time of the last received packet.
    anchor:                 At,
    /// Event counter of [`Self::anchor`].
    anchor_counter:         u16 = 0,
    /// Transmit power level the central last learned, per PHY.
    announced_power:        [usize; POWER_PHYS],
    /// The central's features, once known.
    central_features:       Option<[u8; 8]>,
    /// Procedures of ours the central answered with `LL_UNKNOWN_RSP`
    /// ([`LACKS_PARAM_REQUESTS`], [`LACKS_FEATURE_EXCHANGE`],
    /// [`LACKS_PHY_UPDATE`]): it does not have them, whatever its features
    /// say, so they are not asked again on the link and the host's requests
    /// for them complete at once with Unsupported Remote Feature (0x1A). For
    /// the parameter request and the PHY update that is as Zephyr masks such
    /// a feature out of the features it uses (`feature_unmask_features`);
    /// Zephyr asks for the feature exchange again, which a central without it
    /// would refuse again on the same link, so here it is not. The data
    /// length update keeps its own mark ([`DataLength::unsupported`]).
    central_lacks:          u8 = 0,
    /// Channel map update and its instant.
    channel_update:         Option<(UsedChannels, u16)>,
    /// The coding this side sends with on LE Coded.
    #[cfg(feature = "coded-phy")]
    coding:                 Coding,
    /// ACL packets acknowledged and not yet reported to the host.
    completed:              u16 = 0,
    /// Counter of the next connection event.
    counter:                u16 = 0,
    /// Which slot holds the PDU on the air: the second if set.
    cur:                    bool = false,
    /// Largest deviation of a received anchor from its expected time since
    /// the last report in microseconds, and the window widening it was
    /// received with.
    drift:                  (i32, Micros),
    /// The same since the start of the link, up to the last report.
    drift_max:              (i32, Micros),
    /// Link encryption.
    encryption:             Encryption,
    /// Outcome of an encryption procedure retained until the host event
    /// queue has room: its status, whether the link is encrypted, and
    /// whether it refreshed the key. It is taken with the procedure it ends,
    /// so a later procedure cannot change how it is reported.
    encryption_change:      Option<(u8, bool, bool)>,
    /// Deadline for accepting the first packet of a new connection.
    establishment_deadline: Option<At>,
    /// Air time of another exchange after an answer, at the current
    /// lengths, computed before the event.
    exchange_budget_us:     Micros = Micros::ZERO,
    /// Where the next packet is expected.
    expect:                 Expect,
    /// Rejected feature query awaiting host notification.
    feature_error:          Option<u8> = None,
    /// The feature exchange this side starts.
    features_request:       Request = Request::NotStarted,
    /// Until when no connection event is skipped: the first second of the
    /// link, and a while after each PDU with a payload either way.
    hold_until:             Option<At>,
    /// Channel selection.
    hopping:                Hopping,
    /// PHY preferences requested by the host until completion.
    host_phy:               Option<[u8; 2]>,
    /// Host queries pending completion.
    host_queries:           u8 = 0,
    /// Connection interval.
    interval:               Micros,
    /// Encryption starts the link completed, a first start and each key
    /// refresh: the key generation that received data is stamped with
    /// ([`crate::link::AclIn::key`]), so that a host can tell data received
    /// under an earlier key, or none, from data under the key an
    /// encryption event announces.
    key_generation:         u32 = 0,
    /// Time the last valid packet was received.
    last_valid:             At,
    /// Whether our last answer was in place only after the radio started
    /// sending it: a missing acknowledgement that follows is ours.
    late_answer:            bool = false,
    /// Crystal restarts the clock had counted when the link started.
    late_start:             u32 = 0,
    /// Peripheral latency in events.
    latency:                u16,
    /// Data length extension state.
    length:                 DataLength,
    /// The data length procedure this side starts.
    length_request:         Request = Request::NotStarted,
    /// Used data channels.
    map:                    UsedChannels,
    /// Status for the connection parameter requests that were part of the
    /// host's answer, once the central's request ended without an update.
    merged_outcome:         Option<u8> = None,
    /// Whether the free slot holds a prepared PDU to send next.
    next_ready:             bool = false,
    /// Transmit PHY to apply with the next PHY instant.
    next_tx_phy:            Phy,
    /// Ordered host notifications retained while its queue is full.
    notifications:          [Option<Event>; RETAINED_EVENTS],
    /// Deadline of the host's connection parameter request, while it runs.
    param_request:          Option<At> = None,
    /// Status of the host's connection parameter request to report when it
    /// ended without an update: a failure, or success for parameters already
    /// in place.
    param_status:           Option<u8> = None,
    /// Pending connection parameter update.
    param_update:           Option<Update>,
    /// Time of the last packet with a valid MIC, once encrypted, and
    /// whether a ping asked for one since.
    payload_timer:          Option<(At, bool)>,
    /// Largest answer and preparation times since the last report.
    peaks:                  Peaks,
    /// Received packets with a payload, in order, waiting for processing
    /// after the event.
    pending:                Ring<Pending, RX_SLOTS>,
    /// PHY both ways.
    phy:                    Phy,
    /// The PHY update this side asks for.
    phy_request:            Request = Request::NotStarted,
    /// The side that started the running PHY procedure: the central's
    /// `LL_PHY_REQ` takes the place of ours, and an `LL_UNKNOWN_RSP` naming
    /// `LL_PHY_REQ` then answers nothing of ours, while an
    /// `LL_REJECT_EXT_IND` naming it ends nothing of the central's procedure.
    phy_started_by:         Side = Side::Peripheral,
    /// PHY procedure completion awaiting notification.
    phy_status:             Option<u8> = None,
    /// PHY change and its instant.
    phy_update:             Option<(Phy, u16)>,
    /// The PHYs, as a link layer PHY bit field, the running PHY procedure
    /// may move this side's transmissions to at its instant and that may
    /// take fewer octets in their effective time than the PHY this side
    /// sends on ([`Self::expect_tx_phys`]): from our `LL_PHY_REQ` or
    /// `LL_PHY_RSP` that offers them, or the central's `LL_PHY_UPDATE_IND`
    /// that names one, until the instant or the procedure's end. The PDUs
    /// prepared meanwhile fit each one's effective time as well
    /// ([`Self::tx_payload_max`]), as one unacknowledged at the instant goes
    /// out again on the PHY the update names.
    phys_ahead:             u8 = 0,
    /// Response deadline of our `LL_PING_REQ` (Core, Vol 6, Part B, 5.2).
    ping_request:           Option<At> = None,
    /// Transmit power control, per PHY.
    power:                  [PowerControl; POWER_PHYS],
    /// PHYs for which the central asked for power control, as the bits of
    /// [`Phy::power_bit`].
    power_reporting:        u8 = 0,
    /// PHY preference for this connection.
    preferred_phys:         [u8; 2],
    /// Deadline of the current encryption procedure, if any.
    procedure_deadline:     Option<At> = None,
    /// PDUs waiting to be sent.
    queue:                  Ring<Queued, QUEUE_LEN>,
    /// What the receptions came to since the last report.
    reception:              Reception,
    /// A central's connection parameter request waiting for an answer.
    remote_request:         Option<RemoteRequest>,
    /// Deadline of the central's connection parameter request we answered,
    /// until its `LL_CONNECTION_UPDATE_IND` or rejection.
    remote_update:          Option<At> = None,
    /// Time of the next statistics log.
    report_at:              At,
    /// Counters and crystal restarts at the last statistics log.
    reported:               (Stats, u32),
    /// Room for new packets from the central in the coming event.
    room:                   Room,
    /// Decrypted received PDU.
    rx_plain:               crypto::Decrypted,
    /// Sum of both sleep clock accuracies in ppm.
    sca_ppm:                u32,
    /// The sequence numbers both ways, and whether the received PDU is new.
    seq:                    Sequence,
    /// Events skipped in a row.
    skipped:                u16 = 0,
    /// The PDU on the air until acknowledged, in the second slot if set,
    /// and the next one prepared in the other.
    slots:                  (TxSlot, TxSlot),
    /// Counters.
    stats:                  Stats,
    /// Termination requested by the host or started by the link layer
    /// ([`Self::terminate_by`]), and how far it got.
    terminate:              Option<(u8, Termination)>,
    /// Who started `terminate`.
    terminate_by:           Initiator = Initiator::Host,
    /// Local termination cannot be prolonged by incoming keepalive packets.
    terminate_deadline:     Option<At> = None,
    /// Termination received from the central.
    terminated:             Option<u8> = None,
    /// Supervision timeout.
    timeout:                Micros,
    /// Control PDUs and the first exchange of the event, for the log.
    trace:                  Trace,
    /// Kind of the PDU on the air.
    tx_kind:                TxKind = TxKind::Empty,
    /// Transmit PHY, independent of the receive PHY.
    tx_phy:                 Phy,
    /// Parameter update events still owed to the host beyond
    /// the retained notifications, with their status and parameters.
    updates_owed:           (u8, u8, ConnectionParams),
    /// Remote version, retained once our only version response is queued.
    version:                Option<[u8; 5]>,
    /// Version procedure state, including its response deadline.
    version_request:        Request = Request::NotStarted,
}

impl Connection {
    /// Takes the acknowledgement of our PDU, within the interframe space:
    /// sends the prepared PDU next, or an empty one if none is prepared. A
    /// retransmission of the central acknowledges too (Core, Vol 6, Part B,
    /// 4.5.9). Returns what was acknowledged and whether the empty PDU stands
    /// in for more that waits.
    const fn ack_fast(&mut self, header: u8) -> (Option<Acked>, bool) {
        if (header & NESN != 0) == self.seq.sn {
            return (None, false);
        }
        self.seq.sn = !self.seq.sn;
        let acked = Acked { kind: self.tx_kind, opcode: self.current().plain.0[DATA_HEADER_LEN] };
        if self.next_ready {
            self.commit_next();
            return (Some(acked), false);
        }
        let waits = !self.queue.is_empty() || (self.acl.is_some() && self.encryption.phase.is_idle());
        self.commit_empty();
        (Some(acked), waits)
    }

    /// What an acknowledgement of our PDU completes, after the answer: the
    /// host's packet, a termination or a length response, and the hold of
    /// the latency after a payload other than LE Ping's.
    const fn after_ack(&mut self, acked: Acked) {
        self.stats.acked = self.stats.acked.wrapping_add(1);
        if acked.kind != TxKind::Empty {
            self.stats.acked_data = self.stats.acked_data.wrapping_add(1);
            if !(acked.kind == TxKind::Control && is_ping(acked.opcode)) {
                self.hold_latency_from(self.last_valid);
            }
        }
        match acked.kind {
            TxKind::Acl => self.completed = self.completed.saturating_add(1),
            TxKind::Terminate => {
                if let Some((reason, Termination::Queued)) = self.terminate {
                    self.terminate = Some((reason, Termination::Acknowledged));
                }
            },
            TxKind::Control if acked.opcode == OP_LENGTH_RSP => self.length.offer_taken(),
            TxKind::AclPart | TxKind::Control | TxKind::Empty => {},
        }
        if matches!(acked.kind, TxKind::Control | TxKind::Terminate) {
            self.trace.control(false, acked.opcode);
        }
    }

    /// The work of an answer once it is in place: the signal strength, the
    /// received packet for the host or for after the event, what an
    /// acknowledgement completes, a loss for the power control, and the
    /// counters. `sample` is the signal strength read before `late`, whether
    /// the radio had started sending our answer, and `answer_us` how long
    /// after the END the answer was in place. The sample of a late answer is
    /// dropped, for the power control and the receiver's counts: our own
    /// packet's access address may have measured it.
    fn after_answer(
        &mut self,
        decision: Decision,
        rx: &PacketBuffer,
        (sample, late, answer_us): (Option<u8>, bool, Micros),
        shared: &Shared,
    ) {
        let signal = if late { None } else { sample };
        self.reception.heard(self.phy, signal);
        if decision.central.is_some()
            && let Some(rssi) = signal
        {
            for_phy_mut(&mut self.power, self.tx_phy).on_packet(rssi);
        }
        if self.seq.received {
            self.stash(rx, self.encryption.phase.rx_on(), shared);
        }
        if let Some(acked) = decision.acked {
            self.after_ack(acked);
            if matches!(self.tx_kind, TxKind::Control | TxKind::Terminate) {
                let opcode = self.current().plain.0[DATA_HEADER_LEN];
                self.trace.control(true, opcode);
            }
        } else if decision.nacked && !self.late_answer {
            // The central did not hear our last packet, unless it came too
            // late: then the radio resent the one before, and the loss is
            // ours, not the path's.
            for_phy_mut(&mut self.power, self.tx_phy).on_loss();
        } else {
            // Nothing acknowledged, nothing lost.
        }
        self.late_answer = late;
        let acked = decision.acked.is_some();
        if late {
            if acked {
                self.stats.late_ack = self.stats.late_ack.wrapping_add(1);
            } else {
                self.stats.late_noack = self.stats.late_noack.wrapping_add(1);
            }
        }
        self.peaks.answer = self.peaks.answer.max(answer_us);
        self.stats.answer_us_max = self.stats.answer_us_max.max(answer_us.0);
        if acked {
            self.peaks.answer_ack = self.peaks.answer_ack.max(answer_us);
            self.stats.answer_ack_us_max = self.stats.answer_ack_us_max.max(answer_us.0);
        }
        if decision.duplicate {
            self.stats.retx = self.stats.retx.wrapping_add(1);
            if acked {
                self.stats.retx_with_ack = self.stats.retx_with_ack.wrapping_add(1);
            }
        }
        if decision.fallback {
            self.stats.fallback = self.stats.fallback.wrapping_add(1);
        }
        if self.counter < TRACE_EVENTS
            && self.trace.first.is_none()
            && let Some(central) = decision.central
        {
            let ours = self.current().plain.0[0];
            let flags = if self.seq.sn { SN } else { 0 }
                | if self.seq.nesn { NESN } else { 0 }
                | if decision.follow.md { MD } else { 0 };
            self.trace.first = Some((central, (ours & LLID_MASK) | flags, late));
        }
    }

    /// Tells a central that supports power control about a change of the
    /// own transmit power.
    const fn announce_power(&mut self) {
        let level = for_phy_mut(&mut self.power, self.tx_phy).level();
        let top = for_phy_mut(&mut self.power, self.tx_phy).top();
        let supports = self.central_features.is_some_and(const |[_, _, _, _, power, ..]| power & 0x02 != 0);
        let free = self.encryption.phase.is_idle() && self.queue.is_empty();
        if level == *for_phy_mut(&mut self.announced_power, self.tx_phy)
            || !supports
            || !free
            || self.power_reporting & self.tx_phy.power_bit() == 0
        {
            return;
        }
        let before = i32::from(tx_power(*for_phy_mut(&mut self.announced_power, self.tx_phy)));
        let now = tx_power(level);
        let delta: i8 = i32::from(now).saturating_sub(before).saturating_cast();
        self.enqueue(Llid::Control, &[
            OP_POWER_CHANGE_IND,
            self.tx_phy.power_bit(),
            limit_flags(level, top),
            delta.cast_unsigned(),
            now.cast_unsigned(),
        ]);
        *for_phy_mut(&mut self.announced_power, self.tx_phy) = level;
    }

    /// Patches the header flags of the PDU on the air and returns the
    /// buffer the radio sends: the only write within the interframe space
    /// to a buffer the radio may already read, one byte, whose old or new
    /// value are both a valid answer.
    const fn answer_buffer(&mut self, md: bool) -> &mut PacketBuffer {
        let flags = if self.seq.sn { SN } else { 0 } | if self.seq.nesn { NESN } else { 0 } | if md { MD } else { 0 };
        let buffer = self.current_mut().on_air();
        buffer.0[0] = (buffer.0[0] & LLID_MASK) | flags;
        buffer
    }

    /// Applies parameter and channel map updates due at the current event.
    #[inline(never)]
    fn apply_instants(&mut self, shared: &Shared) {
        if let Some((map, instant)) = self.channel_update
            && instant == self.counter
        {
            self.map = map;
            self.channel_update = None;
            info!("channel map updated");
        }
        if let Some((phy, instant)) = self.phy_update
            && instant == self.counter
        {
            // The anchor is the central's access address event, which comes
            // `address_offset_us` after its packet's start on the PHY it is
            // received on: 16 us earlier on LE 2M than on LE 1M, 336 us later
            // on LE Coded. Zephyr expects it per the event's PHY
            // (`addr_us_get(lll->periph.phy_rx_event)` in `lll_conn.c`).
            self.anchor =
                self.anchor.before(Micros(self.phy.address_offset_us())).after(Micros(phy.address_offset_us()));
            #[cfg(feature = "coded-phy")]
            self.follow_phys(phy);
            self.phy = phy;
            self.tx_phy = self.next_tx_phy;
            // The procedure's hold on the PDUs' length ends with it.
            self.phys_ahead = 0;
            shared.set_phys(self.phy.hci(), self.tx_phy.hci());
            self.host_phy = None;
            shared.complete_query(QUERY_PHY);
            self.phy_update = None;
            self.notify(Event::PhyUpdated { rx: phy.hci(), status: STATUS_SUCCESS, tx: self.tx_phy.hci() }, shared);
            #[cfg(not(feature = "coded-phy"))]
            info!("PHY now {}M", phy.hci());
            #[cfg(feature = "coded-phy")]
            info!("PHY now {} in, {} out (HCI: 1 LE 1M, 2 LE 2M, 3 LE Coded)", phy.hci(), self.tx_phy.hci());
        }
        if let Some(update) = self.param_update
            && update.instant == self.counter
        {
            let old_anchor = self.expected_anchor();
            self.expect = Expect::Window {
                start: old_anchor.before(Micros(self.phy.address_offset_us())).after(update.win_offset),
                size:  update.win_size,
            };
            let changed =
                self.interval != update.interval || self.latency != update.latency || self.timeout != update.timeout;
            self.interval = update.interval;
            self.latency = update.latency;
            self.timeout = update.timeout;
            // The supervision timer is reset at the instant (Core, Vol 6,
            // Part B, 5.1.1), with the new timeout: measured from the last
            // packet before it, a shorter one could end the link before the
            // new transmit window was searched. Zephyr's peripheral clears
            // its countdown when the update applies (`supervision_expire` in
            // `ull_conn_update_parameters`, `ull_conn.c`). The timer never
            // runs back to before the last packet.
            if old_anchor.ahead_of(self.last_valid).is_some() {
                self.last_valid = old_anchor;
            }
            self.param_update = None;
            // The host learns of updates that change something or that it
            // asked for (Core, Vol 6, Part B, 5.1.1), once per LE Connection
            // Update it sent: its own request, and those that were part of
            // its answer to the central's request this update ends.
            let owed = u8::from(update.requested).saturating_add(shared.take_merged_updates());
            self.complete_updates(owed.max(u8::from(changed)), STATUS_SUCCESS, update.params, shared);
            if update.requested {
                shared.finish_param_request();
            }
            info!("connection interval now {} us", update.interval.0);
        }
    }

    /// Prepares the decryption of the next received packet, if the link is
    /// encrypted. Returns false and ends the link if the counter ran out.
    fn arm_decryption(&mut self, rx: &PacketBuffer) -> bool {
        if !self.encryption.phase.rx_on() {
            return true;
        }
        if !crypto::set_counter(&mut self.encryption.rx_config, self.encryption.rx_counter) {
            self.abort = Some(ERROR_MIC_FAILURE);
            return false;
        }
        let (config, scratch) = (&self.encryption.rx_config, &mut self.encryption.scratch);
        // SAFETY: the configuration, scratch and both buffers live in this
        // connection or are borrowed for the exchange, which ends the
        // decryption with `wait_decrypted`, `stop` or `disarm`.
        unsafe { crypto::arm_decrypt(config, rx, &mut self.rx_plain, scratch, self.phy) }
        true
    }

    /// Asks the central for the host's connection parameters `[min, max,
    /// latency, timeout]` with our `LL_CONNECTION_PARAM_REQ`, answered by
    /// `deadline`, unless they are in place already or the central answered
    /// the procedure as unknown on the link: then the request completes at
    /// once, with success or Unsupported Remote Feature (0x1A).
    fn ask_params(&mut self, [min, max, latency, timeout]: [u16; 4], deadline: At) {
        if self.central_lacks & LACKS_PARAM_REQUESTS != 0 {
            // Made before the host could learn that the central lacks the
            // procedure (`Link::request_params`).
            self.param_status = Some(ERROR_UNSUPPORTED_FEATURE);
            return;
        }
        let current = self.current_params();
        if (min..=max).contains(&current.interval) && latency == current.latency && timeout == current.timeout {
            // Already in place: report success without a procedure.
            self.param_status = Some(STATUS_SUCCESS);
            return;
        }
        let mut request: [u8; 24] = [0; 24];
        let fields = [
            [OP_CONNECTION_PARAM_REQ].as_slice(),
            &min.to_le_bytes(),
            &max.to_le_bytes(),
            &latency.to_le_bytes(),
            &timeout.to_le_bytes(),
            // No preferred periodicity; offsets relative to this event.
            &[0],
            &self.counter.to_le_bytes(),
            &NO_OFFSET,
            &NO_OFFSET,
            &NO_OFFSET,
            &NO_OFFSET,
            &NO_OFFSET,
            &NO_OFFSET,
        ];
        concat_into(&mut request, &fields);
        self.enqueue(Llid::Control, &request);
        self.param_request = Some(deadline);
        info!("asking for connection parameters");
    }

    /// The sleep at `now` through the run of skipped events: its end
    /// ([`Self::batch_until`]) and the progress deadline to arm before it,
    /// in seconds ([`progress_seconds`]).
    fn batch_sleep(&self, now: At, shared: &Shared) -> (At, u32) {
        let until = self.batch_until(now, shared);
        (until, progress_seconds(until.ahead_of(now).unwrap_or(Micros::ZERO)))
    }

    /// Radio start at which one sleep at `now` for the whole run of skipped
    /// events from the current one ends: where the event-by-event loop would
    /// last have woken, at the start of the last skipped event, or of the
    /// first one at or after a deadline the loop top acts on.
    fn batch_until(&self, now: At, shared: &Shared) -> At {
        let last = self.listen_counter().wrapping_sub(1);
        let deadline = self.next_deadline(now, shared);
        self.enable_at(self.first_after(self.counter, last, deadline.before(Micros(1))))
    }

    /// Whether the current event can pass without listening: nothing to send
    /// or acknowledge and no procedure running. As in Zephyr, latency also
    /// stops while a connection or PHY update waits for its instant, so the
    /// anchor is fresh when the timing or the PHY changes. It stops too
    /// while the latency is held: in the first second of the link, a while
    /// after traffic, and while the host holds it, so that a central's
    /// request is answered at the next event. And while our LE Ping waits
    /// for its response, which then arrives within the authenticated
    /// payload timeout however short.
    fn can_skip(&self, now: At, shared: &Shared) -> bool {
        self.hold_until.is_none_or(|until| until.reached_by(now))
            && !shared.latency_held()
            && self.ping_request.is_none()
            && matches!(self.expect, Expect::Anchor)
            && self.param_update.is_none()
            && self.phy_update.is_none()
            && self.tx_kind == TxKind::Empty
            && self.acl.is_none()
            && self.queue.is_empty()
            && self.terminate.is_none()
            && self.encryption.phase.is_idle()
            && self.encryption_change.is_none()
            && self.notifications.iter().all(Option::is_none)
            && !shared.has_acl_out()
    }

    /// Keeps authenticated packets coming (LE Ping): pings the central once
    /// three quarters of the authenticated payload timeout passed without a
    /// packet with a valid MIC, at an event listened at anyway or at the
    /// latest of [`Self::ping_window`], and tells the host when all of it
    /// passed.
    fn check_payload(&mut self, now: At, shared: &Shared) {
        let Some((last, pinged)) = self.payload_timer else { return };
        let timeout = shared.payload_timeout();
        let (due, latest) = self.ping_window(timeout);
        let elapsed = now.since(last);
        if elapsed >= timeout {
            // Retained until the host takes it, once.
            if !self.notifications.contains(&Some(Event::PayloadTimeout)) {
                self.notify(Event::PayloadTimeout, shared);
            }
            self.payload_timer = Some((now, false));
            warn!("authenticated payload timeout expired");
        } else if !pinged
            && self.ping_request.is_none()
            && elapsed >= due
            && (elapsed >= latest || !self.skips(now, shared))
            && self.encryption.phase.is_idle()
            && self.queue.is_empty()
        {
            self.enqueue(Llid::Control, &[OP_PING_REQ]);
            self.payload_timer = Some((last, true));
            self.ping_request = Some(now.after(PROCEDURE_TIMEOUT_US));
        } else {
            // Authenticated traffic is recent enough.
        }
    }

    /// Counts a reception the radio wrote into a TX slot past the longest PDU
    /// the slot holds, [`DATA_BUFFER_LEN`] octets, where nothing else writes,
    /// and clears that part again. Its first words suffice: a reception
    /// fills the buffer from its start. Nothing without `SLOT_GUARD`.
    fn check_slots<const SLOT_GUARD: bool>(&mut self) {
        if !SLOT_GUARD {
            return;
        }
        let mut overruns: u32 = 0;
        for slot in [&mut self.slots.0, &mut self.slots.1] {
            for packet in [&mut slot.plain, &mut slot.sealed] {
                if let Some(tail) = packet.0.get_mut(DATA_BUFFER_LEN..)
                    && tail.iter().take(8).any(|&byte| byte != 0)
                {
                    tail.fill(0);
                    overruns = overruns.saturating_add(1);
                }
            }
        }
        self.stats.slot_overruns = self.stats.slot_overruns.wrapping_add(overruns);
    }

    /// Validates a packet with a valid CRC within the interframe space and
    /// takes a new one if there is room: its NESN is processed apart, by
    /// [`Self::ack_fast`], also for a retransmission. Duplicate payloads use
    /// the previous CCM counter and must not be delivered or consume another
    /// nonce, as in the Core receive sequence and Zephyr. Returns whether it
    /// is a duplicate, or `None` if it ends the link.
    ///
    /// A PDU of the reserved LLID 0b00 is acknowledged and dropped, as
    /// Zephyr drops it (`ull_conn_rx` in `ull_conn.c`); one with a payload
    /// uses its CCM counter on an encrypted link. So is any PDU without
    /// payload, whatever its LLID: a zero-length payload carries no MIC on an
    /// encrypted link (Core, Vol 6, Part B, 2.4), uses no CCM counter and
    /// takes no room, as Zephyr's `isr_rx_pdu` (`lll_conn.c`) acknowledges it
    /// and enqueues only a PDU whose length is not zero: an empty Start never
    /// reaches the host and an empty Control no control procedure, in every
    /// encryption phase.
    const fn classify(&mut self, header: u8, len: u8, mic_ok: bool, address: At) -> Option<bool> {
        let llid = header & LLID_MASK;
        let maximum = ACL_MAX.saturating_add(if self.encryption.phase.rx_on() { MIC_LEN } else { 0 });
        if usize::from(len) > maximum {
            self.abort = Some(ERROR_INVALID_PARAMETERS);
            return None;
        }
        let duplicate = (header & SN != 0) != self.seq.nesn;
        if duplicate && self.encryption.phase.rx_on() {
            self.last_valid = address;
            return Some(true);
        }
        if self.encryption.phase.rx_on() && len != 0 && (usize::from(len) <= MIC_LEN || !mic_ok) {
            self.abort = Some(ERROR_MIC_FAILURE);
            return None;
        }
        // Once the central asked to start or pause encryption, it sends no
        // data until encryption runs again (Core, Vol 6, Part B, 5.1.3), nor
        // a payload of the reserved LLID, which Zephyr ends the link for then
        // too. Data now could be plain text injected into a link the host
        // trusts as encrypted: end the link before acknowledging it. A PDU
        // without payload carries nothing and goes on.
        if llid != Llid::Control.bits() && len != 0 && !self.encryption.phase.is_idle() {
            self.abort = Some(ERROR_MIC_FAILURE);
            return None;
        }
        if self.encryption.phase.rx_on() && len != 0 && self.payload_timer.is_some() {
            self.payload_timer = Some((address, false));
        }
        self.last_valid = address;
        self.establishment_deadline = None;
        if duplicate {
            return Some(true);
        }
        // A control PDU waits for processing after the event; data goes to
        // the host at once and needs room there, counted before the event.
        // A PDU of the reserved LLID or without payload is never delivered
        // and takes none.
        if len != 0 && llid != 0 {
            let room = if llid == Llid::Control.bits() { &mut self.room.control } else { &mut self.room.acl };
            if *room == 0 {
                // No room for it: the central sends it again.
                return Some(false);
            }
            *room = room.saturating_sub(1);
        }
        self.seq.nesn = !self.seq.nesn;
        self.seq.received = true;
        Some(false)
    }

    /// Latest time an event that began at `anchor` may still exchange
    /// packets: the next event's receive window opens no earlier than one
    /// interval later, less its widening and setup.
    const fn close_by(&self, anchor: At) -> At {
        anchor
            .after(self.interval)
            .before(self.widening(self.interval))
            .before(Micros(self.phy.address_offset_us()))
            .before(ramp_up(self.phy))
            .before(RX_MARGIN_US)
            .before(EVENT_GUARD_US)
    }

    /// Makes the free slot an empty PDU and sends it: the answer to an
    /// acknowledgement when nothing is prepared. Within the interframe
    /// space; the slot is not the one the radio points at. Empty PDUs are
    /// never encrypted, also on an encrypted link.
    const fn commit_empty(&mut self) {
        let next = !self.cur;
        let slot = self.slot_mut(next);
        slot.plain.0[..DATA_HEADER_LEN].copy_from_slice(&[Llid::Continuation.bits(), 0, 0]);
        slot.encrypted = false;
        slot.kind = TxKind::Empty;
        slot.source = Source::Empty;
        self.tx_kind = TxKind::Empty;
        self.cur = next;
        self.next_ready = false;
    }

    /// Sends the prepared PDU: takes it off the queue or the host's packet
    /// and uses up its packet counter. Within the interframe space, in a
    /// constant time.
    const fn commit_next(&mut self) {
        let next = !self.cur;
        let slot = self.slot(next);
        let (source, encrypted, kind) = (slot.source, slot.encrypted, slot.kind);
        match source {
            Source::Queue => self.queue.drop_front(),
            Source::Acl { end, last } => {
                if last {
                    self.acl = None;
                } else if let Some(current) = self.acl.as_mut() {
                    current.1 = end;
                } else {
                    // Prepared from the packet, which is still there.
                }
            },
            Source::Empty => {},
        }
        if encrypted {
            self.encryption.tx_counter = self.encryption.tx_counter.saturating_add(1);
        }
        self.tx_kind = kind;
        self.cur = next;
        self.next_ready = false;
    }

    /// Sends `count` `Event::ParamsUpdated` events with `status` and
    /// `params`: the first retained until delivered, any further one if the
    /// host has room.
    fn complete_updates(&mut self, count: u8, status: u8, params: ConnectionParams, shared: &Shared) {
        if count == 0 {
            return;
        }
        self.notify(Event::ParamsUpdated { params, status }, shared);
        // Further events follow the retained ones as the host makes room.
        let (owed, _, _) = self.updates_owed;
        self.updates_owed = (owed.saturating_add(count.saturating_sub(1)), status, params);
        self.flush_notifications(shared);
    }

    /// Counts a radio start or a turnaround that was set up only after its
    /// time, or did not come ([`Stats::late_starts`]).
    const fn count_late_start(&mut self) { self.stats.late_starts = self.stats.late_starts.wrapping_add(1); }

    /// The slot of the PDU on the air until the central acknowledges it.
    const fn current(&self) -> &TxSlot { self.slot(self.cur) }

    /// The slot of the PDU on the air until the central acknowledges it.
    const fn current_mut(&mut self) -> &mut TxSlot { self.slot_mut(self.cur) }

    /// Current connection parameters in link layer units.
    const fn current_params(&self) -> ConnectionParams {
        ConnectionParams::new(
            self.interval.0.strict_div(UNIT_1250_US).saturating_cast(),
            self.latency,
            self.timeout.0.strict_div(UNIT_10MS_US).saturating_cast(),
        )
    }

    /// Decides the answer to a packet within the interframe space. `packet`
    /// is its header, its length and whether its MIC is valid, if its CRC
    /// was; `address` is the time of its access address, and `fits` whether
    /// another exchange fits before the next event. Validates and takes the
    /// packet, takes the acknowledgement of ours, and chooses MD and whether
    /// the event goes on: while either side has more data and it fits. A CRC
    /// error, a control PDU, a packet without room, a running encryption or
    /// termination procedure, or a fault that ends the link, such as a
    /// failed seal in the event, closes it. Returns `None` if no answer may
    /// be sent.
    fn decide(&mut self, packet: Option<(u8, u8, bool)>, address: At, fits: bool, shared: &Shared) -> Option<Decision> {
        let mut open = fits
            && self.encryption.phase.is_idle()
            && self.terminate.is_none()
            && self.terminated.is_none()
            && self.abort.is_none();
        let mut decision = Decision {
            acked:     None,
            central:   None,
            duplicate: false,
            fallback:  false,
            follow:    Follow { md: false, more: false },
            nacked:    false,
        };
        let mut central_more = false;
        if let Some((header, len, mic_ok)) = packet {
            decision.duplicate = self.classify(header, len, mic_ok, address)?;
            let (acked, fallback) = self.ack_fast(header);
            // The central's first packet of the link acknowledges nothing
            // yet.
            decision.nacked = acked.is_none() && self.stats.received != 0;
            decision.acked = acked;
            decision.fallback = fallback;
            decision.central = Some(header);
            central_more = header & MD != 0;
            if self.seq.received {
                // A control PDU can change what the next packets mean: it
                // is handled before the central sends more. One without
                // payload is dropped and changes nothing.
                open &= header & LLID_MASK != Llid::Control.bits() || len == 0;
            } else if !decision.duplicate {
                // No room for it: the central sends it again next event.
                open = false;
            } else {
                // A retransmission acknowledges our packet only.
            }
        } else {
            self.stats.crc_errors = self.stats.crc_errors.wrapping_add(1);
            open = false;
        }
        // Only a prepared PDU goes out in this event, unless the next one
        // is prepared while ours goes out.
        let ours_more = self.next_ready || (chip::PREPARE_IN_EVENT && self.more_waiting(shared));
        decision.follow.md = open && ours_more;
        decision.follow.more = open && (central_more || ours_more);
        Some(decision)
    }

    /// Advances the encryption start procedure with the host's answer.
    #[inline(never)]
    fn drive_encryption(&mut self, now: At, shared: &Shared, entropy: &Prefetch) {
        if let Phase::AwaitingEntropy(lookup) = self.encryption.phase {
            let Some(material) = entropy.take() else { return };
            let response = self.encryption.respond(lookup, &material);
            self.enqueue(Llid::Control, &response);
        }
        let Phase::AwaitingKey(lookup, requested) = self.encryption.phase else { return };
        if !requested {
            // The outcome of the previous procedure goes to the host first.
            // This one cannot complete without the key, so it cannot replace
            // that outcome either; Zephyr queues a notification of its own for
            // each (`rp_enc_ntf` in `ull_llcp_enc.c`). The procedure timeout
            // still bounds the wait. The request also follows the events
            // retained before it, the link's start first: ahead of that, it
            // would reach a transport that knows no link yet and cannot pass
            // it on (`crate::hci`), and the central would wait for the key
            // until the procedure timeout.
            self.flush_notifications(shared);
            if self.encryption_change.is_none()
                && self.notifications[0].is_none()
                && shared.request_ltk(lookup.rand, lookup.ediv)
            {
                self.encryption.phase = Phase::AwaitingKey(lookup, true);
            }
            return;
        }
        // Taken into one place, which is overwritten after the key derived
        // the session key.
        let mut answer = shared.take_ltk();
        match answer.as_mut() {
            Some(&mut LtkAnswer::Key(ref mut ltk)) => {
                if !self.encryption.set_key(ltk) {
                    self.abort = Some(ERROR_HARDWARE_FAILURE);
                    return;
                }
                crypto::enable();
                self.enqueue(Llid::Control, &[OP_START_ENC_REQ]);
                self.encryption.phase = Phase::Starting;
            },
            Some(&mut LtkAnswer::Missing) if self.encryption.procedure == Procedure::Refresh => {
                // The link stays paused without a key: the ACL Termination
                // procedure ends it with PIN or Key Missing (Core, Vol 6,
                // Part B, 5.1.3.1). The phase stays as it is: the central
                // reads our PDUs plain in it, takes nothing but its own
                // termination, and no data goes out. Zephyr rejects with
                // `LL_REJECT_IND` and goes on unencrypted instead
                // (`rp_enc_send_reject_ind` in `ull_llcp_enc.c`), which the
                // specification does not allow after a pause. The
                // encryption procedure ends here: the termination's own
                // deadline bounds the link from now on, and the host learns
                // of PIN or Key Missing, not of a response timeout.
                self.procedure_deadline = None;
                if self.terminate.is_none() {
                    self.enqueue(Llid::Control, &[OP_TERMINATE_IND, ERROR_KEY_MISSING]);
                    self.terminate = Some((ERROR_KEY_MISSING, Termination::Queued));
                    self.terminate_by = Initiator::LinkLayer;
                    self.terminate_deadline = Some(now.after(self.timeout));
                }
            },
            Some(&mut LtkAnswer::Missing) => {
                // As Zephyr (`rp_enc_send_reject_ind` in `ull_llcp_enc.c`):
                // the rejection is our host's own answer and the link stays
                // unencrypted, so the host hears of no Encryption Change; only
                // the central's host learns of the failed start (Core, Vol 4,
                // Part E, 7.8.26; Vol 6, Part D, 6.7).
                self.enqueue(Llid::Control, &[OP_REJECT_IND, ERROR_KEY_MISSING]);
                self.encryption.phase = Phase::Plain;
                self.procedure_deadline = None;
            },
            None => {},
        }
    }

    /// Services host traffic before the next radio event, a termination the
    /// host asked for first. The termination is queued once the central
    /// reads our PDUs as they are sent ([`Phase::consistent`]); while an
    /// encryption procedure keeps it back, its deadline still runs and ends
    /// the link without it.
    fn drive_host(&mut self, now: At, shared: &Shared, entropy: &Prefetch) {
        if self.terminate.is_none()
            && let Some(reason) = shared.take_disconnect()
        {
            self.terminate = Some((reason, Termination::Waiting));
            self.terminate_deadline = Some(now.after(self.timeout));
        }
        if let Some((reason, Termination::Waiting)) = self.terminate
            && self.encryption.phase.consistent()
        {
            self.enqueue(Llid::Control, &[OP_TERMINATE_IND, reason]);
            self.terminate = Some((reason, Termination::Queued));
        }
        if self.hold_until.is_some_and(|until| until.reached_by(now)) {
            self.hold_until = None;
        }
        self.drive_encryption(now, shared, entropy);
        self.drive_remote_request(now, shared);
        self.drive_length(shared);
        shared.set_rssi(for_phy_mut(&mut self.power, self.tx_phy).average_dbm());
        self.service_queries(now, shared);
        self.start_procedures(now, shared);
    }

    /// Takes a data length the host set for the link, and tells the host of
    /// changed effective lengths (LE Data Length Change).
    fn drive_length(&mut self, shared: &Shared) {
        if let Some(length) = shared.take_data_length() {
            // `start_procedures` tells the central once nothing else runs.
            self.length.local_tx = length;
        }
        let effective = self.length.effective();
        if effective != self.length.reported {
            self.length.reported = effective;
            self.notify(Event::DataLength(effective), shared);
            info!("data length now {} octets out, {} in", effective[0], effective[2]);
        }
    }

    /// Asks the host about a central's connection parameter request and
    /// answers the central as the host decides: with its parameters and the
    /// central's offsets, or with a rejection. A host that does not answer
    /// in [`HOST_REPLY_US`] has the request rejected. Without a host that
    /// decides, the link layer accepts any valid request. A request that
    /// moves the anchor points alone is accepted without the host, whatever
    /// events it masked, with the interval in use as the only one the
    /// central may pick (Core, Vol 6, Part B, 5.1.7.2; Zephyr's
    /// `rp_cu_st_wait_conn_param_req_available` in `ull_llcp_conn_upd.c`).
    /// The answer waits
    /// while an encryption procedure runs: it would get in its way, and
    /// behind our `LL_START_ENC_REQ` it would go out plain to a central that
    /// decrypts it.
    fn drive_remote_request(&mut self, now: At, shared: &Shared) {
        if let Some(status) = self.merged_outcome.take() {
            let params = self.current_params();
            self.complete_updates(shared.take_merged_updates(), status, params, shared);
        }
        let Some(request) = self.remote_request else { return };
        let idle = self.encryption.phase.is_idle();
        let current = self.current_params();
        let anchor_only = request.anchor_only(current);
        if request.asked.is_none() && (anchor_only || !shared.host_decides_parameters()) {
            if !idle {
                return;
            }
            // Any parameters the central proposes suit the device.
            self.remote_request = None;
            let mut response: [u8; 24] = [0; 24];
            response[0] = OP_CONNECTION_PARAM_RSP;
            response[1..].copy_from_slice(&request.params);
            if anchor_only {
                // A shorter interval the central would also take is the
                // host's to allow: only the anchor points move.
                [response[1], response[2]] = current.interval.to_le_bytes();
            }
            self.enqueue(Llid::Control, &response);
            self.remote_update = Some(now.after(PROCEDURE_TIMEOUT_US));
            return;
        }
        let Some(deadline) = request.asked else {
            self.notify(Event::ParamsRequested(request.range()), shared);
            shared.ask_parameters();
            self.remote_request = Some(RemoteRequest { asked: Some(now.after(HOST_REPLY_US)), ..request });
            return;
        };
        if !idle {
            return;
        }
        let reply = match shared.take_parameter_reply() {
            Some(reply) => reply,
            None if deadline.reached_by(now) => {
                shared.end_parameter_request();
                Err(ERROR_UNACCEPTABLE_PARAMETERS)
            },
            None => return,
        };
        self.remote_request = None;
        match reply {
            Ok(values) => {
                let [[min0, min1], [max0, max1], [latency0, latency1], [timeout0, timeout1]] =
                    values.map(u16::to_le_bytes);
                let mut response: [u8; 24] = [0; 24];
                response[..9].copy_from_slice(&[
                    OP_CONNECTION_PARAM_RSP,
                    min0,
                    min1,
                    max0,
                    max1,
                    latency0,
                    latency1,
                    timeout0,
                    timeout1,
                ]);
                response[9..].copy_from_slice(&request.params[8..]);
                // No preferred periodicity of ours: the central's could exceed
                // the host's interval range, which a central rejects.
                response[9] = 0;
                self.enqueue(Llid::Control, &response);
                self.remote_update = Some(now.after(PROCEDURE_TIMEOUT_US));
            },
            Err(reason) => {
                self.enqueue(Llid::Control, &[OP_REJECT_EXT_IND, OP_CONNECTION_PARAM_REQ, reason]);
                // Commands that were part of an answer the host withdrew.
                self.merged_outcome = Some(reason);
            },
        }
    }

    /// Radio start of event `counter` on the current anchor: the start
    /// [`Self::window`] gives once the counter got there without a packet.
    const fn enable_at(&self, counter: u16) -> At {
        let expected =
            self.anchor.after(self.interval.wrapping_mul(u32::from(counter.wrapping_sub(self.anchor_counter))));
        expected
            .before(self.widening(expected.since(self.anchor)))
            .before(Micros(self.phy.address_offset_us()))
            .before(ramp_up(self.phy))
            .before(RX_MARGIN_US)
    }

    /// Determines timeouts without allowing received traffic to postpone a
    /// pending local disconnect or the initial connection establishment.
    /// Until the central's first packet only the establishment deadline of
    /// six intervals applies; the supervision timeout runs from that packet
    /// on (Core, Vol 6, Part B, 4.5.2), and may be shorter.
    const fn ended(&self, now: At) -> Option<Ended> {
        if let Some(reason) = self.abort {
            return Some(Ended::Error(reason));
        }
        if self.procedure_deadline.is_some_and(const |deadline| deadline.reached_by(now)) {
            return Some(Ended::Error(ERROR_RESPONSE_TIMEOUT));
        }
        if let Some((reason, progress)) = self.terminate
            && (progress == Termination::Acknowledged
                || self.terminate_deadline.is_some_and(const |deadline| deadline.reached_by(now)))
        {
            // The host learns of a termination of the link layer's own by its
            // error code, and of its own as terminated by the local host, as
            // Zephyr sets `reason_final` in `ull_llcp_common.c`
            // (`lp_comm_terminate_invalid_pdu`, and `lp_comm_complete` for
            // `PROC_TERMINATE`).
            return Some(match self.terminate_by {
                Initiator::Host => Ended::Local(reason),
                Initiator::LinkLayer => Ended::Error(reason),
            });
        }
        if let Some(reason) = self.terminated {
            return Some(Ended::Terminated(reason));
        }
        if let Some(deadline) = self.establishment_deadline {
            return if deadline.reached_by(now) { Some(Ended::Error(ERROR_FAILED_TO_ESTABLISH)) } else { None };
        }
        if self.last_valid.after(self.timeout).reached_by(now) {
            return Some(Ended::Lost);
        }
        None
    }

    /// Queues a control PDU.
    const fn enqueue(&mut self, llid: Llid, payload: &[u8]) {
        let mut data: [u8; CONTROL_PAYLOAD_MAX] = [0; CONTROL_PAYLOAD_MAX];
        let len = payload.len().min(CONTROL_PAYLOAD_MAX);
        if let (Some(target), Some(source)) = (data.get_mut(..len), payload.get(..len)) {
            target.copy_from_slice(source);
        }
        if !self.queue.push(Queued { data, len: len.saturating_cast(), llid }) {
            // Losing a control response would strand the peer in a procedure.
            self.abort = Some(ERROR_RESPONSE_TIMEOUT);
        }
    }

    /// Runs the connection event: receives the central's packets and
    /// answers each, for as long as either side has more data and another
    /// exchange fits before the next event (Core, Vol 6, Part B, 4.5.6).
    /// Returns the access address time of the first packet, which sets the
    /// anchor even for a packet with a CRC error or a retransmission (Core,
    /// Vol 6, Part B, 4.5.5).
    fn exchange(
        &mut self,
        radio: &mut Radio<'_>,
        clock: &mut Clock<'_>,
        rx: &mut PacketBuffer,
        Window { enable, latest: deadline }: Window,
        shared: &Shared,
    ) -> Option<At> {
        // Only LE 2M makes the PHYs differ. An answer on LE Coded is timed
        // the same way, once the coding of the central's packet is known.
        #[cfg(not(feature = "coded-phy"))]
        let asymmetric = chip::PHY_2M && self.phy != self.tx_phy;
        #[cfg(feature = "coded-phy")]
        let asymmetric = chip::PHY_2M && (self.phy != self.tx_phy || self.phy.is_coded());
        // SAFETY: `rx` is a full packet buffer borrowed for this whole
        // exchange, which disables the radio on every path out.
        unsafe { radio.prepare(rx, if asymmetric { Turnaround::None } else { Turnaround::Transmit }) }
        if !self.arm_decryption(rx) {
            return None;
        }
        // The READY of the last packet goes, so that the receiver's own tells
        // its ready time.
        radio.clear_ready();
        let Some(ahead) = clock.receive_ahead(radio, enable) else {
            // The start passed before its compare was armed, which would then
            // never fire: a CPU held up past it. The event is missed, never
            // started late, as Zephyr's abort of an event whose prepare came
            // too late treats it (see `Clock::start_at`): no anchor, the
            // supervision timeout runs on, and the next window widens.
            self.count_late_start();
            clock.cancel_start();
            radio.disable();
            crypto::disarm();
            // The key stream `arm_decryption` started ends too: it would run
            // on into the next seal.
            self.stop_decryption();
            return None;
        };
        // What the setup since TIMER0's restart left of `SETUP_US`.
        self.stats.setup_us_max = self.stats.setup_us_max.max(SETUP.saturating_sub(ahead).0);
        self.start_decryption(radio);
        if !clock.wait_started(enable) {
            // A start that did not come although it was ahead when armed:
            // missed as well, rather than waited for forever.
            self.count_late_start();
            self.stop_listening(radio);
            return None;
        }
        let ready = if cfg!(feature = "defmt") { Self::poll_ready(radio, clock, enable, deadline) } else { None };
        if let Some(ramp) = ready {
            self.reception.ready(self.phy, ramp);
        }
        if !Self::wait_address(radio, clock, deadline) {
            self.reception.missed_anchor((ready, radio.sample_rssi(), radio.state()));
            self.stop_listening(radio);
            return None;
        }
        self.point_at_current(radio);
        let anchor = clock.address_time();
        let close_by = self.close_by(anchor);
        loop {
            radio.wait_end();
            let fits = !asymmetric && clock.end_time().after(self.exchange_budget_us).reached_by(close_by);
            let Some(answered) = self.respond(radio, clock, rx, fits, shared) else {
                radio.disable();
                crypto::disarm();
                // A decryption the answer did not wait for, or one that
                // failed, ends too.
                self.stop_decryption();
                return None;
            };
            let Answered { late, more, turned: _ } = answered;
            if !self.start_answer(radio, clock, asymmetric, answered) {
                return Some(anchor);
            }
            if !asymmetric {
                // Our answer took its buffer when it started: the reception
                // after it gets `rx` now, not once our answer ended. A CPU
                // held up by the preparation below would otherwise leave the
                // radio pointing at the slot it sent, which it would receive
                // into: a central's packet there fails its MIC, as the CCM
                // reads `rx`, and noise with a long length overruns the slot.
                // Not once our answer ended: a turnaround still armed to send
                // would then start a second answer from `rx`.
                if more && radio.wait_tx_started(chip::DECRYPT_WAIT) && !radio.is_end() {
                    // SAFETY: as for `prepare` above.
                    unsafe { radio.set_buffer(rx) }
                }
                // While ours goes out, the next PDU, into the slot the radio
                // does not send: not after a late answer, which sends it.
                if chip::PREPARE_IN_EVENT && more && !late && !self.next_ready {
                    self.prepare_next(shared);
                }
            }
            radio.wait_end();
            // The END of our answer, which the reception after it is timed
            // from.
            let ours = clock.end_time();
            clock.cancel_start();
            if !more {
                break;
            }
            // The switch starts receiving one interframe space after the
            // end; the buffer and the decryption are ready before.
            // SAFETY: as for `prepare` above.
            unsafe { radio.rearm_receive(rx) }
            if !self.arm_decryption(rx) {
                radio.disable();
                crypto::disarm();
                return Some(anchor);
            }
            self.start_decryption(radio);
            // A reception the turnaround did not start, a packet that ended
            // before the turnaround to answer it was set, or one whose access
            // address or end `rearm_receive` cleared, is missed: the central
            // sends it again at the next event. The first two have stopped
            // the radio, before TIMER1's compare or the nRF51's ramp-up could
            // answer.
            if radio.turn(Turnaround::Transmit) != Turn::InTime || Self::rearm_erased(radio, clock, ours) {
                self.count_late_start();
                self.stop_listening(radio);
                return Some(anchor);
            }
            let listen_until = ours.after(T_IFS_US).after(Micros(self.phy.address_offset_us())).after(RX_TAIL_US);
            let heard = Self::wait_address(radio, clock, listen_until);
            self.reception.after_ours(self.phy, heard);
            if !heard {
                self.stop_listening(radio);
                return Some(anchor);
            }
            self.point_at_current(radio);
        }
        radio.wait_disabled();
        crypto::disarm();
        Some(anchor)
    }

    /// Air time of a full exchange after the current packet: our answer, and
    /// one more packet each way, at the longest the data lengths allow.
    fn exchange_us(&self) -> Micros {
        // Header, payload, MIC and CRC after the preamble and access
        // address. The S1 byte in RAM is counted as well, which errs on the
        // long side.
        let packet = |phy: Phy, payload: usize, mic: bool| {
            #[cfg(feature = "coded-phy")]
            if phy.is_coded() {
                let pdu = DATA_HEADER_LEN.saturating_add(payload).saturating_add(if mic { MIC_LEN } else { 0 });
                return Micros(phy.pdu_us(pdu));
            }
            let bytes =
                DATA_HEADER_LEN.saturating_add(payload).saturating_add(if mic { MIC_LEN } else { 0 }).saturating_add(3);
            let octets: u32 = bytes.saturating_cast();
            Micros(
                phy.address_offset_us()
                    .saturating_add(octets.saturating_mul(8).checked_div(phy.hci().into()).unwrap_or(0)),
            )
        };
        let [_, _, rx_octets, _] = self.length.effective();
        let answer = packet(self.tx_phy, self.tx_payload_max(), self.encryption.phase.tx_on());
        let next = packet(self.phy, usize::from(rx_octets), self.encryption.phase.rx_on());
        answer.saturating_mul(2).saturating_add(next).saturating_add(T_IFS_US.saturating_mul(3))
    }

    /// Updates the encryption phases and the anchor after an exchange whose
    /// access address arrived at `address`.
    const fn exchanged(&mut self, address: At) {
        if self.encryption.phase == Phase::Starting
            && self.tx_kind == TxKind::Control
            && self.current().plain.0[DATA_HEADER_LEN] == OP_START_ENC_REQ
        {
            self.encryption.phase = Phase::AwaitingStartResponse;
        }
        // After our encrypted pause response the central answers in
        // plain text.
        if self.encryption.phase == Phase::Pausing
            && self.tx_kind == TxKind::Control
            && self.current().plain.0[DATA_HEADER_LEN] == OP_PAUSE_ENC_RSP
        {
            self.encryption.phase = Phase::AwaitingPauseResponse;
        }
        if matches!(self.expect, Expect::Anchor) {
            let expected = self.expected_anchor();
            let drift = address.offset_from(expected);
            self.reception.drift(drift);
            if drift.unsigned_abs() >= self.drift.0.unsigned_abs() {
                self.drift = (drift, self.widening(expected.since(self.anchor)));
            }
        }
        self.anchor = address;
        self.anchor_counter = self.counter;
        self.expect = Expect::Anchor;
    }

    /// Notes the PHYs of the bit field `phys` the running PHY procedure may
    /// move this side's transmissions to, which [`Self::tx_payload_max`]
    /// then fits the PDUs to as well: every one of them but the PHY this
    /// side sends on, and LE 2M only from LE Coded, as it takes at least as
    /// many octets as LE 1M in the same effective time. No one of them
    /// stands for the others: LE Coded with S=8 takes the fewest, but with
    /// S=2 it takes more in its least effective time, 2704 us, than LE 1M
    /// in one below about 1200 us, and from LE Coded both LE 1M and LE 2M
    /// may take fewer. Zephyr's `pu_select_phy_timing_restrict`
    /// (`ull_llcp_phy.c`) likewise holds the PDUs to the time of the PHY
    /// ahead, but picks a single one, LE Coded whenever it is among them.
    const fn expect_tx_phys(&mut self, phys: u8) {
        let faster = if matches!(self.tx_phy, Phy::M1) { Phy::M2.bit() } else { 0 };
        self.phys_ahead = phys & !self.tx_phy.bit() & !faster;
    }

    /// Access address time expected at the current event from the last
    /// anchor.
    const fn expected_anchor(&self) -> At {
        let events = u32::from(self.counter.wrapping_sub(self.anchor_counter));
        self.anchor.after(self.interval.wrapping_mul(events))
    }

    /// Releases the CCM, overwrites the keys and every packet of the link,
    /// and sets the radio back for advertising once the link ended.
    fn finish(&mut self, radio: &mut Radio<'_>) {
        crypto::disable();
        self.encryption.wipe();
        crypto::wipe(self.rx_plain.bytes_mut());
        for held in self.pending.items_mut() {
            crypto::wipe(&mut held.bytes);
        }
        self.pending.clear();
        self.slots.0.wipe();
        self.slots.1.wipe();
        radio.set_s1_included(false);
        radio.set_tx_power(tx_power(DEFAULT_LEVEL));
        radio.set_phy(Phy::M1);
    }

    /// First event from `from` up to `last` whose radio start is after
    /// `time`, or `last`. Starts move by at most one interval per event, so
    /// the whole intervals in between are passed at once.
    const fn first_after(&self, from: u16, last: u16, time: At) -> u16 {
        let span = last.wrapping_sub(from);
        let passed = time.since(self.enable_at(from));
        if !self.enable_at(from).reached_by(time) {
            return from;
        }
        let whole = passed.0.checked_div(self.interval.0).unwrap_or(0).saturating_cast::<u16>().min(span);
        let mut counter = from.wrapping_add(whole);
        while counter != last && self.enable_at(counter).reached_by(time) {
            counter = counter.wrapping_add(1);
        }
        counter
    }

    /// Drains retained notifications, a held encryption change, owed
    /// parameter updates and the outcome of the host's own parameter request
    /// that ended without an update, in this order, before the final
    /// disconnection event: the host learns every outcome of the link, its
    /// encryption above all, before it learns that the link ended. Returns
    /// `false` if a reset cut the wait for room in the event queue.
    pub(crate) async fn flush_after_disconnect(&mut self, shared: &Shared) -> bool {
        for slot in &mut self.notifications {
            if let Some(event) = slot.take()
                && matches!(select(shared.push_event(event), shared.reset_requested()).await, Either::Second(()))
            {
                return false;
            }
        }
        // An encryption change the queue had no room for: data under its key
        // may wait for it at the host (`crate::hci` holds such data until
        // the event announces the key), and the link's end waits until the
        // host read all data.
        if let Some((status, enabled, refresh)) = self.encryption_change.take() {
            let event = Event::Encryption { on: enabled, refresh, status };
            if matches!(select(shared.push_event(event), shared.reset_requested()).await, Either::Second(())) {
                return false;
            }
        }
        while self.updates_owed.0 != 0 {
            let (owed, status, params) = self.updates_owed;
            if matches!(
                select(shared.push_event(Event::ParamsUpdated { params, status }), shared.reset_requested()).await,
                Either::Second(())
            ) {
                return false;
            }
            self.updates_owed.0 = owed.saturating_sub(1);
        }
        if let Some(status) = self.param_status.take() {
            let event = Event::ParamsUpdated { params: self.current_params(), status };
            if matches!(select(shared.push_event(event), shared.reset_requested()).await, Either::Second(())) {
                return false;
            }
            shared.finish_param_request();
        }
        true
    }

    /// Flushes retained events in order as host capacity becomes available.
    fn flush_notifications(&mut self, shared: &Shared) {
        while let Some(event) = self.notifications[0] {
            if !shared.try_push_event(event) {
                return;
            }
            self.notifications.rotate_left(1);
            if let Some(last) = self.notifications.last_mut() {
                *last = None;
            }
        }
        let (owed, status, params) = self.updates_owed;
        for remaining in (0..owed).rev() {
            if !shared.try_push_event(Event::ParamsUpdated { params, status }) {
                break;
            }
            self.updates_owed.0 = remaining;
        }
    }

    /// Takes the PHYs of an update at its instant, receiving on `receive`
    /// from now on and sending on [`Self::next_tx_phy`]: sets the least
    /// effective time of each direction for its PHY.
    #[cfg(feature = "coded-phy")]
    const fn follow_phys(&mut self, receive: Phy) {
        self.length.time_floor = [time_floor(self.next_tx_phy), time_floor(receive)];
    }

    /// Answers a control PDU from the central.
    fn handle_control(&mut self, payload: &[u8], encrypted: bool) {
        let Some((&code, params)) = payload.split_first() else { return };
        // While encryption starts or pauses, the central may only take the
        // procedure on or end the link (`Phase::control_rule`), or refuse a
        // procedure of ours that crossed its request
        // ([`Self::refuses_ours`]). Any other PDU is unexpected there, and
        // the link ends with MIC Failure (`Phase::refusal`).
        let (rule, can_answer) = self.encryption.phase.control_rule(code);
        let allowed = rule || self.refuses_ours(code, params);
        if !allowed {
            self.abort = Some(self.encryption.phase.refusal());
            return;
        }
        if control_len(code).is_some_and(|len| params.len() != len) {
            // A PDU of the wrong length counts as one this side does not
            // know, as in other controllers, unless an answer would get
            // in the way of a running encryption procedure, to which it is
            // unexpected as any other.
            if can_answer {
                self.enqueue(Llid::Control, &[OP_UNKNOWN_RSP, code]);
            } else {
                self.abort = Some(self.encryption.phase.refusal());
            }
            return;
        }
        match code {
            OP_CONNECTION_UPDATE_IND | OP_CONNECTION_PARAM_REQ => {
                self.handle_parameters(code, params);
            },
            OP_CHANNEL_MAP_IND => {
                if let Some([map0, map1, map2, map3, map4, instant0, instant1]) = field::<7>(params, 0) {
                    let map = used_channel_map([map0, map1, map2, map3, map4]);
                    let instant = u16::from_le_bytes([instant0, instant1]);
                    if !valid_channel_map(map) {
                        self.abort = Some(ERROR_INVALID_PARAMETERS);
                    } else if !future_instant(self.counter, instant) {
                        self.abort = Some(ERROR_INSTANT_PASSED);
                    } else if self.instant_busy() {
                        self.abort = Some(ERROR_PDU_NOT_ALLOWED);
                    } else {
                        self.channel_update = Some((UsedChannels::new(map), instant));
                    }
                }
            },
            OP_TERMINATE_IND => self.terminated = Some(params.first().copied().unwrap_or_default()),
            OP_ENC_REQ | OP_START_ENC_RSP | OP_PAUSE_ENC_REQ | OP_PAUSE_ENC_RSP => {
                self.handle_encryption(code, params, encrypted);
            },
            OP_PHY_REQ | OP_PHY_UPDATE_IND => self.handle_phy(code, params),
            OP_POWER_CONTROL_REQ => self.handle_power(params),
            OP_UNKNOWN_RSP | OP_REJECT_EXT_IND | OP_REJECT_IND => self.handle_rejection(code, params),
            OP_FEATURE_REQ | OP_FEATURE_RSP => self.handle_features(code, params),
            OP_VERSION_IND if self.version.is_none() => {
                let mut response = [OP_VERSION_IND, 0, 0, 0, 0, 0];
                response[1..].copy_from_slice(&VERSION);
                if !matches!(self.version_request, Request::Requested(_)) {
                    self.enqueue(Llid::Control, &response);
                }
                self.version_request = Request::Done;
                self.version = params.first_chunk::<5>().copied();
            },
            OP_LENGTH_REQ | OP_LENGTH_RSP => {
                self.length.take_peer(params);
                if code == OP_LENGTH_REQ {
                    let response = self.length.pdu(OP_LENGTH_RSP);
                    self.enqueue(Llid::Control, &response);
                } else {
                    self.length.offer_taken();
                    self.length_request = Request::Done;
                }
            },
            OP_PING_REQ => self.enqueue(Llid::Control, &[OP_PING_RSP]),
            OP_PING_RSP => self.ping_request = None,
            OP_VERSION_IND | OP_PHY_RSP | OP_POWER_CONTROL_RSP | OP_POWER_CHANGE_IND => {},
            // Among them `LL_CONNECTION_PARAM_RSP`, which a central never
            // sends: it answers our request with `LL_CONNECTION_UPDATE_IND`
            // or `LL_REJECT_EXT_IND` (Core, Vol 6, Part B, 5.1.7.2), and
            // learns it is unknown as in Zephyr (`ull_llcp_remote.c`, which
            // maps it to `PROC_UNKNOWN` for either role).
            _ => self.enqueue(Llid::Control, &[OP_UNKNOWN_RSP, code]),
        }
        info!("control {=u8:#04x}", code);
    }

    /// Answers a control PDU of the encryption start and pause procedures.
    fn handle_encryption(&mut self, code: u8, params: &[u8], encrypted: bool) {
        match code {
            OP_ENC_REQ => {
                let refresh = self.encryption.phase == Phase::Paused;
                if !refresh && self.encryption.phase != Phase::Plain {
                    self.abort = Some(self.encryption.phase.refusal());
                    return;
                }
                self.encryption.procedure = if refresh { Procedure::Refresh } else { Procedure::First };
                self.procedure_deadline = Some(self.last_valid.after(PROCEDURE_TIMEOUT_US));
                // Answered with our half once its entropy is ready
                // (`drive_encryption`), which then asks the host for the key.
                if !self.encryption.start(params) {
                    self.enqueue(Llid::Control, &[OP_REJECT_IND, ERROR_UNSUPPORTED_FEATURE]);
                }
            },
            OP_START_ENC_RSP => {
                if !encrypted || self.encryption.phase != Phase::AwaitingStartResponse {
                    self.abort = Some(self.encryption.phase.refusal());
                    return;
                }
                self.encryption.phase = Phase::Encrypted;
                self.procedure_deadline = None;
                self.payload_timer = Some((self.last_valid, false));
                self.enqueue(Llid::Control, &[OP_START_ENC_RSP]);
                self.encryption_change = Some((0, true, self.encryption.procedure == Procedure::Refresh));
                // Data the central sends from now on is under the new key:
                // a control PDU closes the event, so none comes before this.
                self.key_generation = self.key_generation.wrapping_add(1);
                info!("link encrypted");
            },
            OP_PAUSE_ENC_REQ => {
                if !encrypted || self.encryption.phase != Phase::Encrypted {
                    self.abort = Some(self.encryption.phase.refusal());
                    return;
                }
                self.procedure_deadline = Some(self.last_valid.after(PROCEDURE_TIMEOUT_US));
                self.enqueue(Llid::Control, &[OP_PAUSE_ENC_RSP]);
                self.encryption.phase = Phase::Pausing;
            },
            OP_PAUSE_ENC_RSP => {
                if encrypted || self.encryption.phase != Phase::AwaitingPauseResponse {
                    self.abort = Some(self.encryption.phase.refusal());
                    return;
                }
                // PDUs prepared from now on stay plain. Only an empty PDU can
                // be on the air here, and empty PDUs are never sealed.
                self.encryption.phase = Phase::Paused;
                info!("encryption paused for a key refresh");
            },
            _ => {},
        }
    }

    /// Answers the feature exchange of the central, and takes its answer to
    /// ours. The first byte holds the features both sides use. The host and
    /// this side see only the bits valid between controllers, as in Zephyr's
    /// `feature_filter`, and for the central's request a first byte of the
    /// features both use, as in its `llcp_pdu_decode_feature_req`
    /// (`ull_llcp_pdu.c`): the host learns the used features (Core, Vol 4,
    /// Part E, 7.7.65.4).
    const fn handle_features(&mut self, code: u8, params: &[u8]) {
        let Some(&received) = params.first_chunk::<8>() else { return };
        let [central, ..] = received;
        let mut features = (u64::from_le_bytes(received) & FEATURES_VALID).to_le_bytes();
        if code != OP_FEATURE_RSP {
            // The central's request lists what it supports; its answer to
            // ours has the first byte both use already.
            features[0] &= FEATURES[0];
        }
        self.central_features = Some(features);
        if code == OP_FEATURE_RSP {
            self.features_request = Request::Done;
            return;
        }
        let mut response = [OP_FEATURE_RSP, 0, 0, 0, 0, 0, 0, 0, 0];
        response[1..].copy_from_slice(&FEATURES);
        response[1] &= central;
        self.enqueue(Llid::Control, &response);
    }

    /// Takes connection updates, answers the central's parameter requests
    /// and takes its answer to the host's.
    const fn handle_parameters(&mut self, code: u8, params: &[u8]) {
        match code {
            OP_CONNECTION_UPDATE_IND => {
                let Some(mut update) = parse_update(params) else {
                    self.abort = Some(ERROR_INVALID_PARAMETERS);
                    return;
                };
                if !future_instant(self.counter, update.instant) {
                    self.abort = Some(ERROR_INSTANT_PASSED);
                } else if self.instant_busy() {
                    self.abort = Some(ERROR_PDU_NOT_ALLOWED);
                } else {
                    // The update answers a request of the host; the host
                    // learns the outcome at the instant.
                    update.requested = self.param_request.take().is_some();
                    self.param_update = Some(update);
                    self.remote_update = None;
                }
            },
            OP_CONNECTION_PARAM_REQ => {
                if !valid_request(params) {
                    self.enqueue(Llid::Control, &[
                        OP_REJECT_EXT_IND,
                        OP_CONNECTION_PARAM_REQ,
                        ERROR_INVALID_PARAMETERS,
                    ]);
                } else if self.instant_busy() {
                    self.enqueue(Llid::Control, &[
                        OP_REJECT_EXT_IND,
                        OP_CONNECTION_PARAM_REQ,
                        ERROR_DIFFERENT_TRANSACTION,
                    ]);
                } else if let Some(&request) = params.first_chunk::<23>() {
                    // Answered before the next event, by the host if it
                    // decides on such requests.
                    self.remote_request = Some(RemoteRequest { asked: None, params: request });
                } else {
                    // Too short: `valid_request` let it through.
                }
            },
            _ => {},
        }
    }

    /// Answers the PDUs of the PHY update procedure.
    fn handle_phy(&mut self, code: u8, params: &[u8]) {
        if code == OP_PHY_REQ {
            if !chip::PHY_2M {
                // With LE 1M alone the PHY update procedure is not
                // supported (Core, Vol 6, Part B, 5.1.10): the central
                // learns it as for any unknown PDU.
                self.enqueue(Llid::Control, &[OP_UNKNOWN_RSP, OP_PHY_REQ]);
                return;
            }
            // Answered with our preferences whatever PHYs the central names,
            // also none this side has, or none at all: the central picks the
            // PHYs from both and ends the procedure, if none is common with
            // an update that changes nothing (Core, Vol 6, Part B, 5.1.10;
            // Zephyr's `rp_pu_send_phy_rsp` in `ull_llcp_phy.c`). The
            // central's procedure takes the place of ours.
            self.phy_request = Request::Requested(self.last_valid.after(PROCEDURE_TIMEOUT_US));
            self.phy_started_by = Side::Central;
            let [tx, rx] = self.preferred_phys;
            // The central may move our transmissions to a PHY both name.
            self.expect_tx_phys(tx & field::<2>(params, 0).map_or(0, |[_, central_rx]| central_rx));
            self.enqueue(Llid::Control, &[OP_PHY_RSP, tx, rx]);
            return;
        }
        let Some([to_peripheral, to_central, instant0, instant1]) = field::<4>(params, 0) else { return };
        self.phy_request = Request::Done;
        // Only the PHY of the update counts from here on.
        self.expect_tx_phys(to_central);
        if to_peripheral == 0 && to_central == 0 {
            if self.host_phy.is_some() {
                self.phy_status = Some(STATUS_SUCCESS);
            }
            return;
        }
        let keep = self.phy.bit();
        let receive = Phy::from_bits(if to_peripheral == 0 { keep } else { to_peripheral });
        // This side sends on LE Coded with its own coding, which the
        // procedure leaves to it; it receives either.
        #[cfg(not(feature = "coded-phy"))]
        let send = Phy::from_bits(if to_central == 0 { self.tx_phy.bit() } else { to_central });
        #[cfg(feature = "coded-phy")]
        let send = Phy::from_bits(if to_central == 0 { self.tx_phy.bit() } else { to_central })
            .map(|phy| phy.with_coding(self.coding));
        // Each direction keeps its own PHY. Asymmetric exchanges disable
        // the RX-to-TX shortcut and use a compensated TIMER/PPI start.
        let (Some(phy), Some(other)) = (receive, send) else {
            self.abort = Some(ERROR_UNSUPPORTED_VALUE);
            return;
        };
        let instant = u16::from_le_bytes([instant0, instant1]);
        if !future_instant(self.counter, instant) {
            self.abort = Some(ERROR_INSTANT_PASSED);
        } else if self.instant_busy() {
            self.abort = Some(ERROR_PDU_NOT_ALLOWED);
        } else if phy != self.phy || other != self.tx_phy {
            self.next_tx_phy = other;
            self.phy_update = Some((phy, instant));
        } else if self.host_phy.is_some() {
            self.phy_status = Some(STATUS_SUCCESS);
        } else {
            // The PHY stays: nothing changes at the instant, and the host,
            // which did not ask, learns nothing (Core, Vol 4, Part E,
            // 7.7.65.12).
        }
    }

    /// Answers the central's request to change the own transmit power by a
    /// delta, with the power now used and how far the central could lower
    /// its own. An unknown acceptable reduction is reported as 0xFF.
    fn handle_power(&mut self, params: &[u8]) {
        let Some([phy, delta, central_power]) = field::<3>(params, 0) else { return };
        let error = if Phy::from_power(phy).is_none() {
            Some(ERROR_UNSUPPORTED_VALUE)
        } else if central_power == 126 {
            Some(ERROR_INVALID_PARAMETERS)
        } else {
            None
        };
        if let Some(reason) = error {
            self.enqueue(Llid::Control, &[OP_REJECT_EXT_IND, OP_POWER_CONTROL_REQ, reason]);
            return;
        }
        let Some(request_phy) = Phy::from_power(phy) else { return };
        let before = tx_power(for_phy_mut(&mut self.power, request_phy).level());
        let requested = if delta == 0x7F {
            i32::from(i8::MAX)
        } else {
            i32::from(before).saturating_add(i32::from(delta.cast_signed()))
        };
        // Round upward to the lowest available power at least as high as
        // requested, up to the ceiling.
        let top = for_phy_mut(&mut self.power, request_phy).top();
        let allowed = LEVELS_DBM.get(..=top).unwrap_or(&LEVELS_DBM);
        let highest = tx_power(top);
        let requested_level = allowed.iter().copied().find(|&level| i32::from(level) >= requested).unwrap_or(highest);
        // Delta 0 asks for no change (Core, Vol 6, Part B, 5.1.17): the
        // answer reports the level in use and leaves the own control, and any
        // earlier floor, as they are, so that a central reading the power now
        // and then does not hold off its steps down.
        if delta != 0 {
            for_phy_mut(&mut self.power, request_phy).move_to(i32::from(requested_level));
        }
        // The value of LE 1M and LE 2M is their bit as well.
        #[cfg(not(feature = "coded-phy"))]
        let reporting = phy;
        #[cfg(feature = "coded-phy")]
        let reporting = request_phy.power_bit();
        self.power_reporting |= reporting;
        let level = for_phy_mut(&mut self.power, request_phy).level();
        let now = tx_power(level);
        let change: i8 = i32::from(now).saturating_sub(i32::from(before)).saturating_cast();
        let reduction = UNKNOWN_REDUCTION;
        self.enqueue(Llid::Control, &[
            OP_POWER_CONTROL_RSP,
            limit_flags(level, top),
            change.cast_unsigned(),
            now.cast_unsigned(),
            reduction,
        ]);
        *for_phy_mut(&mut self.announced_power, request_phy) = level;
    }

    /// Takes the central's refusal of a procedure of ours: an unknown
    /// response or a rejection naming the procedure, or a plain rejection,
    /// which can only answer a connection parameter request. One that names
    /// nothing of ours that runs ([`Self::refuses_ours`]) ends nothing of
    /// ours, but may end the central's own parameter request. An unknown
    /// response completes our procedure with Unsupported Remote Feature
    /// (0x1A), reported where the procedure reports, and the central is not
    /// asked for it again on the link ([`Self::central_lacks`]), as Zephyr
    /// does for the parameter request, the PHY update and the data length;
    /// Zephyr asks for the feature exchange again. LE Ping is asked again
    /// when it is due: the unknown response is an authenticated packet as
    /// much as the ping response, and what the ping is for, a packet with a
    /// valid MIC within the authenticated payload timeout, is served by
    /// either. Every link layer has the version exchange (Core, Vol 6, Part
    /// B, 5.1.9): an unknown response to our `LL_VERSION_IND` ends the link
    /// with LMP PDU Not Allowed (0x24), as Zephyr's
    /// `lp_comm_terminate_invalid_pdu` does, rather than after the procedure
    /// timeout.
    const fn handle_rejection(&mut self, code: u8, params: &[u8]) {
        let (opcode, error) = match (code, params) {
            (OP_UNKNOWN_RSP, &[opcode]) => (opcode, ERROR_UNSUPPORTED_FEATURE),
            (OP_REJECT_EXT_IND, &[opcode, error]) => (opcode, error),
            (OP_REJECT_IND, &[error]) => (OP_CONNECTION_PARAM_REQ, error),
            _ => return,
        };
        let unknown = code == OP_UNKNOWN_RSP;
        if !self.refuses_ours(code, params) {
            // The central ended its own request after our response, naming
            // the response as the specification says, or its request.
            if matches!(opcode, OP_CONNECTION_PARAM_REQ | OP_CONNECTION_PARAM_RSP) {
                if self.remote_update.is_some() {
                    self.merged_outcome = Some(error);
                }
                self.remote_update = None;
            }
            return;
        }
        match opcode {
            // A rejection of our request that crossed the central's
            // `LL_PHY_REQ` ends only ours (Core, Vol 6, Part B, 5.3): the
            // central's procedure keeps its response timeout and the PHY
            // ahead until its `LL_PHY_UPDATE_IND`, as Zephyr completes only
            // the local procedure on `LP_PU_EVT_REJECT` (`ull_llcp_phy.c`)
            // and the remote one keeps waiting.
            OP_PHY_REQ => {
                if matches!(self.phy_started_by, Side::Peripheral) {
                    self.phy_request = Request::Done;
                    // No PHY is ahead once our request ended.
                    self.expect_tx_phys(0);
                }
                if self.host_phy.is_some() {
                    self.phy_status = Some(error);
                }
                if unknown {
                    self.central_lacks |= LACKS_PHY_UPDATE;
                }
            },
            OP_PERIPHERAL_FEATURE_REQ => {
                self.features_request = Request::Done;
                if self.host_queries & 1 != 0 {
                    self.feature_error = Some(error);
                }
                if unknown {
                    self.central_lacks |= LACKS_FEATURE_EXCHANGE;
                }
            },
            OP_PING_REQ => self.ping_request = None,
            OP_LENGTH_REQ => {
                self.length_request = Request::Done;
                self.length.unsupported = true;
                self.length.offered_tx = None;
            },
            OP_CONNECTION_PARAM_REQ => {
                self.param_request = None;
                self.param_status = Some(error);
                if unknown {
                    self.central_lacks |= LACKS_PARAM_REQUESTS;
                }
            },
            OP_VERSION_IND => self.abort = Some(ERROR_PDU_NOT_ALLOWED),
            _ => {},
        }
    }

    /// Holds the peripheral latency off until [`LATENCY_HOLD_US`] or
    /// [`LATENCY_HOLD_EVENTS`] intervals after `time`, whichever is later,
    /// unless it is held longer already.
    const fn hold_latency_from(&mut self, time: At) {
        let span = Micros(LATENCY_HOLD_US).max(self.interval.saturating_mul(LATENCY_HOLD_EVENTS));
        let until = time.after(span);
        if self.hold_until.is_none_or(const |current| current.reached_by(until)) {
            self.hold_until = Some(until);
        }
    }

    /// Whether a procedure with an instant the central starts collides with
    /// one that is pending (Core, Vol 6, Part B, 5.3): a channel map,
    /// connection or PHY update waits for its instant. An event of an
    /// earlier update that the host has yet to receive does not count: that
    /// procedure ended at its instant, and its event waits in
    /// `notifications`, where a later update's event takes its place
    /// ([`Self::notify`]), as Zephyr keeps the notification's buffer from the
    /// PDU on (`llcp_rx_node_retain` in `ull_llcp_conn_upd.c`). A connection,
    /// PHY or channel map update ends the link, a connection parameter
    /// request is rejected.
    const fn instant_busy(&self) -> bool {
        self.channel_update.is_some() || self.param_update.is_some() || self.phy_update.is_some()
    }

    /// Event to listen at after skipping from the current one: as many as
    /// the latency leaves.
    const fn listen_counter(&self) -> u16 { self.counter.wrapping_add(self.latency.saturating_sub(self.skipped)) }

    /// Ends listening at an event that [`Self::listening`] began, with the
    /// time of the last valid packet it returned. If no packet with a valid
    /// CRC came from the central in the event, the next event is listened at
    /// too, and every one after it until a packet comes, so that a lost
    /// anchor is found again one interval later rather than after the whole
    /// peripheral latency, which a short supervision timeout could not wait
    /// for. Zephyr's peripheral does the same: it breaks the latency while
    /// its supervision timer runs. The latency resumes after the first event
    /// that hears the central.
    const fn listened(&mut self, heard_before: At) {
        if self.last_valid == heard_before {
            self.skipped = self.latency;
        }
    }

    /// Begins listening at the current event: counts it as listened at for
    /// the peripheral latency. Returns the time of the last valid packet,
    /// which [`Self::listened`] takes after the event.
    const fn listening(&mut self) -> At {
        self.skipped = 0;
        self.last_valid
    }

    /// Logs what the event's trace holds: the control PDUs this side sent
    /// and the central acknowledged, and in the first events of the link
    /// the headers of the first exchange.
    fn log_trace(&mut self) {
        let trace = mem::take(&mut self.trace);
        for &(sent, opcode) in trace.controls.iter().take(usize::from(trace.count)) {
            if sent {
                info!("sent control {=u8:#04x} at event {}", opcode, self.counter);
            } else {
                info!("control {=u8:#04x} acked at event {}", opcode, self.counter);
            }
        }
        if let Some((central, ours, late)) = trace.first {
            info!("event {}: central header {=u8:#04x}, ours {=u8:#04x}, late {}", self.counter, central, ours, late);
        }
    }

    /// Whether more of ours waits than the prepared PDU: a control PDU, the
    /// host's packet or more of it, or a packet the host queued.
    fn more_waiting(&self, shared: &Shared) -> bool {
        !self.queue.is_empty() || self.acl.is_some() || shared.has_acl_out()
    }

    /// Starts a connection from a request whose packet ended at `end`, as
    /// `setup` says for the kind of request: its transmit window comes
    /// `setup.window_delay_us` and the window offset after `end`, and the
    /// link starts on `setup.phy` both ways.
    #[inline]
    #[must_use = "the connection does nothing until run"]
    pub fn new(request: &ConnectInd, end: u32, setup: Setup) -> Self {
        let ended = At(end);
        let interval = Micros(u32::from(request.interval).saturating_mul(UNIT_1250_US));
        let start = ended
            .after(Micros(setup.window_delay_us))
            .after(Micros(u32::from(request.win_offset).saturating_mul(UNIT_1250_US)));
        // The fields with a scalar starting value take it from the struct.
        // The aggregates are built here: a default field value is a
        // constant, which the compiler copies from flash or clears with a
        // call instead of storing it in place, about 0.3 KB more flash in a
        // firmware for the same values.
        Self {
            acl: None,
            #[cfg(not(feature = "coded-phy"))]
            length: DataLength::new(LENGTH_DEFAULT),
            #[cfg(feature = "coded-phy")]
            length: {
                let mut length =
                    DataLength { time_floor: [time_floor(setup.phy); 2], ..DataLength::new(LENGTH_DEFAULT) };
                // The initial effective times of the PHY are no change.
                length.reported = length.effective();
                length
            },
            notifications: [None; RETAINED_EVENTS],
            anchor: ended,
            announced_power: [DEFAULT_LEVEL; POWER_PHYS],
            central_features: None,
            channel_update: None,
            drift: NO_DRIFT,
            drift_max: NO_DRIFT,
            #[cfg(feature = "coded-phy")]
            coding: if matches!(setup.phy, Phy::CodedS2) { Coding::S2 } else { Coding::S8 },
            hopping: if request.csa2 { Hopping::csa2(request.access_address) } else { Hopping::new(request.hop) },
            encryption: Encryption {
                armed:      false,
                iv:         [0; 8],
                phase:      Phase::Plain,
                procedure:  Procedure::First,
                rx_config:  [0; CONFIG_LEN],
                rx_counter: 0,
                scratch:    [0; SCRATCH_LEN],
                skd:        [0; 16],
                tx_config:  [0; CONFIG_LEN],
                tx_counter: 0,
            },
            encryption_change: None,
            establishment_deadline: Some(start.after(interval.saturating_mul(6))),
            expect: Expect::Window { start, size: Micros(u32::from(request.win_size).saturating_mul(UNIT_1250_US)) },
            interval,
            last_valid: ended,
            latency: request.latency,
            map: UsedChannels::new(request.channel_map),
            next_tx_phy: setup.phy,
            param_update: None,
            payload_timer: None,
            phy_update: None,
            power: [PowerControl::new(); POWER_PHYS],
            report_at: ended.after(REPORT_INTERVAL_US),
            reception: Reception::new(),
            reported: (Stats::default(), 0),
            queue: Ring::new(Queued { data: [0; CONTROL_PAYLOAD_MAX], len: 0, llid: Llid::Continuation }),
            pending: Ring::new(Pending {
                bytes:     [0; DATA_HEADER_LEN.strict_add(CONTROL_PAYLOAD_MAX)],
                encrypted: false,
            }),
            room: Room { acl: 0, control: 0 },
            peaks: Peaks::default(),
            #[cfg(not(feature = "coded-phy"))]
            phy: setup.phy,
            // LE Coded is received in the mode of S=8, whatever coding the
            // advertising sent with.
            #[cfg(feature = "coded-phy")]
            phy: if setup.phy.is_coded() { Phy::CodedS8 } else { setup.phy },
            trace: Trace::default(),
            tx_phy: setup.phy,
            slots: (TxSlot::empty(), TxSlot::empty()),
            remote_request: None,
            updates_owed: (
                0,
                STATUS_SUCCESS,
                ConnectionParams::new(request.interval, request.latency, request.timeout),
            ),
            rx_plain: crypto::Decrypted::ZERO,
            sca_ppm: request.sca_ppm.saturating_add(chip::sleep_clock_ppm()),
            stats: Stats::default(),
            terminate: None,
            timeout: Micros(u32::from(request.timeout).saturating_mul(UNIT_10MS_US)),
            version: None,
            hold_until: Some(ended.after(Micros(LATENCY_HOLD_START_US))),
            host_phy: None,
            preferred_phys: [PREFERRED_PHYS; 2],
            seq: Sequence { .. },
            ..
        }
    }

    /// Earliest time at which the loop top acts without a packet or a host
    /// wakeup: supervision (once established, see [`Self::ended`]),
    /// establishment, procedure and reply deadlines, and the ping point and
    /// expiry of the authenticated payload timeout.
    fn next_deadline(&self, now: At, shared: &Shared) -> At {
        let requests = [self.features_request, self.phy_request, self.length_request, self.version_request]
            .into_iter()
            .filter_map(|request| if let Request::Requested(deadline) = request { Some(deadline) } else { None });
        let payload = self.payload_timer.into_iter().flat_map(|(last, pinged)| {
            let timeout = shared.payload_timeout();
            // Before its latest time the ping waits for an event listened at
            // anyway, which needs no deadline of its own.
            let ping = (!pinged).then(|| last.after(self.ping_window(timeout).1));
            ping.into_iter().chain(iter::once(last.after(timeout)))
        });
        [
            self.establishment_deadline.is_none().then(|| self.last_valid.after(self.timeout)),
            self.procedure_deadline,
            self.terminate_deadline,
            self.establishment_deadline,
            self.param_request,
            self.ping_request,
            self.remote_update,
            self.remote_request.and_then(|request| request.asked),
        ]
        .into_iter()
        .flatten()
        .chain(requests)
        .chain(payload)
        // A deadline already passed sorts first: the batch then ends at once.
        .min_by_key(|deadline| deadline.offset_from(now))
        .unwrap_or_else(|| now.after(self.timeout))
    }

    /// Counts a missed event and moves an expected transmit window to the
    /// next event.
    fn note_miss(&mut self, channel: u8, window: Window) {
        self.stats.missed = self.stats.missed.wrapping_add(1);
        self.reception.missed(channel);
        // Tells timing from the radio: how long since the last packet, how
        // long the radio listened, whether a transmit window after a
        // parameter update was expected, when the access address was
        // expected after the radio's start, when the receiver was ready, and
        // what the radio found at the deadline: its state (3 while
        // receiving) and the signal strength on the channel, energy from
        // another transmitter or the noise floor.
        let expected = match self.expect {
            Expect::Anchor => self.expected_anchor(),
            Expect::Window { start, size: _ } => start.after(Micros(self.phy.address_offset_us())),
        };
        let (ready, rssi, state) =
            self.reception.take_miss().map_or((None, None, None), |(ready, rssi, state)| (ready, rssi, Some(state)));
        info!(
            "missed event {}: channel {}, {} events and {} us after the last packet, listened {} us, window {}, 2M {}, address expected {} us after the start, ready {} us after it, state {} and rssi -{} dBm at the deadline",
            self.counter,
            channel,
            self.counter.wrapping_sub(self.anchor_counter),
            window.latest.since(self.anchor).0,
            window.latest.since(window.enable).0,
            !matches!(self.expect, Expect::Anchor),
            self.phy == Phy::M2,
            expected.since(window.enable).0,
            ready.map(|time| time.0),
            state,
            rssi
        );
        self.pass_window();
    }

    /// Retains a host notification without blocking radio progress. A
    /// report of the link's state, its connection parameters, PHYs or data
    /// lengths, takes the place of a retained one of its kind and status
    /// ([`Event::supersedes`]), so that updates the central makes one after
    /// the other while the host is blocked take one place: the host learns
    /// the state they left, and still gets one parameter event per update
    /// ([`Self::updates_owed`]). Zephyr's peripheral keeps each update PDU's
    /// own receive buffer as its notification (`llcp_rx_node_retain` in
    /// `ull_llcp_conn_upd.c`), so that the host holds up its procedures
    /// neither; with a bounded set of places, this side merges the waiting
    /// reports instead.
    pub(crate) fn notify(&mut self, event: Event, shared: &Shared) {
        if let Some(index) =
            self.notifications.iter().position(|slot| slot.is_some_and(|retained| event.supersedes(&retained)))
        {
            if let Some(rest) = self.notifications.get_mut(index..) {
                rest.rotate_left(1);
                if let Some(last) = rest.last_mut() {
                    *last = None;
                }
            }
            if event.is_params_update() {
                self.updates_owed.0 = self.updates_owed.0.saturating_add(1);
            }
        }
        if self.notifications.iter().all(Option::is_none) && shared.try_push_event(event) {
            return;
        }
        if let Some(slot) = self.notifications.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(event);
        } else {
            self.abort = Some(ERROR_HARDWARE_FAILURE);
        }
    }

    /// Moves an expected transmit window to the next event, once the
    /// current one passed unheard, missed or skipped: the window of each
    /// event lies one interval after the last.
    const fn pass_window(&mut self) {
        if let Expect::Window { start, size } = self.expect {
            let next = start.after(self.interval);
            // Six transmit windows, events 0 to 5, are listened at before the
            // link fails to establish, as Zephyr counts them down
            // (`connect_expire` in `ull_conn.c`): a window from the deadline
            // on is not (Core, Vol 6, Part B, 4.5.2). The deadline itself is
            // only checked between events, after the next window opened.
            if self.establishment_deadline.is_some_and(const |deadline| deadline.reached_by(next)) {
                self.abort = Some(ERROR_FAILED_TO_ESTABLISH);
            }
            self.expect = Expect::Window { start: next, size };
        }
    }

    /// When the LE Ping of the authenticated payload timeout `timeout` is
    /// due and when it goes out at the latest, as times since the last
    /// packet with a valid MIC. It is due after three quarters of the
    /// timeout, and from then on waits for an event listened at anyway, so
    /// that it breaks no run of skipped events. At the latest, twice the
    /// longest run of events, skipped ones and the one listened at, remain:
    /// one for our request to go out, one for the central's response. A
    /// timeout too short for that pings once it is due.
    const fn ping_window(&self, timeout: Micros) -> (Micros, Micros) {
        let due = timeout.saturating_sub(Micros(timeout.0.wrapping_shr(2)));
        let run = self.interval.saturating_mul(u32::from(self.latency).saturating_add(1));
        (due, due.max(timeout.saturating_sub(run.saturating_mul(2))))
    }

    /// Points the radio at the PDU on the air, right after the access
    /// address of a received packet, when the reception latched its own
    /// buffer already: the pointer then applies to the answer. An answer
    /// decided too late sends it again rather than the received packet.
    fn point_at_current(&mut self, radio: &mut Radio<'_>) {
        // SAFETY: the slots belong to this connection, and the exchange
        // disables the radio before it returns.
        unsafe { radio.set_buffer(self.current_mut().on_air()) }
        radio.clear_ready();
    }

    /// Polls until the receiver the clock started at `enable` is ready, at
    /// the latest until `deadline`, for the log. Returns the time from the
    /// start until its READY, to the microsecond.
    fn poll_ready(radio: &Radio<'_>, clock: &Clock<'_>, enable: At, deadline: At) -> Option<Micros> {
        loop {
            if radio.is_ready() {
                return Some(clock.now().since(enable));
            }
            if deadline.reached_by(clock.now()) {
                return None;
            }
        }
    }

    /// Prepares the coming event again once TIMER0 restarted for it, at the
    /// time `now` reads, for a radio start at `start`, if the host passed
    /// something while the crystal started, or `refused`: a wake of the sleep
    /// [`Self::prepare_after_wake`] refused, which took the host's signal. The
    /// sleep listens for the host only until the crystal starts, or until
    /// [`SETUP_US`] before the start where TIMER0 kept running, so the data
    /// would otherwise wait for the next event. Only while
    /// [`PREPARE_LATE_US`] remain, and only where the chip does it
    /// ([`chip::PREPARE_AFTER_RESTART`]); elsewhere it does nothing, and the
    /// host's signal stays for the next sleep. Returns whether it prepared
    /// again.
    fn prepare_after_restart(&mut self, refused: bool, now: impl FnOnce() -> At, start: At, shared: &Shared) -> bool {
        chip::PREPARE_AFTER_RESTART
            && (shared.take_wakeup() || refused)
            && self.prepare_within(now(), PREPARE_LATE_US, start, shared)
    }

    /// Prepares the coming event again after the host woke the sleep before
    /// it, at `now`, for a radio start at `start`: the host's data queued
    /// during the sleep, unless a PDU is prepared already, and the room its
    /// reading made. Only as long as this ends before the radio's setup;
    /// otherwise the data waits for the next event. Returns whether it
    /// prepared again.
    fn prepare_after_wake(&mut self, now: At, start: At, shared: &Shared) -> bool {
        self.prepare_within(now, SETUP.saturating_add(PREPARE_AGAIN_US), start, shared)
    }

    /// Prepares the coming event outside the interframe space, so that the
    /// answer within it only decides: the next PDU, timed, the air time of
    /// another exchange, and the room for the central's packets.
    fn prepare_event(&mut self, clock: &Clock<'_>, shared: &Shared) {
        let started = clock.now();
        self.prepare_next(shared);
        if clock.is_running() {
            let took = clock.now().since(started);
            self.peaks.prepare = self.peaks.prepare.max(took);
            self.stats.prepare_us_max = self.stats.prepare_us_max.max(took.0);
        }
        self.prepare_room(shared);
    }

    /// Prepares the next PDU in the free slot, between events, or on the
    /// nRF52 chips also while our answer goes out: the first control PDU,
    /// otherwise the next fragment of the host's data, which waits while
    /// encryption starts or pauses, otherwise an empty PDU. It copies the
    /// payload and, on an encrypted link, seals it with the next packet
    /// counter, but takes nothing off yet: running it again before the next
    /// event prepares the same PDU, or what came first meanwhile, with the
    /// same counter, as a PDU only uses up its counter once it is sent.
    fn prepare_next(&mut self, shared: &Shared) {
        let idle = self.encryption.phase.is_idle();
        if self.acl.is_none() && self.queue.is_empty() && idle {
            self.acl = shared.next_acl_out().map(|packet| (packet, 0));
        }
        let limit = self.tx_payload_max();
        let free = !self.cur;
        let slot = if free { &mut self.slots.1 } else { &mut self.slots.0 };
        let payload = &mut slot.plain.0[DATA_HEADER_LEN..];
        let (kind, llid, len, source) = if let Some(control) = self.queue.front() {
            let size = usize::from(control.len);
            if let (Some(target), Some(data)) = (payload.get_mut(..size), control.data.get(..size)) {
                target.copy_from_slice(data);
            }
            let kind =
                if control.data.first() == Some(&OP_TERMINATE_IND) { TxKind::Terminate } else { TxKind::Control };
            (kind, control.llid, control.len, Source::Queue)
        } else if let Some(current) = self.acl.as_ref().filter(|_| idle) {
            let packet = &current.0;
            let start = usize::from(current.1);
            let size = usize::from(packet.len).saturating_sub(start).min(limit);
            let end = start.saturating_add(size);
            if let (Some(target), Some(data)) = (payload.get_mut(..size), packet.data.get(start..end)) {
                target.copy_from_slice(data);
            }
            let llid = if start == 0 { packet.llid } else { Llid::Continuation };
            let last = end >= usize::from(packet.len);
            let source = Source::Acl { end: end.saturating_cast(), last };
            (if last { TxKind::Acl } else { TxKind::AclPart }, llid, size.saturating_cast(), source)
        } else {
            (TxKind::Empty, Llid::Continuation, 0, Source::Empty)
        };
        // The S1 byte stays zero: on the nRF51 its bits are sent as the top
        // bits of the length.
        slot.plain.0[..DATA_HEADER_LEN].copy_from_slice(&[llid.bits(), len, 0]);
        slot.kind = kind;
        slot.source = source;
        slot.encrypted = self.encryption.phase.tx_on() && len != 0;
        self.next_ready = kind != TxKind::Empty;
        if !slot.encrypted {
            return;
        }
        if !crypto::set_counter(&mut self.encryption.tx_config, self.encryption.tx_counter) {
            self.abort = Some(ERROR_MIC_FAILURE);
            self.next_ready = false;
            return;
        }
        let (config, scratch) = (&self.encryption.tx_config, &mut self.encryption.scratch);
        // SAFETY: the configuration, scratch and both buffers belong to this
        // connection, the CCM is done with them when `seal` returns, the PDU
        // with its MIC fits a slot, and no decryption is armed: between
        // events, or while our answer goes out after the received packet was
        // decrypted.
        let sealed = unsafe { crypto::seal(config, &slot.plain, &mut slot.sealed, scratch, self.tx_phy) };
        if !sealed {
            self.abort = Some(ERROR_HARDWARE_FAILURE);
            self.next_ready = false;
        }
    }

    /// The air time of another exchange at the current lengths, and the room
    /// for the central's packets in the coming event.
    fn prepare_room(&mut self, shared: &Shared) {
        self.exchange_budget_us = self.exchange_us();
        // A control PDU is taken only if its answer, one at most, will find
        // room in the queue towards the air, beside the answers of those
        // already waiting and [`QUEUE_RESERVE`]; otherwise it is not
        // acknowledged and the central sends it again (Core, Vol 6, Part B,
        // 4.5.9), where a full queue would end the link. Zephyr's remote
        // procedures likewise wait for a TX buffer (`llcp_tx_alloc_peek` in
        // `ull_llcp_remote.c`). The event loop calls this only after
        // [`Self::process`] emptied `pending`, so its terms count nothing
        // today; they keep the count right should a PDU ever wait longer.
        let answers =
            QUEUE_LEN.saturating_sub(self.queue.len()).saturating_sub(self.pending.len()).saturating_sub(QUEUE_RESERVE);
        let free = RX_SLOTS.saturating_sub(self.pending.len()).min(answers);
        // Data waits while the host has not got the link's start, so it
        // never learns of data before the link.
        let acl = if self.notifications.iter().flatten().any(Event::is_connected) { 0 } else { shared.acl_room() };
        self.room = Room { acl: acl.saturating_cast(), control: free.saturating_cast() };
    }

    /// Prepares the coming event again at `now` for a radio start at
    /// `start`, if more than `needed` microseconds remain until it: the
    /// host's data, unless a PDU is prepared already, and the room the host's
    /// reading made. Returns whether it prepared again.
    fn prepare_within(&mut self, now: At, needed: Micros, start: At, shared: &Shared) -> bool {
        if start.reached_by(now.after(needed)) {
            return false;
        }
        if !self.next_ready {
            self.prepare_next(shared);
        }
        self.prepare_room(shared);
        true
    }

    /// Handles the control PDUs received in the event, in order, and reports
    /// acknowledged ACL data. A control PDU longer than a [`Pending`] holds,
    /// which data length extension lets a central send, comes cut to it: the
    /// length then matches no PDU this side knows, so it is answered as one
    /// of the wrong length or an unknown one, not dropped after its
    /// acknowledgement. Each new packet was stashed by the answer that took
    /// it ([`Self::after_answer`]).
    #[inline(never)]
    fn process(&mut self, shared: &Shared) {
        self.flush_notifications(shared);
        while let Some(held) = self.pending.front_mut() {
            let mut packet = *held;
            crypto::wipe(&mut held.bytes);
            self.pending.drop_front();
            let [header, length, ..] = packet.bytes;
            let len = usize::from(length).min(CONTROL_PAYLOAD_MAX);
            match packet.bytes.get(DATA_HEADER_LEN..DATA_HEADER_LEN.saturating_add(len)) {
                Some(payload) if header & LLID_MASK == Llid::Control.bits() => {
                    self.handle_control(payload, packet.encrypted);
                },
                Some(_) | None => {},
            }
            crypto::wipe(&mut packet.bytes);
        }
        if let Some((status, enabled, refresh)) = self.encryption_change {
            let event = Event::Encryption { on: enabled, refresh, status };
            if shared.try_push_event(event) {
                self.encryption_change = None;
            }
        }
        self.report_parameters(shared);
        if self.completed != 0 {
            shared.acknowledged(mem::take(&mut self.completed));
        }
        self.log_trace();
    }

    /// Tells the host the link's counters ([`crate::link::Link::counters`]),
    /// with the crystal's restarts as the clock counts them, and how the
    /// link ended once it did. The drift since the last report counts
    /// towards the largest.
    fn publish_counters(&mut self, crystal: CrystalStats, end: Option<End>, shared: &Shared) {
        if self.drift.0.unsigned_abs() > self.drift_max.0.unsigned_abs() {
            self.drift_max = self.drift;
        }
        let (drift_us, widening_us) = self.drift_max;
        shared.set_counters(Counters {
            crc_errors: self.stats.crc_errors,
            crystal_lead_us: crystal.lead.0,
            drift_us,
            end,
            events: self.stats.events,
            late_crystal: crystal.late.wrapping_sub(self.late_start),
            late_starts: self.stats.late_starts,
            missed: self.stats.missed,
            received: self.stats.received,
            retransmissions: self.stats.retx,
            skipped: self.stats.skipped,
            slot_overruns: self.stats.slot_overruns,
            widening_us: widening_us.0,
        });
    }

    /// Tells the host when the radio starts for the event the link layer is
    /// to listen at, at `start` on its clock, and by when data has to be
    /// queued to go out then ([`crate::link::Link::next_connection_event`]).
    /// Only the host's time and a few words are taken here; the host
    /// converts them when it asks.
    #[cfg(feature = "event-timing")]
    fn publish_event(&self, clock: &Clock<'_>, start: At, shared: &Shared) {
        let ahead = start.offset_from(clock.now());
        shared.set_next_event(embassy_time::Instant::now(), ahead, queue_lead(clock.crystal().lead), self.interval);
    }

    /// Whether [`Radio::rearm_receive`] cleared the access address or the
    /// END of the central's next packet, after our answer ended at `ours`:
    /// a CPU held up past them after our answer. Their events are gone, and
    /// the wait for the access address would take the packet for one that
    /// never came, but TIMER0 captured their times. The captures are read
    /// before the events, so that an event coming in between finds its
    /// capture still before `ours`.
    fn rearm_erased(radio: &Radio<'_>, clock: &Clock<'_>, ours: At) -> bool {
        let (address, end) = (clock.address_time(), clock.end_time());
        erased(ours, address, radio.has_address()) || erased(ours, end, radio.is_end())
    }

    /// Whether the control PDU `code` with `params` refuses a procedure of
    /// ours that still waits for its answer: an `LL_UNKNOWN_RSP` or
    /// `LL_REJECT_EXT_IND` naming its request, or an `LL_REJECT_IND`, which
    /// can only answer a connection parameter request
    /// ([`Self::handle_rejection`]). Our procedures are the feature exchange,
    /// our PHY request, the data length request, the connection parameter
    /// request and LE Ping, and for an unknown response our version
    /// indication. The central's own PHY procedure, whose `LL_PHY_REQ` takes
    /// the place of ours, is not ours: an unknown response naming
    /// `LL_PHY_REQ` refuses nothing then, while a rejection of our request
    /// that crossed it, the host's or the link layer's own, is still taken
    /// and ends ours for the host. While the central starts
    /// or pauses encryption, it may answer a request of ours that crossed
    /// its own: after our `LL_ENC_RSP` with an unknown response (Core, Vol 6,
    /// Part B, 5.1.3.1, which names no rejection), and Zephyr's `ull_cp_rx`
    /// hands any rejection to the local procedure then as well
    /// (`pdu_is_unknown`, `pdu_is_any_reject`), in every phase of the
    /// encryption procedure, plain or encrypted: a central that answers our
    /// request after its `LL_PAUSE_ENC_RSP` answers it plain. Nothing
    /// answers them, so no PDU goes in front of the encryption procedure's.
    const fn refuses_ours(&self, code: u8, params: &[u8]) -> bool {
        let (opcode, unknown) = match (code, params) {
            (OP_UNKNOWN_RSP, &[opcode]) => (opcode, true),
            (OP_REJECT_EXT_IND, &[opcode, _]) => (opcode, false),
            (OP_REJECT_IND, &[_]) => (OP_CONNECTION_PARAM_REQ, false),
            _ => return false,
        };
        match opcode {
            OP_PERIPHERAL_FEATURE_REQ => matches!(self.features_request, Request::Requested(_)),
            OP_PHY_REQ => {
                matches!(self.phy_request, Request::Requested(_))
                    && (matches!(self.phy_started_by, Side::Peripheral) || !unknown)
            },
            OP_LENGTH_REQ => matches!(self.length_request, Request::Requested(_)),
            OP_CONNECTION_PARAM_REQ => self.param_request.is_some(),
            OP_PING_REQ => self.ping_request.is_some(),
            OP_VERSION_IND => unknown && matches!(self.version_request, Request::Requested(_)),
            _ => false,
        }
    }

    /// Logs the counters since the last call and tells the host the link's
    /// counters, with the crystal's restarts as the clock counts them, at
    /// `now`.
    fn report(&mut self, now: At, crystal: CrystalStats, shared: &Shared) {
        let (last, last_late) = self.reported;
        info!(
            "10 s: {} events, {} skipped, {} missed, {} crc errors, {} packets, {} late crystal (lead {} us), {} dBm, largest drift {} of +-{} us",
            self.stats.events.wrapping_sub(last.events),
            self.stats.skipped.wrapping_sub(last.skipped),
            self.stats.missed.wrapping_sub(last.missed),
            self.stats.crc_errors.wrapping_sub(last.crc_errors),
            self.stats.received.wrapping_sub(last.received),
            crystal.late.wrapping_sub(last_late),
            crystal.lead.0,
            tx_power(for_phy_mut(&mut self.power, self.tx_phy).level()),
            self.drift.0,
            self.drift.1.0
        );
        info!(
            "10 s: {} retx ({} with ack), {} acked ({} data), {} late ({} on ack), answer max {} us (ack {} us), {} fallback, prepare max {} us",
            self.stats.retx.wrapping_sub(last.retx),
            self.stats.retx_with_ack.wrapping_sub(last.retx_with_ack),
            self.stats.acked.wrapping_sub(last.acked),
            self.stats.acked_data.wrapping_sub(last.acked_data),
            self.stats
                .late_ack
                .wrapping_add(self.stats.late_noack)
                .wrapping_sub(last.late_ack.wrapping_add(last.late_noack)),
            self.stats.late_ack.wrapping_sub(last.late_ack),
            self.peaks.answer.0,
            self.peaks.answer_ack.0,
            self.stats.fallback.wrapping_sub(last.fallback),
            self.peaks.prepare.0
        );
        self.reception.log(self.drift.1);
        self.publish_counters(crystal, None, shared);
        self.peaks = Peaks::default();
        self.drift = NO_DRIFT;
        self.reported = (self.stats, crystal.late);
        self.report_at = next_report(self.report_at, now);
    }

    /// Reports a connection parameter request of the host that ended without
    /// an update.
    fn report_parameters(&mut self, shared: &Shared) {
        if let Some(status) = self.param_status
            && shared.try_push_event(Event::ParamsUpdated { params: self.current_params(), status })
        {
            self.param_status = None;
            shared.finish_param_request();
        }
    }

    /// Answers the packet that just ended, within the interframe space. A
    /// packet with a CRC error is answered too, with the unacknowledged PDU
    /// again (Core, Vol 6, Part B, 4.5.6). Returns `None` if no answer may
    /// be sent, and otherwise whether the event goes on after the answer
    /// (see [`Self::decide`]), whether the answer came too late, and on the
    /// nRF51 how the turnaround after it went, which stops the radio unless
    /// it came in time ([`Radio::turn`]).
    ///
    /// The radio latches the packet pointer when the answer starts, about
    /// 140 us after the END on the nRF51, and sends whatever it points at.
    /// Since the access address it points at the PDU on the air
    /// ([`Self::point_at_current`]), so the answer only decides, switches
    /// to the prepared slot and patches the header flags, in a few hundred
    /// cycles, before anything else: an answer that comes too late resends
    /// our previous PDU with its previous flags, a retransmission the
    /// central recovers from, and never echoes the received packet. Within
    /// the interframe space nothing writes to the buffer the radio points
    /// at but that header byte, nothing copies, seals or searches a queue,
    /// and nothing asks the host; the signal strength is read before the
    /// decision, while it is still the central's packet's (a late answer
    /// drops it), and the received packet is stashed and the counters are
    /// taken once the answer is in place. A function of its own, outside the
    /// event loop's future, so its cycles can be counted on the firmware's
    /// ELF.
    #[inline(never)]
    fn respond(
        &mut self,
        radio: &mut Radio<'_>,
        clock: &Clock<'_>,
        rx: &PacketBuffer,
        fits: bool,
        shared: &Shared,
    ) -> Option<Answered> {
        // The decryption of the packet started at its access address; the
        // CCM must not start again at ours.
        crypto::disarm();
        // The signal strength of the central's packet, taken before our
        // answer can start: on the nRF52 the access address of our own packet
        // starts another sample (`switch_timer::arm` keeps the RSSI shortcuts
        // on), which a late answer would otherwise read in its place. Zephyr
        // reads `radio_rssi_is_ready` at the top of `isr_rx` too
        // (`lll_conn.c`). Read before the check for a late answer below, it
        // is the central's whenever that answer was in time; a CPU held up
        // past our access address before it got here reads ours, so
        // `after_answer` drops the sample of a late answer.
        let rssi = radio.rssi();
        let [header, len, ..] = rx.0;
        let encrypted = self.encryption.phase.rx_on() && len != 0;
        let packet = if radio.crc_ok() && (!encrypted || self.encryption.armed) {
            let mic_ok = if encrypted {
                let Some(valid) = crypto::wait_decrypted() else {
                    self.abort = Some(ERROR_HARDWARE_FAILURE);
                    return None;
                };
                valid
            } else {
                true
            };
            Some((header, len, mic_ok))
        } else {
            // A CRC error, whose length may be corrupt, or a packet whose
            // decryption never started (`start_decryption`): not taken,
            // counted as a CRC error, and the central sends it again. Its
            // decryption is not waited for.
            if self.encryption.phase.rx_on() {
                crypto::stop();
            }
            None
        };
        let decision = self.decide(packet, clock.address_time(), fits, shared)?;
        let buffer = self.answer_buffer(decision.follow.md);
        // SAFETY: the slots belong to this connection, and the exchange
        // disables the radio before it returns.
        unsafe { radio.set_buffer(buffer) }
        let turned = if TURNAROUND_IN_ANSWER {
            // Before our answer ends, also a late one: the radio's own
            // turnaround follows that END (see `switch_tifs`). A DISABLED
            // that did not come started no answer; a turnaround set after
            // our answer ended stops the radio at once, before the shortcut
            // that sent our answer ramps up a second one, and the event ends.
            radio.turn(if decision.follow.more { Turnaround::Receive } else { Turnaround::None })
        } else {
            Turn::InTime
        };
        let late = radio.tx_started();
        let answer_us = clock.now().since(clock.end_time());
        if self.encryption.phase.rx_on() && len == 0 {
            // The decryption an empty PDU's access address started is not
            // waited for: it ends here, once the answer is in place, so that
            // it cannot run on into the next seal.
            crypto::stop();
        }
        self.after_answer(decision, rx, (rssi, late, answer_us), shared);
        Some(Answered { late, more: decision.follow.more, turned })
    }

    /// Runs connection events until the connection ends, exchanging data and
    /// events with the host through `shared`, and with `SLOT_GUARD` checking
    /// the TX slots after each event.
    #[inline]
    pub async fn run<const SLOT_GUARD: bool>(
        &mut self,
        radio: &mut Radio<'_>,
        clock: &mut Clock<'_>,
        rx: &mut PacketBuffer,
        shared: &Shared,
    ) -> (Ended, Stats) {
        let entropy = Prefetch::new();
        // The crystal's late restarts count from here, also in the log.
        self.late_start = clock.late();
        self.reported.1 = self.late_start;
        let (ended, stats) =
            match select(self.run_events::<SLOT_GUARD>(radio, clock, rx, shared, &entropy), entropy.run()).await {
                Either::First(result) => result,
                Either::Second(never) => never,
            };
        if let Some(end) = ended.link_end() {
            self.publish_counters(clock.crystal(), Some(end), shared);
        }
        (ended, stats)
    }

    /// Schedules radio events independently of entropy collection progress.
    async fn run_events<const SLOT_GUARD: bool>(
        &mut self,
        radio: &mut Radio<'_>,
        clock: &mut Clock<'_>,
        rx: &mut PacketBuffer,
        shared: &Shared,
        entropy: &Prefetch,
    ) -> (Ended, Stats) {
        radio.set_s1_included(true);
        self.start_slots(shared);
        let ended = loop {
            if shared.take_reset() {
                break Ended::Reset;
            }
            self.flush_notifications(shared);
            health::checkpoint(PROGRESS_SECONDS);
            // Flash runs between two events, with the radio parked.
            if maintenance::pending() {
                maintenance::service(clock, radio).await;
                health::checkpoint(PROGRESS_SECONDS);
            }
            if let Some(ended) = self.ended(clock.now()) {
                break ended;
            }
            self.drive_host(clock.now(), shared, entropy);
            if let Some(reason) = self.abort {
                break Ended::Error(reason);
            }
            self.apply_instants(shared);
            let channel = self.hopping.channel(&self.map, self.counter);
            let window = self.window();
            // An anchor that passed during a flash pause is skipped, as with
            // latency; a transmit window is searched in the miss path below.
            if self.skip_passed(window.enable, clock.now(), false) {
                continue;
            }
            shared.reset_wakeup();
            if self.skips(clock.now(), shared) {
                // One sleep for the whole run of skipped events, ending where
                // the event-by-event loop would last have woken: at the start
                // of the last skipped event, or of the first one at or after
                // a deadline the loop top acts on.
                let listen = self.listen_counter();
                let (until, progress) = self.batch_sleep(clock.now(), shared);
                #[cfg(feature = "event-timing")]
                self.publish_event(clock, self.enable_at(listen), shared);
                // The sleep may last up to half the supervision timeout, 16 s:
                // the progress deadline covers it, and a sleep that does not
                // end turns the health false that much later.
                health::checkpoint(progress);
                let woken = select(shared.wakeup(), maintenance::requested());
                let timed_out = clock.idle_until(until, woken).await;
                health::checkpoint(PROGRESS_SECONDS);
                // The RTC1 alarm may end the sleep up to a tick before `until`
                // on this clock.
                let now = clock.now();
                let time = if timed_out && !until.reached_by(now) { until } else { now };
                // Events whose radio start passed during the sleep are skipped.
                let next = self.first_after(self.counter, listen, time);
                if next != self.counter {
                    self.skip_to(next, shared);
                    if !timed_out {
                        // The host's data goes out at the next event.
                        self.skipped = self.latency;
                    }
                    continue;
                }
                // Woken before the current event: listen at it.
                self.skipped = self.latency;
            }
            self.prepare_event(clock, shared);
            if let Some(reason) = self.abort {
                break Ended::Error(reason);
            }
            #[cfg(feature = "event-timing")]
            self.publish_event(clock, window.enable, shared);
            // The host runs while the link layer sleeps: what it queues then
            // wakes the sleep and is prepared again, so that it goes out at
            // this event rather than the next.
            // A wake too close to the event for that is remembered, as it
            // took the host's signal.
            let mut refused = false;
            while !clock.sleep_until(window.enable, shared.wakeup()).await {
                refused |= !self.prepare_after_wake(clock.now(), window.enable, shared);
            }
            // The sleep listens for the host only until the crystal starts;
            // what the host queued since, or in a wake refused above, is
            // prepared once TIMER0 runs, where the chip has the time.
            self.prepare_after_restart(refused, || clock.now(), window.enable, shared);
            if let Some(reason) = self.abort {
                break Ended::Error(reason);
            }
            if !clock.ensure_crystal().await && self.skip_passed(window.enable, clock.now(), true) {
                continue;
            }
            radio.set_channel(channel);
            radio.set_phy(self.phy);
            radio.set_tx_power(tx_power(for_phy_mut(&mut self.power, self.tx_phy).level()));
            self.stats.events = self.stats.events.wrapping_add(1);
            let heard_before = self.listening();
            if let Some(address) = self.exchange(radio, clock, rx, window, shared) {
                self.exchanged(address);
            } else {
                self.note_miss(channel, window);
            }
            self.check_slots::<SLOT_GUARD>();
            self.listened(heard_before);
            // Once per link and after each change of the PHY.
            if self.reception.log_radio_for(self.phy) {
                log_radio(radio);
            }
            self.process(shared);
            if let Some(ended) = self.ended(clock.now()) {
                break ended;
            }
            let now = clock.now();
            if self.report_at.reached_by(now) {
                self.report(now, clock.crystal(), shared);
            }
            self.counter = self.counter.wrapping_add(1);
        };
        self.finish(radio);
        (ended, self.stats)
    }

    /// Drives host information requests independently of link encryption.
    fn service_queries(&mut self, now: At, shared: &Shared) {
        if self.notifications.iter().any(Option::is_some) {
            return;
        }
        self.host_queries |= shared.take_queries();
        if !matches!(self.phy_request, Request::Requested(_))
            && self.phy_update.is_none()
            && let Some(preferences) = shared.take_phy_request()
        {
            self.host_phy = Some(preferences);
            self.preferred_phys = preferences;
            if self.central_lacks & LACKS_PHY_UPDATE == 0 {
                self.phy_request = Request::NotStarted;
            } else {
                self.phy_request = Request::Done;
                self.phy_status = Some(ERROR_UNSUPPORTED_FEATURE);
            }
        }
        if let Some(status) = self.phy_status.take() {
            self.notify(Event::PhyUpdated { rx: self.phy.hci(), status, tx: self.tx_phy.hci() }, shared);
            self.host_phy = None;
            shared.complete_query(QUERY_PHY);
        }
        if let Some(error) = self.feature_error.take() {
            self.notify(Event::RemoteFeatures { features: [0; 8], status: error }, shared);
            self.host_queries &= !QUERY_FEATURES;
            shared.complete_query(QUERY_FEATURES);
        }
        if self.host_queries & QUERY_FEATURES != 0 {
            if let Some(features) = self.central_features {
                self.notify(Event::RemoteFeatures { features, status: STATUS_SUCCESS }, shared);
                self.host_queries &= !QUERY_FEATURES;
                shared.complete_query(QUERY_FEATURES);
            } else if self.features_request == Request::Done && self.central_lacks & LACKS_FEATURE_EXCHANGE != 0 {
                self.notify(Event::RemoteFeatures { features: [0; 8], status: ERROR_UNSUPPORTED_FEATURE }, shared);
                self.host_queries &= !QUERY_FEATURES;
                shared.complete_query(QUERY_FEATURES);
            } else if self.features_request == Request::Done {
                self.features_request = Request::NotStarted;
            } else {
                // The outstanding feature procedure will answer this query.
            }
        }
        if self.host_queries & QUERY_VERSION != 0 {
            if let Some(version) = self.version {
                self.notify(Event::RemoteVersion(version), shared);
                self.host_queries &= !QUERY_VERSION;
                shared.complete_query(QUERY_VERSION);
            } else if self.version_request == Request::NotStarted
                && self.encryption.phase.is_idle()
                && self.queue.is_empty()
            {
                let mut version = [OP_VERSION_IND, 0, 0, 0, 0, 0];
                version[1..].copy_from_slice(&VERSION);
                self.enqueue(Llid::Control, &version);
                self.version_request = Request::Requested(now.after(PROCEDURE_TIMEOUT_US));
            } else {
                // Wait for encryption or the outstanding version response.
            }
        }
        if matches!(self.version_request, Request::Requested(deadline) if deadline.reached_by(now)) {
            self.abort = Some(ERROR_RESPONSE_TIMEOUT);
        }
    }

    /// Applies the coding of [`crate::link::Link::set_coding`] when
    /// establishing a new link, unless the link starts on LE Coded, with the
    /// coding of the advertising that started it.
    #[cfg(feature = "coded-phy")]
    pub(crate) const fn set_coding(&mut self, coding: Coding) {
        if !self.tx_phy.is_coded() {
            self.coding = coding;
        }
    }

    /// Applies the firmware's transmit power ceiling in dBm when
    /// establishing a new link, on every PHY.
    #[cfg(feature = "nrf52833")]
    pub(crate) const fn set_max_power(&mut self, dbm: i8) {
        #[cfg(not(feature = "coded-phy"))]
        let &mut [ref mut one, ref mut two] = &mut self.power;
        #[cfg(feature = "coded-phy")]
        let &mut [ref mut one, ref mut two, ref mut s8, ref mut s2] = &mut self.power;
        one.set_ceiling(dbm);
        two.set_ceiling(dbm);
        #[cfg(feature = "coded-phy")]
        {
            s8.set_ceiling(dbm);
            s2.set_ceiling(dbm);
        }
    }

    /// Applies the default PHY preference when establishing a new link.
    pub(crate) const fn set_preferred_phys(&mut self, preferences: [u8; 2]) { self.preferred_phys = preferences; }

    /// Applies the host's suggested data length when establishing a new
    /// link: the longest payload and time this side may send.
    pub(crate) const fn set_suggested_length(&mut self, length: [u16; 2]) {
        #[cfg(feature = "coded-phy")]
        let floor = self.length.time_floor;
        self.length = DataLength::new(length);
        // On LE Coded the initial effective times are 2704 us (Core, Vol 6,
        // Part B, 4.5.10): no change to report, as Zephyr's `ull_dle_init`
        // discards whether its first `ull_dle_update_eff` changed anything.
        #[cfg(feature = "coded-phy")]
        {
            self.length.time_floor = floor;
            self.length.reported = self.length.effective();
        }
    }

    /// Skips the current event: counted as skipped, and a transmit window
    /// still expected moves to the next event with the counter, as for a
    /// window missed, so that the window of each event stays one interval
    /// after the last.
    const fn skip_event(&mut self) {
        self.stats.skipped = self.stats.skipped.wrapping_add(1);
        self.counter = self.counter.wrapping_add(1);
        self.pass_window();
    }

    /// Skips the current event if its radio start `enable` passed by `now`:
    /// at the loop top only an anchor, which passed during a flash pause, and
    /// once the crystal ran late (`crystal_late`) a transmit window too.
    /// Whether it skipped.
    const fn skip_passed(&mut self, enable: At, now: At, crystal_late: bool) -> bool {
        let skip = (crystal_late || matches!(self.expect, Expect::Anchor)) && enable.reached_by(now);
        if skip {
            self.skip_event();
        }
        skip
    }

    /// Passes the events from the current one up to `to` without listening,
    /// as the loop does one at a time: the current event's channel and
    /// instants were taken at the loop top, every further one's here.
    fn skip_to(&mut self, to: u16, shared: &Shared) {
        while self.counter != to {
            self.skipped = self.skipped.saturating_add(1);
            self.stats.skipped = self.stats.skipped.wrapping_add(1);
            self.counter = self.counter.wrapping_add(1);
            if self.counter != to {
                self.apply_instants(shared);
                _ = self.hopping.channel(&self.map, self.counter);
            }
        }
    }

    /// Whether the run loop skips the current event at `now`: while the
    /// peripheral latency leaves events to skip and nothing needs this one
    /// ([`Self::can_skip`]).
    #[inline]
    fn skips(&self, now: At, shared: &Shared) -> bool { self.skipped < self.latency && self.can_skip(now, shared) }

    /// Slot `second` or the first.
    const fn slot(&self, second: bool) -> &TxSlot { if second { &self.slots.1 } else { &self.slots.0 } }

    /// Slot `second` or the first.
    const fn slot_mut(&mut self, second: bool) -> &mut TxSlot {
        if second { &mut self.slots.1 } else { &mut self.slots.0 }
    }

    /// Starts our answer once [`Self::respond`] put it in place, and on the
    /// nRF52 chips sets the turnaround after it, as `answered` and
    /// `asymmetric` call for: from TIMER0 on the other PHY, or from the
    /// turnaround TIMER1 or the nRF51's shortcut started at the central's
    /// END. Returns false, with the radio disabled, if the event ends here.
    ///
    /// An answer whose start passed before it was armed, or that did not
    /// come, does not go out: the central misses it, sends its packet again,
    /// and the link goes on, as after an answer lost on the air. An answer
    /// that ended before the turnaround after it was set leaves the radio
    /// without a turnaround to the central's next packet, which is missed;
    /// [`Radio::turn`] stopped the radio then, before the turnaround set
    /// before could send a second answer: on the nRF52 chips TIMER1's PPI
    /// channel enables the radio once per arming in any case, while on the
    /// nRF51 the shortcut to send is still set when our answer's END disables
    /// the radio. Either way the event ends, as Zephyr's ends once its radio
    /// ISR missed a packet.
    fn start_answer(
        &mut self,
        radio: &mut Radio<'_>,
        clock: &mut Clock<'_>,
        asymmetric: bool,
        answered: Answered,
    ) -> bool {
        let turned = if asymmetric {
            if Self::start_other_phy(radio, clock, (self.tx_phy, self.phy)) {
                answered.turned
            } else {
                Turn::NotStarted
            }
        } else if TURNAROUND_IN_ANSWER {
            // The nRF51's shortcut started it, and the answer set the next
            // turnaround already.
            answered.turned
        } else {
            // The switch started the answer; the next turnaround follows its
            // end.
            radio.turn(if answered.more { Turnaround::Receive } else { Turnaround::None })
        };
        match turned {
            Turn::InTime => true,
            Turn::Late => {
                self.count_late_start();
                radio.disable();
                crypto::disarm();
                false
            },
            Turn::NotStarted => {
                self.count_late_start();
                self.unsent_answer();
                clock.cancel_start();
                radio.disable();
                crypto::disarm();
                self.stop_decryption();
                false
            },
        }
    }

    /// Lets the access address start the decryption [`Self::arm_decryption`]
    /// armed, once its key stream is complete ([`crypto::start_on_address`]).
    /// A packet whose decryption did not start is taken as not received.
    fn start_decryption(&mut self, radio: &Radio<'_>) {
        if !self.encryption.phase.rx_on() {
            return;
        }
        self.encryption.armed = crypto::start_on_address(|| radio.has_address());
    }

    /// Sets the other PHY of an asymmetric answer, `tx_phy` of
    /// `(tx_phy, rx_phy)`, while the radio is disabled, and starts the
    /// answer from TIMER0 one interframe space after the central's END on
    /// `rx_phy`. Returns whether it started.
    #[cfg(feature = "_nrf52")]
    fn start_other_phy(radio: &mut Radio<'_>, clock: &mut Clock<'_>, (tx_phy, rx_phy): (Phy, Phy)) -> bool {
        radio.wait_disabled();
        radio.set_phy(tx_phy);
        #[cfg(not(feature = "coded-phy"))]
        let start = clock.end_time().after(Micros(tx_phy.response_offset_us(rx_phy)));
        // On LE Coded the receive chain's delay depends on the coding the
        // central chose for its packet.
        #[cfg(feature = "coded-phy")]
        let start = clock.end_time().after(Micros(tx_phy.response_offset_us(radio.received(rx_phy))));
        clock.transmit_at(start) && clock.wait_started(start)
    }

    /// The nRF51 has LE 1M alone, so its answers are never asymmetric.
    #[cfg(feature = "nrf51")]
    const fn start_other_phy(_radio: &mut Radio<'_>, _clock: &mut Clock<'_>, _phys: (Phy, Phy)) -> bool { false }

    /// Starts the procedures of this side while no other runs: once the link
    /// is encrypted the feature exchange, then asking for LE 2M, and at any
    /// time the host's connection parameter requests, which would otherwise
    /// wait forever on a link that is never encrypted. Gives up on a central
    /// that does not answer in time.
    #[inline(never)]
    fn start_procedures(&mut self, now: At, shared: &Shared) {
        let lacks_params = if self.central_lacks & LACKS_PARAM_REQUESTS == 0 { 0 } else { FEATURE_PARAM_REQUESTS };
        shared.set_remote_features(self.central_features.map_or(0, |[first, ..]| first & !lacks_params));
        self.announce_power();
        self.check_payload(now, shared);
        if [self.param_request, self.ping_request, self.remote_update]
            .into_iter()
            .flatten()
            .any(|deadline| deadline.reached_by(now))
        {
            self.abort = Some(ERROR_RESPONSE_TIMEOUT);
            return;
        }
        if [self.features_request, self.phy_request, self.length_request]
            .iter()
            .any(|request| matches!(request, Request::Requested(deadline) if deadline.reached_by(now)))
        {
            self.abort = Some(ERROR_RESPONSE_TIMEOUT);
            return;
        }
        let idle = self.encryption.phase.is_idle()
            && self.param_update.is_none()
            && self.phy_update.is_none()
            && self.channel_update.is_none()
            && self.queue.is_empty()
            && self.notifications.iter().all(Option::is_none)
            && self.remote_request.is_none()
            && self.remote_update.is_none();
        let ours_running = [self.features_request, self.phy_request, self.length_request]
            .iter()
            .any(|request| matches!(request, Request::Requested(_)))
            || self.param_request.is_some();
        if !idle || ours_running {
            return;
        }
        let deadline = now.after(PROCEDURE_TIMEOUT_US);
        let encrypted = self.encryption.phase.tx_on();
        // Unknown features count as supported, as in Zephyr; known ones
        // without LE 2M or LE Coded, of those this side has, rule out the
        // PHY update procedure (Zephyr's `features_used`).
        let central_phys = self
            .central_features
            .is_none_or(|[_, second, ..]| second & FEATURES[1] & (FEATURE_2M | FEATURE_CODED) != 0);
        if (encrypted || self.host_queries & 1 != 0)
            && self.features_request == Request::NotStarted
            && self.central_features.is_none()
        {
            let mut request = [OP_PERIPHERAL_FEATURE_REQ, 0, 0, 0, 0, 0, 0, 0, 0];
            request[1..].copy_from_slice(&FEATURES);
            self.enqueue(Llid::Control, &request);
            self.features_request = Request::Requested(deadline);
        } else if (self.host_phy.is_some() || (chip::PHY_2M && encrypted && self.phy == Phy::M1 && central_phys))
            && self.phy_request == Request::NotStarted
        {
            if chip::PHY_2M && central_phys {
                let [tx, rx] = self.preferred_phys;
                self.expect_tx_phys(tx);
                self.enqueue(Llid::Control, &[OP_PHY_REQ, tx, rx]);
                self.phy_request = Request::Requested(deadline);
                self.phy_started_by = Side::Peripheral;
            } else if chip::PHY_2M {
                // The central has neither LE 2M nor LE Coded, so it does not
                // support the PHY update procedure (Core, Vol 6, Part B,
                // 4.6): the host's request fails at once, as in Zephyr's
                // `ll_phy_req_send` (`ull_conn.c`).
                self.phy_request = Request::Done;
                self.phy_status = Some(ERROR_UNSUPPORTED_FEATURE);
            } else {
                // With LE 1M alone there is no PHY update procedure: the
                // host's request completes at once, on LE 1M.
                self.phy_request = Request::Done;
                self.phy_status = Some(STATUS_SUCCESS);
            }
        } else if self.length.local_tx != self.length.announced_tx
            && !self.length.unsupported
            && self.central_features.is_none_or(|[first, ..]| first & FEATURE_DATA_LENGTH != 0)
        {
            // The host changed what this side may send: the central learns
            // it, and of the longest this side receives. Unknown features
            // count as supported, as in Zephyr; an unknown response ends it.
            let request = self.length.pdu(OP_LENGTH_REQ);
            self.enqueue(Llid::Control, &request);
            self.length_request = Request::Requested(deadline);
        } else if let Some(params) = shared.take_param_request() {
            self.ask_params(params, deadline);
        } else {
            // Nothing of ours to start.
        }
    }

    /// Starts the slots of a new link: an empty PDU on the air, and the
    /// first PDU to send in its place, as the link's first answer.
    fn start_slots(&mut self, shared: &Shared) {
        self.slots = (TxSlot::empty(), TxSlot::empty());
        self.cur = false;
        self.tx_kind = TxKind::Empty;
        self.prepare_next(shared);
        if self.next_ready {
            self.commit_next();
        }
    }

    /// Counts the new packet just accepted: passes data in plain text to the
    /// host at once, and keeps a control PDU for [`Self::process`] after the
    /// event. Its CCM counter is used up at once, as the next packet of the
    /// event may be decrypted before then.
    fn stash(&mut self, rx: &PacketBuffer, encrypted: bool, shared: &Shared) {
        self.seq.received = false;
        self.stats.received = self.stats.received.wrapping_add(1);
        // Empty PDUs have no MIC and need not produce a CCM output packet.
        let plain = encrypted && rx.0[1] != 0;
        let (header, len, opcode) = {
            let source = if plain { self.rx_plain.bytes().as_slice() } else { rx.0.as_slice() };
            let byte = |index: usize| source.get(index).copied().unwrap_or_default();
            (byte(0), byte(1), byte(DATA_HEADER_LEN))
        };
        // LE Ping: nothing follows its request but our response, which
        // the queue sends at the next event, nor its response.
        let ping = header & LLID_MASK == Llid::Control.bits() && len != 0 && is_ping(opcode);
        // A payload other than LE Ping's, encrypted or not, holds the latency
        // off for a while.
        if rx.0[1] != 0 && !ping {
            self.hold_latency_from(self.last_valid);
        }
        let source = if plain { self.rx_plain.bytes().as_slice() } else { rx.0.as_slice() };
        if encrypted && len != 0 {
            self.encryption.rx_counter = self.encryption.rx_counter.saturating_add(1);
        }
        if (len != 0 && !ping) || header & MD != 0 {
            self.skipped = self.latency;
        }
        // A PDU without payload or of the reserved LLID: acknowledged in
        // `Self::classify`, never delivered.
        if len == 0 || header & LLID_MASK == 0 {
            return;
        }
        let payload = source.get(DATA_HEADER_LEN..DATA_HEADER_LEN.saturating_add(usize::from(len))).unwrap_or_default();
        if header & LLID_MASK == Llid::Control.bits() {
            // Copied straight into its slot: the link layer interrupt keeps
            // no packet copy on its stack.
            if let Some(held) = self.pending.push_mut() {
                held.encrypted = encrypted;
                held.bytes.fill(0);
                for (target, &byte) in held.bytes.iter_mut().zip(source) {
                    *target = byte;
                }
            }
        } else {
            // Data goes to the host at once, in order: a control PDU closes
            // the event, so no data follows one that waits. `receive` made
            // sure of the room.
            let kind = if header & LLID_MASK == Llid::Start.bits() { Llid::Start } else { Llid::Continuation };
            // Encrypted data is never stamped as plain, whatever the count.
            let key = if encrypted { self.key_generation.max(1) } else { 0 };
            _ = shared.push_acl_in(kind, payload, key);
        }
    }

    /// Ends the decryption [`Self::arm_decryption`] armed, if the link
    /// receives encrypted: its key stream, or the decryption an access
    /// address started, whose packet is not used. Nothing of it then runs on
    /// into the next seal.
    fn stop_decryption(&self) {
        if self.encryption.phase.rx_on() {
            crypto::stop();
        }
    }

    /// Stops listening once no access address came by the deadline: first
    /// the PPI channel from the access address to the CCM, so that an access
    /// address from then on starts no decryption, then the radio, then the
    /// decryption one started before the channel went off.
    fn stop_listening(&self, radio: &mut Radio<'_>) {
        crypto::disarm();
        radio.disable();
        self.stop_decryption();
    }

    /// Longest payload this side may send now: the effective octets, and as
    /// many as fit the effective time on the transmit PHY with the MIC, and
    /// while a PHY procedure may move the transmissions to a PHY that takes
    /// fewer ([`Self::phys_ahead`]), also as many as fit the effective time
    /// on each of those, so that a PDU still unacknowledged at the instant
    /// fits the PHY the update names (Core, Vol 6, Part B, 4.5.10). Zephyr
    /// restricts the time the same way, to that of "the probable PHY with
    /// longest Tx time" (`pu_select_phy_timing_restrict` in
    /// `ull_llcp_phy.c`).
    const fn tx_payload_max(&self) -> usize {
        let [octets, time, ..] = self.length.effective();
        let mic = self.encryption.phase.tx_on();
        let mut max = payload_within(self.tx_phy, time, octets, mic);
        let mut bit = 1_u8;
        while bit <= 4 {
            if self.phys_ahead & bit != 0
                && let Some(decoded) = Phy::from_bits(bit)
            {
                #[cfg(feature = "coded-phy")]
                let phy = decoded.with_coding(self.coding);
                #[cfg(not(feature = "coded-phy"))]
                let phy = decoded;
                // The effective time there: on LE Coded at least its least.
                #[cfg(feature = "coded-phy")]
                let ahead = self.length.tx_time(time_floor(phy));
                // The same on LE 1M as on LE 2M, which set no least of
                // their own.
                #[cfg(not(feature = "coded-phy"))]
                let ahead = time;
                max = max.min(payload_within(phy, ahead, octets, mic));
            }
            bit <<= 1_u8;
        }
        max
    }

    /// Takes an answer that was decided but did not go out, as its start
    /// came too late: the central did not hear it and sends its packet
    /// again, which acknowledges nothing of ours. That loss is ours, not the
    /// path's, as after a late answer, so the power control does not count
    /// it ([`Self::after_answer`]). The decision stands: a packet it took
    /// comes again as a retransmission, and our PDU waits for its
    /// acknowledgement.
    const fn unsent_answer(&mut self) { self.late_answer = true; }

    /// Sleeps until an access address arrives or `deadline` passes, woken by
    /// a timer compare instead of polling. Returns whether one arrived.
    fn wait_address(radio: &mut Radio<'_>, clock: &Clock<'_>, deadline: At) -> bool {
        clock.expire_at(deadline);
        let heard = radio.wait_address(|| clock.expired(deadline));
        clock.stop_expiry();
        heard
    }

    /// Window widening after `elapsed` since the last anchor, at most half
    /// the interval less the interframe space (Core, Vol 6, Part B, 4.5.7),
    /// as Zephyr limits it: wider windows would overlap the neighbouring
    /// events.
    const fn widening(&self, elapsed: Micros) -> Micros {
        let drift = u64::from(elapsed.0).saturating_mul(u64::from(self.sca_ppm)).div_ceil(1_000_000);
        let limit = Micros(self.interval.0.wrapping_shr(1)).saturating_sub(T_IFS_US);
        Micros(drift.saturating_cast()).saturating_add(WIDENING_FIXED_US).min(limit)
    }

    /// Radio start and access address deadline of the current event.
    const fn window(&self) -> Window { self.window_at(self.counter) }

    /// Radio start and access address deadline of event `counter`.
    const fn window_at(&self, counter: u16) -> Window {
        let (earliest, latest) = match self.expect {
            Expect::Anchor => {
                let expected =
                    self.anchor.after(self.interval.wrapping_mul(u32::from(counter.wrapping_sub(self.anchor_counter))));
                (expected, expected)
            },
            Expect::Window { start, size } => {
                let earliest = start.after(Micros(self.phy.address_offset_us()));
                (earliest, earliest.after(size))
            },
        };
        let widening = self.widening(latest.since(self.anchor));
        let enable = earliest
            .before(widening)
            .before(Micros(self.phy.address_offset_us()))
            .before(ramp_up(self.phy))
            .before(RX_MARGIN_US);
        #[cfg(not(feature = "coded-phy"))]
        let tail = RX_TAIL_US;
        #[cfg(feature = "coded-phy")]
        let tail = if self.phy.is_coded() { RX_TAIL_CODED_US } else { RX_TAIL_US };
        Window { enable, latest: latest.after(widening).after(tail) }
    }
}

/// How long before the radio's start of an event the host's data has to be
/// queued to go out at it, with the crystal starting `crystal_lead`
/// microseconds before TIMER0 restarts for the event. Where the chip
/// prepares again after the restart ([`chip::PREPARE_AFTER_RESTART`]),
/// until the restart, which may come an RTC tick early. Elsewhere until the
/// crystal starts, after which the sleep no longer listens for the host,
/// and at least as long before as [`Connection::prepare_after_wake`] needs.
#[cfg(feature = "event-timing")]
const fn queue_lead(crystal_lead: Micros) -> Micros {
    let restart = SETUP.saturating_add(Micros(RESTART_EARLY_US));
    if chip::PREPARE_AFTER_RESTART {
        return restart;
    }
    let crystal = restart.saturating_add(crystal_lead);
    let wake = SETUP.saturating_add(PREPARE_AGAIN_US);
    crystal.max(wake)
}

/// Time of the statistics log after the one due at `due`, at `now`: one
/// interval later, or one interval after `now` if that passed already. A
/// listened event after a long run of skipped events can come more than an
/// interval after the due time, and a log that only moved on by an interval
/// would fall further behind with each, until the wrapping clock took it as
/// ahead after 36 minutes and the log and the host's counters stopped.
const fn next_report(due: At, now: At) -> At {
    let next = due.after(REPORT_INTERVAL_US);
    if next.reached_by(now) { now.after(REPORT_INTERVAL_US) } else { next }
}

/// Whether a radio event whose time TIMER0 captured at `captured` came
/// after `ours`, the END of our answer, and its event flag, `event`, was
/// cleared since: an event of the central's next packet that the rearming
/// of the reception erased.
const fn erased(ours: At, captured: At, event: bool) -> bool { captured.offset_from(ours) > 0 && !event }

/// The progress deadline in seconds ([`health::checkpoint`]) before a sleep
/// of `sleep` through skipped events: the sleep in whole seconds, rounded up,
/// and [`PROGRESS_SECONDS`] after it. With a peripheral latency the sleep
/// lasts up to half the supervision timeout, 16 s, longer than the usual
/// deadline, which would otherwise pass while the link sleeps as planned and
/// stop the firmware's watchdog feed. A sleep that does not end still turns
/// the health false, once the deadline passed.
const fn progress_seconds(sleep: Micros) -> u32 { sleep.0.div_ceil(1_000_000).saturating_add(PROGRESS_SECONDS) }

/// Parses the parameters of a connection update.
const fn parse_update(bytes: &[u8]) -> Option<Update> {
    let [win_size, offset0, offset1, interval0, interval1, latency0, latency1, timeout0, timeout1, instant0, instant1] =
        field::<11>(bytes, 0)?;
    let interval = u16::from_le_bytes([interval0, interval1]);
    let timeout = u16::from_le_bytes([timeout0, timeout1]);
    let offset = u16::from_le_bytes([offset0, offset1]);
    let params = ConnectionParams::new(interval, u16::from_le_bytes([latency0, latency1]), timeout);
    let check = ParamCheck {
        interval: params.interval,
        latency: params.latency,
        timeout: params.timeout,
        win_offset: offset,
        win_size,
    };
    if !check.is_valid() {
        return None;
    }
    Some(Update {
        instant: u16::from_le_bytes([instant0, instant1]),
        interval: Micros(u32::from(interval).saturating_mul(UNIT_1250_US)),
        latency: params.latency,
        params,
        requested: false,
        timeout: Micros(u32::from(timeout).saturating_mul(UNIT_10MS_US)),
        win_offset: Micros(u32::from(offset).saturating_mul(UNIT_1250_US)),
        win_size: Micros(u32::from(win_size).saturating_mul(UNIT_1250_US)),
    })
}

/// Logs the radio's packet layout, interframe space and whitening once per
/// link, which rules out its set-up on real hardware.
fn log_radio(radio: &Radio<'_>) {
    if cfg!(feature = "defmt") {
        let [pcnf0, pcnf1, tifs, whitening, mode, frequency, fast] = radio.registers();
        info!(
            "radio: PCNF0 {=u32:#010x}, PCNF1 {=u32:#010x}, TIFS {} us, DATAWHITEIV {=u32:#04x}, state {}, MODE {}, FREQUENCY {}, fast ramp-up {}",
            pcnf0,
            pcnf1,
            tifs,
            whitening,
            radio.state(),
            mode,
            frequency,
            fast
        );
    }
}

/// Time from RXEN until the receiver is ready on `phy`, in whole
/// microseconds ([`Phy::rx_ready_ns`]).
const fn ramp_up(phy: Phy) -> Micros { Micros(phy.rx_ready_ns().div_ceil(1000)) }

/// Selects per-PHY state without indexing or a fallible conversion.
#[cfg(not(feature = "coded-phy"))]
const fn for_phy_mut<Value>(values: &mut [Value; POWER_PHYS], phy: Phy) -> &mut Value {
    let &mut [ref mut one, ref mut two] = values;
    match phy {
        Phy::M1 => one,
        Phy::M2 => two,
    }
}

/// Selects per-PHY state without indexing or a fallible conversion: LE
/// Coded keeps one for each coding, as the power control procedures tell
/// them apart.
#[cfg(feature = "coded-phy")]
const fn for_phy_mut<Value>(values: &mut [Value; POWER_PHYS], phy: Phy) -> &mut Value {
    let &mut [ref mut one, ref mut two, ref mut s8, ref mut s2] = values;
    match phy {
        Phy::M1 => one,
        Phy::M2 => two,
        Phy::CodedS8 => s8,
        Phy::CodedS2 => s2,
    }
}

/// Longest payload of a data PDU on `phy` within `time` microseconds on the
/// air, with a MIC if `sealed`, at most `octets` and [`ACL_MAX`].
const fn payload_within(phy: Phy, time: u16, octets: u16, sealed: bool) -> usize {
    let mic = if sealed { MIC_LEN } else { 0 };
    #[cfg(feature = "coded-phy")]
    if phy.is_coded() {
        let pdu: usize = phy.pdu_octets_within(time.into()).saturating_cast();
        return pdu
            .saturating_sub(DATA_HEADER_LEN.strict_sub(1))
            .saturating_sub(mic)
            .min(usize::from(octets))
            .min(ACL_MAX);
    }
    let per_byte = 8_u32.checked_div(u32::from(phy.hci())).unwrap_or(8);
    // Preamble and access address, header and CRC.
    let overhead = phy.address_offset_us().checked_div(per_byte).unwrap_or(0).saturating_add(5);
    let by_time = u32::from(time).checked_div(per_byte).unwrap_or(0).saturating_sub(overhead);
    by_time.saturating_cast::<usize>().saturating_sub(mic).min(usize::from(octets)).min(ACL_MAX)
}

/// Time on the air of a data PDU of `octets` octets of payload and a MIC on
/// LE Coded with S=8.
#[cfg(feature = "coded-phy")]
const fn coded_time(octets: u16) -> u16 {
    Phy::CodedS8.pdu_us(DATA_HEADER_LEN.strict_sub(1).strict_add(usize::from(octets)).strict_add(MIC_LEN)).strict_cast()
}

/// The least effective time on the air of a direction on `phy` (Core, Vol
/// 6, Part B, 4.5.10): 328 us on LE 1M and LE 2M, [`CODED_TIME_MIN`] on LE
/// Coded. The specification sets no most per PHY, so on LE 1M and LE 2M the
/// effective time may exceed the time of 251 octets there, which the octets
/// bound.
#[cfg(feature = "coded-phy")]
const fn time_floor(phy: Phy) -> u16 {
    let [_, default_time] = LENGTH_DEFAULT;
    if phy.is_coded() { CODED_TIME_MIN } else { default_time }
}

/// Transmit power in dBm of power control level `level`.
const fn tx_power(level: usize) -> i8 { LEVELS_DBM.get(level).copied().unwrap_or_default() }

/// Whether an instant is still ahead of the current event: the event at it
/// is running already, and the specification counts a distance of 32767 or
/// more as passed.
const fn future_instant(now: u16, instant: u16) -> bool {
    let distance = instant.wrapping_sub(now);
    distance != 0 && distance < 0x7FFF
}

// A control PDU longer than a pending slot reaches `handle_control` cut to
// the slot's payload, and must then count as one of the wrong length: every
// known length is shorter than that.
const _: () = {
    let mut code: u8 = 0;
    loop {
        if let Some(len) = control_len(code) {
            assert!(len < CONTROL_PAYLOAD_MAX.strict_sub(1), "a cut control PDU could pass as a whole one");
        }
        if code == u8::MAX {
            break;
        }
        code = code.strict_add(1);
    }
};

/// Exact parameter lengths of the control PDUs this controller understands.
const fn control_len(code: u8) -> Option<usize> {
    match code {
        OP_CONNECTION_UPDATE_IND => Some(11),
        OP_CHANNEL_MAP_IND => Some(7),
        OP_TERMINATE_IND | OP_UNKNOWN_RSP | OP_REJECT_IND => Some(1),
        OP_ENC_REQ => Some(22),
        OP_ENC_RSP => Some(12),
        OP_START_ENC_REQ | OP_START_ENC_RSP | OP_PAUSE_ENC_REQ | OP_PAUSE_ENC_RSP | OP_PING_REQ | OP_PING_RSP => {
            Some(0)
        },
        OP_FEATURE_REQ | OP_FEATURE_RSP | OP_PERIPHERAL_FEATURE_REQ | OP_LENGTH_REQ | OP_LENGTH_RSP => Some(8),
        OP_VERSION_IND => Some(5),
        OP_PHY_REQ | OP_PHY_RSP | OP_REJECT_EXT_IND => Some(2),
        OP_CONNECTION_PARAM_REQ | OP_CONNECTION_PARAM_RSP => Some(23),
        OP_PHY_UPDATE_IND | OP_POWER_CONTROL_RSP | OP_POWER_CHANGE_IND => Some(4),
        OP_POWER_CONTROL_REQ => Some(3),
        _ => None,
    }
}

/// Whether `opcode` is one of LE Ping, whose PDUs never hold the
/// peripheral latency off: nothing follows them.
const fn is_ping(opcode: u8) -> bool { matches!(opcode, OP_PING_REQ | OP_PING_RSP) }

/// Power control flags of `level` under the ceiling `top`: bit 0 at the
/// lowest power, bit 1 at the highest this side uses.
const fn limit_flags(level: usize, top: usize) -> u8 { u8::from(level == 0) | u8::from(level >= top).wrapping_shl(1) }

/// Whether a connection parameter request or response has parameters within
/// the specification: an interval range, latency, supervision timeout and a
/// preferred periodicity no greater than the range's maximum (Core, Vol 6,
/// Part B, 2.4.2.16), as Zephyr's `cu_check_conn_parameters`
/// (`ull_llcp_conn_upd.c`) checks.
const fn valid_request(params: &[u8]) -> bool {
    let Some([min0, min1, max0, max1, latency0, latency1, timeout0, timeout1, periodicity]) = field::<9>(params, 0)
    else {
        return false;
    };
    let min = u16::from_le_bytes([min0, min1]);
    let max = u16::from_le_bytes([max0, max1]);
    let latency = u16::from_le_bytes([latency0, latency1]);
    let timeout = u16::from_le_bytes([timeout0, timeout1]);
    min <= max
        && u16::from_le_bytes([periodicity, 0]) <= max
        && ParamCheck { interval: min, latency, timeout, win_offset: 0, win_size: 1 }.is_valid()
        && ParamCheck { interval: max, latency, timeout, win_offset: 0, win_size: 1 }.is_valid()
}

#[cfg(test)] mod tests;
