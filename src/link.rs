//! The typed interface between the link layer and the host.
//!
//! A host talks to the link layer through this module, with Rust types and no
//! serialised HCI: no command or event is encoded into bytes and parsed
//! again. With the feature `hci`, the module `hci` builds the HCI controller
//! on top of it.
//!
//! [`Shared`] is the one static the two sides share: the link layer task
//! ([`crate::controller::run`]) runs in an interrupt executor and the host in
//! thread mode, and every queue, signal and field in it is guarded by a
//! critical section. A [`Link`] is the host's copyable handle on it. Each of
//! its calls holds the critical section only for a few field copies, as the
//! link layer has to answer within the 150 us interframe space; the RNG and
//! AES work of a resolvable private address runs outside of it.
//!
//! # Links and epochs
//!
//! Each connection has an [`Epoch`], which [`Event::Connected`] and
//! [`Link::info`] carry. A request for a link ([`Link::try_send`],
//! [`Link::ltk_reply`], [`Link::disconnect`] and the others that take an
//! epoch) names the link it was meant for: one for a link that has ended
//! returns [`Error::Gone`] and has no effect on the next link.
//!
//! # Order of what the host receives
//!
//! [`Link::next`] returns events ([`Rx::Event`]) and received ACL fragments
//! ([`Rx::Acl`], the fragment in the caller's [`AclIn`]) from two queues. They
//! are not one FIFO, and the host may rely on these guarantees only:
//!
//! - [`Event::Connected`] comes before the first fragment of its link: the link
//!   layer receives no data while that event waits for room.
//! - [`Event::Disconnected`] comes after the last fragment of its link: the
//!   link layer queues it only once the host has read every fragment it
//!   acknowledged, and it is the last event of its link: every event the
//!   connection kept back for want of room, an [`Event::Encryption`] and the
//!   [`Event::ParamsUpdated`] that ends a parameter request of the host's among
//!   them, comes before it.
//! - Each [`AclIn`] says whether its PDU was received encrypted, and under
//!   which key generation ([`AclIn::key`]): 0 for none, 1 for the key of the
//!   first encryption start, one more for each key refresh. Encrypted data can
//!   reach the host before its [`Event::Encryption`], so a security check takes
//!   the level from that generation and from the key the host handed over
//!   itself, not from the order of the two. The HCI transport (feature `hci`)
//!   puts the two into the order of reception with it.
//!
//! The event queue holds [`EVENT_QUEUE`] events, as the thread executor may
//! stall for seconds during a P-256 multiplication in software (about 3 s on
//! the nRF51). The connection keeps ten more until the queue has room, one
//! for each event a blocked host can be owed at once, and ends the link with
//! a hardware failure (0x03) only if more come all the same. An update's
//! event that waits there never holds off the central's next update: that
//! procedure ended at its instant. A newer report of the connection
//! parameters, the PHYs or the data lengths takes the place of a waiting one
//! of its kind and status, so the host learns the state the updates left,
//! and still gets one [`Event::ParamsUpdated`] per connection update.
//!
//! # Sending
//!
//! [`Link::try_send`] queues one fragment of an L2CAP message without
//! waiting, [`Link::send`] waits for room. [`Link::tx_room`] gives the free
//! room, [`Link::tx_room_changed`] waits until the link layer took a fragment
//! from the queue or the central acknowledged some, and [`Link::in_flight`]
//! counts the fragments of the link that the central has not acknowledged
//! yet, so the host can bound the fragments in flight and learn when the
//! central received what it sent.
//!
//! # Timing data to the connection events
//!
//! With the `event-timing` feature, `Link::next_connection_event` tells when
//! the link layer listens next on the link (`NextEvent::start`) and until
//! when a fragment queued with [`Link::try_send`] still goes out at that
//! event (`NextEvent::queue_by`), so a firmware can take its input just
//! before and queue its report in time, rather than at a random point of the
//! interval.
//!
//! # Counters of a link
//!
//! [`Link::counters`] gives the link layer's counters of the current link, or
//! of the last one with how it ended ([`Counters`], [`End`]), for a firmware
//! that keeps them without a log: connection events, skipped and missed
//! events, CRC errors, retransmissions, late crystal starts with the crystal's
//! current lead, and the largest anchor drift with its window widening. They
//! come from the counters of the 10 s statistics log, which the link layer
//! copies under the lock every 10 s and when the link ends.
//!
//! # Peripheral latency
//!
//! The link layer skips connection events as the peripheral latency allows
//! only while the link is quiet: never during the first second of a link,
//! never within [`LATENCY_HOLD_US`] or [`LATENCY_HOLD_EVENTS`] events,
//! whichever is longer, after a PDU with a payload in either direction other
//! than LE Ping's, and never while the host holds it with
//! [`Link::hold_latency`]. A request of the central is then answered at the
//! next event, not up to the latency later. LE Ping is followed by nothing
//! but its response: the link layer's own ping waits for an event it listens
//! at anyway, and only the response is listened for at once. After an event in
//! which it heard nothing from the central, it listens at every event until it
//! hears it again, as Zephyr does, so a lost anchor costs one interval, not the
//! whole latency, and a supervision timeout shorter than a few latencies holds.

#[cfg(all(feature = "extended-advertising", feature = "coded-phy"))]
use crate::advertiser::extended::fit_interval;
#[cfg(feature = "nrf52833")]
use crate::power_control::{CEILING_DBM, LEVELS_DBM, ceiling_level};
#[cfg(feature = "coded-phy")]
use crate::radio::Coding;
#[cfg(all(feature = "coded-phy", not(feature = "extended-advertising")))]
use crate::radio::Phy;
#[cfg(feature = "extended-advertising")]
use crate::{advertiser::extended::RENEWAL_LEN, radio::Phy};
use crate::{
    advertiser::{Kind, SCAN_DATA_MAX, Settings as AdvSettings, privacy::FILTER_LIST_SIZE},
    chip,
    clock::Micros,
    crypto,
    pdu::{Llid, ParamCheck, Peer},
    rng,
};
#[cfg(feature = "hci")] use core::future::pending;
#[cfg(feature = "extended-advertising")]
use core::ops::{AsyncFnMut, ControlFlow};
use core::{
    iter,
    mem,
    sync::atomic::{AtomicBool, AtomicI8, Ordering},
};
use embassy_futures::select::{Either, select};
use embassy_sync::{
    blocking_mutex::{Mutex, raw::CriticalSectionRawMutex},
    channel::Channel,
    signal::Signal,
};
use embassy_time::{Duration, Instant};

/// Devices the filter accept list holds.
pub const ACCEPT_LIST_SIZE: usize = FILTER_LIST_SIZE;
/// Largest ACL fragment each way: 251 octets with the data length extension,
/// otherwise 27.
pub const ACL_MAX: usize = if cfg!(feature = "data-length") { 251 } else { 27 };
/// The PHY bit field of every PHY this side has: LE 1M and LE 2M, and with
/// the feature `coded-phy` LE Coded.
const ALL_PHYS: u8 = if cfg!(feature = "coded-phy") { 0b111 } else { 0b11 };
/// Default data length: payload octets and time in microseconds.
pub const LENGTH_DEFAULT: [u16; 2] = [27, 328];
/// Largest data length this side supports: payload octets and time.
///
/// The time is that of the octets with a MIC on LE 1M, 2120 us for 251
/// octets and 328 us for 27, and with the feature `coded-phy` on LE Coded
/// with S=8, 17040 us and 2704 us, as Zephyr's `ll_length_max_get` reports
/// (`ull_conn.c`). It is what `LL_LENGTH_REQ` and `LL_LENGTH_RSP` announce.
pub const LENGTH_MAX: [u16; 2] = if cfg!(feature = "data-length") {
    [251, if cfg!(feature = "coded-phy") { 17_040 } else { 2120 }]
} else {
    [27, if cfg!(feature = "coded-phy") { 2704 } else { 328 }]
};
/// Fragments from the host the link layer queues for the air.
pub const ACL_OUT_BUFFERS: usize = if cfg!(feature = "data-length") { 2 } else { 4 };
/// Received fragments the link layer queues for the host.
pub const ACL_IN_BUFFERS: usize = 2;
/// Events the link layer queues for the host.
pub const EVENT_QUEUE: usize = 6;
/// Shortest time without a skipped connection event after a PDU with a
/// payload in either direction, other than LE Ping's, in microseconds.
pub const LATENCY_HOLD_US: u32 = 200_000;
/// Fewest connection events without a skipped one after a PDU with a
/// payload in either direction, other than LE Ping's.
pub const LATENCY_HOLD_EVENTS: u32 = 8;
/// Time from the start of a link during which no connection event is
/// skipped, in microseconds.
pub const LATENCY_HOLD_START_US: u32 = 1_000_000;

/// Read RSSI value while no packet was received.
const RSSI_UNKNOWN: i8 = 127;
/// The lowest RSSI reported, in dBm.
const RSSI_MIN_DBM: i32 = -127;
/// The highest RSSI reported, in dBm.
const RSSI_MAX_DBM: i32 = 20;
/// Default authenticated payload timeout in units of 10 ms.
const DEFAULT_PAYLOAD_TIMEOUT: u16 = 3000;
/// Lifetime of a resolvable private address, as the Core suggests.
const PRIVATE_ADDRESS_TIMEOUT: Duration = Duration::from_secs(900);
/// Longest lifetime of a resolvable private address in seconds.
const PRIVATE_ADDRESS_TIMEOUT_MAX: u16 = 0x0E10;
/// Shortest advertising interval in units of 0.625 ms.
const ADV_INTERVAL_MIN: u16 = 0x0020;
/// Longest advertising interval in units of 0.625 ms.
pub(crate) const ADV_INTERVAL_MAX: u16 = 0x4000;
/// Disconnection reasons the host may give (Core, Vol 4, Part E, 7.1.6):
/// authentication failure, remote user, low resources, power off,
/// unsupported remote feature, pairing with unit key not supported and
/// unacceptable connection parameters.
const DISCONNECT_REASONS: [u8; 7] = [0x05, 0x13, 0x14, 0x15, 0x1A, 0x29, 0x3B];
/// Host query bit: the central's features.
pub(crate) const QUERY_FEATURES: u8 = 0x01;
/// Host query bit: the central's version.
pub(crate) const QUERY_VERSION: u8 = 0x02;
/// Host query bit: a PHY update the host asked for.
pub(crate) const QUERY_PHY: u8 = 0x04;
/// Host query bit: a connection update the host asked for.
const QUERY_CONNECTION_UPDATE: u8 = 0x08;
/// Host query bit: a central's connection parameter request the host is
/// asked about.
const QUERY_REMOTE_PARAMETERS: u8 = 0x10;
/// Disconnection reason: connection timeout.
const REASON_TIMEOUT: u8 = 0x08;
/// Disconnection reason: connection terminated by local host.
const REASON_LOCAL_HOST: u8 = 0x16;

/// Why the link layer refused a request of the host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum Error {
    /// Not now: advertising runs, a procedure of the same kind runs, the
    /// request answers nothing that was asked, or a connection exists.
    Disallowed,
    /// The list or the queue is full.
    Full,
    /// The link the request names has ended, or there is no link.
    Gone,
    /// A parameter is out of range.
    Invalid,
    /// The chip lacks it: LE 2M and LE Coded on the nRF51.
    Unsupported,
    /// The central lacks the procedure the request needs: a connection
    /// parameter request then goes through the L2CAP signalling channel.
    UnsupportedRemote,
}

/// One connection. A request with the epoch of a link that has ended has
/// no effect on the next one.
#[derive(Clone, Copy, Debug, Eq)]
#[derive_const(PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Epoch(u32);

impl Epoch {
    /// The epoch with the generation `value`, for the tests of this crate
    /// and, with the feature `testing`, of a host's.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    #[inline]
    #[must_use = "the epoch is only built"]
    pub const fn for_test(value: u32) -> Self { Self(value) }
}

/// Connection parameters in link layer units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub struct ConnectionParams {
    /// Interval in units of 1.25 ms.
    pub interval: u16,
    /// Peripheral latency in events.
    pub latency:  u16,
    /// Supervision timeout in units of 10 ms.
    pub timeout:  u16,
}

impl ConnectionParams {
    /// Parameters from their link layer units.
    #[inline]
    #[must_use = "the parameters are only built"]
    pub const fn new(interval: u16, latency: u16, timeout: u16) -> Self { Self { interval, latency, timeout } }
}

/// Connection parameters one side asks for, in link layer units.
///
/// The interval range, the peripheral latency and the supervision timeout.
/// The same range serves the link layer procedure, the L2CAP request and the
/// peripheral preferred connection parameters characteristic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub struct ParamRange {
    /// Longest interval in units of 1.25 ms.
    pub interval_max: u16,
    /// Shortest interval in units of 1.25 ms.
    pub interval_min: u16,
    /// Peripheral latency in events.
    pub latency:      u16,
    /// Supervision timeout in units of 10 ms.
    pub timeout:      u16,
}

impl ParamRange {
    /// The four values in the order the link layer PDUs carry them.
    const fn fields(self) -> [u16; 4] { [self.interval_min, self.interval_max, self.latency, self.timeout] }

    /// Whether the range is within the ranges of the specification: an
    /// interval of 7.5 ms to 4 s, a latency and a timeout that fit it. The
    /// link layer refuses another range with [`Error::Invalid`]; a host
    /// checks a range with it before it asks the central for it over L2CAP.
    #[inline]
    #[must_use = "the check is only computed"]
    pub const fn is_valid(self) -> bool {
        self.interval_min <= self.interval_max
            && self.interval_min >= 6
            && ParamCheck {
                interval:   self.interval_max,
                latency:    self.latency,
                timeout:    self.timeout,
                win_offset: 0,
                win_size:   1,
            }
            .is_valid()
    }

    /// A range from its link layer units.
    #[inline]
    #[must_use = "the range is only built"]
    pub const fn new(interval_min: u16, interval_max: u16, latency: u16, timeout: u16) -> Self {
        Self { interval_max, interval_min, latency, timeout }
    }
}

/// What the host learns about a link when it starts.
#[derive(Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct Info {
    /// The central's sleep clock accuracy as the connection request gave it.
    pub central_accuracy: u8,
    /// Whether the connection request answered directed advertising
    /// ([`Kind::is_directed`]), as the link layer sent it in that event,
    /// rather than undirected advertising.
    pub directed:         bool,
    /// The link.
    pub epoch:            Epoch,
    /// The central's identity address, if its address on the air is a
    /// resolvable private address of a peer in the resolving list.
    pub identity:         Option<Peer>,
    /// Our own address on the air, which the central connected to: the
    /// resolvable private address, or the identity address without privacy.
    pub local:            Peer,
    /// Whether [`Self::local`] is a resolvable private address the link
    /// layer made with a local key of the resolving list, as own address
    /// types 0x02 and 0x03 ask for, rather than the random address the host
    /// set, whatever its kind: only such an address is the local resolvable
    /// private address of LE Enhanced Connection Complete (Core, Vol 4,
    /// Part E, 7.7.65.10).
    pub local_generated:  bool,
    /// The connection parameters the link started with.
    pub params:           ConnectionParams,
    /// The central's address on the air, with its type (`InitA` and
    /// `TxAdd` of the connection request). Pairing uses this address and
    /// [`Self::local`], not the identities.
    pub peer:             Peer,
}

impl Info {
    /// A link `epoch` from the central `peer`, resolved to `identity`, to our
    /// address `local`, which the link layer did not make, with `params`,
    /// from undirected advertising and with a central accuracy of 0, for the
    /// tests of this crate and, with the feature `testing`, of a host's:
    /// another crate cannot build the non-exhaustive struct itself.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    #[inline]
    #[must_use = "the information is only built"]
    pub const fn for_test(
        epoch: Epoch,
        peer: Peer,
        identity: Option<Peer>,
        local: Peer,
        params: ConnectionParams,
    ) -> Self {
        Self { central_accuracy: 0, directed: false, epoch, identity, local, local_generated: false, params, peer }
    }
}

/// How a link ended, as [`Counters::end`] gives it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum End {
    /// The link layer ended the link with this error code, such as 0x22
    /// when the central did not answer a procedure in time, 0x28 for an
    /// instant that passed, 0x3D for a packet with a bad MIC or 0x03 when
    /// the host's event queue overflowed.
    Error(u8),
    /// The host terminated the link ([`Link::disconnect`]), with the code it
    /// sent to the central.
    Local(u8),
    /// The central terminated the link with this error code.
    Remote(u8),
    /// The supervision timeout expired: no packet from the central for that
    /// long, or since the instant of a connection update.
    Timeout,
}

impl End {
    /// The reason [`Event::Disconnected`] carries for this end: the code of
    /// [`Self::Error`] and [`Self::Remote`], 0x16 for [`Self::Local`] and
    /// 0x08 for [`Self::Timeout`].
    #[inline]
    #[must_use = "the reason is only computed"]
    pub const fn reason(self) -> u8 {
        match self {
            Self::Error(code) | Self::Remote(code) => code,
            Self::Local(_) => REASON_LOCAL_HOST,
            Self::Timeout => REASON_TIMEOUT,
        }
    }
}

/// The link layer's counters of the current or the last link: see
/// [`Link::counters`]. Each count runs from the start of the link and wraps.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub struct Counters {
    /// Packets received with a CRC error.
    pub crc_errors:      u32,
    /// The time the crystal currently gets to start before an event, in
    /// microseconds: it grows by 100 us after each late start and shrinks by
    /// 2 us after each early one, within the chip's bounds.
    pub crystal_lead_us: u32,
    /// The largest deviation of the central's anchor from where the link
    /// layer expected it, in microseconds, positive for a late anchor: the
    /// sum of both sleep clocks' drift, which [`Self::widening_us`] has to
    /// cover. Only anchors heard count.
    pub drift_us:        i32,
    /// How the link ended, `None` while it runs.
    pub end:             Option<End>,
    /// Connection events the link layer listened at.
    pub events:          u32,
    /// Times the crystal was not running when the link layer needed it: at
    /// the clock's restart before an event, despite
    /// [`Self::crystal_lead_us`], or stopped while in use.
    pub late_crystal:    u32,
    /// Radio starts and turnarounds that were set up only after their time,
    /// by a CPU held up past them, or that did not come: each counts as
    /// that packet lost, an event whose receiver did not start as missed.
    pub late_starts:     u32,
    /// Events the link layer listened at without hearing the central.
    pub missed:          u32,
    /// New data PDUs received.
    pub received:        u32,
    /// Packets the central sent again that the link layer had taken: the
    /// central missed its answer, or the answer came late.
    pub retransmissions: u32,
    /// Events not listened at: skipped with the peripheral latency, passed
    /// during a flash operation, or passed while a crystal that had stopped
    /// started again.
    pub skipped:         u32,
    /// Receptions the radio wrote into a buffer it was to send from, past
    /// the packet there: it pointed at that buffer when a reception started.
    /// Counted only by a link layer run with its slot guard
    /// ([`crate::controller::run`]).
    pub slot_overruns:   u32,
    /// The window widening the anchor of [`Self::drift_us`] was received
    /// with, in microseconds: the room the link layer allowed for the drift
    /// at that event.
    pub widening_us:     u32,
}

impl Counters {
    /// No link yet, or a new one before its first report.
    const NONE: Self = Self {
        crc_errors:      0,
        crystal_lead_us: 0,
        drift_us:        0,
        end:             None,
        events:          0,
        late_crystal:    0,
        late_starts:     0,
        missed:          0,
        received:        0,
        retransmissions: 0,
        skipped:         0,
        slot_overruns:   0,
        widening_us:     0,
    };
}

/// When the link layer listens next on a link: see
/// [`Link::next_connection_event`].
#[cfg(feature = "event-timing")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct NextEvent {
    /// The connection interval: the events after this one follow it at this
    /// distance, as far as the peripheral latency does not let the link layer
    /// skip them while the link is quiet.
    pub interval: Duration,
    /// The latest time at which a fragment queued with [`Link::try_send`]
    /// still goes out at this event, if nothing queued before waits ahead of
    /// it. Data queued later goes out at the next event the link layer
    /// listens at. It may have passed already. It is a best-effort bound: a
    /// crystal that comes up late, about one restart in fifty, or a central
    /// that does not acknowledge in time can still leave the data for the
    /// next event.
    pub queue_by: Instant,
    /// When the radio starts listening for the central's first packet of the
    /// event: a little before it, by the receive window's widening, the
    /// radio's ramp-up and a margin of 30 us.
    pub start:    Instant,
}

/// The next event as the link layer plans it, in its own time, kept for
/// [`Link::next_connection_event`], which turns it into [`NextEvent`] in the
/// host's time so the link layer's loop does no 64-bit arithmetic.
#[cfg(feature = "event-timing")]
#[derive(Clone, Copy)]
struct Planned {
    /// Time from [`Self::at`] until the radio's start in microseconds,
    /// negative if it passed.
    ahead:    i32,
    /// The host's time when the event was planned.
    at:       Instant,
    /// The link's generation: a plan of an earlier link is never given for
    /// a later one.
    epoch:    u32,
    /// Connection interval in microseconds.
    interval: u32,
    /// How long before the radio's start data has to be queued.
    lead:     u32,
}

#[cfg(feature = "event-timing")]
impl Planned {
    /// The event in the host's time.
    fn resolve(self) -> NextEvent {
        let distance = Duration::from_micros(u64::from(self.ahead.unsigned_abs()));
        let start =
            if self.ahead.is_negative() { self.at.checked_sub(distance) } else { self.at.checked_add(distance) }
                .unwrap_or(self.at);
        NextEvent {
            interval: Duration::from_micros(u64::from(self.interval)),
            queue_by: start.checked_sub(Duration::from_micros(u64::from(self.lead))).unwrap_or(start),
            start,
        }
    }
}

/// An event of the link layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum Event {
    /// Advertising ended without a connection at one of the limits it
    /// started with ([`Link::advertise_limited`]). The end of an enable
    /// that [`Link::stop_advertising`] or a new enable followed before the
    /// host took the event is dropped: the host stopped that advertising,
    /// or the one that runs did not end.
    #[cfg(feature = "extended-advertising")]
    AdvertisingLimit {
        /// The advertising events sent where the limits name a number of
        /// them, 0 otherwise.
        events: u8,
        /// The limit that ended it.
        limit:  AdvLimit,
        /// The enable it ended.
        run:    Run,
    },
    /// High duty cycle directed advertising ended without a connection.
    AdvertisingTimeout,
    /// A central connected; [`Link::info`] has the details.
    Connected(Epoch),
    /// The effective data length changed: transmit octets and time, receive
    /// octets and time.
    DataLength([u16; 4]),
    /// The link ended, with the reason.
    Disconnected(u8),
    /// Encryption started (`on`), failed or, with `refresh`, a key refresh
    /// completed, with the status.
    Encryption {
        /// The link is encrypted.
        on:      bool,
        /// A key refresh of an encrypted link, not its first encryption.
        refresh: bool,
        /// Zero on success, the error code otherwise.
        status:  u8,
    },
    /// The central asks for the long term key, with the random number and
    /// diversifier of its request; answer with [`Link::ltk_reply`].
    LtkRequest {
        /// The encrypted diversifier.
        ediv: u16,
        /// The random number, least significant octet first.
        rand: [u8; 8],
    },
    /// The central asks for these connection parameters; answer with
    /// [`Link::reply_params`]. Only with [`Link::set_host_decides_params`].
    /// A request that moves the anchor points alone (its longest interval,
    /// latency and timeout those in use) is answered by the link layer and
    /// never raises this event (Core, Vol 6, Part B, 5.1.7.2).
    ParamsRequested(ParamRange),
    /// The connection parameters changed, or a request of the host for them
    /// ended with the status.
    ParamsUpdated {
        /// The parameters now in use.
        params: ConnectionParams,
        /// Zero on success, the error code otherwise.
        status: u8,
    },
    /// No packet with a valid MIC came within the authenticated payload
    /// timeout.
    PayloadTimeout,
    /// The PHY changed, or a request of the host for one ended with the
    /// status: the receive and transmit PHY, 1 for LE 1M and 2 for LE 2M,
    /// and with the feature `coded-phy` 3 for LE Coded, as HCI's LE PHY
    /// Update Complete event has them.
    PhyUpdated {
        /// The receive PHY.
        rx:     u8,
        /// Zero on success, the error code otherwise.
        status: u8,
        /// The transmit PHY.
        tx:     u8,
    },
    /// The central's features, as [`Link::read_remote_features`] asked.
    RemoteFeatures {
        /// The features, zero after an error.
        features: [u8; 8],
        /// Zero on success, the error code otherwise.
        status:   u8,
    },
    /// The central's version, company and subversion, as
    /// [`Link::read_remote_version`] asked.
    RemoteVersion([u8; 5]),
}

impl Event {
    /// Whether this starts a link.
    pub(crate) const fn is_connected(&self) -> bool { matches!(self, Self::Connected(_)) }

    /// Whether this reports connection parameters.
    pub(crate) const fn is_params_update(&self) -> bool { matches!(self, Self::ParamsUpdated { params: _, status: _ }) }

    /// Whether this report of the link's state makes `older`, a report not
    /// yet delivered, redundant: both report the data lengths, or both the
    /// connection parameters or the PHYs with the same status, and this one
    /// the newer state.
    pub(crate) const fn supersedes(&self, older: &Self) -> bool {
        match (*self, *older) {
            (Self::DataLength(_), Self::DataLength(_)) => true,
            (Self::ParamsUpdated { params: _, status }, Self::ParamsUpdated { params: _, status: before })
            | (Self::PhyUpdated { rx: _, status, tx: _ }, Self::PhyUpdated { rx: _, status: before, tx: _ }) => {
                status == before
            },
            _ => false,
        }
    }
}

/// A received ACL fragment.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct AclIn {
    /// Payload.
    data:  [u8; ACL_MAX],
    /// The key generation the PDU was received under, 0 for none.
    key:   u32,
    /// Payload length.
    len:   u8,
    /// Whether it starts an L2CAP message.
    start: bool,
}

impl AclIn {
    /// No fragment: the buffer that [`Link::next`] fills.
    pub const EMPTY: Self = Self { data: [0; ACL_MAX], key: 0, len: 0, start: false };

    /// Whether the PDU was received encrypted, with a valid MIC. Set when
    /// the link layer received it, so it holds even if the host learns of
    /// the encryption later.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn encrypted(&self) -> bool { self.key != 0 }

    /// A fragment of `payload`, which `start`s an L2CAP message or not and
    /// was received under the key generation `key` ([`Self::key`], 0 for
    /// none), for the tests of this crate and, with the feature `testing`,
    /// of a host's. A payload longer than [`ACL_MAX`] is cut there.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    #[inline]
    #[must_use = "the fragment is only built"]
    pub const fn for_test(start: bool, key: u32, payload: &[u8]) -> Self {
        let len = payload.len().min(ACL_MAX);
        let mut data = [0; ACL_MAX];
        data.get_mut(..len).unwrap_or_default().copy_from_slice(payload.get(..len).unwrap_or_default());
        Self { data, key, len: len.saturating_cast(), start }
    }

    /// The key generation the PDU was received under: 0 unencrypted, 1
    /// under the key of the link's first encryption start, and one more
    /// for each key refresh that completed before it arrived. Each
    /// successful [`Event::Encryption`] of the link announces the next
    /// generation, so data of a generation the host has not seen announced
    /// yet was received after an encryption event that is still on its way.
    #[inline]
    #[must_use = "the generation is only read"]
    pub const fn key(&self) -> u32 { self.key }

    /// The payload.
    #[inline]
    #[must_use = "the payload is only read"]
    pub const fn payload(&self) -> &[u8] { self.data.get(..usize::from(self.len)).unwrap_or_default() }

    /// Whether it starts an L2CAP message rather than continuing one.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn start(&self) -> bool { self.start }
}

/// What [`Link::next`] returns.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum Rx {
    /// A received ACL fragment, now in the caller's [`AclIn`].
    Acl,
    /// An event.
    Event(Event),
}

/// An ACL fragment from the host for the air.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct AclOut {
    /// Payload.
    pub data:  [u8; ACL_MAX],
    /// Connection generation owning this fragment.
    pub epoch: u32,
    /// Payload length.
    pub len:   u8,
    /// Start or continuation of an L2CAP message.
    pub llid:  Llid,
}

/// The limit that ended advertising.
#[cfg(feature = "extended-advertising")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum AdvLimit {
    /// The duration passed: HCI's Advertising Timeout (0x3C).
    Duration,
    /// The advertising sent its number of events: HCI's Limit Reached
    /// (0x43).
    Events,
}

/// When advertising ends on its own, without a connection, as LE Set
/// Extended Advertising Enable sets it ([`Link::advertise_limited`]).
#[cfg(feature = "extended-advertising")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub struct AdvLimits {
    /// Time in units of 10 ms from the start of the first advertising
    /// event; 0 for none. No event starts that would not end within it, and
    /// the advertising ends when it has passed.
    pub duration:   u16,
    /// Advertising events after which the advertising ends; 0 for none.
    pub max_events: u8,
}

#[cfg(feature = "extended-advertising")]
impl AdvLimits {
    /// No limit: the advertising runs until a central connects or the host
    /// stops it.
    pub const NONE: Self = Self { duration: 0, max_events: 0 };

    /// With a duration in units of 10 ms; 0 for none.
    #[inline]
    #[must_use = "the limits are only built"]
    pub const fn duration(self, duration: u16) -> Self { Self { duration, ..self } }

    /// With a number of advertising events; 0 for none.
    #[inline]
    #[must_use = "the limits are only built"]
    pub const fn max_events(self, max_events: u8) -> Self { Self { max_events, ..self } }
}

/// Advertising parameters.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct AdvParams {
    /// Advertising channels, bit 0 for channel 37.
    pub channel_map:   u8,
    /// Filter policy: bit 0 limits scan responses, bit 1 connections, to the
    /// filter accept list.
    pub filter_policy: u8,
    /// Interval in units of 0.625 ms; high duty cycle directed advertising
    /// uses its own.
    pub interval:      u16,
    /// Advertising type.
    pub kind:          Kind,
    /// The peer of directed advertising, its identity, and whose local key
    /// gives the resolvable private address; with the feature
    /// `directed-advertising` and its key in the resolving list, the target
    /// on air is a resolvable private address of it ([`Link::advertise`]).
    pub peer:          Peer,
    /// PHY of the primary channels' `ADV_EXT_IND`s: LE 1M, or LE Coded with
    /// either coding for a central that scans on LE Coded, at up to eight
    /// times the airtime. LE 2M is refused. The advertising interval grows
    /// to the event's length where that is longer.
    #[cfg(all(feature = "extended-advertising", feature = "coded-phy"))]
    pub primary_phy:   Phy,
    /// Advertise from a resolvable private address made with the local key
    /// in the resolving list, rather than from the identity address.
    pub private:       bool,
    /// PHY of the secondary channel: of the `AUX_ADV_IND`, the
    /// `AUX_CONNECT_REQ` and `AUX_CONNECT_RSP`, and of the connection's
    /// start. LE 1M, or LE 2M on the nRF52 chips, half the airtime for a
    /// central that takes it; the nRF51 refuses LE 2M.
    #[cfg_attr(
        feature = "coded-phy",
        doc = "",
        doc = "With the feature `coded-phy` also LE Coded, with S=8 or S=2, which the `AUX_ADV_IND`, the \
               `AUX_CONNECT_RSP` and the link go out with. The connection's transmit window then comes 3.75 ms \
               after the request, and the advertising interval grows to the event's length where that is longer. \
               Such a link prefers LE Coded alone both ways, so that a central that names every PHY in its \
               `LL_PHY_REQ` keeps it on LE Coded, unless the host set other preferences with \
               [`Link::set_default_phy`]."
    )]
    #[cfg(feature = "extended-advertising")]
    pub secondary_phy: Phy,
}

impl AdvParams {
    /// With an advertising channel map.
    #[inline]
    #[must_use = "the parameters are only built"]
    pub const fn channel_map(self, channel_map: u8) -> Self { Self { channel_map, ..self } }

    /// With a filter policy.
    #[inline]
    #[must_use = "the parameters are only built"]
    pub const fn filter_policy(self, filter_policy: u8) -> Self { Self { filter_policy, ..self } }

    /// With an interval in units of 0.625 ms.
    #[inline]
    #[must_use = "the parameters are only built"]
    pub const fn interval(self, interval: u16) -> Self { Self { interval, ..self } }

    /// Whether the parameters are in range.
    pub(crate) const fn is_valid(&self) -> bool {
        let interval_valid = self.kind.is_high_duty() || (ADV_INTERVAL_MIN..=ADV_INTERVAL_MAX).contains(&self.interval);
        #[cfg(feature = "extended-advertising")]
        if !chip::PHY_2M && matches!(self.secondary_phy, Phy::M2) {
            return false;
        }
        #[cfg(all(feature = "extended-advertising", feature = "coded-phy"))]
        if matches!(self.primary_phy, Phy::M2) {
            return false;
        }
        interval_valid && (1..=0x07).contains(&self.channel_map) && self.filter_policy <= 3
    }

    /// Advertising of `kind` on all three channels every 1.28 s, from the
    /// identity address and without a filter.
    #[inline]
    #[must_use = "the parameters are only built"]
    pub const fn new(kind: Kind) -> Self {
        Self {
            channel_map: 0x07,
            filter_policy: 0,
            interval: 0x0800,
            kind,
            peer: Peer::new([0; 6], false),
            #[cfg(all(feature = "extended-advertising", feature = "coded-phy"))]
            primary_phy: Phy::M1,
            private: false,
            #[cfg(feature = "extended-advertising")]
            secondary_phy: Phy::M1,
        }
    }

    /// With the peer of directed advertising.
    #[inline]
    #[must_use = "the parameters are only built"]
    pub const fn peer(self, peer: Peer) -> Self { Self { peer, ..self } }

    /// With the PHY of the primary channels.
    #[cfg(all(feature = "extended-advertising", feature = "coded-phy"))]
    #[inline]
    #[must_use = "the parameters are only built"]
    pub const fn primary_phy(self, primary_phy: Phy) -> Self { Self { primary_phy, ..self } }

    /// From a resolvable private address or not.
    #[inline]
    #[must_use = "the parameters are only built"]
    pub const fn private(self, private: bool) -> Self { Self { private, ..self } }

    /// With the PHY of the secondary channel.
    #[cfg(feature = "extended-advertising")]
    #[inline]
    #[must_use = "the parameters are only built"]
    pub const fn secondary_phy(self, secondary_phy: Phy) -> Self { Self { secondary_phy, ..self } }
}

/// The host's answer to a long term key request. Without [`Debug`] beyond
/// the tests, so no log prints the key.
#[derive(Clone, Copy, Eq, PartialEq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum LtkAnswer {
    /// The key, least significant octet first.
    Key([u8; 16]),
    /// The host has no key: the encryption is rejected.
    Missing,
}

/// The addresses advertising puts on air, made outside the critical
/// section when it starts ([`Link::advertise`]), and with extended
/// advertising the limits it starts with.
#[derive(Clone, Copy)]
pub(crate) struct OnAir {
    /// The limits of an enable, which start again; `None` for a change of
    /// the advertising, which keeps those that run, or advertising that
    /// starts without any.
    #[cfg(feature = "extended-advertising")]
    pub limits: Option<AdvLimits>,
    /// Our address: the identity, or a resolvable private address.
    pub own:    Peer,
    /// The target of directed advertising: the peer's identity, or a
    /// resolvable private address of its key.
    #[cfg(feature = "directed-advertising")]
    pub target: Peer,
}

/// The limits of the advertising and how far it got.
#[cfg(feature = "extended-advertising")]
#[derive(Clone, Copy)]
pub(crate) struct Limited {
    /// Events sent, at most 255.
    events: u8,
    /// When the first event started, once one did.
    first:  Option<Instant>,
    /// The limits.
    limits: AdvLimits,
    /// The enable they belong to.
    run:    Run,
}

#[cfg(feature = "extended-advertising")]
impl Limited {
    /// No limits, before the first enable.
    pub(crate) const NONE: Self = Self { events: 0, first: None, limits: AdvLimits::NONE, run: Run(0) };

    /// Starts an event at `now` that lasts up to `length`, and returns the
    /// enable it counts towards; or returns the end of the advertising if
    /// the event would not end within the duration. The first event starts
    /// the duration.
    pub(crate) fn begin(&mut self, now: Instant, length: Duration) -> Result<Run, Event> {
        let first = *self.first.get_or_insert(now);
        match self.deadline_from(first) {
            Some(deadline) if now.saturating_add(length) > deadline => Err(self.end(AdvLimit::Duration)),
            _ => Ok(self.run),
        }
    }

    /// Counts an event that ended without a connection, if it ran under
    /// `run`, the enable that runs: an event of an earlier enable does not
    /// count towards this one's limits. Returns the end of the advertising
    /// once it sent its number of events, and otherwise when its duration
    /// ends, if it has one.
    pub(crate) fn count(&mut self, run: Run) -> Result<Option<Instant>, Event> {
        if run == self.run {
            self.events = self.events.saturating_add(1);
            if self.limits.max_events != 0 && self.events >= self.limits.max_events {
                return Err(self.end(AdvLimit::Events));
            }
        }
        Ok(self.first.and_then(|first| self.deadline_from(first)))
    }

    /// When the duration ends if the first event started at `first`.
    fn deadline_from(&self, first: Instant) -> Option<Instant> {
        (self.limits.duration != 0)
            .then(|| first.saturating_add(Duration::from_millis(u64::from(self.limits.duration).saturating_mul(10))))
    }

    /// The end by `limit`. It names the events sent only where the host
    /// limited their number, as `Num_Completed_Extended_Advertising_Events`
    /// has them (Core, Vol 4, Part E, 7.7.65.18).
    const fn end(&self, limit: AdvLimit) -> Event {
        let events = if self.limits.max_events == 0 { 0 } else { self.events };
        Event::AdvertisingLimit { events, limit, run: self.run }
    }

    /// The limits for an enable of the advertising, which starts them
    /// again: neither the time nor the events of the enable before count.
    pub(crate) const fn restart(&mut self, limits: AdvLimits) {
        *self = Self { events: 0, first: None, limits, run: Run(self.run.0.wrapping_add(1)) };
    }

    /// The enable the limits belong to.
    pub(crate) const fn run(&self) -> Run { self.run }

    /// The host stopped the advertising: an end of the enable that ran,
    /// which the host may not have taken yet, belongs to no enable now.
    pub(crate) const fn stop(&mut self) { self.restart(AdvLimits::NONE); }
}

/// An enable of advertising, which the events count towards and
/// [`Event::AdvertisingLimit`] ends.
#[cfg(feature = "extended-advertising")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Run(u32);

/// Host state kept by the link layer.
struct HostState {
    /// Fragments of the link the central acknowledged.
    acked:            u32,
    /// Host query bits already accepted but not completed.
    active_queries:   u8,
    /// Advertising parameters.
    adv:              AdvSettings,
    /// Whether the host enabled advertising.
    adv_enabled:      bool,
    /// Whether a connection exists.
    connected:        bool,
    /// Counters of the current or the last link.
    counters:         Counters,
    /// Changes at each link boundary so requests cannot cross links.
    epoch:            u32,
    /// What the host learns about the current link.
    info:             Option<Info>,
    /// The limits of the advertising and how far it got.
    #[cfg(feature = "extended-advertising")]
    limited:          Limited,
    /// The host's answer to the link's key request until the link layer
    /// takes it: whether it gave a key, which is then in [`Self::ltk_key`].
    ltk_answer:       Option<bool>,
    /// The key of [`Self::ltk_answer`], zero otherwise: a place of its own,
    /// overwritten once the link layer took the key or the link ended
    /// ([`Self::forget_ltk`]), where a signal's or an option's slot would
    /// keep the octets.
    ltk_key:          [u8; 16],
    /// An LTK request waits for the host's answer.
    ltk_pending:      bool,
    /// Connection updates the host asked for while it answered a central's
    /// request, each owed a completion when that ends.
    merged_updates:   u8,
    /// The next event the link layer listens at, once planned, with the
    /// link it was planned for.
    #[cfg(feature = "event-timing")]
    next_event:       Option<Planned>,
    /// Authenticated payload timeout in units of 10 ms.
    payload_timeout:  u16,
    /// Accepted host PHY request.
    phy_pending:      Option<[u8; 2]>,
    /// Current receive and transmit PHY, updated at the instant.
    phys:             [u8; 2],
    /// Default transmit and receive PHY preferences.
    #[cfg(not(feature = "coded-phy"))]
    preferred_phys:   [u8; 2],
    /// Default transmit and receive PHY preferences the host set with
    /// [`Link::set_default_phy`], if it did: LE 2M both ways otherwise.
    #[cfg(feature = "coded-phy")]
    preferred_phys:   Option<[u8; 2]>,
    /// The last resolvable private address, the key it was made with and
    /// when it expires. Advertising keeps it until then.
    private_address:  Option<(Peer, [u8; 16], Instant)>,
    /// Lifetime of a resolvable private address.
    private_timeout:  Duration,
    /// Host requests waiting for the link layer (features and version).
    queries:          u8,
    /// First byte of the central's features, zero until known.
    remote_features:  u8,
    /// Fragments of the link the host queued.
    sent:             u32,
    /// What the host learns about the last link that started, kept when it
    /// ends: the transport reports a link whose end came before the host
    /// read its start ([`Link::info_of`]).
    started:          Option<Info>,
    /// Data length new links start with: payload octets and time.
    suggested_length: [u16; 2],
    /// When the target of directed advertising is due for renewal while our
    /// own address on air is no resolvable private address, which would
    /// renew it: `None` until the advertising's first pass times it.
    #[cfg(feature = "directed-advertising")]
    target_expires:   Option<Instant>,
}

impl HostState {
    /// A private address is reusable only with the same key, before expiry.
    const fn cached_address(&self, key: [u8; 16], now: Instant) -> Option<Peer> {
        let (address, made_with, expires) = self.private_address?;
        (made_with == key && now.as_ticks() < expires.as_ticks()).then_some(address)
    }

    /// The epoch if it names the current link.
    const fn current(&self, epoch: Epoch) -> Result<(), Error> {
        if self.connected && self.epoch == epoch.0 { Ok(()) } else { Err(Error::Gone) }
    }

    /// Overwrites the cached resolvable private address and its key.
    fn forget_address(&mut self) {
        if let Some(&mut (_, ref mut key, _)) = self.private_address.as_mut() {
            crypto::wipe(key);
        }
        self.private_address = None;
    }

    /// Overwrites every identity resolving key and a long term key not yet
    /// taken before they are dropped.
    fn forget_keys(&mut self) {
        self.forget_address();
        self.forget_ltk();
        self.adv.resolving.clear();
    }

    /// Forgets the host's answer to a key request and overwrites its key.
    fn forget_ltk(&mut self) {
        self.ltk_answer = None;
        crypto::wipe(&mut self.ltk_key);
    }

    /// The state after power-on or a reset, in the generation `epoch`.
    const fn new(epoch: u32) -> Self {
        Self {
            acked: 0,
            active_queries: 0,
            adv: AdvSettings::new(),
            adv_enabled: false,
            connected: false,
            counters: Counters::NONE,
            epoch,
            info: None,
            #[cfg(feature = "extended-advertising")]
            limited: Limited::NONE,
            ltk_answer: None,
            ltk_key: [0; 16],
            ltk_pending: false,
            merged_updates: 0,
            #[cfg(feature = "event-timing")]
            next_event: None,
            payload_timeout: DEFAULT_PAYLOAD_TIMEOUT,
            phy_pending: None,
            phys: [1, 1],
            #[cfg(not(feature = "coded-phy"))]
            preferred_phys: [2, 2],
            #[cfg(feature = "coded-phy")]
            preferred_phys: None,
            private_address: None,
            private_timeout: PRIVATE_ADDRESS_TIMEOUT,
            queries: 0,
            remote_features: 0,
            sent: 0,
            started: None,
            suggested_length: LENGTH_DEFAULT,
            #[cfg(feature = "directed-advertising")]
            target_expires: None,
        }
    }
}

/// State shared between the host and the link layer.
pub struct Shared {
    /// ACL data received from the air.
    acl_in:          Channel<CriticalSectionRawMutex, AclIn, ACL_IN_BUFFERS> = Channel::new(),
    /// ACL data from the host for the air.
    acl_out:         Channel<CriticalSectionRawMutex, AclOut, ACL_OUT_BUFFERS> = Channel::new(),
    /// The host read ACL data from the air.
    acl_taken:       Signal<CriticalSectionRawMutex, ()> = Signal::new(),
    /// Advertising settings changed.
    changed:         Signal<CriticalSectionRawMutex, ()> = Signal::new(),
    /// Whether the links that start send on LE Coded with S=2 rather than
    /// S=8.
    #[cfg(feature = "coded-phy")]
    coded_s2:        AtomicBool = AtomicBool::new(false),
    /// Data length the host set for the link: payload octets and time.
    data_length:     Signal<CriticalSectionRawMutex, [u16; 2]> = Signal::new(),
    /// Disconnection requested by the host, with the reason.
    disconnect:      Signal<CriticalSectionRawMutex, u8> = Signal::new(),
    /// Events for the host.
    events:          Channel<CriticalSectionRawMutex, Event, EVENT_QUEUE> = Channel::new(),
    /// The host holds the peripheral latency off.
    hold_latency:    AtomicBool = AtomicBool::new(false),
    /// The host decides on a central's connection parameter requests.
    host_decides:    AtomicBool = AtomicBool::new(false),
    /// Highest transmit power in dBm of the links that start, one of
    /// [`LEVELS_DBM`].
    #[cfg(feature = "nrf52833")]
    max_power:       AtomicI8 = AtomicI8::new(CEILING_DBM),
    /// Connection parameters the host asks the central for.
    param_request:   Signal<CriticalSectionRawMutex, [u16; 4]> = Signal::new(),
    /// The host's answer to a central's connection parameter request: the
    /// parameters to offer, or the reason to reject it.
    parameter_reply: Signal<CriticalSectionRawMutex, Result<[u16; 4], u8>> = Signal::new(),
    /// Reset handshake with the radio executor.
    reset:           Signal<CriticalSectionRawMutex, ()> = Signal::new(),
    /// Radio reset completion.
    reset_done:      Signal<CriticalSectionRawMutex, ()> = Signal::new(),
    /// Received signal strength of the link in dBm, averaged; 127 while
    /// unknown.
    rssi:            AtomicI8 = AtomicI8::new(RSSI_UNKNOWN),
    /// Host state.
    state:           Mutex<CriticalSectionRawMutex, HostState> = Mutex::new(HostState::new(0)),
    /// The link layer took a fragment from the host's queue, or the central
    /// acknowledged fragments.
    tx_room:         Signal<CriticalSectionRawMutex, ()> = Signal::new(),
    /// Something for the connection arrived from the host.
    wakeup:          Signal<CriticalSectionRawMutex, ()> = Signal::new(),
}

impl Default for Shared {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl Shared {
    /// Counts fragments of the link the central acknowledged.
    pub(crate) fn acknowledged(&self, count: u16) {
        self.state.lock(|state| {
            state.acked = state.acked.wrapping_add(u32::from(count));
        });
        // The host paces by the fragments in flight, which only an
        // acknowledgement lowers: the link layer counts them after the
        // connection event, when no fragment may be taken any more.
        if count != 0 {
            self.tx_room.signal(());
        }
    }

    /// Waits until the host read all ACL data received from the air, so
    /// none is lost when a link ends.
    pub(crate) async fn acl_in_drained(&self) {
        while !self.acl_in.is_empty() {
            self.acl_taken.wait().await;
        }
    }

    /// Free places for ACL data towards the host.
    pub(crate) fn acl_room(&self) -> usize { self.acl_in.free_capacity() }

    /// The advertising to run, if the host enabled it and no connection
    /// exists. With extended advertising the link layer task takes it
    /// through [`Self::renewed_advertising`] instead.
    #[cfg(any(test, feature = "testing", not(feature = "extended-advertising")))]
    pub(crate) fn advertising(&self) -> Option<AdvSettings> {
        self.state.lock(|state| (!state.connected && state.adv_enabled).then_some(state.adv))
    }

    /// Counts an advertising event of the enable `run` that ended without
    /// a connection towards the advertising's limits. Returns the end of the
    /// advertising, which stops it, once it sent its number of events, and
    /// otherwise when its duration ends, if it has one.
    #[cfg(feature = "extended-advertising")]
    pub(crate) fn advertising_event_sent(&self, run: Run) -> Result<Option<Instant>, Event> {
        self.state.lock(|state| {
            if !state.adv_enabled {
                return Ok(None);
            }
            let counted = state.limited.count(run);
            if counted.is_err() {
                state.adv_enabled = false;
            }
            counted
        })
    }

    /// Passes a central's connection parameter request to the host, which
    /// answers with [`Link::reply_params`].
    pub(crate) fn ask_parameters(&self) {
        self.parameter_reply.reset();
        self.state.lock(|state| state.active_queries |= QUERY_REMOTE_PARAMETERS);
    }

    /// Starts an advertising event at `now` that lasts up to `length`, and
    /// returns the enable it counts towards; or ends the advertising, if the
    /// event would not end within its duration, and returns that end for
    /// the host. The first event of an enable starts the duration.
    #[cfg(feature = "extended-advertising")]
    pub(crate) fn begin_advertising_event(&self, now: Instant, length: Duration) -> Result<Run, Event> {
        self.state.lock(|state| {
            // Advertising the host stopped meanwhile has no limits to end.
            if !state.adv_enabled {
                return Ok(state.limited.run());
            }
            let begun = state.limited.begin(now, length);
            if begun.is_err() {
                state.adv_enabled = false;
            }
            begun
        })
    }

    /// Caches `address` as the resolvable private address of `key` for good,
    /// so that advertising with that key takes it without the ECB in host
    /// tests.
    #[cfg(test)]
    pub(crate) fn cache_private_address_for_test(&self, address: Peer, key: [u8; 16]) {
        self.state.lock(|state| state.private_address = Some((address, key, Instant::MAX)));
    }

    /// Waits until the advertising settings change.
    pub(crate) async fn changed(&self) { self.changed.wait().await; }

    /// The coding a link that starts sends with on LE Coded.
    #[cfg(feature = "coded-phy")]
    pub(crate) fn coding(&self) -> Coding {
        if self.coded_s2.load(Ordering::Relaxed) { Coding::S2 } else { Coding::S8 }
    }

    /// Releases a host query once its result is retained for delivery.
    pub(crate) fn complete_query(&self, bit: u8) { self.state.lock(|state| state.active_queries &= !bit); }

    /// Completes a reset once the radio has stopped and the link keys are
    /// wiped.
    pub(crate) fn complete_reset(&self) {
        self.set_connected(false);
        self.state.lock(|state| {
            state.forget_keys();
            *state = HostState::new(state.epoch.wrapping_add(1));
        });
        self.hold_latency.store(false, Ordering::Relaxed);
        self.host_decides.store(false, Ordering::Relaxed);
        while self.events.try_receive().is_ok() {}
        while self.acl_in.try_receive().is_ok() {}
        self.reset_done.signal(());
    }

    /// The target on air of advertising of the kind `kind` to the peer
    /// `peer`, from a private address if `private`: for directed advertising
    /// from a private address to a peer whose identity resolving key the
    /// resolving list holds, a resolvable private address made with that key
    /// and new random bytes (Core, Vol 6, Part B, 6.2.2); otherwise the
    /// peer's identity. On the chip, [`Self::directed_target_with`] with the
    /// RNG and the ECB.
    #[cfg(feature = "directed-advertising")]
    fn directed_target(&self, settings: (bool, Kind, Peer)) -> Peer {
        self.directed_target_with(settings, rng::fill, crypto::encrypt_block)
    }

    /// [`Self::directed_target`], with `make` making a resolvable private
    /// address with the peer's key. The key is read under the lock, and the
    /// address is made outside it. The key's copy read here is overwritten
    /// afterwards; the AES works on copies of its own, and the resolving list
    /// keeps the key in memory anyway.
    #[cfg(feature = "directed-advertising")]
    fn directed_target_by<Make>(&self, (private, kind, peer): (bool, Kind, Peer), make: Make) -> Peer
    where
        Make: FnOnce([u8; 16]) -> Peer,
    {
        let mut key = (private && kind.is_directed())
            .then(|| self.state.lock(|state| state.adv.resolving.peer_key(peer)))
            .flatten();
        let Some(irk) = key.as_mut() else { return peer };
        let target = make(*irk);
        crypto::wipe(irk);
        target
    }

    /// [`Self::directed_target_by`], with `fill` drawing the random part and
    /// `encrypt` running AES-128.
    #[cfg(feature = "directed-advertising")]
    fn directed_target_with<Fill, Encrypt>(
        &self,
        (private, kind, peer): (bool, Kind, Peer),
        fill: Fill,
        encrypt: Encrypt,
    ) -> Peer
    where
        Fill: FnOnce(&mut [u8]),
        Encrypt: FnOnce([u8; 16], [u8; 16]) -> [u8; 16],
    {
        self.directed_target_by((private, kind, peer), |irk| new_private_address(irk, fill, encrypt))
    }

    /// Ends a central's connection parameter request the host was asked
    /// about, answered or not.
    pub(crate) fn end_parameter_request(&self) { self.complete_query(QUERY_REMOTE_PARAMETERS); }

    /// Lets the host start another connection update once the current one
    /// reported its outcome.
    pub(crate) fn finish_param_request(&self) { self.complete_query(QUERY_CONNECTION_UPDATE); }

    /// Whether ACL data from the host waits for the air.
    pub(crate) fn has_acl_out(&self) -> bool { !self.acl_out.is_empty() }

    /// Whether the host decides on a central's connection parameter
    /// requests. Otherwise the link layer accepts them.
    pub(crate) fn host_decides_parameters(&self) -> bool { self.host_decides.load(Ordering::Relaxed) }

    /// Whether the host holds the peripheral latency off.
    pub(crate) fn latency_held(&self) -> bool { self.hold_latency.load(Ordering::Relaxed) }

    /// Highest transmit power in dBm of a link that starts.
    #[cfg(feature = "nrf52833")]
    pub(crate) fn max_power(&self) -> i8 { self.max_power.load(Ordering::Relaxed) }

    /// Creates the shared state.
    #[inline]
    #[must_use = "the state is only created"]
    pub const fn new() -> Self { Self { .. } }

    /// Takes the next ACL fragment of the current link for the air, if one
    /// is waiting; fragments of a link that ended are dropped.
    pub(crate) fn next_acl_out(&self) -> Option<AclOut> {
        let packet = self.state.lock(|state| {
            while let Ok(packet) = self.acl_out.try_receive() {
                if state.connected && packet.epoch == state.epoch {
                    return Some(packet);
                }
            }
            None
        });
        if packet.is_some() {
            self.tx_room.signal(());
        }
        packet
    }

    /// A stable own address for advertising, without holding interrupts off
    /// during RNG and AES: the resolvable private address made with
    /// `private_key`, or the identity address without one. Both the host
    /// and the link layer may call it: the link layer can only preempt the
    /// host, and whichever address is cached last is the one advertising
    /// moves to at its next event.
    fn own_address(&self, private_key: Option<[u8; 16]>) -> Peer {
        self.own_address_with(private_key, Instant::now, made_private_address)
    }

    /// [`Self::own_address`], with `now` reading the time, only with a key,
    /// and `make` making a resolvable private address with a key.
    fn own_address_with<Now, Make>(&self, private_key: Option<[u8; 16]>, now: Now, make: Make) -> Peer
    where
        Now: FnOnce() -> Instant,
        Make: FnOnce([u8; 16]) -> Peer,
    {
        let (fallback, lifetime) = self.state.lock(|state| (state.adv.address, state.private_timeout));
        let Some(key) = private_key else { return fallback };
        let at = now();
        if let Some(address) = self.state.lock(|state| state.cached_address(key, at)) {
            return address;
        }
        let address = make(key);
        self.state.lock(|state| {
            state.private_address = Some((address, key, at.saturating_add(lifetime)));
        });
        address
    }

    /// The authenticated payload timeout.
    pub(crate) fn payload_timeout(&self) -> Micros {
        self.state.lock(|state| Micros(u32::from(state.payload_timeout).saturating_mul(10_000)))
    }

    /// Default PHY preference for new connections.
    #[cfg(not(feature = "coded-phy"))]
    pub(crate) fn preferred_phys(&self) -> [u8; 2] { self.state.lock(|state| state.preferred_phys) }

    /// Default PHY preference for new connections: the host's, or LE 2M
    /// both ways.
    #[cfg(feature = "coded-phy")]
    pub(crate) fn preferred_phys(&self) -> [u8; 2] { self.state.lock(|state| state.preferred_phys).unwrap_or([2, 2]) }

    /// PHY preference of a new connection that starts on `start`: the
    /// default, and LE Coded alone both ways on a link that starts on LE
    /// Coded unless the host set the default with [`Link::set_default_phy`].
    /// A central that names every PHY in its `LL_PHY_REQ` then keeps such a
    /// link on LE Coded, whose range it was started for, rather than moving
    /// it to LE 2M.
    #[cfg(feature = "coded-phy")]
    pub(crate) fn preferred_phys_on(&self, start: Phy) -> [u8; 2] {
        if start.is_coded() && self.state.lock(|state| state.preferred_phys.is_none()) {
            return [start.bit(); 2];
        }
        self.preferred_phys()
    }

    /// The key of the resolvable private address the current advertising
    /// settings ask for, if any.
    fn private_key(&self) -> Option<[u8; 16]> {
        self.state.lock(|state| {
            let adv = &state.adv;
            adv.resolving.local_key(adv.peer, adv.kind.is_directed()).filter(|_| adv.private)
        })
    }

    /// Passes received ACL data to the host, with the key generation it was
    /// received under, 0 for none. Returns false if there is no room.
    pub(crate) fn push_acl_in(&self, llid: Llid, payload: &[u8], key: u32) -> bool {
        let mut data: [u8; ACL_MAX] = [0; ACL_MAX];
        let len = payload.len().min(ACL_MAX);
        if let (Some(target), Some(source)) = (data.get_mut(..len), payload.get(..len)) {
            target.copy_from_slice(source);
        }
        let start = llid != Llid::Continuation;
        self.acl_in.try_send(AclIn { data, key, len: len.saturating_cast(), start }).is_ok()
    }

    /// Queues an event for the host, waiting for room.
    pub(crate) async fn push_event(&self, event: Event) { self.events.send(event).await; }

    /// Queues ACL data from the host for the air, as [`Link::try_send`]
    /// does.
    #[cfg(test)]
    pub(crate) fn queue_acl_for_test(&self, payload: &[u8]) -> bool {
        let epoch = self.state.lock(|state| state.epoch);
        Link::new(self).try_send(Epoch(epoch), true, payload).is_ok()
    }

    /// Moves running advertising to a new resolvable private address once
    /// the current one expired, so a device that advertises for long cannot
    /// be followed by its address. With the feature `directed-advertising`,
    /// the target of directed advertising from a private address moves on
    /// with it, as Zephyr's `ull_filter_rpa_update` renews the peer's address
    /// with ours and `rpa_adv_refresh` rewrites both (`ull_filter.c`), or at
    /// the private address timeout while our address on air is the identity
    /// (Core, Vol 6, Part B, 6.1). Advertising whose local key the host
    /// removed moves to the identity address, as without a key in the
    /// resolving list (Core, Vol 4, Part E, 7.8.5), rather than keep its last
    /// private address for good; without an identity address to move to it
    /// keeps that address, rather than go out from the zero address. Call it
    /// before each advertising event, outside radio events.
    pub(crate) fn refresh_private_address(&self) {
        self.refresh_private_address_with(Instant::now, made_private_address);
    }

    /// [`Self::refresh_private_address`], with `now` reading the time and
    /// `make` making a resolvable private address with a key, each only
    /// when needed.
    fn refresh_private_address_with<Now, Make>(&self, now: Now, mut make: Make)
    where
        Now: Fn() -> Instant,
        Make: FnMut([u8; 16]) -> Peer,
    {
        if !self.state.lock(|state| state.adv_enabled) {
            return;
        }
        let mut key = self.private_key();
        #[cfg(feature = "directed-advertising")]
        let identity = key.is_none();
        let candidate = self.own_address_with(key, &now, &mut make);
        if let Some(octets) = key.as_mut() {
            crypto::wipe(octets);
        }
        // Without a random address to fall back to, advertising keeps its
        // last private address rather than go out from the zero address.
        let address = if candidate.address == [0; 6] { self.state.lock(|state| state.adv.own) } else { candidate };
        // The target moves on with our address. While our address on air is
        // the identity, it moves on at the private address timeout, which
        // starts with the advertising's first pass here.
        #[cfg(feature = "directed-advertising")]
        let (current, moves, expires, lifetime) = self.state.lock(|state| {
            let adv = &state.adv;
            let directed = state.adv_enabled && adv.private && adv.kind.is_directed();
            (
                directed.then_some((adv.private, adv.kind, adv.peer)),
                adv.own != address,
                state.target_expires,
                state.private_timeout,
            )
        });
        #[cfg(feature = "directed-advertising")]
        let (renew, timed) = match current {
            Some(settings) if identity => {
                let present = now();
                let renew = moves || expires.is_some_and(|at| present.as_ticks() >= at.as_ticks());
                let timed = renew || expires.is_none();
                (renew.then_some(settings), timed.then_some((settings, present.saturating_add(lifetime))))
            },
            Some(settings) => (moves.then_some(settings), None),
            None => (None, None),
        };
        // The new target comes outside the critical section, as in
        // `Link::advertise`.
        #[cfg(feature = "directed-advertising")]
        let renewed = renew.map(|settings| (settings, self.directed_target_by(settings, &mut make)));
        self.state.lock(|state| {
            if !state.adv_enabled || !state.adv.private {
                return;
            }
            // Both addresses change in one critical section, so that the
            // renewal of an extended advertising set covers them together.
            #[cfg(feature = "directed-advertising")]
            {
                let running = (state.adv.private, state.adv.kind, state.adv.peer);
                if let Some((settings, target)) = renewed
                    && settings == running
                {
                    state.adv.set_target(target);
                }
                if let Some((settings, at)) = timed
                    && settings == running
                {
                    state.target_expires = Some(at);
                }
            }
            if state.adv.own != address {
                state.adv.set_own(address);
                info!("new private address");
            }
        });
    }

    /// [`Self::advertising`], once the advertising set is renewed.
    ///
    /// After a change of the data or our address it first draws a new
    /// advertising data ID and secondary channel identifier, from the RNG
    /// while other tasks run, and again if another change came meanwhile, so
    /// that no event sends new data or a new address with the old ones. Call
    /// it before each advertising event, outside radio events: the settings
    /// it returns are taken as used ([`AdvSettings::last_used`]).
    #[cfg(feature = "extended-advertising")]
    pub(crate) async fn renewed_advertising(&self) -> Option<AdvSettings> {
        self.renewed_advertising_with(rng::fill_async).await
    }

    /// [`Self::renewed_advertising`], with `fill` drawing the random octets.
    #[cfg(feature = "extended-advertising")]
    pub(crate) async fn renewed_advertising_with(&self, mut fill: impl AsyncFnMut(&mut [u8])) -> Option<AdvSettings> {
        loop {
            // No copy of the settings lives across the wait.
            let step = self.state.lock(|state| {
                if state.connected || !state.adv_enabled {
                    return ControlFlow::Break(None);
                }
                if state.adv.stale {
                    return ControlFlow::Continue(());
                }
                // The event may send this DID: a renewal avoids it from now
                // on, until another event takes a newer one.
                state.adv.last_used = state.adv.adi;
                ControlFlow::Break(Some(state.adv))
            });
            if let ControlFlow::Break(current) = step {
                return current;
            }
            let mut random = [0; RENEWAL_LEN];
            fill(&mut random).await;
            self.state.lock(|state| state.adv.renew(random));
        }
    }

    /// Queues a key request and authorizes one answer of the host. Returns
    /// false if there is no room for the event.
    pub(crate) fn request_ltk(&self, rand: [u8; 8], ediv: [u8; 2]) -> bool {
        self.state.lock(|state| {
            if !state.connected || state.ltk_pending {
                return false;
            }
            if self.events.try_send(Event::LtkRequest { ediv: u16::from_le_bytes(ediv), rand }).is_err() {
                return false;
            }
            state.ltk_pending = true;
            true
        })
    }

    /// Queues a connection parameter request as [`Link::request_params`]
    /// does, without its checks.
    #[cfg(test)]
    pub(crate) fn request_params(&self, params: [u16; 4]) { self.param_request.signal(params); }

    /// Queues host information queries in state machine tests.
    #[cfg(test)]
    pub(crate) fn request_queries(&self, bits: u8) { self.state.lock(|state| state.queries |= bits); }

    /// Waits for a reset, also while radio clean-up waits for the host.
    pub(crate) async fn reset_requested(&self) { self.reset.wait().await; }

    /// Forgets earlier wakeups.
    pub(crate) fn reset_wakeup(&self) { self.wakeup.reset(); }

    /// Records the start or end of the connection. Advertising stops when a
    /// connection starts.
    pub(crate) fn set_connected(&self, connected: bool) {
        let changed = self.state.lock(|state| {
            let changed = state.connected != connected;
            if changed {
                state.epoch = state.epoch.wrapping_add(1);
                // A key for the link that ended, or for a link before this
                // one, is overwritten.
                state.forget_ltk();
                state.ltk_pending = false;
                state.remote_features = 0;
                state.queries = 0;
                state.active_queries = 0;
                state.phys = [1, 1];
                state.phy_pending = None;
                // Per link (Core, Vol 4, Part E, 7.3.94): every link starts
                // with the default.
                state.payload_timeout = DEFAULT_PAYLOAD_TIMEOUT;
                state.merged_updates = 0;
                state.sent = 0;
                state.acked = 0;
                state.info = None;
            }
            state.connected = connected;
            if connected {
                state.adv_enabled = false;
            }
            changed
        });
        if changed {
            // Requests of the host for the link that ended, or for a link
            // before this one.
            self.disconnect.reset();
            self.param_request.reset();
            self.parameter_reply.reset();
            self.data_length.reset();
            self.rssi.store(RSSI_UNKNOWN, Ordering::Relaxed);
        }
        if !connected {
            // Received data stays for the host, which the controller lets
            // read it before the disconnection event.
            while self.acl_out.try_receive().is_ok() {}
            self.wakeup.reset();
            self.tx_room.signal(());
        }
    }

    /// Records the counters of the link, every 10 s while it runs and once
    /// when it ended. One copy under the lock.
    pub(crate) fn set_counters(&self, counters: Counters) { self.state.lock(|state| state.counters = counters); }

    /// Records what the host learns about the link that just started, from
    /// the central's address on the air, its identity, our own address and
    /// whether the link layer generated it ([`Info::local_generated`]), the
    /// parameters, the central's clock accuracy and whether the request
    /// answered directed advertising. Returns the link's epoch.
    pub(crate) fn set_info(
        &self,
        (peer, identity, local, local_generated): (Peer, Option<Peer>, Peer, bool),
        params: ConnectionParams,
        (central_accuracy, directed): (u8, bool),
    ) -> Epoch {
        self.state.lock(|state| {
            let epoch = Epoch(state.epoch);
            let info = Info { central_accuracy, directed, epoch, identity, local, local_generated, params, peer };
            state.info = Some(info);
            state.started = Some(info);
            state.counters = Counters::NONE;
            epoch
        })
    }

    /// Records the next event the link layer listens at: its radio starts
    /// `ahead` microseconds after the host's time `at`, data must be queued
    /// `lead` before, and events are `interval` apart. One copy under the
    /// lock; the conversion waits for the host.
    #[cfg(feature = "event-timing")]
    pub(crate) fn set_next_event(&self, at: Instant, ahead: i32, lead: Micros, interval: Micros) {
        self.state.lock(|state| {
            state.next_event = Some(Planned { ahead, at, epoch: state.epoch, interval: interval.0, lead: lead.0 });
        });
    }

    /// Sets the authenticated payload timeout in units of 10 ms, as
    /// [`Link::set_payload_timeout`] does for a link.
    #[cfg(test)]
    pub(crate) fn set_payload_timeout_for_test(&self, timeout: u16) {
        self.state.lock(|state| state.payload_timeout = timeout);
    }

    /// Publishes the current receive and transmit PHY.
    pub(crate) fn set_phys(&self, rx: u8, tx: u8) { self.state.lock(|state| state.phys = [rx, tx]); }

    /// Records the first feature byte of the central, which decides whether
    /// the connection parameters request procedure can be used.
    pub(crate) fn set_remote_features(&self, features: u8) {
        self.state.lock(|state| state.remote_features = features);
    }

    /// Publishes the averaged signal strength of the link.
    pub(crate) fn set_rssi(&self, dbm: Option<i32>) {
        let value = dbm.map_or(RSSI_UNKNOWN, |level| level.clamp(RSSI_MIN_DBM, RSSI_MAX_DBM).truncate::<i8>());
        self.rssi.store(value, Ordering::Relaxed);
    }

    /// Wakes the link layer for a reset, also from waits for the host.
    pub(crate) fn signal_reset(&self) {
        self.reset.signal(());
        self.changed.signal(());
        self.wakeup.signal(());
    }

    /// Ends advertising that ran out of time.
    pub(crate) fn stop_advertising(&self) { self.state.lock(|state| state.adv_enabled = false); }

    /// Data length new links start with: payload octets and time.
    pub(crate) fn suggested_length(&self) -> [u16; 2] { self.state.lock(|state| state.suggested_length) }

    /// Takes the next received fragment for the host.
    #[cfg(test)]
    pub(crate) fn take_acl_in(&self) -> Option<AclIn> {
        let acl = self.acl_in.try_receive().ok();
        self.taken_acl_in();
        acl
    }

    /// Takes a data length the host set for the link.
    pub(crate) fn take_data_length(&self) -> Option<[u16; 2]> { self.data_length.try_take() }

    /// Takes a pending disconnection request.
    pub(crate) fn take_disconnect(&self) -> Option<u8> { self.disconnect.try_take() }

    /// Takes the next event for the host.
    #[cfg(test)]
    pub(crate) fn take_event(&self) -> Option<Event> { self.events.try_receive().ok() }

    /// Takes the host's answer to a long term key request, `None` while
    /// none came. The answer kept here is overwritten; the copy returned is
    /// the caller's to wipe.
    pub(crate) fn take_ltk(&self) -> Option<LtkAnswer> {
        self.state.lock(|state| {
            let answer = match state.ltk_answer {
                Some(true) => Some(LtkAnswer::Key(state.ltk_key)),
                Some(false) => Some(LtkAnswer::Missing),
                None => None,
            };
            state.forget_ltk();
            answer
        })
    }

    /// Takes the number of connection updates that were part of the host's
    /// answer to a central's request, each owed a completion now that the
    /// central's procedure ended.
    pub(crate) fn take_merged_updates(&self) -> u8 { self.state.lock(|state| mem::take(&mut state.merged_updates)) }

    /// Takes connection parameters the host asks the central for.
    pub(crate) fn take_param_request(&self) -> Option<[u16; 4]> { self.param_request.try_take() }

    /// Takes the host's answer to a central's connection parameter request.
    pub(crate) fn take_parameter_reply(&self) -> Option<Result<[u16; 4], u8>> { self.parameter_reply.try_take() }

    /// Takes a transmit and receive PHY preference the host asked for.
    pub(crate) fn take_phy_request(&self) -> Option<[u8; 2]> { self.state.lock(|state| state.phy_pending.take()) }

    /// Takes the host's queries for the central's features and version.
    pub(crate) fn take_queries(&self) -> u8 { self.state.lock(|state| mem::take(&mut state.queries)) }

    /// Takes a pending host reset at a radio-safe boundary.
    pub(crate) fn take_reset(&self) -> bool { self.reset.try_take().is_some() }

    /// Takes a wakeup from the host that nothing waited for. Returns whether
    /// there was one.
    pub(crate) fn take_wakeup(&self) -> bool { self.wakeup.try_take().is_some() }

    /// Counts a fragment the host took from its receive queue. A take from a
    /// full queue also wakes the link layer's sleep before the next event:
    /// it counted no room for the central's data when it prepared that event,
    /// and counts it again then, instead of leaving every data PDU of the
    /// central in that event unacknowledged until the host happens to pass
    /// something else. The HCI transport (feature `hci`) takes fragments with
    /// `Link::try_acl`, so its reads wake the link layer as well.
    fn taken_acl_in(&self) {
        self.acl_taken.signal(());
        if self.acl_in.free_capacity() == 1 {
            self.wakeup.signal(());
        }
    }

    /// Queues an event for the host. Returns false if there is no room.
    pub(crate) fn try_push_event(&self, event: Event) -> bool { self.events.try_send(event).is_ok() }

    /// Waits until the host passes something to the connection.
    pub(crate) async fn wakeup(&self) { self.wakeup.wait().await; }

    /// Shared state whose host decides on a central's connection parameter
    /// requests.
    #[cfg(test)]
    pub(crate) fn with_all_events() -> Self {
        let shared = Self::new();
        shared.host_decides.store(true, Ordering::Relaxed);
        shared
    }
}

/// The host's handle on the link layer. Every call comes from thread mode,
/// or another priority below the link layer's interrupt executor.
#[derive(Clone, Copy)]
pub struct Link<'shared> {
    /// State shared with the link layer.
    shared: &'shared Shared,
}

impl<'shared> Link<'shared> {
    /// Adds a device to the filter accept list. Refused while advertising
    /// uses the list.
    ///
    /// # Errors
    ///
    /// [`Error::Disallowed`] while advertising filters on the list,
    /// [`Error::Full`] if it holds [`FILTER_LIST_SIZE`] devices.
    #[inline]
    pub fn accept_list_add(&self, peer: Peer) -> Result<(), Error> {
        self.with_filter_list(|settings| if settings.filter.add(peer) { Ok(()) } else { Err(Error::Full) })
    }

    /// Empties the filter accept list.
    ///
    /// # Errors
    ///
    /// [`Error::Disallowed`] while advertising filters on the list.
    #[inline]
    pub fn accept_list_clear(&self) -> Result<(), Error> {
        self.with_filter_list(|settings| {
            settings.filter.clear();
            Ok(())
        })
    }

    /// Removes a device from the filter accept list.
    ///
    /// # Errors
    ///
    /// [`Error::Disallowed`] while advertising filters on the list.
    #[inline]
    pub fn accept_list_remove(&self, peer: Peer) -> Result<(), Error> {
        self.with_filter_list(|settings| {
            settings.filter.remove(peer);
            Ok(())
        })
    }

    /// The fragments of the current link the central acknowledged, counted
    /// from the start of the link and wrapping.
    #[inline]
    #[must_use = "the count is only read"]
    pub fn acked(&self) -> u32 { self.shared.state.lock(|state| state.acked) }

    /// Adds a peer to the resolving list: its identity, its identity
    /// resolving key, which may be zero, and our local identity resolving
    /// key, which gives our resolvable private addresses and may be zero too.
    /// The peer's privacy mode is network privacy until
    /// [`Self::set_privacy_mode`] changes it. Adding a listed peer again with
    /// the same keys succeeds and changes nothing, its privacy mode included
    /// (Core, Vol 4, Part E, 7.8.38). Advertising from a private address
    /// that started before a local key was listed sends from our identity;
    /// it moves to a private address made with `local_irk` here, and with
    /// the feature `directed-advertising` directed advertising also to a new
    /// target (Core, Vol 6, Part B, 6.2.2), so that the target does not tie
    /// the private address to our identity.
    ///
    /// # Errors
    ///
    /// [`Error::Disallowed`] while advertising resolves addresses,
    /// [`Error::Invalid`] if the peer is listed with other keys or another
    /// peer has the same non-zero identity resolving key, as Zephyr's
    /// `ll_rl_add` refuses a listed identity (`ull_filter.c`),
    /// [`Error::Full`] if the list is full.
    #[inline]
    pub fn add_peer(&self, identity: Peer, peer_irk: [u8; 16], local_irk: [u8; 16]) -> Result<(), Error> {
        self.add_peer_with(identity, peer_irk, local_irk, Instant::now, made_private_address)
    }

    /// [`Self::add_peer`], with `now` reading the time and `make` making a
    /// resolvable private address with a key, each only when needed.
    fn add_peer_with<Now, Make>(
        self,
        identity: Peer,
        peer_irk: [u8; 16],
        local_irk: [u8; 16],
        now: Now,
        mut make: Make,
    ) -> Result<(), Error>
    where
        Now: FnOnce() -> Instant,
        Make: FnMut([u8; 16]) -> Peer,
    {
        self.check_resolving_change()?;
        match self.shared.state.lock(|state| state.adv.resolving.duplicate(identity, peer_irk, local_irk)) {
            Some(true) => return Ok(()),
            Some(false) => return Err(Error::Invalid),
            None => {},
        }
        if !self.shared.state.lock(|state| state.adv.resolving.can_add(identity)) {
            return Err(Error::Full);
        }
        let needs_address = local_irk != [0; 16]
            && self
                .shared
                .state
                .lock(|state| state.adv_enabled && state.adv.private && state.adv.own == state.adv.address);
        let own = needs_address.then(|| self.shared.own_address_with(Some(local_irk), now, &mut make));
        // The new target comes outside the critical section, as in
        // `Self::advertise`, with the peer's key as the list holds it once
        // this call added it.
        #[cfg(feature = "directed-advertising")]
        let renewed = if own.is_some() {
            self.shared
                .state
                .lock(|state| {
                    let adv = &state.adv;
                    adv.kind.is_directed().then_some((adv.private, adv.kind, adv.peer))
                })
                .map(|settings| {
                    let (_, _, peer) = settings;
                    let target = if peer != identity {
                        self.shared.directed_target_by(settings, &mut make)
                    } else if peer_irk == [0; 16] {
                        peer
                    } else {
                        make(peer_irk)
                    };
                    (settings, target)
                })
        } else {
            None
        };
        let added = self.shared.state.lock(|state| {
            // Advertising that started before the key arrived moves to a
            // private address now, together with its target, unless
            // `Self::advertise` replaced the settings it was made for.
            if let Some(address) = own {
                #[cfg(feature = "directed-advertising")]
                if let Some((settings, target)) = renewed
                    && settings == (state.adv.private, state.adv.kind, state.adv.peer)
                {
                    state.adv.set_target(target);
                }
                state.adv.set_own(address);
            }
            state.adv.resolving.add_keys(identity, peer_irk, local_irk)
        });
        if added { Ok(()) } else { Err(Error::Full) }
    }

    /// Advertises with `params`, the advertising data `adv` and the scan
    /// response data `scan`, from now until a central connects or
    /// [`Self::stop_advertising`]. Replaces advertising that runs. The own
    /// address is the identity of [`Self::set_identity`], or with
    /// [`AdvParams::private`] a resolvable private address made with the
    /// local key in the resolving list. With the feature
    /// `directed-advertising`, directed advertising from a private address
    /// to a peer whose identity resolving key the resolving list holds
    /// targets a new resolvable private address made with that key (Core,
    /// Vol 6, Part B, 6.2.2), which only a central that resolves addresses
    /// in its controller recognizes, also without address resolution
    /// ([`Self::set_address_resolution`]), as in Zephyr. A connection request
    /// is accepted from the peer's identity or from that target, and with
    /// address resolution also from the peer's other private addresses,
    /// which resolve to its identity; one from the target is reported with
    /// that address unless address resolution resolves it. The target is
    /// made here, and renewed while the advertising runs
    /// together with our own private address when the private address
    /// timeout expires, or at that timeout while our address on air is the
    /// identity (Core, Vol 6, Part B, 6.1), or when [`Self::add_peer`]
    /// brings the local key that moves it from our identity to a private
    /// address.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for parameters out of range, advertising data
    /// longer than the type takes ([`Kind::data_max`]: 31 octets, or with
    /// extended advertising 245 and 239 when directed, 242 and 236 on the
    /// nRF51), scan response data longer than 31 octets or any with extended
    /// advertising, or without an identity address where no local key makes
    /// a private address, [`Error::Disallowed`] while a connection exists.
    #[inline]
    pub fn advertise(&self, params: &AdvParams, adv: &[u8], scan: &[u8]) -> Result<(), Error> {
        self.advertise_with(params, adv, scan, |key| OnAir {
            #[cfg(feature = "extended-advertising")]
            limits: None,
            own: self.shared.own_address(key),
            #[cfg(feature = "directed-advertising")]
            target: self.shared.directed_target((params.private, params.kind, params.peer)),
        })
    }

    /// [`Self::advertise`] with `fill` and `encrypt` in place of the RNG
    /// and the ECB, for the tests of this crate and, with the feature
    /// `testing`, of a host's, which have neither: our private address is a
    /// new one each call, not kept for its lifetime, which needs the clock,
    /// and is drawn before the target of directed advertising.
    ///
    /// # Errors
    ///
    /// As [`Self::advertise`].
    #[cfg(all(any(test, feature = "testing"), feature = "directed-advertising"))]
    #[doc(hidden)]
    #[inline]
    pub fn advertise_drawn<Fill, Encrypt>(
        self,
        params: &AdvParams,
        (adv, scan): (&[u8], &[u8]),
        mut fill: Fill,
        encrypt: Encrypt,
    ) -> Result<(), Error>
    where
        Fill: FnMut(&mut [u8]),
        Encrypt: Fn([u8; 16], [u8; 16]) -> [u8; 16] + Copy,
    {
        let identity = self.shared.state.lock(|state| state.adv.address);
        self.advertise_with(params, adv, scan, |key| OnAir {
            #[cfg(feature = "extended-advertising")]
            limits: None,
            own: key.map_or(identity, |private_key| new_private_address(private_key, &mut fill, encrypt)),
            target: self.shared.directed_target_with((params.private, params.kind, params.peer), &mut fill, encrypt),
        })
    }

    /// [`Self::advertise`] until one of `limits` ends the advertising
    /// without a connection, with [`Event::AdvertisingLimit`]: as LE Set
    /// Extended Advertising Enable with a duration or a number of events
    /// (Core, Vol 4, Part E, 7.8.56). The limits start again, also while
    /// the advertising runs; [`Self::advertise`] keeps those of the
    /// advertising that runs, as [`Self::update_advertising`] does, and
    /// starts advertising without any.
    ///
    /// The duration starts with the first advertising event. An event that
    /// would not end within it does not start, and the advertising ends when
    /// it has passed. The events count those that ended without a
    /// connection.
    ///
    /// # Errors
    ///
    /// As [`Self::advertise`].
    #[cfg(feature = "extended-advertising")]
    #[inline]
    pub fn advertise_limited(&self, params: &AdvParams, adv: &[u8], limits: AdvLimits) -> Result<(), Error> {
        self.advertise_with(params, adv, &[], |key| OnAir {
            limits: Some(limits),
            own: self.shared.own_address(key),
            #[cfg(feature = "directed-advertising")]
            target: self.shared.directed_target((params.private, params.kind, params.peer)),
        })
    }

    /// [`Self::advertise`] with the addresses on air from `on_air`, given
    /// the local key of the private address the parameters ask for, if any.
    /// `on_air` runs outside the critical section, once the parameters were
    /// checked.
    #[inline]
    pub(crate) fn advertise_with<Addresses>(
        self,
        params: &AdvParams,
        adv: &[u8],
        scan: &[u8],
        on_air: Addresses,
    ) -> Result<(), Error>
    where
        Addresses: FnOnce(Option<[u8; 16]>) -> OnAir,
    {
        if !params.is_valid() || adv.len() > params.kind.data_max() || scan.len() > SCAN_DATA_MAX {
            return Err(Error::Invalid);
        }
        let (mut key, address, connected) = self.shared.state.lock(|state| {
            let key = params.private.then(|| state.adv.resolving.local_key(params.peer, params.kind.is_directed()));
            (key.flatten(), state.adv.address, state.connected)
        });
        // The random address is needed only where no local key makes a
        // private address (Core, Vol 4, Part E, 7.8.9 and 7.8.56), as in
        // Zephyr's `ull_adv.c`, which checks it only where the fallback is
        // used.
        if key.is_none() && address.address == [0; 6] {
            return Err(Error::Invalid);
        }
        if connected {
            if let Some(octets) = key.as_mut() {
                crypto::wipe(octets);
            }
            return Err(Error::Disallowed);
        }
        // The private address comes outside the critical section; it is
        // cached, so advertising keeps it until it expires.
        let addresses = on_air(key);
        if let Some(octets) = key.as_mut() {
            crypto::wipe(octets);
        }

        let result = self.shared.state.lock(|state| {
            if state.connected {
                return Err(Error::Disallowed);
            }
            let settings = &mut state.adv;
            if !settings.set_data(adv, scan) {
                return Err(Error::Invalid);
            }
            settings.kind = params.kind;
            settings.private = params.private;
            settings.interval = u32::from(params.interval).saturating_mul(625);
            settings.peer = params.peer;
            #[cfg(feature = "directed-advertising")]
            settings.target.clone_from(&addresses.target);

            settings.channel_map = params.channel_map;
            settings.filter_policy = params.filter_policy;
            #[cfg(feature = "extended-advertising")]
            settings.secondary_phy.clone_from(&params.secondary_phy);
            #[cfg(all(feature = "extended-advertising", feature = "coded-phy"))]
            settings.primary_phy.clone_from(&params.primary_phy);
            #[cfg(all(feature = "extended-advertising", feature = "coded-phy"))]
            fit_interval(settings);
            settings.own = addresses.own;
            // The target's own timeout, for advertising from the identity
            // address, starts with the link layer's first pass.
            #[cfg(feature = "directed-advertising")]
            state.target_expires.take();
            #[cfg(feature = "extended-advertising")]
            if let Some(limits) = addresses.limits.or_else(|| (!state.adv_enabled).then_some(AdvLimits::NONE)) {
                state.limited.restart(limits);
            }
            state.adv_enabled = true;
            Ok(())
        });
        if result.is_ok() {
            self.shared.changed.signal(());
            info!("advertising");
        }
        result
    }

    /// Refuses resolving list changes while advertising resolves addresses.
    fn check_resolving_change(self) -> Result<(), Error> {
        let busy = self.shared.state.lock(|state| state.adv_enabled && state.adv.resolution_enabled);
        if busy { Err(Error::Disallowed) } else { Ok(()) }
    }

    /// Removes every peer from the resolving list, overwriting their keys.
    ///
    /// # Errors
    ///
    /// [`Error::Disallowed`] while advertising resolves addresses.
    #[inline]
    pub fn clear_peers(&self) -> Result<(), Error> {
        self.check_resolving_change()?;
        self.shared.state.lock(HostState::forget_keys);
        Ok(())
    }

    /// The link layer's counters of the current link, as of its last 10 s
    /// report, or those of the last link once it ended, with how it ended:
    /// they stay until the next link starts or a reset. Read them on
    /// [`Event::Disconnected`] to keep them. The link layer copies them under
    /// the lock every 10 s and at the end of the link, from the counters it
    /// keeps for its statistics log anyway.
    #[inline]
    #[must_use = "the counters are only read"]
    pub fn counters(&self) -> Counters { self.shared.state.lock(|state| state.counters) }

    /// Ends the link with `reason`: authentication failure (0x05), remote
    /// user (0x13), low resources (0x14), power off (0x15), unsupported
    /// remote feature (0x1A), pairing with unit key not supported (0x29) or
    /// unacceptable connection parameters (0x3B). [`Event::Disconnected`]
    /// follows.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] if the link ended, [`Error::Invalid`] for another
    /// reason.
    #[inline]
    pub fn disconnect(&self, epoch: Epoch, reason: u8) -> Result<(), Error> {
        // Signalled under the lock of the check, so the request cannot
        // outlive the link it was meant for.
        self.shared.state.lock(|state| {
            state.current(epoch)?;
            if !DISCONNECT_REASONS.contains(&reason) {
                return Err(Error::Invalid);
            }
            self.shared.disconnect.signal(reason);
            Ok(())
        })?;
        self.shared.wakeup.signal(());
        Ok(())
    }

    /// Holds the peripheral latency off while `hold` is set: the link layer
    /// then listens at every connection event, as for a link without
    /// latency.
    #[inline]
    pub fn hold_latency(&self, hold: bool) {
        self.shared.hold_latency.store(hold, Ordering::Relaxed);
        self.shared.wakeup.signal(());
    }

    /// The fragments of the link the host queued and the central has not
    /// acknowledged yet, waiting in the queue or on the air.
    #[inline]
    #[must_use = "the count is only read"]
    pub fn in_flight(&self, epoch: Epoch) -> usize {
        self.shared.state.lock(|state| {
            if state.current(epoch).is_err() {
                return 0;
            }
            state.sent.wrapping_sub(state.acked).saturating_cast()
        })
    }

    /// What the host learns about the current link, `None` without one.
    #[inline]
    #[must_use = "the information is only read"]
    pub fn info(&self) -> Option<Info> { self.shared.state.lock(|state| state.info) }

    /// What the host learns about the link of `epoch` if it was the last to
    /// start, whether or not it still runs: a link may end before the
    /// transport reads its start, and the host is still owed both its
    /// connection complete and its disconnection complete events (Core,
    /// Vol 4, Part E, 7.7.65.1 and 7.7.65.10).
    #[cfg(feature = "hci")]
    pub(crate) fn info_of(self, epoch: Epoch) -> Option<Info> {
        self.shared.state.lock(|state| state.started.filter(|info| info.epoch == epoch))
    }

    /// Answers [`Event::LtkRequest`] with the long term key, least
    /// significant octet first as the link layer takes it, or with `None`
    /// if the host has no key, which rejects the encryption. A key the
    /// security manager derives most significant octet first is reversed
    /// before it is given here.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] if the link ended, which needs no further action,
    /// [`Error::Disallowed`] if no request waits for an answer.
    #[inline]
    pub fn ltk_reply(&self, epoch: Epoch, mut key: Option<[u8; 16]>) -> Result<(), Error> {
        let result = self.shared.state.lock(|state| {
            state.current(epoch)?;
            if !state.ltk_pending {
                return Err(Error::Disallowed);
            }
            state.ltk_pending = false;
            state.ltk_answer = Some(key.is_some());
            state.ltk_key = key.unwrap_or_default();
            Ok(())
        });
        // The argument's copy; the caller's own is the caller's to wipe.
        if let Some(octets) = key.as_mut() {
            crypto::wipe(octets);
        }
        result?;
        // The link layer polls for the answer before each event: the wakeup
        // makes it look at once.
        self.shared.wakeup.signal(());
        Ok(())
    }

    /// Creates the handle.
    #[inline]
    #[must_use = "the handle is only created"]
    pub const fn new(shared: &'shared Shared) -> Self { Self { shared } }

    /// Waits for the next event or received fragment, which it puts into
    /// `acl`. See the module documentation for the order. One task reads
    /// them.
    ///
    /// The caller's buffer keeps a fragment of up to 251 octets (with
    /// `data-length`) out of the returned value, which is moved on.
    #[inline]
    pub async fn next(&self, acl: &mut AclIn) -> Rx {
        loop {
            match select(self.shared.events.receive(), self.shared.acl_in.receive()).await {
                Either::First(event) => {
                    if Self::reaches_host(*self, event) {
                        return Rx::Event(event);
                    }
                },
                Either::Second(received) => {
                    *acl = received;
                    self.shared.taken_acl_in();
                    return Rx::Acl;
                },
            }
        }
    }

    /// When the link layer listens next on the link `epoch`, and until when
    /// data queued with [`Self::try_send`] still goes out then, for a firmware
    /// that times its reports to the connection events: `None` once the link
    /// ended, or before the link layer planned its first event.
    ///
    /// The link layer plans each event before it sleeps towards it, so while
    /// the host runs this is the coming event, or, with the peripheral
    /// latency, the event the link layer means to listen at after the ones it
    /// skips; data queued meanwhile ends the skipping, and goes out at the
    /// first event still ahead. The time is the host's ([`Instant`]), to a
    /// tick of its clock.
    #[cfg(feature = "event-timing")]
    #[inline]
    #[must_use = "the time is only read"]
    pub fn next_connection_event(&self, epoch: Epoch) -> Option<NextEvent> {
        let planned = self.shared.state.lock(|state| {
            state.current(epoch).ok()?;
            state.next_event.filter(|planned| planned.epoch == epoch.0)
        })?;
        Some(planned.resolve())
    }

    /// Waits until an event waits if `events`, a received fragment waits if
    /// `acl`, or the link layer took a fragment for the air, the central
    /// acknowledged some or the link ended: what the HCI transport reports
    /// next may have changed.
    #[cfg(feature = "hci")]
    pub(crate) async fn output_changed(self, acl: bool, events: bool) {
        let fragment = async {
            if acl {
                self.shared.acl_in.ready_to_receive().await;
            } else {
                pending::<()>().await;
            }
        };
        let event = async {
            if events {
                self.shared.events.ready_to_receive().await;
            } else {
                pending::<()>().await;
            }
        };
        _ = select(select(event, fragment), self.shared.tx_room.wait()).await;
    }

    /// The authenticated payload timeout of the link in units of 10 ms.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] if the link ended.
    #[inline]
    pub fn payload_timeout(&self, epoch: Epoch) -> Result<u16, Error> {
        self.shared.state.lock(|state| {
            state.current(epoch)?;
            Ok(state.payload_timeout)
        })
    }

    /// The receive and transmit PHY of the link, 1 for LE 1M and 2 for
    /// LE 2M, and with the feature `coded-phy` 3 for LE Coded.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] if the link ended.
    #[inline]
    pub fn phy(&self, epoch: Epoch) -> Result<[u8; 2], Error> {
        self.shared.state.lock(|state| {
            state.current(epoch)?;
            Ok(state.phys)
        })
    }

    /// Starts a query of the central's features or version.
    fn query(self, epoch: Epoch, bit: u8) -> Result<(), Error> {
        self.shared.state.lock(|state| {
            state.current(epoch)?;
            if state.active_queries & bit != 0 {
                return Err(Error::Disallowed);
            }
            state.active_queries |= bit;
            state.queries |= bit;
            Ok(())
        })?;
        self.shared.wakeup.signal(());
        Ok(())
    }

    /// Whether `event` reaches the host: not the end of an enable of
    /// advertising that the host stopped or enabled again before it took
    /// that end, as the advertising that runs did not end (Core, Vol 4,
    /// Part E, 7.7.65.18).
    #[cfg(feature = "extended-advertising")]
    fn reaches_host(link: Self, event: Event) -> bool {
        let Event::AdvertisingLimit { events: _, limit: _, run } = event else { return true };
        link.shared.state.lock(|state| state.limited.run() == run)
    }

    /// Whether `event` reaches the host: every event does.
    #[cfg(not(feature = "extended-advertising"))]
    const fn reaches_host(_link: Self, _event: Event) -> bool { true }

    /// Asks for the central's features; [`Event::RemoteFeatures`] answers,
    /// at once with Unsupported Remote Feature (0x1A) once the central
    /// answered our feature exchange on the link as unknown.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] if the link ended, [`Error::Disallowed`] while the
    /// previous query runs.
    #[inline]
    pub fn read_remote_features(&self, epoch: Epoch) -> Result<(), Error> { self.query(epoch, QUERY_FEATURES) }

    /// Asks for the central's version; [`Event::RemoteVersion`] answers.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] if the link ended, [`Error::Disallowed`] while the
    /// previous query runs.
    #[inline]
    pub fn read_remote_version(&self, epoch: Epoch) -> Result<(), Error> { self.query(epoch, QUERY_VERSION) }

    /// Removes a peer from the resolving list, overwriting its keys.
    ///
    /// # Errors
    ///
    /// [`Error::Disallowed`] while advertising resolves addresses,
    /// [`Error::Invalid`] if the list does not hold the peer.
    #[inline]
    pub fn remove_peer(&self, identity: Peer) -> Result<(), Error> {
        self.check_resolving_change()?;
        self.shared.state.lock(|state| {
            if state.adv.resolving.remove(identity) {
                state.forget_address();
                Ok(())
            } else {
                Err(Error::Invalid)
            }
        })
    }

    /// Answers [`Event::ParamsRequested`]: with the parameters to offer, or
    /// with the reason to reject the central's request. The link layer
    /// rejects it itself if the host does not answer within 30 s.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] if the link ended, [`Error::Invalid`] for parameters
    /// out of range, [`Error::Disallowed`] if no request waits for an
    /// answer.
    #[inline]
    pub fn reply_params(&self, epoch: Epoch, reply: Result<ParamRange, u8>) -> Result<(), Error> {
        if reply.is_ok_and(|range| !range.is_valid()) {
            return Err(Error::Invalid);
        }
        self.shared.state.lock(|state| {
            state.current(epoch)?;
            if state.active_queries & QUERY_REMOTE_PARAMETERS == 0 {
                return Err(Error::Disallowed);
            }
            // One answer per request, signalled under the lock that checked
            // the link.
            state.active_queries &= !QUERY_REMOTE_PARAMETERS;
            self.shared.parameter_reply.signal(reply.map(ParamRange::fields));
            Ok(())
        })?;
        self.shared.wakeup.signal(());
        Ok(())
    }

    /// Asks the central for connection parameters with the connection
    /// parameters request procedure. [`Event::ParamsUpdated`] reports the
    /// outcome. While the host answers a central's request, the request is
    /// part of that answer and completes when the central's procedure ends.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] if the link ended, [`Error::Invalid`] for parameters
    /// out of range, [`Error::Disallowed`] until the previous request
    /// reported its outcome, [`Error::UnsupportedRemote`] if the central
    /// lacks the procedure, by its features or as it answered our request
    /// as unknown: the host then sends the L2CAP request.
    #[inline]
    pub fn request_params(&self, epoch: Epoch, range: ParamRange) -> Result<(), Error> {
        let valid = range.is_valid();
        // Checked and signalled under one lock, so the request cannot
        // outlive the link it was meant for.
        self.shared.state.lock(|state| {
            state.current(epoch)?;
            if !valid {
                return Err(Error::Invalid);
            }
            // While the host answers a central's request, the central's
            // procedure carries the parameters: the request is part of the
            // answer and completes when that procedure ends. It leaves the
            // host's own update, if one runs, alone.
            if state.active_queries & QUERY_REMOTE_PARAMETERS != 0 {
                state.merged_updates = state.merged_updates.saturating_add(1);
                return Ok(());
            }
            // One update at a time, as in Zephyr: a second request would
            // replace the first, whose outcome the host then never learns.
            if state.active_queries & QUERY_CONNECTION_UPDATE != 0 {
                return Err(Error::Disallowed);
            }
            if state.remote_features & 0x02 == 0 {
                return Err(Error::UnsupportedRemote);
            }
            state.active_queries |= QUERY_CONNECTION_UPDATE;
            self.shared.param_request.signal(range.fields());
            Ok(())
        })?;
        self.shared.wakeup.signal(());
        Ok(())
    }

    /// Resets the link layer: ends the link and advertising and forgets
    /// every setting and key the host gave. Returns once the radio stopped.
    #[cfg_attr(feature = "nrf52833", doc = "", doc = "The transmit power ceiling ([`Self::set_max_tx_power`]) holds.")]
    #[inline]
    pub async fn reset(&self) {
        self.shared.reset_done.reset();
        self.shared.signal_reset();
        self.shared.reset_done.wait().await;
    }

    /// The averaged signal strength of the link's packets in dBm, `None`
    /// before the first or without the link. A packet whose answer came only
    /// after the radio started sending is left out: our own packet may have
    /// measured it.
    #[inline]
    #[must_use = "the strength is only read"]
    pub fn rssi(&self, epoch: Epoch) -> Option<i8> {
        let current = self.shared.state.lock(|state| state.current(epoch).is_ok());
        let rssi = self.shared.rssi.load(Ordering::Relaxed);
        (current && rssi != RSSI_UNKNOWN).then_some(rssi)
    }

    /// Queues one fragment of an L2CAP message for the link, `start` for
    /// its first. An empty fragment counts as a continuation.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] if the link ended, [`Error::Invalid`] for a fragment
    /// longer than [`ACL_MAX`], [`Error::Full`] without room.
    #[inline]
    pub async fn send(&self, epoch: Epoch, start: bool, fragment: &[u8]) -> Result<(), Error> {
        loop {
            match self.try_send(epoch, start, fragment) {
                Err(Error::Full) => self.tx_room_changed().await,
                result => return result,
            }
        }
    }

    /// Lets advertising with address resolution accept only peers of the
    /// resolving list under their privacy mode, and resolve their private
    /// addresses for the filter accept list and directed advertising.
    ///
    /// # Errors
    ///
    /// [`Error::Disallowed`] while advertising runs.
    #[inline]
    pub fn set_address_resolution(&self, enable: bool) -> Result<(), Error> {
        self.with_idle_advertising(|settings| {
            settings.resolution_enabled = enable;
            Ok(())
        })
    }

    /// Sets the coding with which the links that start from now on send on
    /// LE Coded: [`Coding::S8`], the default, for the longest range, or
    /// [`Coding::S2`] for a quarter of the airtime of each packet's header,
    /// payload and CRC. It is this side's own choice, which the PHY update
    /// procedure does not negotiate, as with HCI's `PHY_Options`; the central
    /// receives either. A link that runs keeps its coding. A link that
    /// extended advertising on an LE Coded secondary channel starts takes
    /// the coding of that channel instead, which its `AUX_CONNECT_RSP` went
    /// out with.
    ///
    /// The coding holds across [`Self::reset`].
    #[cfg(feature = "coded-phy")]
    #[inline]
    pub fn set_coding(&self, coding: Coding) { self.shared.coded_s2.store(coding == Coding::S2, Ordering::Relaxed); }

    /// Sets the data length the link may send: payload octets and time in
    /// microseconds. [`Event::DataLength`] reports the effective lengths.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] if the link ended, [`Error::Invalid`] out of range.
    #[inline]
    pub fn set_data_length(&self, epoch: Epoch, octets: u16, time: u16) -> Result<(), Error> {
        let value = data_length(octets, time)?;
        self.shared.state.lock(|state| {
            state.current(epoch)?;
            self.shared.data_length.signal(value);
            Ok(())
        })?;
        self.shared.wakeup.signal(());
        Ok(())
    }

    /// Sets the transmit and receive PHYs new links prefer: bit 0 for LE 1M,
    /// bit 1 for LE 2M, `None` without a preference.
    #[cfg_attr(
        feature = "coded-phy",
        doc = "",
        doc = "With the feature `coded-phy` also bit 2 for LE Coded, whose coding this side sends with is \
               [`Self::set_coding`]'s. A link that extended advertising on LE Coded starts prefers LE Coded alone \
               both ways until the host calls this function; from then on it takes these preferences like any \
               other, and with LE 2M among them a central that names every PHY moves it to LE 2M.",
        doc = ""
    )]
    /// # Errors
    ///
    /// [`Error::Invalid`] for no PHY, [`Error::Unsupported`] for a PHY this
    /// build lacks (reserved bits, LE Coded without `coded-phy`, LE 2M and LE
    /// Coded on the nRF51).
    #[inline]
    pub fn set_default_phy(&self, tx: Option<u8>, rx: Option<u8>) -> Result<(), Error> {
        let preferences = phy_preferences(tx, rx)?;
        #[cfg(not(feature = "coded-phy"))]
        self.shared.state.lock(|state| state.preferred_phys = preferences);
        #[cfg(feature = "coded-phy")]
        self.shared.state.lock(|state| state.preferred_phys = Some(preferences));
        Ok(())
    }

    /// Lets the host decide on a central's connection parameter requests
    /// with [`Event::ParamsRequested`] and [`Self::reply_params`]. Without
    /// it the link layer accepts any valid request. A request that moves the
    /// anchor points alone (its longest interval, latency and timeout those
    /// in use) is answered by the link layer either way and never raises
    /// the event (Core, Vol 6, Part B, 5.1.7.2).
    #[inline]
    pub fn set_host_decides_params(&self, decides: bool) { self.shared.host_decides.store(decides, Ordering::Relaxed); }

    /// Sets the random address advertising goes out from, least significant
    /// octet first: the device's random address for legacy advertising, the
    /// advertising set's own one for extended advertising (Core, Vol 4,
    /// Part E, 7.8.4 and 7.8.52). With [`AdvParams::private`] it is the
    /// address without a local key in the resolving list. The zero address,
    /// which a reset leaves, is none: [`Self::advertise`] is refused until
    /// another is set, unless [`AdvParams::private`] finds a local key.
    ///
    /// # Errors
    ///
    /// [`Error::Disallowed`] while advertising runs.
    #[inline]
    pub fn set_identity(&self, address: [u8; 6]) -> Result<(), Error> {
        self.with_idle_advertising(|settings| {
            settings.address = Peer::new(address, true);
            settings.own = settings.address;
            Ok(())
        })
    }

    /// Sets the highest transmit power in dBm of the links that start from
    /// now on, and returns the ceiling that takes effect: the highest level
    /// of [`LEVELS_DBM`] not above `dbm`, and at least 0 dBm, the power of
    /// advertising and of a link's start. A link that runs keeps its
    /// ceiling.
    ///
    /// Until it is called the ceiling is [`CEILING_DBM`], +4 dBm. The
    /// nRF52833 goes up to +8 dBm. Above +4 dBm the radio needs supply
    /// headroom that the board must provide, and the product's regulatory
    /// approval has to cover the power, so the firmware decides whether to
    /// raise it. The method exists only on the nRF52833: on the nRF52832 and
    /// the nRF51 +4 dBm is the highest level, and the ceiling is fixed there.
    /// Power control and a central's power requests stay at or below the
    /// ceiling, and a central learns that the ceiling is this side's
    /// maximum.
    ///
    /// The ceiling holds across [`Self::reset`]: it belongs to the device,
    /// not to a link.
    #[cfg(feature = "nrf52833")]
    #[inline]
    #[must_use = "the ceiling may lie below the power asked for"]
    pub fn set_max_tx_power(&self, dbm: i8) -> i8 {
        let ceiling = LEVELS_DBM.get(ceiling_level(dbm)).copied().unwrap_or(CEILING_DBM);
        self.shared.max_power.store(ceiling, Ordering::Relaxed);
        ceiling
    }

    /// Sets the authenticated payload timeout of the link in units of 10 ms.
    /// The link layer pings the central from three quarters of it on, at an
    /// event it listens at anyway, and at the latest when twice the
    /// interval times one plus the latency is left.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] if the link ended, [`Error::Invalid`] for zero.
    #[inline]
    pub fn set_payload_timeout(&self, epoch: Epoch, timeout: u16) -> Result<(), Error> {
        if timeout == 0 {
            return Err(Error::Invalid);
        }
        self.shared.state.lock(|state| {
            state.current(epoch)?;
            state.payload_timeout = timeout;
            Ok(())
        })
    }

    /// Asks for other PHYs on the link, as [`Self::set_default_phy`] takes
    /// them. [`Event::PhyUpdated`] reports the outcome, at once with
    /// Unsupported Remote Feature (0x1A) once the central answered our PHY
    /// request on the link as unknown.
    ///
    /// # Errors
    ///
    /// As [`Self::set_default_phy`], and [`Error::Gone`] if the link ended,
    /// [`Error::Disallowed`] while the previous request runs.
    #[inline]
    pub fn set_phy(&self, epoch: Epoch, tx: Option<u8>, rx: Option<u8>) -> Result<(), Error> {
        let preferences = phy_preferences(tx, rx)?;
        self.shared.state.lock(|state| {
            state.current(epoch)?;
            if state.active_queries & QUERY_PHY != 0 {
                return Err(Error::Disallowed);
            }
            state.active_queries |= QUERY_PHY;
            state.phy_pending = Some(preferences);
            Ok(())
        })?;
        self.shared.wakeup.signal(());
        Ok(())
    }

    /// Sets how a peer of the resolving list may connect: with `device`
    /// privacy from its identity address as well, otherwise only from a
    /// resolvable private address.
    ///
    /// # Errors
    ///
    /// [`Error::Disallowed`] while advertising runs, [`Error::Invalid`] if
    /// the peer is not listed.
    #[inline]
    pub fn set_privacy_mode(&self, identity: Peer, device: bool) -> Result<(), Error> {
        self.with_idle_advertising(|settings| {
            if settings.resolving.set_mode(identity, device) { Ok(()) } else { Err(Error::Invalid) }
        })
    }

    /// Sets the lifetime of resolvable private addresses in seconds, 1 to
    /// 3600; the default is 900. The current address keeps its expiry.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] out of range.
    #[inline]
    pub fn set_rpa_timeout(&self, seconds: u16) -> Result<(), Error> {
        if !(1..=PRIVATE_ADDRESS_TIMEOUT_MAX).contains(&seconds) {
            return Err(Error::Invalid);
        }
        self.shared.state.lock(|state| state.private_timeout = Duration::from_secs(u64::from(seconds)));
        Ok(())
    }

    /// Sets the data length new links may send: payload octets and time in
    /// microseconds.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] out of range.
    #[inline]
    pub fn set_suggested_length(&self, octets: u16, time: u16) -> Result<(), Error> {
        let value = data_length(octets, time)?;
        self.shared.state.lock(|state| state.suggested_length = value);
        Ok(())
    }

    /// Ends advertising.
    #[inline]
    pub fn stop_advertising(&self) {
        let was = self.shared.state.lock(|state| {
            #[cfg(feature = "extended-advertising")]
            state.limited.stop();
            mem::take(&mut state.adv_enabled)
        });
        if was {
            self.shared.changed.signal(());
            info!("advertising stopped");
        }
    }

    /// The data length new links start with: payload octets and time.
    #[cfg(feature = "hci")]
    pub(crate) fn suggested_length(self) -> [u16; 2] { self.shared.state.lock(|state| state.suggested_length) }

    /// Takes the next received fragment, if one waits, as [`Self::try_next`]
    /// does for fragments: the link layer then counts it as read.
    #[cfg(feature = "hci")]
    pub(crate) fn try_acl(self) -> Option<AclIn> {
        let received = self.shared.acl_in.try_receive().ok()?;
        self.shared.taken_acl_in();
        Some(received)
    }

    /// Takes the next event for the host, if one waits.
    pub(crate) fn try_event(self) -> Option<Event> {
        iter::from_fn(|| self.shared.events.try_receive().ok()).find(|event| Self::reaches_host(self, *event))
    }

    /// The next event or received fragment, if one waits; a fragment goes
    /// into `acl`.
    #[inline]
    #[must_use = "a taken event or fragment is gone from the queue"]
    pub fn try_next(&self, acl: &mut AclIn) -> Option<Rx> {
        if let Some(event) = self.try_event() {
            return Some(Rx::Event(event));
        }
        *acl = self.shared.acl_in.try_receive().ok()?;
        self.shared.taken_acl_in();
        Some(Rx::Acl)
    }

    /// Queues one fragment of an L2CAP message for the link without waiting,
    /// `start` for its first. An empty fragment counts as a continuation.
    ///
    /// # Errors
    ///
    /// [`Error::Gone`] if the link ended, [`Error::Invalid`] for a fragment
    /// longer than [`ACL_MAX`], [`Error::Full`] without room.
    #[inline]
    pub fn try_send(&self, epoch: Epoch, start: bool, fragment: &[u8]) -> Result<(), Error> {
        let mut data: [u8; ACL_MAX] = [0; ACL_MAX];
        let Some(target) = data.get_mut(..fragment.len()) else { return Err(Error::Invalid) };
        target.copy_from_slice(fragment);
        let llid = if start && !fragment.is_empty() { Llid::Start } else { Llid::Continuation };
        let len: u8 = fragment.len().saturating_cast();
        // Queued under the lock of the check, so a fragment cannot reach the
        // next link.
        self.shared.state.lock(|state| {
            state.current(epoch)?;
            self.shared.acl_out.try_send(AclOut { data, epoch: epoch.0, len, llid }).map_err(|_full| Error::Full)?;
            state.sent = state.sent.wrapping_add(1);
            Ok(())
        })?;
        self.shared.wakeup.signal(());
        Ok(())
    }

    /// Free places for fragments towards the air.
    #[inline]
    #[must_use = "the room is only read"]
    pub fn tx_room(&self) -> usize { self.shared.acl_out.free_capacity() }

    /// Waits until the link layer takes a fragment from the queue, the
    /// central acknowledges fragments, which lowers [`Self::in_flight`], or
    /// the link ends: each can give room. One task waits.
    #[inline]
    pub async fn tx_room_changed(&self) { self.shared.tx_room.wait().await; }

    /// Gives the advertising that runs new data, as [`Self::advertise`] with
    /// its parameters would, and returns whether it runs. Advertising that
    /// does not run, as it ended at one of its limits, at a connection or
    /// by [`Self::stop_advertising`], stays off and does not keep the data:
    /// the next start takes the data it is given, as a controller keeps the
    /// data of a disabled advertising set for its next enable (Core, Vol 4,
    /// Part E, 7.8.7 and 7.8.54). The advertising keeps its limits.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for data longer than the advertising's type takes,
    /// as [`Self::advertise`] has it.
    #[inline]
    pub fn update_advertising(&self, adv: &[u8], scan: &[u8]) -> Result<bool, Error> {
        let runs = self.shared.state.lock(|state| {
            if state.connected || !state.adv_enabled {
                return Ok(false);
            }
            if adv.len() > state.adv.kind.data_max() || scan.len() > SCAN_DATA_MAX || !state.adv.set_data(adv, scan) {
                return Err(Error::Invalid);
            }
            Ok(true)
        })?;
        if runs {
            self.shared.changed.signal(());
        }
        Ok(runs)
    }

    /// Runs `change` on the advertising settings unless advertising filters
    /// on the accept list.
    fn with_filter_list(self, change: impl FnOnce(&mut AdvSettings) -> Result<(), Error>) -> Result<(), Error> {
        self.shared.state.lock(|state| {
            if state.adv_enabled && state.adv.filter_policy != 0 {
                return Err(Error::Disallowed);
            }
            change(&mut state.adv)
        })
    }

    /// Runs `change` on the advertising settings unless advertising runs.
    fn with_idle_advertising(self, change: impl FnOnce(&mut AdvSettings) -> Result<(), Error>) -> Result<(), Error> {
        self.shared.state.lock(|state| {
            if state.adv_enabled {
                return Err(Error::Disallowed);
            }
            change(&mut state.adv)
        })
    }
}

/// The data length for `octets` and `time`, the time limited to what this
/// side can use on LE 1M and 2M.
const fn data_length(octets: u16, time: u16) -> Result<[u16; 2], Error> {
    let [max_octets, max_time] = LENGTH_MAX;
    let [default_octets, default_time] = LENGTH_DEFAULT;
    if !(default_octets..=max_octets).contains(&octets) || !(default_time..=0x4290).contains(&time) {
        return Err(Error::Invalid);
    }
    Ok([octets, time.min(max_time)])
}

/// The transmit and receive PHY preferences: bit 0 for LE 1M, bit 1 for
/// LE 2M, with the feature `coded-phy` bit 2 for LE Coded, all of them
/// without a preference.
fn phy_preferences(tx: Option<u8>, rx: Option<u8>) -> Result<[u8; 2], Error> {
    let supported = if chip::PHY_2M { ALL_PHYS } else { 0b1 };
    let check = |phys: Option<u8>| match phys {
        None => Ok(ALL_PHYS),
        Some(0) => Err(Error::Invalid),
        // A PHY this build lacks, reserved bits included, is unsupported
        // (Core, Vol 4, Part E, 7.8.48 and 7.8.49), as in Zephyr's
        // `le_set_phy` (`hci.c`): LE Coded without the feature `coded-phy`,
        // LE 2M and LE Coded on the nRF51.
        Some(bits) if bits & !supported != 0 => Err(Error::Unsupported),
        Some(bits) => Ok(bits),
    };
    Ok([check(tx)?, check(rx)?])
}

/// A new resolvable private address made with `key`, from the RNG and the
/// ECB.
fn made_private_address(key: [u8; 16]) -> Peer { new_private_address(key, rng::fill, crypto::encrypt_block) }

/// A new resolvable private address of the identity resolving key `key`
/// (Core, Vol 6, Part B, 1.3.2.2), its random part drawn with `fill` and its
/// hash made with `encrypt` running AES-128. Not inlined: our own address
/// and, with the feature `directed-advertising`, the target of directed
/// advertising share one copy of the RNG and ECB code.
#[inline(never)]
fn new_private_address<Fill, Encrypt>(key: [u8; 16], fill: Fill, encrypt: Encrypt) -> Peer
where
    Fill: FnOnce(&mut [u8]),
    Encrypt: FnOnce([u8; 16], [u8; 16]) -> [u8; 16],
{
    let mut prand = [0; 3];
    fill(&mut prand);
    Peer::new(crypto::resolvable_address_with(key, prand, encrypt), true)
}

#[cfg(test)] mod tests;
