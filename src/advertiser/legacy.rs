//! Legacy advertising: the five advertising types, scan responses and their
//! advertising event on the primary channels.

use super::{CHANNELS, LISTEN_US, Settings};
use crate::{
    clock::{At, Clock, Micros},
    crypto,
    pdu::{
        ADV_ACCESS_ADDRESS,
        ADV_CRC_INIT,
        ADV_IND,
        ADV_NONCONN_IND,
        ADV_SCAN_IND,
        ConnectInd,
        LegacyAdvertisement,
        Peer,
        SCAN_RSP,
        is_scan_request,
        scan_request,
    },
    radio::{PacketBuffer, Radio, Turnaround},
};
use core::sync::atomic::{AtomicU32, Ordering};

/// Largest advertising data.
pub const DATA_MAX: usize = 31;
/// Largest scan response data.
pub const SCAN_DATA_MAX: usize = 31;
/// Scan requests decided only after the radio had started sending the scan
/// response. Only the link layer task writes it.
static LATE_SCAN_DECISIONS: AtomicU32 = AtomicU32::new(0);
/// Turnarounds set up only after their time, or that did not come (see
/// [`late_turnarounds`]). Only the link layer task writes it.
static LATE_TURNAROUNDS: AtomicU32 = AtomicU32::new(0);

/// The advertiser's counters as last logged.
pub struct Counters {
    /// Scan requests decided late, see [`late_scan_decisions`].
    late_scans:       u32,
    /// Turnarounds set up late, see [`late_turnarounds`].
    late_turnarounds: u32,
}

impl Counters {
    /// Logs the scan requests the advertiser decided only after the radio
    /// had started sending the scan response, and the turnarounds it set up
    /// late, when there are more than at the last call.
    #[inline]
    pub fn log(&mut self) {
        let late = late_scan_decisions();
        if late != self.late_scans {
            self.late_scans = late;
            info!("advertising: {} scan requests decided late", late);
        }
        let turnarounds = late_turnarounds();
        if turnarounds != self.late_turnarounds {
            self.late_turnarounds = turnarounds;
            info!("advertising: {} turnarounds late", turnarounds);
        }
    }

    /// No counts logged yet.
    #[inline]
    #[must_use = "the counters are only created"]
    pub const fn new() -> Self { Self { late_scans: 0, late_turnarounds: 0 } }
}

impl Default for Counters {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// Advertising type.
#[derive(Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[non_exhaustive]
pub enum Kind {
    /// Connectable and scannable undirected.
    ConnectableUndirected,
    /// Connectable directed, high duty cycle.
    DirectedHighDuty,
    /// Connectable directed, low duty cycle.
    DirectedLowDuty,
    /// Non-connectable and non-scannable undirected.
    NonConnectable,
    /// Scannable undirected.
    Scannable,
}

impl Kind {
    /// The largest advertising data of the type: [`DATA_MAX`], whatever
    /// the type.
    #[inline]
    #[must_use = "the length is only read"]
    pub const fn data_max(self) -> usize {
        match self {
            Self::ConnectableUndirected
            | Self::DirectedHighDuty
            | Self::DirectedLowDuty
            | Self::NonConnectable
            | Self::Scannable => DATA_MAX,
        }
    }

    /// The type for an HCI advertising type value.
    #[inline]
    #[must_use = "the type is only decoded"]
    pub const fn from_hci(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::ConnectableUndirected),
            1 => Some(Self::DirectedHighDuty),
            2 => Some(Self::Scannable),
            3 => Some(Self::NonConnectable),
            4 => Some(Self::DirectedLowDuty),
            _ => None,
        }
    }

    /// Whether a central may connect.
    #[inline]
    #[must_use = "the property is only read"]
    pub const fn is_connectable(self) -> bool {
        matches!(self, Self::ConnectableUndirected | Self::DirectedHighDuty | Self::DirectedLowDuty)
    }

    /// Whether the advertising is directed.
    #[inline]
    #[must_use = "the property is only read"]
    pub const fn is_directed(self) -> bool { matches!(self, Self::DirectedHighDuty | Self::DirectedLowDuty) }

    /// Whether the advertising is high duty cycle directed, which runs its
    /// events back to back for at most 1.28 s.
    #[inline]
    #[must_use = "the property is only read"]
    pub const fn is_high_duty(self) -> bool { matches!(self, Self::DirectedHighDuty) }
}

/// Whether a scanner gets a scan response. With the filter accept list, a
/// resolvable private address counts as the identity it resolves to. This
/// runs within the interframe space: resolving takes one AES block per key,
/// only for an address of the resolvable type that is not listed itself,
/// and only with the keys of the filter accept list's devices, at most four
/// (see [`super::privacy::RESOLVING_LIST_SIZE`]).
fn accepts_scan(settings: &Settings, scanner: Peer) -> bool { accepts_scan_with(settings, scanner, crypto::resolves) }

/// [`accepts_scan`], with `resolves` deciding whether an address resolves
/// with a key.
fn accepts_scan_with<Resolves>(settings: &Settings, scanner: Peer, resolves: Resolves) -> bool
where
    Resolves: Fn([u8; 16], [u8; 6]) -> bool,
{
    if settings.resolution_enabled && !settings.resolving.accepts_identity(scanner) {
        return false;
    }
    matches!(settings.kind, Kind::ConnectableUndirected | Kind::Scannable)
        && (settings.filter_policy & 0x01 == 0
            || settings.filter.contains(scanner)
            || settings.resolve_among(scanner, |identity| settings.filter.contains(identity), resolves).is_some())
}

/// Runs one advertising event on the enabled channels. Returns a valid
/// connection request and the time its packet ended.
#[inline]
pub(crate) fn event(
    radio: &mut Radio<'_>,
    clock: &Clock<'_>,
    settings: &Settings,
    pdus: (&LegacyAdvertisement, &LegacyAdvertisement),
    rx: &mut PacketBuffer,
) -> Option<(ConnectInd, At)> {
    radio.set_access_address(ADV_ACCESS_ADDRESS);
    radio.set_crc_init(ADV_CRC_INIT);
    CHANNELS
        .into_iter()
        .filter(|&(_, bit)| settings.channel_map & bit != 0)
        .find_map(|(channel, _)| on_channel(radio, clock, settings, pdus, rx, channel))
}

/// Scan requests decided only after the radio had started sending the scan
/// response: sent to a scanner the filter accept list refuses, or cut short
/// by the decision to refuse it.
#[inline]
#[must_use = "the count is only read"]
pub fn late_scan_decisions() -> u32 { LATE_SCAN_DECISIONS.load(Ordering::Relaxed) }

/// Turnarounds set up only after their time, or that did not come.
///
/// A CPU held up past the packet a turnaround follows sets it too late: the
/// reception after the advertisement, which then skips the channel's
/// listen; the scan response, which then does not go out; or the end of the
/// scan response. Each is handled as that packet lost, and the event goes
/// on with the next channel.
#[inline]
#[must_use = "the count is only read"]
pub fn late_turnarounds() -> u32 { LATE_TURNAROUNDS.load(Ordering::Relaxed) }

/// Counts a late turnaround and disables the radio, which it leaves
/// turned around or about to: the channel is done.
fn turnaround_missed(radio: &mut Radio<'_>) {
    LATE_TURNAROUNDS.store(late_turnarounds().wrapping_add(1), Ordering::Relaxed);
    radio.disable();
}

/// Sends the advertisement on one channel and serves a request that follows.
///
/// The scan request checks run within the interframe space, with an
/// address resolution on the ECB for each private device of the filter
/// accept list, up to four, of which only one fits on the 16 MHz Cortex-M0. So
/// once the request's access address came, the radio points at the scan
/// response, and anything but a scan request stops the turnaround at once: a
/// late decision sends the scan response, never the request back (see
/// [`late_scan_decisions`]).
///
/// The advertisement starts from the TXEN task, at once, but what follows
/// it, the reception and the scan response, starts from the turnaround,
/// which the CPU sets while the packet before is on the air. A CPU held up
/// past that packet sets it too late: it never starts, and the turnaround
/// it replaced may have. That is checked each time, and handled as the
/// packet lost, as Zephyr's advertiser ends the event once its radio ISR
/// missed the packet (`isr_abort` in `lll_adv.c`): the radio is disabled,
/// and no wait is left for a packet that does not come (see
/// [`late_turnarounds`]).
fn on_channel(
    radio: &mut Radio<'_>,
    clock: &Clock<'_>,
    settings: &Settings,
    (advertisement, scan_response): (&LegacyAdvertisement, &LegacyAdvertisement),
    rx: &mut PacketBuffer,
    channel: u8,
) -> Option<(ConnectInd, At)> {
    radio.set_channel(channel);
    let listen = settings.kind != Kind::NonConnectable;
    let after = if listen { Turnaround::Receive } else { Turnaround::None };
    // The advertisement goes out from `rx`, which then takes the request:
    // the reception the turnaround starts finds the radio pointing at it
    // however late the CPU is, as with extended advertising's
    // `AUX_ADV_IND`.
    let bytes = advertisement.as_bytes();
    if let Some(head) = rx.0.get_mut(..bytes.len()) {
        head.copy_from_slice(bytes);
    }
    // SAFETY: `rx` is borrowed for this event; every path out waits until
    // the radio is disabled.
    unsafe { radio.prepare(rx, after) }
    radio.transmit();
    radio.wait_end();
    if !listen {
        radio.wait_disabled();
        return None;
    }
    // The reception started; the scan response follows a request's END,
    // which must not have come before its turnaround was set.
    if !radio.wait_switched() || !radio.set_turnaround_before_end(Turnaround::Transmit) {
        turnaround_missed(radio);
        return None;
    }
    radio.clear_address();
    let deadline = clock.end_time().after(Micros(LISTEN_US));
    clock.expire_at(deadline);
    let heard = radio.wait_address(|| clock.expired(deadline));
    clock.stop_expiry();
    if !heard {
        radio.disable();
        return None;
    }
    // The reception latched `rx`: the pointer now applies to the answer.
    // SAFETY: the radio only reads the scan response, borrowed for this
    // event, and is disabled before it returns; the turnaround after the
    // reception sends.
    unsafe { radio.set_send_buffer(scan_response.as_bytes()) }
    radio.clear_ready();
    radio.wait_end();
    let end = clock.end_time();
    let valid = radio.crc_ok();
    if valid && is_scan_request(rx.0[0]) {
        let answer = scan_request(&rx.0, settings.own).is_some_and(|scanner| accepts_scan(settings, scanner));
        if radio.tx_started() {
            LATE_SCAN_DECISIONS.store(late_scan_decisions().wrapping_add(1), Ordering::Relaxed);
        }
        if answer {
            // A scan response that did not start is not sent; one that ended
            // before its turnaround was cleared is followed on the nRF51 by a
            // second, which disabling the radio stops (on the nRF52 chips
            // TIMER1 enables the radio once per arming, and nothing follows).
            if !radio.wait_switched() || !radio.set_turnaround_before_end(Turnaround::None) {
                turnaround_missed(radio);
                return None;
            }
            radio.wait_end();
            radio.wait_disabled();
            return None;
        }
        radio.disable();
        return None;
    }
    // The switch would answer the packet: it is stopped before.
    radio.disable();
    if !valid {
        return None;
    }
    ConnectInd::parse(&rx.0, settings.own)
        .filter(|request| settings.accepts_connection(request.central()))
        .map(|request| (request, end))
}

/// The advertising PDU and the scan response of `settings`.
#[inline]
#[must_use = "the PDUs are only built"]
pub fn pdus(settings: &Settings) -> (LegacyAdvertisement, LegacyAdvertisement) {
    let data = settings.data.get(..usize::from(settings.len)).unwrap_or_default();
    let scan_data = settings.scan_data.get(..usize::from(settings.scan_len)).unwrap_or_default();
    let primary = match settings.kind {
        Kind::ConnectableUndirected => LegacyAdvertisement::undirected(ADV_IND, settings.own, data),
        Kind::DirectedHighDuty | Kind::DirectedLowDuty => {
            LegacyAdvertisement::directed(settings.own, settings.target())
        },
        Kind::NonConnectable => LegacyAdvertisement::undirected(ADV_NONCONN_IND, settings.own, data),
        Kind::Scannable => LegacyAdvertisement::undirected(ADV_SCAN_IND, settings.own, data),
    };
    (primary, LegacyAdvertisement::undirected(SCAN_RSP, settings.own, scan_data))
}

/// Sets the advertising data and the scan response data of `settings`.
/// Returns false, changing neither, if one is longer than [`DATA_MAX`] or
/// [`SCAN_DATA_MAX`].
#[inline]
#[must_use = "data that does not fit is refused"]
pub fn set_data(settings: &mut Settings, adv: &[u8], scan: &[u8]) -> bool {
    if adv.len() > DATA_MAX || scan.len() > SCAN_DATA_MAX {
        return false;
    }
    for (target, len, source) in
        [(&mut settings.data, &mut settings.len, adv), (&mut settings.scan_data, &mut settings.scan_len, scan)]
    {
        target.fill(0);
        if let Some(destination) = target.get_mut(..source.len()) {
            destination.copy_from_slice(source);
        }
        *len = source.len().saturating_cast();
    }
    true
}

/// Sets our address on air.
#[inline]
pub const fn set_own(settings: &mut Settings, own: Peer) { settings.own = own; }

#[cfg(test)] mod tests;
