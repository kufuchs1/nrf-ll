//! What the receptions of a connection came to, for the 10 s log: per PHY
//! the receiver's ready time after its timed start, the receptions within
//! an event after a packet of ours and those that missed, and the signal
//! strength of the packets; the drift of the anchors either way; the missed
//! events per data channel; and what the radio found at the deadline of the
//! last missed event.
//!
//! They tell a receiver that is not ready in time (a ready time past its
//! allowance, receptions after our packet that miss, no anchor early by
//! more than a few microseconds) from losses on the air (misses clustered
//! on a band of channels, energy on the channel at the deadline) and from a
//! central that sent nothing (a ready receiver and only noise at the
//! deadline).

use crate::{clock::Micros, radio::Phy};

/// The BLE data channels.
const DATA_CHANNELS: usize = 37;
/// The PHYs counted apart: LE 1M, LE 2M and, with the feature `coded-phy`,
/// LE Coded with either coding.
const PHYS: usize = 3;

/// What the radio found when the anchor of a missed event did not come: the
/// time from the radio's start until its READY, if it came before the poll
/// gave up, the signal strength on the channel at the deadline in -dBm, and
/// the radio's state then (3 while receiving).
pub(super) type Miss = (Option<Micros>, Option<u8>, u8);

/// Per PHY: the receiver's ready times, the receptions after a packet of
/// ours and the signal strength of the packets received.
#[derive(Clone, Copy)]
struct PerPhy {
    /// Receptions within an event after a packet of ours, one interframe
    /// space after it through the TIMER1 turnaround, and those whose access
    /// address did not come.
    after_ours: (u32, u32),
    /// Shortest and longest time from the radio's timed start at an event
    /// until its READY, in microseconds.
    ready_us:   Option<(u32, u32)>,
    /// Packets with a signal strength, the sum of their strengths and the
    /// weakest, in -dBm.
    rssi:       (u32, u32, u8),
}

impl PerPhy {
    /// Nothing counted.
    const NONE: Self = Self { after_ours: (0, 0), ready_us: None, rssi: (0, 0, 0) };
}

/// What the receptions of a connection came to since the last report.
#[derive(Clone, Copy)]
pub(super) struct Reception {
    /// Earliest and latest access address of an anchor against the one
    /// expected, in microseconds.
    drift:      Option<(i32, i32)>,
    /// The PHY the radio's registers were last logged for.
    logged_phy: Option<Phy>,
    /// What the radio found at the deadline of the last missed anchor, until
    /// the miss is logged.
    miss:       Option<Miss>,
    /// Missed events per data channel.
    missed:     [u8; DATA_CHANNELS],
    /// Per PHY, see [`slot`].
    phys:       [PerPhy; PHYS],
}

impl Reception {
    /// Counts a reception within an event after a packet of ours on `phy`,
    /// which `heard` its access address or not.
    pub(super) const fn after_ours(&mut self, phy: Phy, heard: bool) {
        if let Some(counts) = self.phys.get_mut(slot(phy)) {
            let (tried, missed) = counts.after_ours;
            counts.after_ours = (tried.wrapping_add(1), missed.wrapping_add(u32::from(!heard)));
        }
    }

    /// Takes an anchor's access address `drift` microseconds after the one
    /// expected.
    pub(super) const fn drift(&mut self, drift: i32) {
        self.drift = Some(match self.drift {
            Some((earliest, latest)) => {
                (if drift < earliest { drift } else { earliest }, if drift > latest { drift } else { latest })
            },
            None => (drift, drift),
        });
    }

    /// Takes the signal strength of a packet received on `phy`, in -dBm.
    pub(super) const fn heard(&mut self, phy: Phy, rssi: Option<u8>) {
        let Some(dbm) = rssi else { return };
        if let Some(counts) = self.phys.get_mut(slot(phy)) {
            let (packets, sum, weakest) = counts.rssi;
            counts.rssi = (packets.wrapping_add(1), sum.wrapping_add(u32::from(dbm)), weakest.max(dbm));
        }
    }

    /// Logs what the receptions came to since the last call, after the
    /// widening of the largest drift, `widening`, and starts again.
    pub(super) fn log(&mut self, widening: Micros) {
        let (earliest, latest) = self.drift.unwrap_or_default();
        info!(
            "10 s: drift {}..{} of +-{} us, missed per channel {=[u8]}",
            earliest,
            latest,
            widening.0,
            self.missed.as_slice()
        );
        for (index, counts) in self.phys.iter().enumerate() {
            let (packets, sum, weakest) = counts.rssi;
            let (tried, missed) = counts.after_ours;
            if packets == 0 && tried == 0 && counts.ready_us.is_none() {
                continue;
            }
            info!(
                "10 s PHY {}: ready {} us after the start, {} receptions after ours, {} missed, rssi mean -{} dBm, weakest -{} dBm, of {} packets",
                index.saturating_add(1),
                counts.ready_us,
                tried,
                missed,
                sum.checked_div(packets).unwrap_or(0),
                weakest,
                packets
            );
        }
        self.drift = None;
        self.missed = [0; DATA_CHANNELS];
        self.phys = [PerPhy::NONE; PHYS];
    }

    /// Whether the radio's registers are to be logged for `phy`: once per
    /// link and after each change of the PHY. Takes `phy` as logged.
    pub(super) const fn log_radio_for(&mut self, phy: Phy) -> bool {
        let new = !matches!(self.logged_phy, Some(logged) if logged.bit() == phy.bit());
        self.logged_phy = Some(phy);
        new
    }

    /// Counts a missed event on data channel `channel`.
    pub(super) const fn missed(&mut self, channel: u8) {
        if let Some(count) = self.missed.get_mut(usize::from(channel)) {
            *count = count.saturating_add(1);
        }
    }

    /// Notes what the radio found at the deadline of a missed anchor.
    pub(super) const fn missed_anchor(&mut self, miss: Miss) { self.miss = Some(miss); }

    /// Nothing counted yet.
    pub(super) const fn new() -> Self {
        Self {
            drift:      None,
            logged_phy: None,
            miss:       None,
            missed:     [0; DATA_CHANNELS],
            phys:       [PerPhy::NONE; PHYS],
        }
    }

    /// Takes the time `ready` from the radio's timed start at an event on
    /// `phy` until its READY.
    pub(super) const fn ready(&mut self, phy: Phy, ready: Micros) {
        if let Some(counts) = self.phys.get_mut(slot(phy)) {
            counts.ready_us = Some(match counts.ready_us {
                Some((shortest, longest)) => (shortest.min(ready.0), longest.max(ready.0)),
                None => (ready.0, ready.0),
            });
        }
    }

    /// What the radio found at the deadline of the missed anchor noted last,
    /// once: none for an event missed otherwise.
    pub(super) const fn take_miss(&mut self) -> Option<Miss> { self.miss.take() }
}

/// The slot of `phy` in [`Reception::phys`]: its HCI value less one, 0 for
/// LE 1M, 1 for LE 2M and 2 for LE Coded, which the log shows as the HCI
/// value.
const fn slot(phy: Phy) -> usize {
    match phy {
        Phy::M1 => 0,
        Phy::M2 => 1,
        #[cfg(feature = "coded-phy")]
        Phy::CodedS8 | Phy::CodedS2 => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::{PerPhy, Reception};
    use crate::{clock::Micros, radio::Phy};

    /// The drift keeps the earliest and the latest anchor either way, and
    /// the ready times their shortest and longest, per PHY.
    #[test]
    fn the_spans_keep_both_ends() {
        let mut reception = Reception::new();
        for drift in [3_i32, -20_i32, 12_i32, -4_i32] {
            reception.drift(drift);
        }
        assert_eq!(reception.drift, Some((-20_i32, 12_i32)));
        reception.ready(Phy::M2, Micros(41));
        reception.ready(Phy::M2, Micros(95));
        reception.ready(Phy::M1, Micros(40));
        let [one, two, _] = reception.phys;
        assert_eq!((one.ready_us, two.ready_us), (Some((40, 40)), Some((41, 95))));
    }

    /// Misses count per data channel, a channel index past them counts
    /// nowhere, and each count stops at 255.
    #[test]
    fn misses_count_per_data_channel() {
        let mut reception = Reception::new();
        for _ in 0_u16..300 {
            reception.missed(11);
        }
        reception.missed(17);
        reception.missed(37);
        assert_eq!(reception.missed.get(11), Some(&255));
        assert_eq!(reception.missed.get(17), Some(&1));
        assert_eq!(reception.missed.iter().map(|&count| u32::from(count)).sum::<u32>(), 256);
    }

    /// The receptions after ours count those that missed, the signal
    /// strengths their sum and the weakest, and a log starts them again but
    /// for the PHY last logged.
    #[test]
    fn a_log_starts_the_counts_again() {
        let mut reception = Reception::new();
        reception.after_ours(Phy::M2, false);
        reception.after_ours(Phy::M2, true);
        reception.heard(Phy::M2, Some(70));
        reception.heard(Phy::M2, Some(80));
        reception.heard(Phy::M2, None);
        let [_, two, _] = reception.phys;
        assert_eq!((two.after_ours, two.rssi), ((2, 1), (2, 150, 80)));
        assert!(reception.log_radio_for(Phy::M1));
        assert!(!reception.log_radio_for(Phy::M1));
        reception.missed_anchor((Some(Micros(40)), Some(95), 3));
        reception.log(Micros(22));
        let [_, cleared, _] = reception.phys;
        assert_eq!((cleared.after_ours, cleared.rssi, reception.drift), (PerPhy::NONE.after_ours, (0, 0, 0), None));
        assert!(reception.log_radio_for(Phy::M2));
        assert_eq!(reception.take_miss(), Some((Some(Micros(40)), Some(95), 3)));
        assert_eq!(reception.take_miss(), None);
    }
}
