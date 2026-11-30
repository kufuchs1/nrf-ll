//! The turnaround on the nRF51: the radio's own interframe timing. With the
//! END to DISABLE and DISABLED to TXEN or RXEN shortcuts, the radio ramps up
//! right after a packet and starts sending 150 us (TIFS) after its END by
//! itself, as Nordic's nRF51 SoftDevices and Zephyr's nRF51 port do. The
//! nRF51 has only the slow ramp-up, with which this timing works, and keeps
//! TIMER1 and the PPI channels 4 and 5 free.
//!
//! The radio latches the packet pointer when the answer starts, about 140 us
//! after the END of the packet before, and sends whatever it points at then.
//! The pointer is double-buffered: once the access address of the received
//! packet has come, a new pointer applies to the next start only. So the
//! connection points the radio at its unacknowledged PDU right after that
//! access address, and its answer within the interframe space only patches
//! that PDU's header flags or switches to the other, prepared slot, in a few
//! hundred cycles: an answer that comes too late resends the previous PDU
//! with its previous flags, which the central takes as a retransmission,
//! and never echoes the received packet (see `Connection::respond`). The
//! advertiser points the radio at the scan response the same way.

use super::{REGS, Radio, Turnaround};
use crate::sleep;
use core::sync::atomic::{Ordering, compiler_fence};

/// Whether the answer within the interframe space sets the turnaround after
/// it, at once. The END of our answer disables the radio, and the shortcuts
/// set then decide what follows: the DISABLED to TXEN shortcut armed for our
/// answer would otherwise send a second packet about 150 us later. So the
/// turnaround after our answer must be set before that answer ends, about
/// 230 us after the END of the central's packet for an empty PDU, also when
/// the answer came late.
pub const SET_IN_ANSWER: bool = true;
/// Longest wait for the radio's DISABLED once the packet before it ended,
/// in RTC ticks: it comes a few microseconds after that END, and the bound,
/// 300 us, leaves the CPU's wake as much again as the interframe space.
const WAIT_TICKS: u32 = sleep::bound_ticks(300);

/// Sets what the radio does after the current packet. A turnaround to send
/// follows a reception, whose signal strength the radio measures; during our
/// own packets it measures nothing, so that a sample of the central's packet
/// stays readable while ours goes out.
#[inline]
pub fn arm(turnaround: Turnaround) {
    let receiving = turnaround == Turnaround::Transmit;
    REGS.shorts().write(|w| {
        w.set_ready_start(true);
        w.set_end_disable(true);
        w.set_address_rssistart(receiving);
        w.set_disabled_rssistop(receiving);
        w.set_disabled_txen(turnaround == Turnaround::Transmit);
        w.set_disabled_rxen(turnaround == Turnaround::Receive);
    });
}

/// Whether the turnaround [`arm`] just set came before the DISABLED of the
/// packet under way, at which the shortcut acts. The END and the disabled
/// events of the packet before must have been cleared. A turnaround set
/// after that DISABLED never starts, and the shortcut it replaced may have
/// enabled the radio already; the caller then disables the radio.
#[inline]
#[must_use = "a late turnaround leaves the radio to be disabled"]
pub fn armed_in_time() -> bool {
    compiler_fence(Ordering::SeqCst);
    in_time(REGS.events_end().read() != 0, REGS.events_disabled().read() != 0)
}

/// Whether a turnaround came in time, given whether the packet under way
/// had sent its END (`ended`) and its DISABLED (`disabled`) when it was set.
///
/// The DISABLED alone does not tell: [`wait`] clears the one disabled event
/// once the packet before has gone, and a CPU that gets there only after
/// the packet the old shortcut started has gone too finds both DISABLEDs
/// merged into the one it cleared. The shortcut has then sent that packet,
/// and may send it again. That packet's END comes before its DISABLED, and
/// stays set: a turnaround is in time only before either.
const fn in_time(ended: bool, disabled: bool) -> bool { !ended && !disabled }

/// Nothing to set up: the radio times its turnarounds itself, with the
/// interframe space the radio driver sets.
#[inline]
pub const fn init() {}

/// Sleeps until the radio was disabled after the packet, which enabled it
/// again through the shortcut, and clears the disabled event. Returns
/// whether it was; a DISABLED that never comes ends the wait after
/// [`WAIT_TICKS`] on the RTC. Call it once the packet before the turnaround
/// ended.
#[inline]
#[must_use = "a turnaround that did not come leaves the radio to be disabled"]
pub fn wait() -> bool {
    let switched = Radio::sleep_within(WAIT_TICKS, |w| w.set_disabled(true), || REGS.events_disabled().read() != 0);
    REGS.events_disabled().write_value(0);
    compiler_fence(Ordering::SeqCst);
    switched
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_turnaround_after_the_end_of_the_packet_under_way_is_late() {
        assert!(in_time(false, false));
        // The packet the old shortcut started ended, and its DISABLED merged
        // into the one `wait` cleared: its END still tells.
        assert!(!in_time(true, false));
        assert!(!in_time(true, true));
        assert!(!in_time(false, true));
    }
}
