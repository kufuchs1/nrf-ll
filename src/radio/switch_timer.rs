//! The turnaround on the nRF52 chips: TIMER1, which PPI starts at the packet
//! END, enables the radio one interframe space after the packet through its
//! compare, as Zephyr's software switch does, once per arming. The radio's
//! own interframe timing works only with the slow ramp-up.

use super::{REGS, Radio, Turnaround};
use crate::{chip, sleep};
use core::sync::atomic::{Ordering, compiler_fence};
use embassy_nrf::pac::{
    PPI,
    TIMER1 as SWITCH,
    timer::vals::{Bitmode, Mode as TimerMode},
};

/// Programmable PPI channel: RADIO END to TIMER1 START, which times the
/// turnaround after a packet.
pub const PPI_SWITCH_START: usize = 4;
/// Programmable PPI channel: TIMER1 COMPARE0 to RADIO TXEN or RXEN.
pub const PPI_SWITCH_ENABLE: usize = 5;
/// PPI channel group of [`PPI_SWITCH_ENABLE`] alone, which the channel's
/// first event disables through its FORK, so that each arming enables the
/// radio once. The END of the packet a turnaround started restarts TIMER1
/// through [`PPI_SWITCH_START`], and without the group its compare would
/// enable the radio again one turnaround later, sending a second packet
/// from the buffer the radio points at, whenever the CPU had not armed the
/// next turnaround by then: a second answer, scan response or
/// `AUX_CONNECT_RSP`. Zephyr's software switch disables its PPI group from
/// the timer's compare in the same way
/// (`HAL_SW_SWITCH_GROUP_TASK_DISABLE_PPI` in `radio_nrf5_ppi.h`). Groups 0
/// and 1 are the clock's.
pub const PPI_GROUP_SWITCH: usize = 4;
/// Whether the answer within the interframe space sets the next turnaround:
/// no, TIMER1 starts the answer, and the exchange sets the next turnaround
/// once it did, while our answer goes out.
pub const SET_IN_ANSWER: bool = false;
/// TIMER1 ticks per microsecond, at 16 MHz.
const SWITCH_TICKS_PER_US: u32 = 16;
/// Longest wait for the turnaround's compare once the packet before it
/// ended, in RTC ticks: 300 us, the interframe space, which bounds the
/// compare's offset, and as much again for the CPU's wake.
const WAIT_TICKS: u32 = sleep::bound_ticks(300);

/// Sets what `radio` does after the current packet, timed for its PHY.
#[inline]
pub fn arm(radio: &Radio<'_>, turnaround: Turnaround) {
    REGS.shorts().write(|w| {
        w.set_ready_start(true);
        w.set_end_disable(true);
        w.set_address_rssistart(true);
        w.set_disabled_rssistop(true);
    });
    PPI.chenclr().write(|w| {
        w.set_ch(PPI_SWITCH_START, true);
        w.set_ch(PPI_SWITCH_ENABLE, true);
    });
    SWITCH.tasks_stop().write_value(1);
    // STOP alone keeps the timer's clock requested (anomaly 78 of the
    // nRF52832 and the nRF52833), as Zephyr notes for its software switch
    // timer.
    SWITCH.tasks_shutdown().write_value(1);
    SWITCH.tasks_clear().write_value(1);
    SWITCH.events_compare(0).write_value(0);
    let (task, offset) = match turnaround {
        Turnaround::None => return,
        Turnaround::Receive => (REGS.tasks_rxen().as_ptr(), radio.phy.listen_offset_us()),
        Turnaround::Transmit => (REGS.tasks_txen().as_ptr(), radio.phy.response_offset_us(radio.phy)),
    };
    SWITCH.cc(0).write_value(offset.saturating_mul(SWITCH_TICKS_PER_US));
    PPI.ch(PPI_SWITCH_ENABLE).tep().write_value(task.addr().strict_cast());
    compiler_fence(Ordering::SeqCst);
    // Enabling `PPI_SWITCH_ENABLE` arms it for one compare, whose FORK then
    // disables its group ([`PPI_GROUP_SWITCH`]).
    PPI.chenset().write(|w| {
        w.set_ch(PPI_SWITCH_START, true);
        w.set_ch(PPI_SWITCH_ENABLE, true);
    });
}

/// Whether the turnaround [`arm`] just set came before the END of the
/// packet under way, which starts TIMER1 through PPI: the END event of the
/// packet before must have been cleared. A turnaround set after that END
/// never starts, and the one it replaced may have started already; the
/// caller then disables the radio.
#[inline]
#[must_use = "a late turnaround leaves the radio to be disabled"]
pub fn armed_in_time() -> bool {
    compiler_fence(Ordering::SeqCst);
    REGS.events_end().read() == 0
}

/// Sets up TIMER1 and the PPI channels that time the turnarounds.
#[inline]
pub fn init() {
    SWITCH.tasks_stop().write_value(1);
    SWITCH.mode().write(|w| w.set_mode(TimerMode::Timer));
    SWITCH.bitmode().write(|w| w.set_bitmode(Bitmode::_16bit));
    SWITCH.prescaler().write(|w| w.set_prescaler(0));
    SWITCH.shorts().write(|w| {
        w.set_compare_clear(0, true);
        w.set_compare_stop(0, true);
    });
    SWITCH.tasks_clear().write_value(1);
    let start = PPI.ch(PPI_SWITCH_START);
    start.eep().write_value(REGS.events_end().as_ptr().addr().strict_cast());
    start.tep().write_value(SWITCH.tasks_start().as_ptr().addr().strict_cast());
    PPI.ch(PPI_SWITCH_ENABLE).eep().write_value(SWITCH.events_compare(0).as_ptr().addr().strict_cast());
    chip::self_disabling(PPI_SWITCH_ENABLE, PPI_GROUP_SWITCH);
}

/// Sleeps until the turnaround enabled the radio again, and clears the
/// disabled event of the packet before it. Returns whether it did: TIMER1
/// starts only at an END that came after the turnaround was armed, and a
/// compare that never comes ends the wait after [`WAIT_TICKS`] on the RTC.
/// Call it once the packet before the turnaround ended.
#[inline]
#[must_use = "a turnaround that did not come leaves the radio to be disabled"]
pub fn wait() -> bool {
    SWITCH.intenset().write(|w| w.set_compare(0, true));
    let switched = sleep::until_within(WAIT_TICKS, || SWITCH.events_compare(0).read() != 0);
    SWITCH.intenclr().write(|w| w.set_compare(0, true));
    SWITCH.events_compare(0).write_value(0);
    REGS.events_disabled().write_value(0);
    compiler_fence(Ordering::SeqCst);
    switched
}
