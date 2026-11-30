//! Sleeping on peripheral events instead of polling them.
//!
//! The link layer waits for radio events inside its interrupt, where lower
//! priority code must not run in between: the radio turns around within the
//! 150 us interframe space on its own. `WFE` stops the CPU clock without
//! leaving the interrupt. With `SEVONPEND`, an event whose interrupt is
//! enabled in the peripheral but disabled in the NVIC only marks it pending,
//! and that wakes the CPU without running a handler.
//!
//! Every wait ends on a peripheral event: a radio event, or for a deadline the
//! TIMER0 compare that [`crate::clock::Clock::expire_at`] arms, so the CPU
//! wakes once per event instead of on a periodic tick. The pending bits are
//! cleared before the condition is checked and the CPU sleeps, so an event
//! that comes in between still wakes it. Only the short waits for an RTC0
//! compare a few ticks ahead use [`until_tick`], whose RTC0 TICK backstop
//! ends a wait whose compare was written too late, and the short waits for a
//! radio start that a TIMER0 or TIMER1 compare or a radio shortcut triggers
//! use [`until_within`], which gives up after a number of RTC ticks: a
//! compare written after its time never fires, and nothing else would end
//! the wait.

use cortex_m::{asm, peripheral::SCB};
use embassy_nrf::{
    interrupt::{self, InterruptExt as _},
    pac::RTC0 as RTC,
};

/// Bit of SCB SCR that turns a newly pending interrupt into a wake event.
const SEVONPEND: u32 = 1_u32.strict_shl(4);
/// Mask of the 24-bit RTC counter.
const RTC_MASK: u32 = 0x00FF_FFFF;
/// RTC ticks a bounded wait counts on top of its time: the tick it started
/// in may be about to end, and the tick it ends in may have just begun.
const ROUNDING_TICKS: u32 = 2;

/// Clears the TICK event and every wake source the link layer uses.
fn clear() {
    RTC.events_tick().write_value(0);
    // Reading back completes the write before the NVIC is sampled again.
    _ = RTC.events_tick().read();
    interrupt::ECB.unpend();
    interrupt::RADIO.unpend();
    interrupt::RNG.unpend();
    interrupt::RTC0.unpend();
    interrupt::TIMER0.unpend();
    // TIMER1 times the turnarounds on the nRF52 chips only; on the nRF51 the
    // radio does, and TIMER1 is left to the application.
    #[cfg(feature = "_nrf52")]
    interrupt::TIMER1.unpend();
}

/// Lets pending interrupts wake `WFE`. Interrupts that are enabled in the
/// NVIC are unaffected: they wake the CPU anyway.
#[inline]
pub fn enable() {
    // SAFETY: SCB::PTR points to the system control block, which is always
    // mapped.
    let scr = unsafe { &(*SCB::PTR).scr };
    // SAFETY: a read-modify-write on the single core before the link layer
    // runs; no other code changes SCR.
    unsafe {
        scr.modify(|value| value | SEVONPEND);
    }
}

/// Sleeps until `ready` holds, checking it on each wake.
fn sleep<Ready>(mut ready: Ready)
where
    Ready: FnMut() -> bool,
{
    // Pending events wake `WFE` only with SEVONPEND; set here as well, so a
    // wait before the radio driver exists, such as an ECB block, cannot
    // sleep forever.
    enable();
    while !ready() {
        clear();
        if ready() {
            break;
        }
        asm::wfe();
    }
    clear();
}

/// Sleeps until `ready` holds. `ready` must only depend on events whose
/// interrupt is enabled in their peripheral and disabled in the NVIC; one
/// of them has to come.
#[inline]
pub fn until<Ready>(ready: Ready)
where
    Ready: FnMut() -> bool,
{
    sleep(ready);
}

/// Sleeps until `ready` holds or `us` microseconds passed on the RTC,
/// waking at least every RTC tick (30.5 us). Returns whether `ready` held.
///
/// For the short waits on a radio start that hardware triggers: a TIMER0
/// compare, the TIMER1 compare of a turnaround, or a radio shortcut. Such a
/// start set up after its time never comes, and the wait would last
/// forever; the bound runs on RTC0, which runs whatever TIMER0 and TIMER1
/// do. The bound is generous: it is a backstop for a late start the caller
/// did not detect, and an expired bound is handled as the start missed.
#[inline]
pub fn until_within<Ready>(us: u32, mut ready: Ready) -> bool
where
    Ready: FnMut() -> bool,
{
    let since = RTC.counter().read().counter();
    let ticks = bound_ticks(us);
    until_tick(|| ready() || ticks_past(since, RTC.counter().read().counter(), ticks));
    ready()
}

/// The RTC ticks a bounded wait of `us` microseconds counts: whole ticks of
/// 15625/512 us and [`ROUNDING_TICKS`], so that it never ends early.
const fn bound_ticks(us: u32) -> u32 {
    u64::from(us).wrapping_shl(9).div_ceil(15_625).saturating_cast::<u32>().saturating_add(ROUNDING_TICKS)
}

/// Whether the 24-bit RTC counter went more than `ticks` past `since` when
/// it reads `now`, across its wrap.
const fn ticks_past(since: u32, now: u32, ticks: u32) -> bool { now.wrapping_sub(since) & RTC_MASK > ticks }

/// Sleeps until `ready` holds, waking at least every RTC tick (30.5 us), for
/// waits of a few ticks on RTC0 compares that may have been missed.
#[inline]
pub fn until_tick<Ready>(ready: Ready)
where
    Ready: FnMut() -> bool,
{
    RTC.intenset().write(|w| w.set_tick(true));
    sleep(ready);
    RTC.intenclr().write(|w| w.set_tick(true));
    clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bounded_wait_counts_whole_ticks_and_never_ends_early() {
        // 150 us are 4.9 ticks: five, and the two of the rounding.
        assert_eq!(bound_ticks(150), 7);
        assert_eq!(bound_ticks(0), 2);
        // A tick is 30.5 us: the wait ends once more ticks than the bound
        // passed, at least the time asked for.
        for us in [0_u32, 1, 30, 31, 150, 300, 1000, 17_040] {
            let ticks = bound_ticks(us);
            assert!(u64::from(ticks).strict_mul(15_625).strict_div(512) >= u64::from(us), "{us} us");
        }
    }

    #[test]
    fn the_bound_of_a_wait_holds_across_the_wrap_of_the_rtc() {
        assert!(!ticks_past(100, 100, 7));
        assert!(!ticks_past(100, 107, 7));
        assert!(ticks_past(100, 108, 7));
        // The 24-bit counter wraps from 0xFF_FFFF to 0.
        assert!(!ticks_past(0x00FF_FFFE, 0x0000_0005, 7));
        assert!(ticks_past(0x00FF_FFFE, 0x0000_0006, 7));
        // A counter read with stray upper bits still counts on 24 bits.
        assert!(!ticks_past(0x00FF_FFFE, 0x0100_0005, 7));
    }
}
