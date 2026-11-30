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
//! the wait. Its bound is an RTC0 compare of its own, so the CPU wakes once
//! for it, and only if the start did not come.
//!
//! A wait in thread mode, such as an ECB block of the HCI transport or a
//! synchronous RNG fill of the host's random number driver, shares the event
//! register with the Embassy thread executor, which sleeps in `WFE` once a
//! poll ends and whose wake of a task is a `SEV`. The register holds one
//! event, and the first `WFE` of the wait may take an event that such a wake
//! set earlier in the poll: with the task still queued the executor would
//! then sleep until some unrelated interrupt. A wait in thread mode therefore
//! ends with a `SEV`, which sets the event again; at worst the executor makes
//! one pass that finds nothing to run. In an interrupt the return from it
//! sets the event anyway, and the link layer's waits there go without one.

use cortex_m::{
    asm,
    peripheral::{SCB, scb::VectActive},
};
use embassy_nrf::{
    interrupt::{self, InterruptExt as _},
    pac::RTC0 as RTC,
};

/// Bit of SCB SCR that turns a newly pending interrupt into a wake event.
const SEVONPEND: u32 = 1_u32.strict_shl(4);
/// Mask of the 24-bit RTC counter.
const RTC_MASK: u32 = 0x00FF_FFFF;
/// RTC ticks a bounded wait counts on top of its time: the tick it started
/// in may be about to end, and the wait ends up to a tick before its
/// compare (see [`bound_reached`]).
const ROUNDING_TICKS: u32 = 2;
/// RTC0 compare register of the bound of [`until_within`]. The clock uses
/// CC[0] to restart TIMER0 and CC[1] to read it; RTC0 has three on every
/// chip, and the third is free. Only its event's interrupt is enabled,
/// never its routing to PPI.
const RTC_BOUND: usize = 2;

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

/// Sets the event register again in thread mode, where the thread
/// executor's wake of a task may have been the event a wait took.
fn restore_event() {
    if SCB::vect_active() == VectActive::ThreadMode {
        asm::sev();
    }
}

/// Sleeps until `ready` holds, checking it on each wake.
fn sleep<Ready>(ready: Ready)
where
    Ready: FnMut() -> bool,
{
    // Pending events wake `WFE` only with SEVONPEND; set here as well, so a
    // wait before the radio driver exists, such as an ECB block, cannot
    // sleep forever.
    enable();
    sleep_with(ready, clear, asm::wfe, restore_event);
}

/// Sleeps until `ready` holds, checking it on each wake: clears the wake
/// sources with `clear` before each check, sleeps with `wait_for_event`, and
/// ends with `restore`, which sets the event register again where the wait
/// may have taken an event that someone else waits for.
fn sleep_with<Ready, Clear, Wait, Restore>(
    mut ready: Ready,
    mut clear: Clear,
    mut wait_for_event: Wait,
    restore: Restore,
) where
    Ready: FnMut() -> bool,
    Clear: FnMut(),
    Wait: FnMut(),
    Restore: FnOnce(),
{
    while !ready() {
        clear();
        if ready() {
            break;
        }
        wait_for_event();
    }
    clear();
    restore();
}

/// Sleeps until `ready` holds. `ready` must only depend on events whose
/// interrupt is enabled in their peripheral and disabled in the NVIC, or
/// whose interrupt handler runs and so wakes the sleep by its return; one of
/// them has to come.
#[inline]
pub fn until<Ready>(ready: Ready)
where
    Ready: FnMut() -> bool,
{
    sleep(ready);
}

/// Sleeps until `ready` holds or `ticks` RTC ticks passed, as
/// [`bound_ticks`] counts them for a time. Returns whether `ready` held.
///
/// For the short waits on a radio start that hardware triggers: a TIMER0
/// compare, the TIMER1 compare of a turnaround, or a radio shortcut. Such a
/// start set up after its time never comes, and the wait would last
/// forever; the bound runs on RTC0, which runs whatever TIMER0 and TIMER1
/// do. The bound is generous: it is a backstop for a late start the caller
/// did not detect, and an expired bound is handled as the start missed.
///
/// The bound is the compare [`RTC_BOUND`], `ticks` after the counter read
/// here, so the CPU wakes for it once, not on every tick. A compare written
/// less than two ticks ahead of the counter may not fire, so the counter is
/// checked as well, after the compare was written: whenever the wait goes
/// to sleep, it was at least two ticks short of the compare when written.
#[inline]
pub fn until_within<Ready>(ticks: u32, mut ready: Ready) -> bool
where
    Ready: FnMut() -> bool,
{
    let since = RTC.counter().read().counter();
    RTC.cc(RTC_BOUND).write(|w| w.set_compare(bound_compare(since, ticks)));
    RTC.events_compare(RTC_BOUND).write_value(0);
    RTC.intenset().write(|w| w.set_compare(RTC_BOUND, true));
    sleep(|| {
        ready()
            || RTC.events_compare(RTC_BOUND).read() != 0
            || bound_reached(since, RTC.counter().read().counter(), ticks)
    });
    RTC.intenclr().write(|w| w.set_compare(RTC_BOUND, true));
    RTC.events_compare(RTC_BOUND).write_value(0);
    clear();
    ready()
}

/// The RTC ticks a bounded wait of `us` microseconds counts, at least the
/// time asked for. A tick is 15625/512 us, 30.52 us, and the ticks are
/// counted as `us / 32 + us / 512`, slightly more than `us / 30.52`, with
/// shifts alone: no division, which the nRF51's Cortex-M0 does in
/// software. Two ticks make up for the rounding down of the shifts and
/// [`ROUNDING_TICKS`] for the ticks at either end of the wait.
pub const fn bound_ticks(us: u32) -> u32 {
    us.wrapping_shr(5).saturating_add(us.wrapping_shr(9)).saturating_add(2).saturating_add(ROUNDING_TICKS)
}

/// The value of the compare [`RTC_BOUND`] for a bound of `ticks` from the
/// counter value `since`, on the 24-bit counter that wraps.
const fn bound_compare(since: u32, ticks: u32) -> u32 { since.wrapping_add(ticks) & RTC_MASK }

/// Whether a bound of `ticks` from the counter value `since` is reached
/// when the counter reads `now`, across its wrap: one tick before its
/// compare, from where a compare written then might not fire.
const fn bound_reached(since: u32, now: u32, ticks: u32) -> bool {
    now.wrapping_sub(since) & RTC_MASK >= ticks.saturating_sub(1)
}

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
    use core::cell::Cell;

    /// Microseconds of `ticks` RTC ticks, rounded down.
    fn ticks_us(ticks: u32) -> u64 { u64::from(ticks).strict_mul(15_625).strict_div(512) }

    #[test]
    fn a_bounded_wait_never_ends_before_its_time() {
        // The turnaround's 300 us: 9 and 0 ticks by the shifts, the 2 of
        // their rounding and the 2 at the ends.
        assert_eq!(bound_ticks(300), 13);
        assert_eq!(bound_ticks(0), 4);
        // The wait may end a tick before its compare, and the tick it
        // started in may have been about to end: two ticks short.
        let mut us: u32 = 0;
        while us < 20_000 {
            let ticks = bound_ticks(us);
            assert!(ticks_us(ticks.strict_sub(2)) >= u64::from(us), "{us} us");
            us = us.strict_add(7);
        }
        for long in [100_000_u32, 10_000_000, 0x7FFF_FFFF] {
            assert!(ticks_us(bound_ticks(long).strict_sub(2)) >= u64::from(long), "{long} us");
        }
        // Not much longer either: 10 ms take 335 ticks, 10.22 ms.
        assert!(ticks_us(bound_ticks(10_000)) <= 10_250);
    }

    #[test]
    fn the_bound_of_a_wait_holds_across_the_wrap_of_the_rtc() {
        assert_eq!(bound_compare(100, 13), 113);
        assert!(!bound_reached(100, 100, 13));
        assert!(!bound_reached(100, 111, 13));
        assert!(bound_reached(100, 112, 13));
        // The 24-bit counter wraps from 0xFF_FFFF to 0.
        assert_eq!(bound_compare(0x00FF_FFFE, 13), 11);
        assert!(!bound_reached(0x00FF_FFFE, 9, 13));
        assert!(bound_reached(0x00FF_FFFE, 10, 13));
        // A counter read with stray upper bits still counts on 24 bits.
        assert!(!bound_reached(0x00FF_FFFE, 0x0100_0009, 13));
    }

    #[test]
    fn a_wait_that_sleeps_has_its_compare_at_least_two_ticks_ahead() {
        // The compare is written before the counter is checked: if the
        // check finds the bound not reached, the counter was at least two
        // ticks short of the compare when it was written, and the compare
        // fires. Across the wrap as well.
        for since in [0_u32, 1000, 0x00FF_FFF0, 0x00FF_FFFF] {
            let ticks = bound_ticks(0);
            let compare = bound_compare(since, ticks);
            for elapsed in 0..ticks {
                let now = since.wrapping_add(elapsed) & RTC_MASK;
                if !bound_reached(since, now, ticks) {
                    assert!(compare.wrapping_sub(now) & RTC_MASK >= 2, "{since}, {elapsed}");
                }
            }
        }
    }
    /// A condition that holds at once costs no sleep.
    #[test]
    fn a_ready_condition_does_not_sleep() {
        let sleeps = Cell::new(0_u32);
        let clears = Cell::new(0_u32);
        sleep_with(|| true, || clears.set(clears.get().strict_add(1)), || sleeps.set(1), || {});
        assert_eq!((sleeps.get(), clears.get()), (0, 1));
    }

    /// A wait whose first `WFE` takes an event that was set before it, the
    /// thread executor's wake of a task earlier in the poll, ends with the
    /// event register set again, so the executor polls that task.
    #[test]
    fn a_wait_puts_back_the_event_it_took() {
        let event = Cell::new(true);
        let sleeps = Cell::new(0_u32);
        let ready = || sleeps.get() >= 2;
        // WFE returns at once and clears the register when it is set; it
        // sleeps until the peripheral's event otherwise.
        let wait = || {
            event.set(false);
            sleeps.set(sleeps.get().strict_add(1));
        };
        sleep_with(ready, || {}, wait, || event.set(true));
        assert_eq!(sleeps.get(), 2);
        assert!(event.get(), "the event the first WFE took is set again");
    }
}
