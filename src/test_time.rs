//! A time driver for the tests on the host, in place of the chip's RTC: the
//! time since the first reading, at the RTC's tick rate.
//!
//! The tests poll their futures in a busy loop (`embassy_futures::block_on`),
//! so a timer needs no wakeup of its own: the waker is woken at once, and the
//! timer is polled again until its moment passed.

extern crate std;

use core::task::Waker;
use embassy_time_driver::{Driver, TICK_HZ};
use std::{sync::OnceLock, time::Instant};

/// Microseconds in a second.
const MICROS_PER_SECOND: u128 = 1_000_000;

/// The moment of the first reading.
static START: OnceLock<Instant> = OnceLock::new();

/// The host's monotonic clock.
struct Host;

impl Driver for Host {
    fn now(&self) -> u64 {
        let micros = START.get_or_init(Instant::now).elapsed().as_micros();
        let ticks = micros.saturating_mul(u128::from(TICK_HZ)).checked_div(MICROS_PER_SECOND).unwrap_or_default();
        u64::try_from(ticks).unwrap_or(u64::MAX)
    }

    fn schedule_wake(&self, _at: u64, waker: &Waker) { waker.wake_by_ref(); }
}

embassy_time_driver::time_driver_impl!(static DRIVER: Host = Host);
