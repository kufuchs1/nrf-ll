//! Microsecond time base on TIMER0, with the fixed PPI channels that start
//! the radio and capture its packet timing.
//!
//! Between radio events TIMER0 and the high frequency crystal stop. RTC0
//! keeps the time on the low frequency clock and restarts TIMER0 at an exact
//! tick before the next event.

use crate::{chip, radio::Radio, sleep};
#[cfg(feature = "nrf51")]
use core::future::pending;
use core::{
    future::{Future, poll_fn},
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
};
use embassy_futures::select::{Either, select};
#[cfg(feature = "nrf51")]
use embassy_nrf::peripherals::{PPI_CH9, PPI_CH11};
use embassy_nrf::{
    Peri,
    pac::{
        CLOCK,
        PPI,
        RTC0 as RTC,
        TEMP,
        TIMER0 as REGS,
        timer::vals::{Bitmode, Mode},
    },
    peripherals::{self, PPI_CH0, PPI_CH1, PPI_CH3, PPI_GROUP0, PPI_GROUP1, RTC0, TIMER0},
    ppi::Group as _,
};
#[cfg(feature = "_nrf52")]
use embassy_nrf::{
    peripherals::{PPI_CH20, PPI_CH21, PPI_CH26, PPI_CH27},
    ppi::Channel as _,
};
use embassy_sync::{blocking_mutex::CriticalSectionMutex, waitqueue::AtomicWaker};
use embassy_time::{Duration, Timer, with_timeout};

/// Interval between temperature checks for the RC oscillator.
const CALIBRATION_INTERVAL: Duration = Duration::from_secs(4);
/// Intervals in a row without a calibration while the temperature holds.
const CALIBRATION_SKIPS_MAX: u8 = 1;
/// Temperature change that requires a calibration, in units of 0.25 °C.
const CALIBRATION_TEMP_CHANGE: u32 = 2;
/// Capture register of the access address time (PPI channel 26).
const CC_ADDRESS: usize = 1;
/// Capture register of the packet end time (PPI channel 27).
const CC_END: usize = 2;
/// Capture register of [`Clock::now`] and of the RTC tick before sleeping.
const CC_NOW: usize = 3;
/// Mean fraction of a microsecond, in 1/512 us, that the capture of
/// [`CC_NOW`] cuts: TIMER0 counts whole microseconds since its start on an
/// RTC tick, and the pause's tick falls anywhere within one of them.
const CAPTURE_FRACTION: u32 = 256;
/// Mask of the fractions of a microsecond, in 1/512 us, that the clock
/// carries.
const FRACTION_MASK: u32 = 511;
/// Compare register starting the radio (PPI channels 20 and 21), and once
/// the radio started the deadline of a wait.
const CC_START: usize = 0;
/// Time after which a calibration whose crystal or end never came is given
/// up until the next interval.
const CALIBRATION_TIMEOUT: Duration = Duration::from_millis(100);
/// Programmable PPI channel: CLOCK HFCLKSTARTED to CLOCK CAL, while a
/// calibration waits for the crystal.
pub(crate) const PPI_CALIBRATE: usize = 3;
/// PPI channel group of [`PPI_CALIBRATE`] alone, which its first event
/// disables: HFCLKSTARTED may come twice (nRF52832 anomaly 201), and the
/// second would start the calibration again.
pub(crate) const PPI_GROUP_CALIBRATE: usize = 0;
/// PPI channel group of [`PPI_SYNC`] alone, which its first event disables:
/// RTC0 may generate a compare event twice while the CPU reads the RTC
/// (nRF52832 anomaly 179), and the second capture would overwrite the time
/// taken at the first.
pub(crate) const PPI_GROUP_SYNC: usize = 1;
/// Wakes the calibration when the clock interrupt reports it done.
static CALIBRATION_DONE: AtomicWaker = AtomicWaker::new();
/// Whether the firmware paused the calibration ([`pause_calibration`]).
static CALIBRATION_PAUSED: AtomicBool = AtomicBool::new(false);
/// Wakes the calibration task when it is paused or resumed.
static CALIBRATION_STEERED: AtomicWaker = AtomicWaker::new();
/// Wakes the radio task when the high frequency crystal has started.
static CRYSTAL_STARTED: AtomicWaker = AtomicWaker::new();
/// Wakes the calibration task after a die temperature measurement.
static TEMPERATURE_READY: AtomicWaker = AtomicWaker::new();
/// Time after which the crystal is started again when it does not run.
const CRYSTAL_RETRY_US: u32 = 2000;
/// Time the high frequency crystal gets to start before TIMER0 restarts, at
/// first. It then follows the crystal: see [`CrystalStats::lead`].
const CRYSTAL_LEAD_US: Micros = Micros(chip::CRYSTAL_LEAD_US);
/// Bounds of the crystal lead time.
const CRYSTAL_LEAD_RANGE_US: (Micros, Micros) = {
    let (shortest, longest) = chip::CRYSTAL_LEAD_RANGE_US;
    (Micros(shortest), Micros(longest))
};
/// Lead time given up after a restart whose crystal ran early. With the
/// step up, it sets how many restarts find the crystal late once the lead
/// settled: 2 / (2 + 100), about 2 %.
const CRYSTAL_LEAD_DOWN_US: Micros = Micros(2);
/// Lead time added after a restart whose crystal was late.
const CRYSTAL_LEAD_UP_US: Micros = Micros(100);
/// Time before TIMER0 restarts at which the task wakes to wait for it.
const RESUME_EARLY_US: Micros = Micros(100);
/// How much earlier than [`SETUP_US`] before the time slept for TIMER0 may
/// restart: on an RTC tick, which comes every 30.5 us.
#[cfg(any(test, feature = "event-timing"))]
pub(crate) const RESTART_EARLY_US: u32 = 31;
/// Fixed PPI channel: TIMER0 COMPARE0 to RADIO TXEN.
pub(crate) const PPI_TXEN: usize = 20;
/// Fixed PPI channel: TIMER0 COMPARE0 to RADIO RXEN.
pub(crate) const PPI_RXEN: usize = 21;
/// Fixed PPI channel: RADIO ADDRESS to TIMER0 CAPTURE1.
pub(crate) const PPI_ADDRESS: usize = 26;
/// Fixed PPI channel: RADIO END to TIMER0 CAPTURE2.
pub(crate) const PPI_END: usize = 27;
/// PPI channel: RTC0 COMPARE0 to TIMER0 START.
pub(crate) const PPI_RESUME: usize = 0;
/// PPI channel: RTC0 COMPARE1 to TIMER0 CAPTURE3.
pub(crate) const PPI_SYNC: usize = 1;
/// Prescaler for 1 MHz from the 16 MHz timer clock.
const PRESCALER_1MHZ: u8 = 4;
/// RTC0 compare register restarting TIMER0.
const RTC_RESUME: usize = 0;
/// RTC0 compare register marking the tick TIMER0 is read at.
const RTC_SYNC: usize = 1;
/// Mask of the 24-bit RTC counter.
const RTC_MASK: u32 = 0x00FF_FFFF;
/// Smallest distance from the current RTC tick a compare event needs.
const RTC_MIN_TICKS: u32 = 2;
/// Accuracy of the RC oscillator in ppm, which [`calibrate_rc`] keeps it
/// within.
pub const RC_PPM: u32 = 500;
/// Time past a radio start on TIMER0's compare after which
/// [`Clock::wait_started`] gives up on it: far beyond any wake latency, a
/// backstop for a compare that was armed after its time without the check
/// after the arming noticing.
const START_GRACE_US: Micros = Micros(200);
// The grace outlasts a wake's latency, and a start it gives up on costs the
// radio less than its setup.
const _: () =
    assert!(START_GRACE_US.0 >= 100 && START_GRACE_US.0 < SETUP_US, "the grace of a radio start is out of proportion");
/// Time from the TIMER0 restart until the time slept for: how early the
/// clock's sleep returns, for the caller to program a radio start.
pub const SETUP_US: u32 = 300;
/// [`SETUP_US`] as a duration of the clock.
pub(crate) const SETUP: Micros = Micros(SETUP_US);
/// Shortest wait for which TIMER0 and the crystal stop.
const SLEEP_MIN_US: Micros = Micros(3000);

// The channels standing in for the FORK of the self-disabling channels on
// the nRF51 must be programmable channels that nothing else here uses.
#[cfg(feature = "nrf51")]
const _: () = assert!(
    chip::forks_are_free(&[PPI_SYNC, PPI_CALIBRATE], &[PPI_RESUME, PPI_SYNC, PPI_CALIBRATE]),
    "a FORK stand-in channel is taken or not programmable"
);
// Embassy gives the nRF51's channels no number to check the tokens of
// `Ppi` and `CalibrationPpi` against, so their types name the channels
// here: `PPI_CHn` is channel n.
#[cfg(feature = "nrf51")]
const _: () = assert!(
    PPI_RESUME == 0
        && PPI_SYNC == 1
        && PPI_CALIBRATE == 3
        && chip::fork_channel(PPI_SYNC) == 9
        && chip::fork_channel(PPI_CALIBRATE) == 11,
    "a PPI channel of the clock is not the one its token names"
);

/// Number of users that need the high frequency crystal. The count and the
/// start or stop task change together in a critical section: a release that
/// counted down to zero but was preempted before stopping the crystal would
/// otherwise stop it under a user that requested it in between.
static CRYSTAL_USERS: CriticalSectionMutex<u8> = CriticalSectionMutex::new(0);

/// An instant of the link layer's clock: TIMER0's microseconds, continued on
/// the RTC while TIMER0 stops. It wraps after 71.6 minutes, so instants have
/// no order: two of them compare only through their wrapping difference,
/// which the methods here take.
#[derive(Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[cfg_attr(test, derive(Debug))]
#[repr(transparent)]
pub(crate) struct At(pub u32);

impl At {
    /// The instant at which the clock started counting.
    pub(crate) const ZERO: Self = Self(0);

    /// The instant `duration` after this one.
    #[inline]
    #[must_use = "the instant is only computed"]
    pub(crate) const fn after(self, duration: Micros) -> Self { Self(self.0.wrapping_add(duration.0)) }

    /// Time from `now` until this instant, if it is still to come, less than
    /// half the clock's range ahead.
    #[inline]
    #[must_use = "the time is only computed"]
    pub(crate) const fn ahead_of(self, now: Self) -> Option<Micros> {
        let difference = self.0.wrapping_sub(now.0);
        if is_ahead(difference) { Some(Micros(difference)) } else { None }
    }

    /// The instant `duration` before this one.
    #[inline]
    #[must_use = "the instant is only computed"]
    pub(crate) const fn before(self, duration: Micros) -> Self { Self(self.0.wrapping_sub(duration.0)) }

    /// Signed time from `other` to this instant: negative if this one comes
    /// first.
    #[inline]
    #[must_use = "the difference is only computed"]
    pub(crate) const fn offset_from(self, other: Self) -> i32 { self.0.wrapping_sub(other.0).cast_signed() }

    /// Whether `now` is at or past this instant, by less than half the
    /// clock's range.
    #[inline]
    #[must_use = "the comparison is only computed"]
    pub(crate) const fn reached_by(self, now: Self) -> bool { now.0.wrapping_sub(self.0) < u32::MAX.wrapping_shr(1) }

    /// Time from `earlier` to this instant, as a wrapping difference: only
    /// meaningful if `earlier` does not come after it.
    #[inline]
    #[must_use = "the time is only computed"]
    pub(crate) const fn since(self, earlier: Self) -> Micros { Micros(self.0.wrapping_sub(earlier.0)) }
}

/// A duration in microseconds of the link layer's clock.
#[derive(Clone, Copy, Default)]
#[derive_const(Eq, Ord, PartialEq, PartialOrd)]
#[cfg_attr(test, derive(Debug))]
#[repr(transparent)]
pub(crate) struct Micros(pub u32);

impl Micros {
    /// No time.
    pub(crate) const ZERO: Self = Self(0);

    /// The sum, at most the largest duration.
    #[inline]
    #[must_use = "the duration is only computed"]
    pub(crate) const fn saturating_add(self, other: Self) -> Self { Self(self.0.saturating_add(other.0)) }

    /// `count` times this duration, at most the largest duration.
    #[inline]
    #[must_use = "the duration is only computed"]
    pub(crate) const fn saturating_mul(self, count: u32) -> Self { Self(self.0.saturating_mul(count)) }

    /// The difference, at least no time.
    #[inline]
    #[must_use = "the duration is only computed"]
    pub(crate) const fn saturating_sub(self, other: Self) -> Self { Self(self.0.saturating_sub(other.0)) }

    /// `count` times this duration, wrapping as instants do: for the time
    /// from an anchor to an event `count` intervals later.
    #[inline]
    #[must_use = "the duration is only computed"]
    pub(crate) const fn wrapping_mul(self, count: u32) -> Self { Self(self.0.wrapping_mul(count)) }
}

/// The crystal's restarts as the clock counts them: how many found it late,
/// and the lead time it currently gets.
#[derive(Clone, Copy)]
pub(crate) struct CrystalStats {
    /// Restarts at which the crystal was not running yet.
    pub late: u32,
    /// Time the crystal currently gets to start before an event. It shrinks
    /// by 2 us while the crystal runs at least 100 us before TIMER0
    /// restarts and grows by 100 us when it was late, within 300 to 1500 us,
    /// or to 2500 us on the nRF51.
    pub lead: Micros,
}

/// The PPI channel and the channel group of [`calibrate_rc`], which it owns
/// while it runs.
///
/// They are the programmable channel 3, which starts a calibration when the
/// crystal has started, and group 0, which disables it after its first
/// event. On the nRF51 channel 11 stands in for the FORK of channel 3.
pub struct CalibrationPpi<'peripherals> {
    /// Channel 3: CLOCK HFCLKSTARTED to CLOCK CAL.
    _channel: Peri<'peripherals, PPI_CH3>,
    /// Channel 11, standing in for the FORK of channel 3.
    #[cfg(feature = "nrf51")]
    _fork:    Peri<'peripherals, PPI_CH11>,
    /// Group 0, which holds channel 3 alone.
    _group:   Peri<'peripherals, PPI_GROUP0>,
}

/// Free-running 32-bit microsecond time. Times wrap after 71 minutes, so
/// they are compared with wrapping differences.
pub struct Clock<'peripherals> {
    /// The PPI channels and the group, owned for the lifetime of the clock.
    _ppi:   Ppi<'peripherals>,
    /// The RTC, owned for the lifetime of the clock.
    _rtc:   Peri<'peripherals, RTC0>,
    /// The timer, owned for the lifetime of the clock.
    _timer: Peri<'peripherals, TIMER0>,
    /// Time at which TIMER0 counted zero.
    base:   At,
    /// Fractions of a microsecond, in 1/512 us, cut from the time at pauses
    /// and restarts and not yet carried into it.
    carry:  u32,
    /// Restarts at which the crystal was not running yet.
    late:   u32,
    /// Current crystal lead time.
    lead:   Micros,
    /// RTC tick and time at it while TIMER0 is stopped.
    paused: Option<(u32, At)>,
}

/// The clock sources of an nRF51 board, which only its firmware knows: the
/// high frequency crystal's frequency and the low frequency clock. The
/// default is a 16 MHz crystal and the RC oscillator.
#[cfg(feature = "nrf51")]
#[derive(Clone, Copy)]
pub struct Config {
    /// Frequency of the high frequency crystal.
    high_frequency: HighFrequency,
    /// The low frequency clock RTC0 runs on.
    low_frequency:  LowFrequency,
}

#[cfg(feature = "nrf51")]
impl Config {
    /// With a high frequency crystal of `high_frequency`.
    #[inline]
    #[must_use = "the configuration is only built"]
    pub const fn high_frequency(self, high_frequency: HighFrequency) -> Self { Self { high_frequency, ..self } }

    /// With `low_frequency` as the low frequency clock.
    #[inline]
    #[must_use = "the configuration is only built"]
    pub const fn low_frequency(self, low_frequency: LowFrequency) -> Self { Self { low_frequency, ..self } }

    /// A 16 MHz crystal and the RC oscillator.
    #[inline]
    #[must_use = "the configuration is only built"]
    pub const fn new() -> Self { Self { high_frequency: HighFrequency::Mhz16, low_frequency: LowFrequency::Rc } }
}

#[cfg(feature = "nrf51")]
impl Default for Config {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// Frequency of the nRF51's high frequency crystal. CLOCK.XTALFREQ must
/// match it before the crystal starts, or the radio is off frequency.
#[cfg(feature = "nrf51")]
#[derive(Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum HighFrequency {
    /// 16 MHz, the default of an erased UICR.
    Mhz16,
    /// 32 MHz.
    Mhz32,
}

/// The low frequency clock RTC0 runs on, which sets the sleep clock accuracy
/// the receive windows widen for. The firmware starts it, as configured in
/// Embassy.
#[cfg(feature = "nrf51")]
#[derive(Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum LowFrequency {
    /// A 32.768 kHz crystal, at most `ppm` off, which needs no calibration.
    /// The Bluetooth specification allows up to 500 ppm.
    Crystal {
        /// Accuracy in ppm.
        ppm: u16,
    },
    /// The internal RC oscillator, which [`calibrate_rc`] keeps within
    /// [`RC_PPM`].
    Rc,
}

/// The PPI channels and the channel group of a [`Clock`], which it owns for
/// its lifetime.
///
/// They are the programmable channels 0, from the RTC to the timer's start,
/// and 1, from the RTC to a capture of the timer, and group 1, which
/// disables channel 1 after its first event. On the nRF52 chips they include
/// the fixed channels 20 and 21, which start the radio, and 26 and 27, which
/// capture its packet timing. On the nRF51, whose fixed channels have no
/// Embassy tokens, channel 9 stands in for the FORK of channel 1 instead.
/// [`crate::PPI_CHANNELS`] holds every channel of the link layer.
pub struct Ppi<'peripherals> {
    /// Fixed channel 26: RADIO ADDRESS to TIMER0 CAPTURE1.
    #[cfg(feature = "_nrf52")]
    _address:    Peri<'peripherals, PPI_CH26>,
    /// Fixed channel 27: RADIO END to TIMER0 CAPTURE2.
    #[cfg(feature = "_nrf52")]
    _end:        Peri<'peripherals, PPI_CH27>,
    /// Channel 0: RTC0 COMPARE0 to TIMER0 START.
    _resume:     Peri<'peripherals, PPI_CH0>,
    /// Fixed channel 21: TIMER0 COMPARE0 to RADIO RXEN.
    #[cfg(feature = "_nrf52")]
    _rxen:       Peri<'peripherals, PPI_CH21>,
    /// Channel 1: RTC0 COMPARE1 to TIMER0 CAPTURE3.
    _sync:       Peri<'peripherals, PPI_CH1>,
    /// Channel 9, standing in for the FORK of channel 1.
    #[cfg(feature = "nrf51")]
    _sync_fork:  Peri<'peripherals, PPI_CH9>,
    /// Group 1, which holds channel 1 alone.
    _sync_group: Peri<'peripherals, PPI_GROUP1>,
    /// Fixed channel 20: TIMER0 COMPARE0 to RADIO TXEN.
    #[cfg(feature = "_nrf52")]
    _txen:       Peri<'peripherals, PPI_CH20>,
}

/// Undoes a calibration's setup when it completes or its future is dropped.
struct Calibration;

impl Drop for Calibration {
    fn drop(&mut self) {
        PPI.tasks_chg(PPI_GROUP_CALIBRATE).dis().write_value(1);
        chip::disable_channel(PPI_CALIBRATE);
        CLOCK.intenclr().write(|w| w.set_done(true));
        CLOCK.events_done().write_value(0);
        chip::set_calibration_workaround(false);
        release_crystal();
    }
}

/// Cancels a temperature measurement when its future completes or is dropped.
struct TemperatureMeasurement;

impl Drop for TemperatureMeasurement {
    fn drop(&mut self) {
        TEMP.intenclr().write(|w| w.set_datardy(true));
        TEMP.tasks_stop().write_value(1);
        TEMP.events_datardy().write_value(0);
    }
}

/// Owns an in-progress clock restart until its future commits or cancels.
struct ResumeGuard<'clock, 'peripherals> {
    /// Carried fractions restored when the future is cancelled.
    carry:     u32,
    /// Borrow prevents any other clock operation until this restart finishes.
    clock:     &'clock mut Clock<'peripherals>,
    /// Successful restarts transfer their crystal reference to the clock.
    finished:  bool,
    /// Original RTC time base restored when the future is cancelled.
    origin:    (u32, At),
    /// Whether this operation acquired a high frequency clock reference.
    requested: bool,
}

impl<'clock, 'peripherals> ResumeGuard<'clock, 'peripherals> {
    /// Commits the running clock and transfers its crystal reference.
    fn finish(mut self) { self.finished = true; }

    /// Starts a restart transaction without acquiring the crystal early.
    const fn new(clock: &'clock mut Clock<'peripherals>, origin: (u32, At)) -> Self {
        Self { carry: clock.carry, clock, finished: false, origin, requested: false }
    }

    /// Acquires the crystal only once the scheduled wake time is reached.
    /// Returns whether this started it.
    fn request(&mut self) -> bool {
        self.requested = true;
        request_crystal()
    }
}

impl Drop for ResumeGuard<'_, '_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        PPI.chenclr().write(|w| w.set_ch(PPI_RESUME, true));
        self.clock.cancel_start();
        REGS.tasks_stop().write_value(1);
        // STOP alone keeps drawing current (anomaly 78 of the nRF52832 and the
        // nRF52833), and on the nRF51 only SHUTDOWN powers the timer down.
        REGS.tasks_shutdown().write_value(1);
        REGS.tasks_clear().write_value(1);
        RTC.events_compare(RTC_RESUME).write_value(0);
        self.clock.paused = Some(self.origin);
        self.clock.carry = self.carry;
        if self.requested {
            CLOCK.intenclr().write(|w| w.set_hfclkstarted(true));
            release_crystal();
        }
    }
}

impl<'peripherals> CalibrationPpi<'peripherals> {
    /// Takes channel 3, and on the nRF51 its FORK stand-in channel 11, and
    /// group 0.
    #[inline]
    #[must_use = "the channel is only claimed while the calibration holds it"]
    pub fn new(
        channel: Peri<'peripherals, PPI_CH3>,
        #[cfg(feature = "nrf51")] fork: Peri<'peripherals, PPI_CH11>,
        group: Peri<'peripherals, PPI_GROUP0>,
    ) -> Self {
        #[cfg(feature = "_nrf52")]
        debug_assert_eq!(channel.number(), PPI_CALIBRATE, "the calibration's PPI channel is not its token");
        debug_assert_eq!(group.number(), PPI_GROUP_CALIBRATE, "the calibration's PPI group is not its token");
        Self {
            _channel: channel,
            #[cfg(feature = "nrf51")]
            _fork: fork,
            _group: group,
        }
    }
}

impl<'peripherals> Ppi<'peripherals> {
    /// Takes the channels 0 and 1, the FORK stand-in channel 9 and group 1
    /// on the nRF51.
    #[cfg(feature = "nrf51")]
    #[inline]
    #[must_use = "the channels are only claimed while the clock holds them"]
    pub fn new(
        resume: Peri<'peripherals, PPI_CH0>,
        sync: Peri<'peripherals, PPI_CH1>,
        sync_fork: Peri<'peripherals, PPI_CH9>,
        sync_group: Peri<'peripherals, PPI_GROUP1>,
    ) -> Self {
        debug_assert_eq!(sync_group.number(), PPI_GROUP_SYNC, "the clock's PPI group is not its token");
        Self { _resume: resume, _sync: sync, _sync_fork: sync_fork, _sync_group: sync_group }
    }

    /// Takes the channels 0, 1, 20, 21, 26 and 27 and group 1 on the nRF52
    /// chips.
    #[cfg(feature = "_nrf52")]
    #[inline]
    #[must_use = "the channels are only claimed while the clock holds them"]
    pub fn new(
        resume: Peri<'peripherals, PPI_CH0>,
        sync: Peri<'peripherals, PPI_CH1>,
        txen: Peri<'peripherals, PPI_CH20>,
        rxen: Peri<'peripherals, PPI_CH21>,
        address: Peri<'peripherals, PPI_CH26>,
        end: Peri<'peripherals, PPI_CH27>,
        sync_group: Peri<'peripherals, PPI_GROUP1>,
    ) -> Self {
        debug_assert_eq!(
            [resume.number(), sync.number(), txen.number(), rxen.number(), address.number(), end.number()],
            [PPI_RESUME, PPI_SYNC, PPI_TXEN, PPI_RXEN, PPI_ADDRESS, PPI_END],
            "a PPI channel of the clock is not its token"
        );
        debug_assert_eq!(sync_group.number(), PPI_GROUP_SYNC, "the clock's PPI group is not its token");
        Self {
            _address:    address,
            _end:        end,
            _resume:     resume,
            _rxen:       rxen,
            _sync:       sync,
            _sync_group: sync_group,
            _txen:       txen,
        }
    }
}

impl<'peripherals> Clock<'peripherals> {
    /// Time of the last access address the radio sent or received.
    #[inline]
    #[must_use = "the time is only read"]
    pub(crate) fn address_time(&self) -> At { self.base.after(Micros(REGS.cc(CC_ADDRESS).read())) }

    /// Stops starting the radio from the timer.
    #[inline]
    pub fn cancel_start(&mut self) {
        PPI.chenclr().write(|w| {
            w.set_ch(PPI_TXEN, true);
            w.set_ch(PPI_RXEN, true);
        });
    }

    /// `time` with `fraction` 1/512 us added to the carried fractions, and
    /// the whole microseconds among them carried into it.
    const fn carried(&mut self, time: At, fraction: u32) -> At {
        let (carry, whole) = carry_fraction(self.carry, fraction);
        self.carry = carry;
        time.after(whole)
    }

    /// The crystal's late restarts and its current lead time.
    #[inline]
    #[must_use = "the statistics are only read"]
    pub(crate) const fn crystal(&self) -> CrystalStats { CrystalStats { late: self.late, lead: self.lead } }

    /// Time of the last packet end.
    #[inline]
    #[must_use = "the time is only read"]
    pub(crate) fn end_time(&self) -> At { self.base.after(Micros(REGS.cc(CC_END).read())) }

    /// Starts the crystal again if it stopped while TIMER0 runs, which
    /// leaves the radio and the time base on the inaccurate internal
    /// oscillator. Returns false if it had stopped.
    #[inline]
    pub async fn ensure_crystal(&mut self) -> bool {
        if self.paused.is_some() || crystal_running() {
            return true;
        }
        self.late = self.late.wrapping_add(1);
        warn!("crystal stopped while in use");
        CLOCK.tasks_hfclkstart().write_value(1);
        self.wait_crystal().await;
        false
    }

    /// Arms the compare event at `at` that wakes a sleep for a deadline,
    /// with the TIMER0 interrupt enabled in the timer and disabled in the
    /// NVIC. A pending radio start is cancelled; [`Self::stop_expiry`] ends
    /// it.
    #[inline]
    pub(crate) fn expire_at(&self, at: At) {
        PPI.chenclr().write(|w| {
            w.set_ch(PPI_TXEN, true);
            w.set_ch(PPI_RXEN, true);
        });
        REGS.cc(CC_START).write_value(at.since(self.base).0);
        REGS.events_compare(CC_START).write_value(0);
        REGS.intenset().write(|w| w.set_compare(CC_START, true));
    }

    /// Whether the deadline `at` armed with [`Self::expire_at`] passed.
    #[inline]
    #[must_use = "the comparison is only computed"]
    pub(crate) fn expired(&self, at: At) -> bool {
        REGS.events_compare(CC_START).read() != 0 || at.reached_by(self.now())
    }

    /// Waits until TIMER0 restarted at RTC tick `tick + ticks` and continues
    /// the time from `time` at `tick`. If this restart `started` the
    /// crystal, the lead time follows it: shorter when the crystal already
    /// ran shortly before the restart, longer when it was late.
    async fn finish_resume(&mut self, tick: u32, time: At, ticks: u32, started: bool) {
        let remaining = ticks.wrapping_sub(rtc_now().wrapping_sub(tick) & RTC_MASK);
        let early = if is_ahead(remaining) {
            Timer::after_micros(u64::from(ticks_to_us(remaining).saturating_sub(RESUME_EARLY_US).0)).await;
            crystal_running()
        } else {
            false
        };
        let target = tick.wrapping_add(ticks) & RTC_MASK;
        let mut started_at = ticks;
        sleep::until_tick(|| RTC.events_compare(RTC_RESUME).read() != 0 || passed(target));
        if RTC.events_compare(RTC_RESUME).read() == 0 {
            REGS.tasks_start().write_value(1);
            started_at = rtc_now().wrapping_sub(tick) & RTC_MASK;
            warn!("clock restart missed its tick");
        }
        PPI.chenclr().write(|w| w.set_ch(PPI_RESUME, true));
        // `ticks_to_us` floors: its exact remainder is carried, as Zephyr's
        // ticker keeps the remainder of each expiry (`remainder_current` in
        // `ticker.c`) and starts the event's timer with it
        // (`radio_tmr_start` in `radio.c`), so the handover from the RTC to
        // TIMER0 adds no bias.
        self.base = self.carried(time.after(ticks_to_us(started_at)), tick_fraction(started_at));
        self.paused = None;
        let (shortest, longest) = CRYSTAL_LEAD_RANGE_US;
        if !crystal_running() {
            self.late = self.late.wrapping_add(1);
            if started {
                self.lead = self.lead.saturating_add(CRYSTAL_LEAD_UP_US).min(longest);
            }
            self.wait_crystal().await;
        } else if started && early {
            self.lead = self.lead.saturating_sub(CRYSTAL_LEAD_DOWN_US).max(shortest);
        } else {
            // The crystal came up within the last moments: the lead fits.
        }
    }

    /// Pauses and waits until `at` or until `interrupt` completes. Returns
    /// true if `at` was reached.
    #[inline]
    pub(crate) async fn idle_until<F>(&mut self, at: At, interrupt: F) -> bool
    where
        F: Future,
    {
        self.pause();
        let Some(ahead) = at.ahead_of(self.now()) else { return true };
        matches!(select(Timer::after_micros(u64::from(ahead.0)), interrupt).await, Either::First(()))
    }

    /// Whether TIMER0 runs, so that the time counts microseconds rather than
    /// RTC ticks.
    #[inline]
    #[must_use = "the state is only read"]
    pub const fn is_running(&self) -> bool { self.paused.is_none() }

    /// Number of restarts at which the crystal was not running yet.
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn late(&self) -> u32 { self.late }

    /// Sets up the timer, the RTC and the PPI channels of `ppi`, for the
    /// default clock sources of [`Config`]. The clock starts paused.
    #[cfg(feature = "nrf51")]
    #[inline]
    #[must_use = "the clock stops being usable once dropped"]
    pub fn new(timer: Peri<'peripherals, TIMER0>, rtc: Peri<'peripherals, RTC0>, ppi: Ppi<'peripherals>) -> Self {
        Self::with_config(timer, rtc, ppi, Config::new())
    }

    /// Sets up the timer, the RTC and the PPI channels of `ppi`. The clock
    /// starts paused.
    #[cfg(feature = "_nrf52")]
    #[inline]
    #[must_use = "the clock stops being usable once dropped"]
    pub fn new(timer: Peri<'peripherals, TIMER0>, rtc: Peri<'peripherals, RTC0>, ppi: Ppi<'peripherals>) -> Self {
        Self::setup(timer, rtc, ppi)
    }

    /// The current time. While paused it follows the RTC, to about 30 us.
    #[inline]
    #[must_use = "the time is only read"]
    pub(crate) fn now(&self) -> At {
        if let Some((tick, time)) = self.paused {
            return time.after(ticks_to_us(rtc_now().wrapping_sub(tick) & RTC_MASK));
        }
        REGS.tasks_capture(CC_NOW).write_value(1);
        self.base.after(Micros(REGS.cc(CC_NOW).read()))
    }

    /// Stops TIMER0 and releases the crystal. The time continues on the RTC.
    #[inline]
    pub fn pause(&mut self) {
        if self.paused.is_some() {
            return;
        }
        self.cancel_start();
        // Enables PPI_SYNC until its first compare event.
        PPI.tasks_chg(PPI_GROUP_SYNC).en().write_value(1);
        let tick = loop {
            let tick = rtc_now().wrapping_add(RTC_MIN_TICKS) & RTC_MASK;
            RTC.cc(RTC_SYNC).write(|w| w.set_compare(tick));
            RTC.events_compare(RTC_SYNC).write_value(0);
            sleep::until_tick(|| RTC.events_compare(RTC_SYNC).read() != 0 || passed(tick));
            if RTC.events_compare(RTC_SYNC).read() != 0 {
                break tick;
            }
        };
        chip::disable_channel(PPI_SYNC);
        // CC_NOW counts whole microseconds: it cuts half of one on average,
        // which is carried, as the exact fraction of each capture is unknown.
        let time = self.carried(self.base.after(Micros(REGS.cc(CC_NOW).read())), CAPTURE_FRACTION);
        REGS.tasks_stop().write_value(1);
        // STOP alone keeps drawing current (anomaly 78 of the nRF52832 and the
        // nRF52833), and on the nRF51 only SHUTDOWN powers the timer down.
        REGS.tasks_shutdown().write_value(1);
        REGS.tasks_clear().write_value(1);
        release_crystal();
        self.paused = Some((tick, time));
    }

    /// Starts receiving at `at` into the buffer `radio` points at. Returns
    /// how long before `at` the start was programmed, or `None` if `at` is
    /// not in the future.
    ///
    /// # Panics
    ///
    /// If `radio` points at a buffer too short for the packet layout, as
    /// for [`Radio::receive`].
    pub(crate) fn receive_ahead(&mut self, radio: &Radio<'_>, at: At) -> Option<Micros> {
        radio.check_receivable();
        self.start_at(at, PPI_RXEN)
    }

    /// Restarts TIMER0 as soon as the crystal can run.
    ///
    /// Dropping this future rolls back to the paused RTC time base.
    #[inline]
    pub async fn resume_now(&mut self) {
        let Some((tick, time)) = self.paused else { return };
        let mut restart = ResumeGuard::new(self, (tick, time));
        let started = restart.request();
        let elapsed = rtc_now().wrapping_sub(tick) & RTC_MASK;
        let ticks = elapsed.saturating_add(us_to_ticks(restart.clock.lead)).saturating_add(RTC_MIN_TICKS);
        RTC.cc(RTC_RESUME).write(|w| w.set_compare(tick.wrapping_add(ticks) & RTC_MASK));
        RTC.events_compare(RTC_RESUME).write_value(0);
        PPI.chenset().write(|w| w.set_ch(PPI_RESUME, true));
        restart.clock.finish_resume(tick, time, ticks, started).await;
        restart.finish();
    }

    /// Sets up the timer, the RTC and the PPI channels of `ppi`.
    #[inline]
    fn setup(timer: Peri<'peripherals, TIMER0>, rtc: Peri<'peripherals, RTC0>, ppi: Ppi<'peripherals>) -> Self {
        REGS.tasks_stop().write_value(1);
        // STOP alone keeps drawing current (anomaly 78 of the nRF52832 and the
        // nRF52833), and on the nRF51 only SHUTDOWN powers the timer down.
        REGS.tasks_shutdown().write_value(1);
        REGS.mode().write(|w| w.set_mode(Mode::Timer));
        REGS.bitmode().write(|w| w.set_bitmode(Bitmode::_32bit));
        REGS.prescaler().write(|w| w.set_prescaler(PRESCALER_1MHZ));
        REGS.tasks_clear().write_value(1);
        RTC.tasks_stop().write_value(1);
        RTC.prescaler().write(|w| w.set_prescaler(0));
        RTC.evtenset().write(|w| {
            w.set_compare(RTC_RESUME, true);
            w.set_compare(RTC_SYNC, true);
        });
        RTC.tasks_clear().write_value(1);
        // TODO(errata): the nRF51 may need a wait for the counter to change
        // after START before it is read; check the nRF51802 errata.
        RTC.tasks_start().write_value(1);
        let ch_resume = PPI.ch(PPI_RESUME);
        ch_resume.eep().write_value(RTC.events_compare(RTC_RESUME).as_ptr().addr().strict_cast());
        ch_resume.tep().write_value(REGS.tasks_start().as_ptr().addr().strict_cast());
        let ch_sync = PPI.ch(PPI_SYNC);
        ch_sync.eep().write_value(RTC.events_compare(RTC_SYNC).as_ptr().addr().strict_cast());
        ch_sync.tep().write_value(REGS.tasks_capture(CC_NOW).as_ptr().addr().strict_cast());
        chip::self_disabling(PPI_SYNC, PPI_GROUP_SYNC);
        PPI.chenset().write(|w| {
            w.set_ch(PPI_ADDRESS, true);
            w.set_ch(PPI_END, true);
        });
        Self {
            _ppi:   ppi,
            _rtc:   rtc,
            _timer: timer,
            base:   At::ZERO,
            carry:  0,
            late:   0,
            lead:   CRYSTAL_LEAD_US,
            paused: Some((rtc_now(), At::ZERO)),
        }
    }

    /// Waits until `at` or until `interrupt` completes, with TIMER0 and the
    /// crystal stopped for long waits. Returns true if `at` was reached. The
    /// clock runs afterwards if `at` was reached and stays paused otherwise.
    #[inline]
    pub(crate) async fn sleep_until<F>(&mut self, at: At, interrupt: F) -> bool
    where
        F: Future,
    {
        let Some(ahead) = at.ahead_of(self.now()) else {
            self.resume_now().await;
            return true;
        };
        if self.paused.is_none() && ahead < SLEEP_MIN_US {
            // The radio start is timed by the TIMER0 compare, so the caller
            // wakes [`SETUP_US`] early to program it, as after a pause.
            let early = ahead.saturating_sub(SETUP);
            if early == Micros::ZERO {
                return true;
            }
            return matches!(select(Timer::after_micros(u64::from(early.0)), interrupt).await, Either::First(()));
        }
        self.pause();
        let Some((tick, time)) = self.paused else { return true };
        let elapsed = rtc_now().wrapping_sub(tick) & RTC_MASK;
        // A restart that lies before the pause, or too close after the
        // ticks already passed, is taken as too late: the clock restarts at
        // once, as Zephyr aborts a late prepare (`lll_preempt_calc` in
        // `lll_peripheral.c`) rather than wait.
        let Some(ticks) = restart_ticks(at, time, elapsed, self.lead) else {
            self.resume_now().await;
            return true;
        };
        let resume = tick.wrapping_add(ticks) & RTC_MASK;
        let mut restart = ResumeGuard::new(self, (tick, time));
        RTC.cc(RTC_RESUME).write(|w| w.set_compare(resume));
        RTC.events_compare(RTC_RESUME).write_value(0);
        PPI.chenset().write(|w| w.set_ch(PPI_RESUME, true));
        let wake = ticks_to_us(ticks.wrapping_sub(elapsed)).saturating_sub(restart.clock.lead);
        if let Either::Second(_) = select(Timer::after_micros(u64::from(wake.0)), interrupt).await {
            return false;
        }
        let started = restart.request();
        restart.clock.finish_resume(tick, time, ticks, started).await;
        restart.finish();
        true
    }

    /// Starts the radio through `channel` at `at` if `at` is at least `lead`
    /// microseconds ahead. Returns whether it does.
    ///
    /// [`Self::start_at`] arms first and checks after, so a compare that
    /// fires between the two starts the radio although it reports a start
    /// in the past. Here the time is checked before arming, and the compare
    /// event after: if the compare came around the arming, the start is
    /// cancelled and reported as missed, and the radio may have started
    /// all the same, so the caller disables it.
    #[cfg(feature = "extended-advertising")]
    fn start_ahead(&mut self, at: At, lead: Micros, channel: usize) -> bool {
        self.cancel_start();
        REGS.cc(CC_START).write_value(at.since(self.base).0);
        REGS.events_compare(CC_START).write_value(0);
        if armed_ahead(at, self.now(), lead).is_none() {
            return false;
        }
        PPI.chenset().write(|w| w.set_ch(channel, true));
        if REGS.events_compare(CC_START).read() != 0 {
            self.cancel_start();
            return false;
        }
        true
    }

    /// Starts the radio through `channel` at `at`. Returns how long before
    /// `at` the start was programmed, or `None` if `at` is not in the future.
    ///
    /// A compare written with a time the counter has passed fires only once
    /// the counter wraps, 71 minutes later, and the radio would never start.
    /// So the counter is read after the compare is armed: a start that is
    /// still ahead then fires, and one that is not is reported as missed,
    /// also when the compare came between the two and started the radio,
    /// which the caller then disables.
    ///
    /// Zephyr's `radio_tmr_start_us` reads the timer back after setting its
    /// compare in the same way, but finding the compare passed it moves it
    /// later and tries again: it starts the radio as soon as it can, for a
    /// start meant as "now". Here every start is a scheduled one, at a time
    /// a later start no longer serves (an anchor's receive window, a packet
    /// timed by its `AuxPtr`, an answer one interframe space after the
    /// central's), so a start that passed is not moved: the callers handle
    /// it as the packet missed. That is what Zephyr does with an event whose
    /// prepare came too late, where it checks (`lll_preempt_calc` in the
    /// prepare of `lll_peripheral.c` and `lll_adv.c`, built with
    /// `CONFIG_BT_CTLR_XTAL_ADVANCED`): it aborts the event with
    /// `radio_disable` and `lll_isr_abort`, and the ULL takes it as an event
    /// without packets (`ull_conn_done`).
    fn start_at(&mut self, at: At, channel: usize) -> Option<Micros> {
        self.cancel_start();
        REGS.cc(CC_START).write_value(at.since(self.base).0);
        REGS.events_compare(CC_START).write_value(0);
        PPI.chenset().write(|w| w.set_ch(channel, true));
        armed_ahead(at, self.now(), Micros::ZERO)
    }

    /// Disarms the deadline of a wait that the TIMER0 compare wakes.
    #[inline]
    pub fn stop_expiry(&self) {
        REGS.intenclr().write(|w| w.set_compare(CC_START, true));
        REGS.events_compare(CC_START).write_value(0);
    }

    /// Starts sending at `at` if `at` is at least `lead` microseconds ahead.
    /// Returns whether it does; when not, nothing is armed, but a start
    /// that raced the check may have enabled the radio, which the caller
    /// then disables.
    #[cfg(feature = "extended-advertising")]
    #[inline]
    pub(crate) fn transmit_ahead(&mut self, at: At, lead: Micros) -> bool { self.start_ahead(at, lead, PPI_TXEN) }

    /// Starts sending at `at`. Returns false if `at` is not in the future.
    #[cfg(feature = "_nrf52")]
    #[inline]
    pub(crate) fn transmit_at(&mut self, at: At) -> bool { self.start_at(at, PPI_TXEN).is_some() }

    /// Sleeps until the crystal runs, starting it again if it does not come
    /// up in time.
    async fn wait_crystal(&self) {
        while !crystal_running() {
            if with_timeout(Duration::from_micros(u64::from(CRYSTAL_RETRY_US)), crystal_started()).await.is_err() {
                CLOCK.tasks_hfclkstart().write_value(1);
                info!("crystal started again");
            }
        }
        CLOCK.intenclr().write(|w| w.set_hfclkstarted(true));
    }

    /// Sleeps until the timer started the radio at `at` for a reception or
    /// a transmission, which frees its compare for a deadline. Returns
    /// whether it did.
    ///
    /// The start was checked to be ahead once armed, so its compare comes.
    /// The wait is bounded all the same, on the RTC, [`START_GRACE_US`]
    /// past `at`: a compare that does not fire, for whatever reason, would
    /// otherwise hold the link layer forever. A start that did not come is
    /// cancelled, and the caller disables the radio and handles it as the
    /// packet missed.
    #[inline]
    #[must_use = "a start that did not come leaves the radio to be disabled"]
    pub(crate) fn wait_started(&mut self, at: At) -> bool {
        let ahead = at.ahead_of(self.now()).unwrap_or(Micros::ZERO);
        REGS.intenset().write(|w| w.set_compare(CC_START, true));
        let started = sleep::until_within(sleep::bound_ticks(ahead.saturating_add(START_GRACE_US).0), || {
            REGS.events_compare(CC_START).read() != 0
        });
        REGS.intenclr().write(|w| w.set_compare(CC_START, true));
        self.cancel_start();
        if !started {
            warn!("radio start on the timer did not come");
        }
        started
    }

    /// Sets up the timer, the RTC and the PPI channels of `ppi`, and takes
    /// the clock sources of the board: the crystal frequency is set here, so
    /// nothing else may start the crystal before; keep Embassy's
    /// `hfclk_source` internal. [`calibrate_rc`] waits for it. The clock
    /// starts paused. Build only one clock: a second one with another
    /// configuration would change the crystal frequency under the running
    /// crystal, and `calibrate_rc` keeps the first configuration.
    #[cfg(feature = "nrf51")]
    #[inline]
    #[must_use = "the clock stops being usable once dropped"]
    pub fn with_config(
        timer: Peri<'peripherals, TIMER0>,
        rtc: Peri<'peripherals, RTC0>,
        ppi: Ppi<'peripherals>,
        config: Config,
    ) -> Self {
        chip::configure_clocks(config.high_frequency, config.low_frequency);
        Self::setup(timer, rtc, ppi)
    }
}

/// Keeps the low frequency RC oscillator within 500 ppm forever.
///
/// On the nRF51 it first waits until [`Clock::new`] or `Clock::with_config`
/// took the board's clock sources, so it may be spawned before the clock is
/// built: it starts the crystal only once its frequency is set, and decides
/// from the `Config` whether to calibrate. With a crystal as the low
/// frequency clock it then waits forever without calibrating; without a
/// clock it waits forever.
///
/// Owns TEMP and the PPI channel and group of its [`CalibrationPpi`]
/// exclusively. The TEMP data-ready interrupt (calling
/// [`on_temperature_interrupt`]) and the `CLOCK_POWER` interrupt (calling
/// [`on_clock_interrupt`]) wake it, and both must be enabled: nothing polls
/// the events. Dropping the future releases the crystal and stops a running
/// measurement.
///
/// As Nordic specifies it, the temperature is checked every
/// `CALIBRATION_INTERVAL`, and the oscillator calibrated when it changed by
/// 0.5 °C, or at the latest every second interval. [`pause_calibration`]
/// stops both while the radio idles for long, and [`resume_calibration`]
/// starts them again with a calibration at once.
#[inline]
pub async fn calibrate_rc(_temperature: Peri<'_, peripherals::TEMP>, _ppi: CalibrationPpi<'_>) -> ! {
    #[cfg(feature = "nrf51")]
    if !chip::calibrates_rc().await {
        info!("the low frequency clock is a crystal: no RC calibration");
        loop {
            pending::<()>().await;
        }
    }
    let mut calibrated_at = None;
    let mut skipped: u8 = 0;
    loop {
        if CALIBRATION_PAUSED.load(Ordering::Relaxed) {
            info!("RC calibration paused");
            calibration_paused(false).await;
            info!("RC calibration resumed");
            // The temperature may have changed by any amount meanwhile.
            calibrated_at = None;
        }
        let temperature = temperature().await;
        let changed = calibrated_at.is_none_or(|last: i32| last.abs_diff(temperature) >= CALIBRATION_TEMP_CHANGE);
        if changed || skipped >= CALIBRATION_SKIPS_MAX {
            if calibrate().await {
                calibrated_at = Some(temperature);
                skipped = 0;
            } else {
                warn!("RC calibration timed out");
            }
        } else {
            skipped = skipped.saturating_add(1);
        }
        // A pause ends the wait at once; a calibration under way finishes
        // first, as the pause is only seen here.
        select(Timer::after(CALIBRATION_INTERVAL), calibration_paused(true)).await;
    }
}

/// Waits until the calibration is paused (`paused`) or runs.
async fn calibration_paused(paused: bool) {
    poll_fn(|cx| {
        CALIBRATION_STEERED.register(cx.waker());
        if CALIBRATION_PAUSED.load(Ordering::Relaxed) == paused { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
}

/// Pauses [`calibrate_rc`] while the radio has no role for a long time.
///
/// In a firmware's light sleep, say, it then measures no temperature and
/// starts no crystal, and with the link layer idle the high frequency
/// crystal stays off. A calibration under way finishes first. Call
/// [`resume_calibration`] before advertising again: the link layer counts on
/// [`RC_PPM`], which an RC oscillator left alone through a temperature change
/// no longer meets.
#[inline]
pub fn pause_calibration() {
    CALIBRATION_PAUSED.store(true, Ordering::Relaxed);
    CALIBRATION_STEERED.wake();
}

/// Ends a [`pause_calibration`].
///
/// The task measures the temperature and calibrates at once, whatever the
/// temperature, within about the crystal's start and the calibration's time
/// (a few milliseconds), and then at the usual interval. Without a pause it
/// changes nothing.
#[inline]
pub fn resume_calibration() {
    CALIBRATION_PAUSED.store(false, Ordering::Relaxed);
    CALIBRATION_STEERED.wake();
}

/// Calibrates the RC oscillator once against the high frequency crystal.
///
/// PPI starts the calibration when the crystal runs, and the clock interrupt
/// wakes the task when it is done, so the CPU wakes twice. Gives up after
/// [`CALIBRATION_TIMEOUT`] if the crystal or the end never comes.
async fn calibrate() -> bool {
    CLOCK.events_done().write_value(0);
    chip::set_calibration_workaround(true);
    let channel = PPI.ch(PPI_CALIBRATE);
    channel.eep().write_value(CLOCK.events_hfclkstarted().as_ptr().addr().strict_cast());
    channel.tep().write_value(CLOCK.tasks_cal().as_ptr().addr().strict_cast());
    chip::self_disabling(PPI_CALIBRATE, PPI_GROUP_CALIBRATE);
    // Enables PPI_CALIBRATE until the crystal's first start event.
    PPI.tasks_chg(PPI_GROUP_CALIBRATE).en().write_value(1);
    request_crystal();
    let _calibration = Calibration;
    // A crystal that already ran reports no start. If it starts just now
    // as well, the second start of the calibration is harmless.
    if crystal_running() {
        PPI.tasks_chg(PPI_GROUP_CALIBRATE).dis().write_value(1);
        CLOCK.tasks_cal().write_value(1);
    }
    with_timeout(CALIBRATION_TIMEOUT, calibration_done()).await.is_ok()
}

/// Waits until the calibration is done.
async fn calibration_done() {
    poll_fn(|cx| {
        CALIBRATION_DONE.register(cx.waker());
        if CLOCK.events_done().read() != 0 {
            return Poll::Ready(());
        }
        CLOCK.intenset().write(|w| w.set_done(true));
        Poll::Pending
    })
    .await;
}

/// Waits for the crystal through the existing `CLOCK_POWER` interrupt.
async fn crystal_started() {
    poll_fn(|cx| {
        CRYSTAL_STARTED.register(cx.waker());
        if crystal_running() {
            return Poll::Ready(());
        }
        CLOCK.intenset().write(|w| w.set_hfclkstarted(true));
        Poll::Pending
    })
    .await;
}

/// Handles the clock interrupt: wakes calibration and crystal startup.
/// Call it from the `CLOCK_POWER` interrupt handler, which must be enabled.
#[inline]
pub fn on_clock_interrupt() {
    CLOCK.intenclr().write(|w| {
        w.set_done(true);
        w.set_hfclkstarted(true);
    });
    CALIBRATION_DONE.wake();
    CRYSTAL_STARTED.wake();
}

/// Handles TEMP data-ready; call from an enabled, lower-priority TEMP ISR.
#[inline]
pub fn on_temperature_interrupt() {
    TEMP.intenclr().write(|w| w.set_datardy(true));
    TEMPERATURE_READY.wake();
}

/// The die temperature in units of 0.25 °C, woken by the TEMP interrupt.
async fn temperature() -> i32 {
    let _measurement = TemperatureMeasurement;
    TEMP.events_datardy().write_value(0);
    TEMP.tasks_start().write_value(1);
    poll_fn(|cx| {
        TEMPERATURE_READY.register(cx.waker());
        if TEMP.events_datardy().read() != 0 {
            return Poll::Ready(chip::read_temperature());
        }
        TEMP.intenset().write(|w| w.set_datardy(true));
        Poll::Pending
    })
    .await
}

/// Whether the high frequency crystal runs: whether it reported its start
/// since it was last started. HFCLKSTAT may be wrong once the crystal has
/// started (nRF52832 anomaly 201), so it is not read; the event stays set
/// until the crystal stops.
fn crystal_running() -> bool { CLOCK.events_hfclkstarted().read() != 0 }

/// Whether a wrapping difference is a positive time.
const fn is_ahead(difference: u32) -> bool { difference > 0 && difference < u32::MAX.wrapping_shr(1) }

/// How far ahead of `now` a compare at `at` is, if at least `lead`: `now`
/// is read after the compare was written, so a compare that is not ahead
/// then passed before it was armed, or right after, and never fires until
/// the counter wraps. Instants compare through their wrapping difference,
/// so a start just before the wrap of the 32-bit clock and a reading just
/// after it still tell a start in the past.
const fn armed_ahead(at: At, now: At, lead: Micros) -> Option<Micros> {
    match at.ahead_of(now) {
        Some(ahead) if ahead.0 >= lead.0 => Some(ahead),
        Some(_) | None => None,
    }
}

/// Drops one user of the high frequency crystal and stops it after the last.
fn release_crystal() {
    CRYSTAL_USERS.lock(|users| {
        *users = users.saturating_sub(1);
        if *users == 0 {
            CLOCK.tasks_hfclkstop().write_value(1);
            CLOCK.events_hfclkstarted().write_value(0);
        }
    });
}

/// Adds a user of the high frequency crystal and starts it for the first.
/// Returns whether it was started.
fn request_crystal() -> bool {
    CRYSTAL_USERS.lock(|users| {
        let count = *users;
        *users = count.saturating_add(1);
        if count == 0 {
            // The crystal is stopped: its debounce time may change now.
            chip::crystal_debounce();
            CLOCK.events_hfclkstarted().write_value(0);
            CLOCK.tasks_hfclkstart().write_value(1);
        }
        count == 0
    })
}

/// RTC ticks from the pause at `time` until TIMER0 restarts for a sleep
/// until `at`: [`SETUP_US`] before `at`. `None` if that restart cannot be
/// armed anymore, `elapsed` ticks after the pause, with the crystal's
/// `lead` and the compare's [`RTC_MIN_TICKS`] still to come, and the clock
/// restarts at once instead.
///
/// The restart may also lie before the pause itself: `idle_until` pauses
/// at the moment it is called, and a sleep that a wakeup cut short leaves
/// the clock paused, both possibly less than [`SETUP_US`] before `at`. The
/// wrapping difference would then arm a restart about 71 minutes ahead.
const fn restart_ticks(at: At, time: At, elapsed: u32, lead: Micros) -> Option<u32> {
    let Some(lead_in) = at.before(SETUP).ahead_of(time) else { return None };
    let ticks = us_to_ticks(lead_in);
    if ticks < elapsed.saturating_add(us_to_ticks(lead)).saturating_add(RTC_MIN_TICKS) { None } else { Some(ticks) }
}

/// Whether the RTC counter is past `tick`.
fn passed(tick: u32) -> bool {
    let difference = rtc_now().wrapping_sub(tick) & RTC_MASK;
    difference != 0 && difference < RTC_MASK.wrapping_shr(1)
}

/// The RTC counter.
fn rtc_now() -> u32 { RTC.counter().read().counter() }

/// `carry` and `fraction`, both in 1/512 us, split into the fraction still
/// carried and the whole microseconds among them.
const fn carry_fraction(carry: u32, fraction: u32) -> (u32, Micros) {
    let sum = carry.wrapping_add(fraction);
    (sum & FRACTION_MASK, Micros(sum.wrapping_shr(9)))
}

/// Fraction of a microsecond, in 1/512 us, that [`ticks_to_us`] cuts from
/// `ticks`. The low 9 bits of the product do not depend on its wrap, as 2^32
/// is a multiple of 512.
const fn tick_fraction(ticks: u32) -> u32 { ticks.wrapping_mul(15_625) & FRACTION_MASK }

/// Time of `ticks` RTC ticks, 15625/512 us each.
const fn ticks_to_us(ticks: u32) -> Micros {
    Micros(u64::from(ticks).saturating_mul(15_625).wrapping_shr(9).saturating_cast())
}

/// Whole RTC ticks in `time`.
const fn us_to_ticks(time: Micros) -> u32 { u64::from(time.0).wrapping_shl(9).strict_div(15_625).saturating_cast() }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_compare_at_or_before_the_counter_read_after_arming_it_is_missed() {
        let now = At(1_000);
        assert_eq!(armed_ahead(At(1_001), now, Micros::ZERO), Some(Micros(1)));
        // At the counter: the compare may have come before it was armed.
        assert_eq!(armed_ahead(now, now, Micros::ZERO), None);
        assert_eq!(armed_ahead(At(999), now, Micros::ZERO), None);
        // A lead asks for more room.
        assert_eq!(armed_ahead(At(1_005), now, Micros(5)), Some(Micros(5)));
        assert_eq!(armed_ahead(At(1_004), now, Micros(5)), None);
    }

    #[test]
    fn a_pause_and_a_restart_carry_the_fractions_they_cut_from_the_time() {
        /// Error of the time `base` and `carry` from the exact time `exact`,
        /// all in 1/512 us.
        fn error(base: At, carry: u32, exact: u64) -> i64 {
            let whole = base.offset_from(At(exact.wrapping_shr(9).saturating_cast()));
            i64::from(whole).strict_mul(512).strict_add(i64::from(carry)).strict_sub(i64::from(fraction_of(exact)))
        }
        /// The fraction of a microsecond in `exact`, in 1/512 us.
        fn fraction_of(exact: u64) -> u32 { (exact & u64::from(FRACTION_MASK)).saturating_cast() }
        // A fixed xorshift sequence of tick counts, for a reproducible run.
        let mut state = 0x2545_F491_u32;
        let mut next = |range: u32| {
            state ^= state.wrapping_shl(13);
            state ^= state.wrapping_shr(17);
            state ^= state.wrapping_shl(5);
            state.strict_rem(range)
        };
        // The exact time at which TIMER0 last started, in 1/512 us, and the
        // clock's time base for it, with and without the carry.
        let mut exact = 0_u64;
        let (mut base, mut carry) = (At::ZERO, 0_u32);
        let mut floored = At::ZERO;
        let cycles = 1000_u32;
        for _ in 0..cycles {
            // TIMER0 runs for `running` ticks and counts the whole
            // microseconds since its start on a tick: the pause's capture.
            let running = next(2000).strict_add(20);
            let capture = ticks_to_us(running);
            exact = exact.strict_add(u64::from(running).strict_mul(15_625));
            let (kept, whole) = carry_fraction(carry, CAPTURE_FRACTION);
            let time = base.after(capture).after(whole);
            let floored_time = floored.after(capture);
            // The RTC counts `paused` ticks until the restart.
            let paused = next(30_000).strict_add(100);
            exact = exact.strict_add(u64::from(paused).strict_mul(15_625));
            let (left, more) = carry_fraction(kept, tick_fraction(paused));
            base = time.after(ticks_to_us(paused)).after(more);
            carry = left;
            floored = floored_time.after(ticks_to_us(paused));
            assert!(carry < 512);
        }
        // Without the carry the clock falls about 1 us behind at each cycle.
        // With it only the unknown fraction of each capture stays, which
        // averages out: a random walk of about 9 us after 1000 cycles.
        let behind = error(floored, 0, exact);
        assert!(behind < -i64::from(cycles).strict_mul(512).strict_div(2), "{behind}");
        let left = error(base, carry, exact);
        assert!(left.abs() < 30 * 512, "{left}");
        // Whole microseconds among the fractions are carried into the time.
        assert_eq!(carry_fraction(511, 1), (0, Micros(1)));
        assert_eq!(carry_fraction(300, 300), (88, Micros(1)));
        assert_eq!(carry_fraction(0, 511), (511, Micros::ZERO));
        // The fraction `ticks_to_us` cuts, across the wrap of the product.
        assert_eq!(tick_fraction(1), 15_625_u32.strict_rem(512));
        assert_eq!(tick_fraction(512), 0);
        let large = 0x00FF_FFFF_u32;
        let exact_large = u64::from(large).strict_mul(15_625);
        assert_eq!(u64::from(tick_fraction(large)), exact_large.strict_rem(512));
        assert_eq!(u64::from(ticks_to_us(large).0), exact_large.strict_div(512));
    }

    #[test]
    fn a_compare_in_the_past_is_told_across_the_wrap_of_the_clock() {
        // The start just before the wrap, the reading just after it.
        assert_eq!(armed_ahead(At(0xFFFF_FFFD), At(3), Micros::ZERO), None);
        // The start just after the wrap, the reading just before it.
        assert_eq!(armed_ahead(At(3), At(0xFFFF_FFFD), Micros::ZERO), Some(Micros(6)));
        // Half the clock's range or more ahead counts as passed: the compare
        // would fire only after the counter wrapped.
        assert_eq!(armed_ahead(At(0x8000_0000), At(0), Micros::ZERO), None);
        assert_eq!(armed_ahead(At(0x7FFF_FFFE), At(0), Micros::ZERO), Some(Micros(0x7FFF_FFFE)));
    }

    /// A sleep until a radio start less than [`SETUP_US`] after the pause
    /// of a clock already paused, by `idle_until` or a sleep that a wakeup
    /// cut short, restarts the clock at once: its restart would lie before
    /// the pause, and the wrapping difference armed a restart about 71
    /// minutes later.
    #[test]
    fn a_restart_before_the_pause_restarts_the_clock_at_once() {
        let lead = CRYSTAL_LEAD_US;
        for origin in [0, 0x8000_0000, u32::MAX.strict_sub(100)] {
            let time = At(origin);
            for until in [0, 1, 200, SETUP_US.strict_sub(1), SETUP_US] {
                assert_eq!(restart_ticks(time.after(Micros(until)), time, 0, lead), None);
                assert_eq!(restart_ticks(time.after(Micros(until)), time, 3, lead), None);
            }
        }
    }

    /// A restart far enough ahead is armed at its tick, also across the
    /// wrap of the clock; one too close for the crystal's lead and the
    /// compare's two ticks after the ticks that passed since the pause is
    /// not.
    #[test]
    fn a_restart_far_enough_ahead_is_armed_at_its_tick() {
        let lead = Micros(300);
        for origin in [0, u32::MAX.strict_sub(100)] {
            let time = At(origin);
            // 9.7 ms after the pause: 317 ticks of 30.5 us.
            let at = time.after(Micros(10_000));
            assert_eq!(restart_ticks(at, time, 0, lead), Some(317));
            // The lead's 9 ticks and the compare's 2 must still be ahead.
            assert_eq!(restart_ticks(at, time, 317 - 11, lead), Some(317));
            assert_eq!(restart_ticks(at, time, 317 - 10, lead), None);
        }
    }
}
