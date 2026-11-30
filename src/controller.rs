//! The link layer task: advertises as the host configured it and runs the
//! resulting connection.

#[cfg(feature = "extended-advertising")]
use crate::{advertiser::Setup, advertiser::extended::settings_event_us, link::Run};
use crate::{
    advertiser::{self, Accepted, Counters, Settings},
    clock::{At, Clock, Micros, SETUP},
    connection::{Connection, Ended},
    health,
    link::{ConnectionParams, Event, Shared},
    maintenance,
    radio::{PacketBuffer, Radio},
    rng,
};
use core::ops::Deref;
use embassy_futures::select::{Either, select};
use embassy_time::{Duration, Instant};

/// Upper bound of the random delay added to each advertising interval.
const ADV_DELAY_MAX_US: u32 = 10_000;
/// Duration of high duty cycle directed advertising.
const HIGH_DUTY_DURATION: Duration = Duration::from_millis(1280);
/// Interval of high duty cycle directed advertising events.
const HIGH_DUTY_INTERVAL_US: Micros = Micros(3750);

/// The link layer task's copy of the advertising settings for one pass of
/// its loop. The identity resolving keys of the copy are overwritten when it
/// is dropped: after the advertising event, before the sleep to the next
/// one, or before a connection runs, as the host's resolving list keeps
/// them.
struct Taken<'settings>(&'settings mut Settings);

impl Deref for Taken<'_> {
    type Target = Settings;

    fn deref(&self) -> &Settings { self.0 }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) { self.0.resolving.clear(); }
}

/// An advertising event that ended without a connection.
#[derive(Clone, Copy)]
struct Pass {
    /// The enable of the advertising it counts towards.
    #[cfg(feature = "extended-advertising")]
    run:     Run,
    /// When it started.
    started: At,
}

/// What ended a sleep between two advertising events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Woken {
    /// The host changed the advertising: the next pass reads it again.
    Changed,
    /// The next event is due.
    Due,
    /// A flash owner asked the link layer to park.
    Maintenance,
}

/// The sleep between two advertising events and the flash maintenance it
/// serves, replaceable for tests.
trait Pause {
    /// Parks the radio while flash maintenance is requested.
    async fn service(&mut self);
    /// Sleeps towards the next event until it is due or something
    /// interrupts the sleep.
    async fn sleep(&mut self) -> Woken;
}

/// The sleep of the link layer task between two advertising events, which
/// ends at `wake`.
struct Between<'task, 'radio, 'clock> {
    /// The link layer's clock.
    clock:  &'task mut Clock<'clock>,
    /// The radio, parked for flash maintenance.
    radio:  &'task mut Radio<'radio>,
    /// The host's state.
    shared: &'task Shared,
    /// When the sleep ends.
    wake:   At,
}

impl Pause for Between<'_, '_, '_> {
    async fn service(&mut self) {
        maintenance::service(self.clock, self.radio).await;
        // The service suspends the progress deadline, as at the loop's top.
        health::checkpoint(15);
    }

    async fn sleep(&mut self) -> Woken {
        let mut woken = Woken::Due;
        let interrupt = async {
            woken = match select(self.shared.changed(), maintenance::requested()).await {
                Either::First(()) => Woken::Changed,
                Either::Second(()) => Woken::Maintenance,
            };
        };
        if self.clock.sleep_until(self.wake, interrupt).await { Woken::Due } else { woken }
    }
}

/// Sleeps to the next advertising event after `pass`, or reports the end
/// of the advertising if the event was the last of its limits. Returns
/// false if the advertising changed meanwhile.
async fn after_event(settings: Taken<'_>, pass: Pass, between: &mut Between<'_, '_, '_>) -> bool {
    let next = pass.started.after(interval(&settings).await);
    let high_duty = settings.kind.is_high_duty();
    #[cfg(feature = "extended-advertising")]
    let length = Micros(settings_event_us(&settings));
    // The sleep, up to an advertising interval, needs no key of the
    // resolving list; the next pass takes the host's again.
    drop(settings);
    // The sleep returns `SETUP_US` early, for a radio start the timer
    // triggers; advertising starts when it returns, so it sleeps that much
    // longer to keep the advertising interval. High duty cycle directed
    // advertising keeps the early start instead: its events must be at most
    // 3.75 ms apart, which the loop's own time would otherwise exceed.
    #[cfg(not(feature = "extended-advertising"))]
    let wake = if high_duty { next } else { next.after(SETUP) };
    #[cfg(feature = "extended-advertising")]
    let wake = match between.shared.advertising_event_sent(pass.run) {
        Err(end) => {
            report_end(end, between.shared).await;
            return true;
        },
        Ok(_) if high_duty => next,
        Ok(deadline) => {
            let now = between.clock.now();
            let left = deadline.map(|at| at.saturating_duration_since(Instant::now()).as_micros().saturating_cast());
            wake_within(next, left.map(|micros| now.after(Micros(micros))), length)
        },
    };
    between.wake = wake;
    sleep_between_events(between).await
}

/// Starts an advertising event of `settings` within the advertising's
/// limits: returns the enable it counts towards, or reports the end of the
/// advertising and returns `None` if the event would not end within its
/// duration.
#[cfg(feature = "extended-advertising")]
async fn begin_event(settings: &Settings, shared: &Shared) -> Option<Run> {
    let length = Duration::from_micros(u64::from(settings_event_us(settings)));
    match shared.begin_advertising_event(Instant::now(), length) {
        Ok(run) => Some(run),
        Err(end) => {
            report_end(end, shared).await;
            None
        },
    }
}

/// Ends high duty cycle directed advertising after its time. `since` is
/// when the advertising was enabled. Returns true if it ended.
async fn check_limits(settings: &Settings, since: &mut Option<Instant>, shared: &Shared) -> bool {
    let started = *since.get_or_insert_with(Instant::now);
    if !settings.kind.is_high_duty() || started.elapsed() < HIGH_DUTY_DURATION {
        return false;
    }
    *since = None;
    shared.stop_advertising();
    report_end(Event::AdvertisingTimeout, shared).await;
    true
}

/// Completes a reset of the host: stops the radio and the clock first.
fn finish_reset(radio: &mut Radio<'_>, clock: &mut Clock<'_>, shared: &Shared) {
    radio.disable();
    clock.pause();
    shared.complete_reset();
}

/// Reports `end`, the end of advertising without a connection, to the host,
/// unless a reset comes first, which it then passes on.
async fn report_end(end: Event, shared: &Shared) {
    if matches!(select(shared.push_event(end), shared.reset_requested()).await, Either::Second(())) {
        shared.signal_reset();
    }
}

/// Sleeps to the next advertising event, serving flash maintenance on the
/// way: a flash owner waits at most for the park, not for the rest of an
/// advertising interval. A sleep a maintenance request cut short goes on to
/// the same event, so the advertising interval holds, and only a change of
/// the advertising counts as one: high duty cycle directed advertising keeps
/// its time limit however often flash is written meanwhile. Returns true if
/// the event is due, false if the advertising changed.
async fn sleep_between_events<P>(pause: &mut P) -> bool
where
    P: Pause,
{
    loop {
        match pause.sleep().await {
            Woken::Changed => return false,
            Woken::Due => return true,
            // A wake that a request left after it was served makes the
            // service return at once.
            Woken::Maintenance => pause.service().await,
        }
    }
}

/// Time until the next advertising event. The random delay comes from the
/// RNG interrupt while other tasks run.
async fn interval(settings: &Settings) -> Micros {
    if settings.kind.is_high_duty() {
        return HIGH_DUTY_INTERVAL_US;
    }
    let mut jitter: [u8; 2] = [0; 2];
    rng::fill_async(&mut jitter).await;
    Micros(settings.interval.saturating_add(u32::from(u16::from_le_bytes(jitter)).strict_rem(ADV_DELAY_MAX_US)))
}

/// Publishes the PHY of a link that starts after an `AUX_CONNECT_REQ`, the
/// secondary channel's both ways, and logs how it starts. Call it after the
/// link was recorded as connected, which resets the PHY to LE 1M.
#[cfg(feature = "extended-advertising")]
fn start_after_aux(setup: Setup, shared: &Shared) {
    shared.set_phys(setup.phy.hci(), setup.phy.hci());
    #[cfg(not(feature = "coded-phy"))]
    info!("connection from AUX_CONNECT_REQ: window +{} us, csa2, phy {}M", setup.window_delay_us, setup.phy.hci());
    #[cfg(feature = "coded-phy")]
    info!(
        "connection from AUX_CONNECT_REQ: window +{} us, csa2, phy {} (HCI: 1 LE 1M, 2 LE 2M, 3 LE Coded)",
        setup.window_delay_us,
        setup.phy.hci()
    );
}

/// When the sleep after an advertising event ends: [`SETUP`] after `next`,
/// the next event's start, as the sleep returns that much early. An event
/// `length` long that would not end by `end`, the end of the advertising's
/// duration, does not start: the sleep then lasts until `end`, after which
/// the next pass ends the advertising (Core, Vol 4, Part E, 7.8.56). Zephyr's
/// `ull_adv_done` (`ull_adv.c`) ends the set at once after the last event
/// that starts within the duration; here it stays enabled for the whole
/// duration the host set.
#[cfg(feature = "extended-advertising")]
const fn wake_within(next: At, end: Option<At>, length: Micros) -> At {
    match end {
        Some(at) if !next.after(length).reached_by(at) => at.after(SETUP),
        _ => next.after(SETUP),
    }
}

/// Runs the link layer forever.
///
/// With `SLOT_GUARD` it checks after each connection event whether the radio
/// received into a buffer it was to send from, and counts it
/// ([`crate::link::Counters::slot_overruns`]): for a firmware that reads the
/// count, such as a build with its debug port open. Without it that check is
/// not built.
#[inline]
pub async fn run<const SLOT_GUARD: bool>(radio: &mut Radio<'_>, clock: &mut Clock<'_>, shared: &Shared) -> ! {
    let mut rx = PacketBuffer::ZERO;
    let mut since = None;
    let mut counters = Counters::new();
    loop {
        health::checkpoint(15);
        maintenance::service(clock, radio).await;
        health::checkpoint(15);
        if shared.take_reset() {
            finish_reset(radio, clock, shared);
        }
        shared.refresh_private_address();
        #[cfg(not(feature = "extended-advertising"))]
        let mut current = shared.advertising();
        #[cfg(feature = "extended-advertising")]
        let mut current = shared.renewed_advertising().await;
        // Used in place, so the one copy with the keys is the one wiped.
        let Some(settings) = current.as_mut().map(Taken) else {
            since = None;
            clock.pause();
            health::suspend();
            select(shared.changed(), maintenance::requested()).await;
            continue;
        };
        if check_limits(&settings, &mut since, shared).await {
            continue;
        }
        #[cfg(feature = "extended-advertising")]
        let Some(run) = begin_event(&settings, shared).await else { continue };
        clock.resume_now().await;
        let (started, event) = advertiser::event(radio, clock, &settings, &mut counters, &mut rx);
        counters.log();
        let Some(Accepted { end, request, setup }) = event else {
            let pass = Pass {
                #[cfg(feature = "extended-advertising")]
                run,
                started,
            };
            let mut between = Between { clock: &mut *clock, radio: &mut *radio, shared, wake: started };
            if !after_event(settings, pass, &mut between).await {
                since = None;
            }
            continue;
        };
        shared.set_connected(true);
        radio.set_access_address(request.access_address);
        radio.set_crc_init(request.crc_init);
        let mut connection = Connection::new(&request, end, setup);
        #[cfg(not(feature = "coded-phy"))]
        connection.set_preferred_phys(shared.preferred_phys());
        #[cfg(feature = "coded-phy")]
        connection.set_preferred_phys(shared.preferred_phys_on(setup.phy));
        #[cfg(feature = "nrf52833")]
        connection.set_max_power(shared.max_power());
        connection.set_suggested_length(shared.suggested_length());
        #[cfg(feature = "coded-phy")]
        connection.set_coding(shared.coding());
        let central = request.central();
        let mut shown = central.address;
        shown.reverse();
        info!("central {=[u8; 6]:02X} random {}", shown, central.random);
        #[cfg(feature = "extended-advertising")]
        start_after_aux(setup, shared);
        let params = ConnectionParams::new(request.interval, request.latency, request.timeout);
        let answered = (request.sca, settings.kind.is_directed());
        let addresses = (central, settings.resolve(central), settings.own, settings.own_generated());
        let epoch = shared.set_info(addresses, params, answered);
        // The link needs no key of the resolving list.
        drop(settings);
        connection.notify(Event::Connected(epoch), shared);
        since = None;
        let (ended, stats) = connection.run::<SLOT_GUARD>(radio, clock, &mut rx, shared).await;
        info!(
            "connection ended: {} events, {} missed, {} crc errors, {} packets",
            stats.events, stats.missed, stats.crc_errors, stats.received
        );
        #[cfg(feature = "defmt")]
        stats.log_answers(defmt::intern!("connection ended"));
        if matches!(ended, Ended::Reset) {
            finish_reset(radio, clock, shared);
            continue;
        }
        // The host gets the retained events and every packet the link
        // acknowledged before it learns that the link ended.
        if !connection.flush_after_disconnect(shared).await
            || matches!(select(shared.acl_in_drained(), shared.reset_requested()).await, Either::Second(()))
        {
            finish_reset(radio, clock, shared);
            continue;
        }
        let Some(how) = ended.link_end() else { continue };
        let reason = how.reason();
        shared.set_connected(false);
        if matches!(
            select(shared.push_event(Event::Disconnected(reason)), shared.reset_requested()).await,
            Either::Second(())
        ) {
            finish_reset(radio, clock, shared);
        }
    }
}

#[cfg(test)] mod tests;
