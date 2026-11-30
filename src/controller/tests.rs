//! Tests of the link layer task's handling of the advertising settings.

use super::*;
use crate::pdu::Peer;
use core::{future::ready, slice::Iter};

/// A sleep between two advertising events that ends as scripted, counting
/// the services of flash maintenance.
struct Scripted<'script> {
    /// What ends each sleep, in order.
    script:   Iter<'script, Woken>,
    /// How often flash maintenance was served.
    services: u32,
    /// How often the sleep began.
    sleeps:   u32,
}

impl Pause for Scripted<'_> {
    async fn service(&mut self) { self.services = ready(self.services.strict_add(1)).await; }

    async fn sleep(&mut self) -> Woken {
        self.sleeps = self.sleeps.strict_add(1);
        ready(self.script.next().copied().unwrap_or(Woken::Due)).await
    }
}

#[test]
fn the_task_s_copy_of_the_resolving_list_is_overwritten_after_its_pass() {
    let mut current = Some(Settings::new());
    if let Some(settings) = current.as_mut() {
        assert!(settings.resolving.add_keys(Peer::new([1, 2, 3, 4, 5, 6], false), [0x11; 16], [0x22; 16]));
    }
    let Some(settings) = current.as_mut().map(Taken) else { return };
    // The pass reads the keys through it.
    assert_eq!(settings.resolving.local_key(Peer::new([0; 6], false), false), Some([0x22; 16]));
    drop(settings);
    assert!(current.is_some_and(|left| left.resolving.is_empty()));
}

/// Runs the sleep to the next advertising event over `script`. Returns
/// whether the event came due, the services and the sleeps.
fn sleep_over(script: &[Woken]) -> (bool, u32, u32) {
    use core::{
        future::Future as _,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    let mut pause = Scripted { script: script.iter(), services: 0, sleeps: 0 };
    let due = match pin!(sleep_between_events(&mut pause)).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(due) => due,
        Poll::Pending => return (false, u32::MAX, u32::MAX),
    };
    (due, pause.services, pause.sleeps)
}

/// A flash request during the sleep between two advertising events is
/// served at once, and the sleep then goes on to the same event: it is due
/// as planned, so neither the interval nor the time limit of high duty cycle
/// directed advertising starts again.
#[test]
fn a_flash_request_while_advertising_is_served_before_the_next_event() {
    assert_eq!(sleep_over(&[Woken::Maintenance]), (true, 1, 2));
    // Requested over and over, as by the writes of one store.
    assert_eq!(sleep_over(&[Woken::Maintenance; 5]), (true, 5, 6));
    // Without one, the sleep lasts to the event.
    assert_eq!(sleep_over(&[]), (true, 0, 1));
}

/// Only a change of the advertising ends the sleep before its event, also
/// one that comes after a flash request.
#[test]
fn a_change_of_the_advertising_ends_the_sleep() {
    assert_eq!(sleep_over(&[Woken::Changed]), (false, 0, 1));
    assert_eq!(sleep_over(&[Woken::Maintenance, Woken::Changed]), (false, 1, 2));
}

/// The sleep after an advertising event lasts to the next event, unless that
/// event would not end within the advertising's duration: then it lasts to
/// the end of the duration, also across the wrap of the clock.
#[cfg(feature = "extended-advertising")]
#[test]
fn the_sleep_ends_with_the_duration_before_an_event_that_would_outlast_it() {
    let length = Micros(3000);
    for next in [At(1_000_000), At(u32::MAX - 1000)] {
        assert_eq!(wake_within(next, None, length), next.after(SETUP));
        // An event that ends with the duration is slept to.
        assert_eq!(wake_within(next, Some(next.after(length)), length), next.after(SETUP));
        assert_eq!(wake_within(next, Some(next.after(Micros(9000))), length), next.after(SETUP));
        // One that would end after it is not.
        let short = next.after(Micros(2999));
        assert_eq!(wake_within(next, Some(short), length), short.after(SETUP));
        let before = next.before(Micros(500_000));
        assert_eq!(wake_within(next, Some(before), length), before.after(SETUP));
    }
}
