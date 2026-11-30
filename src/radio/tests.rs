//! The PHYs' values in the link layer's fields and their times on air, and
//! the turnarounds of a connection event.
//!
//! The turnarounds run the generic [`turn`] over stand-ins of the hardware,
//! which model it: the nRF52 timer with its PPI channel in or outside its
//! self-disabling group, and the nRF51's shortcuts. What sets the hardware
//! up is checked only on the target, not here: the group and FORK that
//! `switch_timer::init` gives channel 5, and the calls of `Radio::turn` in
//! `Connection::respond` and `Connection::start_answer`.

#[cfg(feature = "coded-phy")]
use super::{CODED_ADDRESS_US, Coding};
use super::{PHY_2M, Phy, Switching, Turn, Turnaround, turn};
use core::slice::Iter;

/// An empty PDU on LE 1M on the air.
const EMPTY_US: u32 = 80;
/// From the receiver's start to the END of the central's empty PDU on LE 1M,
/// one interframe space after ours: 150 us and its 80 us on the air.
const RX_END_US: u32 = T_IFS_US + EMPTY_US - RXEN_US;
/// When the stand-in's turnaround timer enables the radio after the END of
/// our packet: the receiver's start on LE 1M, about 100 us
/// (`Phy::listen_offset_us`).
const RXEN_US: u32 = 100;
/// The interframe space, from a packet's END to the start of the next.
const T_IFS_US: u32 = 150;
/// From our answer's start to its END: an empty PDU on LE 1M.
const TX_END_US: u32 = T_IFS_US + EMPTY_US - TXEN_US;
/// When it enables the radio after the END of the central's packet: our
/// answer's start, about 110 us (`Phy::response_offset_us`).
const TXEN_US: u32 = 110;

/// How often the compare of the stand-in's turnaround timer enables the
/// radio for one arming.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Enables {
    /// Once: channel 5 is alone in its self-disabling group, which its
    /// compare disables, the link layer's PPI group 4.
    Once,
    /// At every compare: channel 5 outside any group.
    Repeatedly,
}

/// A stand-in for the radio and the nRF52 chips' turnaround timer through a
/// connection event of empty PDUs on LE 1M, in microseconds.
///
/// An armed turnaround starts the timer at the END of the packet under way,
/// and its compare enables the radio, once while the PPI channel sits in its
/// self-disabling group ([`Enables::Once`]): the next END starts the timer
/// again, whose compare then enables nothing, or without the group the same
/// again.
/// Arming stops the timer and clears its compare. Each arming takes the CPU
/// time of `delays`, before it and between it and its check: a CPU held up
/// by an interrupt.
struct Air<'delays> {
    /// The timer's offset while a turnaround is armed, which an END then
    /// starts: channel 4.
    armed:    Option<u32>,
    /// Time of the timer's compare, once an END started it.
    compare:  Option<u32>,
    /// The compare event, until a wait took it.
    compared: bool,
    /// The CPU time before each arming and between it and its check.
    delays:   Iter<'delays, (u32, u32)>,
    /// What the timer's compare enables: channel 5.
    enable:   Option<Turnaround>,
    /// How often it does for one arming.
    enables:  Enables,
    /// The END event, until a wait or the reception's preparation took it.
    end:      bool,
    /// Time of the END of the packet on the air.
    end_at:   Option<u32>,
    /// Whether a wait without a bound found nothing that would end it.
    hung:     bool,
    /// The time.
    now:      u32,
    /// The packets of the central received and our packets sent.
    packets:  (u32, u32),
    /// When the radio was stopped.
    stopped:  Option<u32>,
}

impl<'delays> Air<'delays> {
    /// The radio receiving the central's first packet, which ends at 230 us,
    /// with the turnaround to answer it armed.
    fn new(delays: &'delays [(u32, u32)]) -> Self {
        Self {
            armed:    Some(TXEN_US),
            compare:  None,
            compared: false,
            delays:   delays.iter(),
            enable:   Some(Turnaround::Transmit),
            enables:  Enables::Once,
            end:      false,
            end_at:   Some(RX_END_US.strict_add(RXEN_US)),
            hung:     false,
            now:      0,
            packets:  (1, 0),
            stopped:  None,
        }
    }

    /// The time of the next END or compare.
    fn next_event(&self) -> Option<u32> {
        match (self.end_at, self.compare) {
            (Some(end), Some(compare)) => Some(end.min(compare)),
            (end, compare) => end.or(compare),
        }
    }

    /// Lets the time run to `until`, with the ENDs and the compares on the
    /// way.
    fn run_to(&mut self, until: u32) {
        while let Some(at) = self.next_event().filter(|&at| at <= until) {
            self.step(at);
        }
        self.now = self.now.max(until);
    }

    /// Lets the time run until `event` holds. Returns whether it did, or
    /// false once nothing would make it.
    fn run_until(&mut self, event: fn(&Self) -> bool) -> bool {
        while !event(self) {
            let Some(at) = self.next_event() else { return false };
            self.step(at);
        }
        true
    }

    /// Takes the END or the compare at `at`.
    fn step(&mut self, at: u32) {
        self.now = at;
        if self.end_at == Some(at) {
            self.end_at = None;
            self.end = true;
            self.compare = self.armed.map(|offset| at.strict_add(offset));
            return;
        }
        self.compare = None;
        self.compared = true;
        let enable = if self.enables == Enables::Once { self.enable.take() } else { self.enable };
        match enable {
            Some(Turnaround::Receive) => {
                self.end_at = Some(at.strict_add(RX_END_US));
                self.packets.0 = self.packets.0.strict_add(1);
            },
            Some(Turnaround::Transmit) => {
                self.end_at = Some(at.strict_add(TX_END_US));
                self.packets.1 = self.packets.1.strict_add(1);
            },
            Some(Turnaround::None) | None => {},
        }
    }

    /// The same stand-in with channel 5 outside any group, as the link layer
    /// had it before group 4: each END restarts the timer, whose compare
    /// enables the radio again.
    fn without_group(delays: &'delays [(u32, u32)]) -> Self {
        Self { enables: Enables::Repeatedly, ..Self::new(delays) }
    }
}

impl Switching for Air<'_> {
    fn arm_turnaround(&mut self, turnaround: Turnaround) {
        let (before, after) = self.delays.next().copied().unwrap_or_default();
        self.run_to(self.now.strict_add(before));
        self.compare = None;
        self.compared = false;
        self.armed = match turnaround {
            Turnaround::None => None,
            Turnaround::Receive => Some(RXEN_US),
            Turnaround::Transmit => Some(TXEN_US),
        };
        self.enable = self.armed.and(Some(turnaround));
        self.run_to(self.now.strict_add(after));
    }

    fn armed_in_time(&self) -> bool { !self.end }

    fn await_switch(&mut self) -> bool {
        let switched = self.run_until(|air| air.compared);
        self.compared = false;
        switched
    }

    fn stop(&mut self) {
        self.stopped = Some(self.now);
        self.armed = None;
        self.enable = None;
        self.compare = None;
        self.end_at = None;
    }
}

/// What the exchange does with a stand-in besides the turnarounds.
trait Exchange: Switching {
    /// Clears the END event, as the reception's preparation does
    /// (`Radio::rearm_receive`).
    fn clear_end(&mut self);
    /// Sleeps until the radio ends a packet, and clears the END event, as
    /// `Radio::wait_end` does, without a bound.
    fn wait_end(&mut self);
}

impl Exchange for Air<'_> {
    fn clear_end(&mut self) { self.end = false; }

    fn wait_end(&mut self) {
        if !self.run_until(|air| air.end) {
            self.hung = true;
        }
        self.end = false;
    }
}

/// A stand-in for the nRF51's radio through a connection event of empty PDUs
/// on LE 1M, in microseconds: its own turnaround through the shortcuts.
///
/// The END of a packet disables the radio, and the shortcut set at that
/// moment enables it again: to send, which ramps up and starts our packet
/// one interframe space later, or to receive, which hears the central's
/// packet one interframe space after ours (the central sends only after
/// ours). Stopping the radio cuts a ramp-up short. Each arming takes the CPU
/// time of `delays`, before it and between it and its check.
struct Shortcuts<'delays> {
    /// The CPU time before each arming and between it and its check.
    delays:   Iter<'delays, (u32, u32)>,
    /// The DISABLED event, until a wait took it.
    disabled: bool,
    /// The END event, until a wait or the reception's preparation took it.
    end:      bool,
    /// Whether a wait without a bound found nothing that would end it.
    hung:     bool,
    /// The time.
    now:      u32,
    /// The packet on the air or ramping up: its start, its END and whether
    /// it is ours.
    packet:   Option<(u32, u32, bool)>,
    /// The packets of the central and ours, counted once they ramp up.
    ramped:   (u32, u32),
    /// What the DISABLED event enables.
    short:    Turnaround,
    /// When the radio was stopped.
    stopped:  Option<u32>,
}

impl<'delays> Shortcuts<'delays> {
    /// The radio receiving the central's first packet, which ends at 230 us,
    /// with the shortcut to answer it set.
    fn new(delays: &'delays [(u32, u32)]) -> Self {
        Self {
            delays:   delays.iter(),
            disabled: false,
            end:      false,
            hung:     false,
            now:      0,
            packet:   Some((T_IFS_US, T_IFS_US.strict_add(EMPTY_US), false)),
            ramped:   (1, 0),
            short:    Turnaround::Transmit,
            stopped:  None,
        }
    }

    /// The packets of the central received and our packets sent: those that
    /// started by now.
    fn packets(&self) -> (u32, u32) {
        match self.packet {
            Some((start, _, true)) if start > self.now => (self.ramped.0, self.ramped.1.strict_sub(1)),
            Some((start, _, false)) if start > self.now => (self.ramped.0.strict_sub(1), self.ramped.1),
            _ => self.ramped,
        }
    }

    /// Lets the time run to `until`, with the ENDs on the way.
    fn run_to(&mut self, until: u32) {
        while let Some((_, end, ours)) = self.packet.filter(|&(_, end, _)| end <= until) {
            self.now = end;
            self.end = true;
            self.disabled = true;
            let next = end.strict_add(T_IFS_US);
            self.packet = match self.short {
                Turnaround::Transmit => Some((next, next.strict_add(EMPTY_US), true)),
                // The central answers ours only.
                Turnaround::Receive if ours => Some((next, next.strict_add(EMPTY_US), false)),
                Turnaround::Receive | Turnaround::None => None,
            };
            if let Some((_, _, next_ours)) = self.packet {
                if next_ours {
                    self.ramped.1 = self.ramped.1.strict_add(1);
                } else {
                    self.ramped.0 = self.ramped.0.strict_add(1);
                }
            }
        }
        self.now = self.now.max(until);
    }

    /// Lets the time run until `event` holds. Returns whether it did, or
    /// false once no packet would make it.
    fn run_until(&mut self, event: fn(&Self) -> bool) -> bool {
        while !event(self) {
            let Some((_, end, _)) = self.packet else { return false };
            self.run_to(end);
        }
        true
    }
}

impl Switching for Shortcuts<'_> {
    fn arm_turnaround(&mut self, turnaround: Turnaround) {
        let (before, after) = self.delays.next().copied().unwrap_or_default();
        self.run_to(self.now.strict_add(before));
        self.short = turnaround;
        self.run_to(self.now.strict_add(after));
    }

    /// Before the END and the DISABLED of the packet under way, as
    /// `switch_tifs::in_time` has it.
    fn armed_in_time(&self) -> bool { !self.end && !self.disabled }

    fn await_switch(&mut self) -> bool {
        let switched = self.run_until(|radio| radio.disabled);
        self.disabled = false;
        switched
    }

    fn stop(&mut self) {
        self.stopped = Some(self.now);
        self.short = Turnaround::None;
        // A ramp-up stops before its packet starts, which then is not sent.
        self.ramped = self.packets();
        self.packet = None;
    }
}

impl Exchange for Shortcuts<'_> {
    fn clear_end(&mut self) { self.end = false; }

    fn wait_end(&mut self) {
        if !self.run_until(|radio| radio.end) {
            self.hung = true;
        }
        self.end = false;
    }
}

/// Runs the turnarounds of a connection event over `air` as
/// `Connection::exchange` does, with more data on both sides, for at most
/// `exchanges` answers. Returns the first turnaround not in time, or
/// [`Turn::InTime`] if every exchange went on.
fn exchange<Model>(air: &mut Model, exchanges: u32) -> Turn
where
    Model: Exchange,
{
    air.wait_end();
    for _ in 0..exchanges {
        // After our answer, which the turnaround before started: on the nRF51
        // in `Connection::respond`, on the nRF52 chips in `start_answer`.
        let after_answer = turn(air, Turnaround::Receive);
        if after_answer != Turn::InTime {
            return after_answer;
        }
        air.wait_end();
        // The reception's preparation clears the END of our answer.
        air.clear_end();
        let to_answer = turn(air, Turnaround::Transmit);
        if to_answer != Turn::InTime {
            return to_answer;
        }
        air.wait_end();
    }
    Turn::InTime
}

/// The vectors of the time on air: an empty PDU, and 27 octets of payload
/// with a MIC, the default data length's 328 us on LE 1M.
/// LE 2M is the nRF52 chips' alone.
#[test]
fn only_the_nrf52_chips_have_le_2m() {
    assert_eq!(PHY_2M, cfg!(feature = "_nrf52"));
}

#[test]
fn the_time_on_air_of_le_1m_and_le_2m_follows_the_octets() {
    assert_eq!(Phy::M1.pdu_us(2), 80);
    assert_eq!(Phy::M1.pdu_us(2 + 27 + 4), 328);
    assert_eq!(Phy::M2.pdu_us(2), 44);
    assert_eq!(Phy::M2.pdu_us(2 + 27 + 4), 168);
    // 251 octets and a MIC: 2120 us on LE 1M, the longest time of LE 1M.
    assert_eq!(Phy::M1.pdu_us(2 + 251 + 4), 2120);
}

#[test]
fn the_link_layer_values_of_le_1m_and_le_2m() {
    assert!(Phy::from_bits(1) == Some(Phy::M1));
    assert!(Phy::from_power(1) == Some(Phy::M1));
    assert_eq!([Phy::M1.bit(), Phy::M1.hci(), Phy::M1.power_bit()], [1, 1, 1]);
    assert!(!Phy::M1.is_coded());
    // Two bits at once, no bit, and the reserved bits name no PHY.
    for bits in [0, 3, 8, 0x80] {
        assert!(Phy::from_bits(bits).is_none());
    }
    if cfg!(feature = "nrf51") {
        assert!(Phy::from_bits(2).is_none());
    } else {
        assert!(Phy::from_bits(2) == Some(Phy::M2));
        assert_eq!([Phy::M2.bit(), Phy::M2.hci(), Phy::M2.power_bit()], [2, 2, 2]);
    }
}

#[cfg(not(feature = "coded-phy"))]
#[test]
fn without_le_coded_its_bit_and_power_values_name_no_phy() {
    assert!(Phy::from_bits(4).is_none());
    assert!(Phy::from_power(3).is_none());
    assert!(Phy::from_power(4).is_none());
}

/// The vectors of Zephyr's `pdu.h` and of the specification's data length
/// limits: an empty PDU takes 720 us with S=8, 27 octets with a MIC
/// `PDU_DC_PAYLOAD_TIME_MIN_CODED`, 2704 us, and 958 us with S=2, and 251
/// octets with a MIC `PDU_DC_PAYLOAD_TIME_MAX_CODED`, 17040 us.
#[cfg(feature = "coded-phy")]
#[test]
fn the_time_on_air_of_le_coded_follows_the_coding() {
    assert_eq!(CODED_ADDRESS_US, 80 + 256 + 16 + 24);
    assert_eq!(Phy::CodedS8.pdu_us(2), 720);
    assert_eq!(Phy::CodedS2.pdu_us(2), 462);
    assert_eq!(Phy::CodedS8.pdu_us(2 + 27 + 4), 2704);
    assert_eq!(Phy::CodedS2.pdu_us(2 + 27 + 4), 958);
    assert_eq!(Phy::CodedS8.pdu_us(2 + 251 + 4), 17_040);
    assert_eq!(Phy::CodedS2.pdu_us(2 + 251 + 4), 4542);
    for phy in [Phy::CodedS8, Phy::CodedS2] {
        assert_eq!(phy.address_offset_us(), 376);
    }
}

/// LE Coded is bit 2 of a PHY bit field and HCI's PHY 3, and its codings
/// are the power control's PHYs 3 and 4 and bits 2 and 3 of its reports
/// (Core, Vol 6, Part B, 2.4.2.31 and 2.4.2.33).
#[cfg(feature = "coded-phy")]
#[test]
fn the_link_layer_values_of_le_coded() {
    assert!(Phy::from_bits(4) == Some(Phy::CodedS8));
    assert!(Phy::from_bits(5).is_none());
    assert!(Phy::from_power(3) == Some(Phy::CodedS8));
    assert!(Phy::from_power(4) == Some(Phy::CodedS2));
    assert!(Phy::from_power(5).is_none());
    for phy in [Phy::CodedS8, Phy::CodedS2] {
        assert!(phy.is_coded());
        assert_eq!([phy.bit(), phy.hci()], [4, 3]);
    }
    assert_eq!([Phy::CodedS8.power_bit(), Phy::CodedS2.power_bit()], [4, 8]);
    assert!(Phy::coded(Coding::S2) == Phy::CodedS2);
    assert!(Phy::CodedS8.with_coding(Coding::S2) == Phy::CodedS2);
    assert!(Phy::CodedS2.with_coding(Coding::S8) == Phy::CodedS8);
    assert!(Phy::M2.with_coding(Coding::S2) == Phy::M2);
}

/// Turnarounds armed in time carry the event on, also with the CPU held up
/// short of the packets' ends.
#[test]
fn turnarounds_armed_in_time_carry_the_exchange_on() {
    let mut air = Air::new(&[(100, 0); 8]);
    assert_eq!(exchange(&mut air, 4), Turn::InTime);
    assert!(!air.hung && air.stopped.is_none());
    assert_eq!(air.packets, (5, 4));
}

/// A turnaround to answer that the CPU arms only once the central's packet
/// ended ends the event with the radio stopped and that packet unanswered,
/// instead of waiting for a compare that never comes.
#[test]
fn a_turnaround_to_answer_armed_after_the_central_s_packet_ended_ends_the_event() {
    // The answer to the first packet is armed in time, and the CPU then held
    // up past the second packet's end, 130 us after the receiver's start.
    let delays = [(0, 0), (RX_END_US.strict_add(20), 0)];
    let mut air = Air::new(&delays);
    assert_eq!(exchange(&mut air, 4), Turn::Late);
    assert!(!air.hung, "the exchange waited for a turnaround that never came");
    assert!(air.stopped.is_some());
    assert_eq!(air.packets, (2, 1), "the late packet is not answered");
    air.run_to(air.now.strict_add(1000));
    assert_eq!(air.packets, (2, 1));
}

/// An END that comes just after the arming started the timer, but the check
/// sees it: the radio is stopped before the timer's compare sends anything.
#[test]
fn an_end_just_after_the_arming_sends_nothing() {
    let delays = [(0, 0), (RX_END_US.strict_sub(1), 2)];
    let mut air = Air::new(&delays);
    assert_eq!(exchange(&mut air, 4), Turn::Late);
    assert!(!air.hung && air.stopped.is_some());
    air.run_to(air.now.strict_add(1000));
    assert_eq!(air.packets, (2, 1));
}

/// A turnaround to receive armed only once our answer ended stops the
/// radio: the event ends as without more data.
#[test]
fn a_turnaround_to_receive_armed_after_our_answer_ended_ends_the_event() {
    let delays = [(TX_END_US.strict_add(20), 0)];
    let mut air = Air::new(&delays);
    assert_eq!(exchange(&mut air, 4), Turn::Late);
    assert!(!air.hung && air.stopped.is_some());
    assert_eq!(air.packets, (1, 1));
}

/// The END of our answer restarts the timer of the turnaround that started
/// it. With channel 5 in its self-disabling group that compare enables
/// nothing, so a CPU held up past it sends no second answer, also for the
/// last answer of an event; without the group it sent our answer again
/// before the late arming could stop it. The stand-in's group is a model:
/// that `switch_timer::init` puts channel 5 in group 4 is checked only on
/// the target.
#[test]
fn the_turnaround_timer_enables_the_radio_once_per_arming() {
    let delays = [(TX_END_US.strict_add(TXEN_US).strict_add(20), 0)];
    for turnaround in [Turnaround::Receive, Turnaround::None] {
        let mut air = Air::new(&delays);
        air.wait_end();
        assert_eq!(turn(&mut air, turnaround), Turn::Late);
        air.run_to(air.now.strict_add(1000));
        assert_eq!(air.packets, (1, 1), "a second answer went out");
        let mut repeating = Air::without_group(&delays);
        repeating.wait_end();
        assert_eq!(turn(&mut repeating, turnaround), Turn::Late);
        assert_eq!(repeating.packets, (1, 2));
    }
}

/// A turnaround whose compare does not come, as none was armed before the
/// packet that ended, stops the radio rather than waiting for it.
#[test]
fn a_turnaround_that_does_not_come_stops_the_radio() {
    let mut air = Air::new(&[]);
    air.armed = None;
    air.enable = None;
    air.wait_end();
    assert_eq!(turn(&mut air, Turnaround::Receive), Turn::NotStarted);
    assert!(!air.hung && air.stopped.is_some());
    assert_eq!(air.packets, (1, 0));
}

/// On the nRF51 too, turnarounds set in time carry the event on.
#[test]
fn the_nrf51_s_shortcuts_set_in_time_carry_the_exchange_on() {
    let mut air = Shortcuts::new(&[(100, 0); 8]);
    assert_eq!(exchange(&mut air, 4), Turn::InTime);
    assert!(!air.hung && air.stopped.is_none());
    assert_eq!(air.packets(), (5, 4));
}

/// On the nRF51 a turnaround to receive set only once our answer ended
/// comes after the shortcut to send started ramping up a second packet: the
/// radio is stopped at once, before that packet starts, and the event ends.
#[test]
fn the_nrf51_s_turnaround_to_receive_set_after_our_answer_ended_sends_no_second_packet() {
    let delays = [(T_IFS_US.strict_add(EMPTY_US).strict_add(20), 0)];
    let mut air = Shortcuts::new(&delays);
    assert_eq!(exchange(&mut air, 4), Turn::Late);
    air.run_to(air.now.strict_add(1000));
    assert!(!air.hung && air.stopped.is_some());
    assert_eq!(air.packets(), (1, 1), "a second packet of ours went out");
}

/// The same for the last answer of an event, after which no turnaround
/// follows.
#[test]
fn the_nrf51_s_last_answer_set_after_it_ended_sends_no_second_packet() {
    let delays = [(T_IFS_US.strict_add(EMPTY_US).strict_add(20), 0)];
    let mut air = Shortcuts::new(&delays);
    air.wait_end();
    assert_eq!(turn(&mut air, Turnaround::None), Turn::Late);
    air.run_to(air.now.strict_add(1000));
    assert!(air.stopped.is_some());
    assert_eq!(air.packets(), (1, 1), "a second packet of ours went out");
}

/// On the nRF51 a turnaround to answer set only once the central's packet
/// ended ends the event, instead of waiting for an END of ours that never
/// comes; one whose END comes just after it sends nothing either.
#[test]
fn the_nrf51_s_turnaround_to_answer_set_late_ends_the_event() {
    let central_end = T_IFS_US.strict_add(EMPTY_US);
    for delays in [[(0, 0), (central_end.strict_add(20), 0)], [(0, 0), (central_end.strict_sub(1), 2)]] {
        let mut air = Shortcuts::new(&delays);
        assert_eq!(exchange(&mut air, 4), Turn::Late);
        air.run_to(air.now.strict_add(1000));
        assert!(!air.hung, "the exchange waited for an END that never came");
        assert!(air.stopped.is_some());
        assert_eq!(air.packets(), (2, 1), "the late packet is not answered");
    }
}
