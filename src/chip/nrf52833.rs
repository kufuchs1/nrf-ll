//! What the nRF52833 alone needs: the turnaround timing of Zephyr's Nordic
//! HAL for this chip, a longer allowance for the receiver's ready time on LE
//! 2M, its transmit power levels up to +8 dBm, its 10-bit TIFS register and
//! its crystal's debounce time, and none of the nRF52832's workarounds that
//! write undocumented registers.
//!
//! Its timing comes from Zephyr's `radio_nrf52833.h`
//! (zephyrproject-rtos/zephyr, commit
//! 02f236e1206013b780c522f4edc47badbaeb2a62), whose constants Zephyr
//! describes as "based on empirical measurements and sniffer logs"; this
//! crate has not measured them. [`super::TX_CHAIN_NS`] serves both chips.
//! The receiver's ready time is the product specification's on LE 1M, and
//! on LE 2M, where the specification gives none, an allowance of 100 us
//! ([`rx_ready_ns`]).
//!
//! # Errata
//!
//! Which errata apply to the nRF52833 comes from Nordic's nrfx
//! (`bsp/stable/mdk/nrf52/nrf52_erratas.h`, release v4.7.1), which lists each
//! erratum for the chips and revisions it concerns, and their subjects from
//! Nordic's errata document for the nRF52833 (Revision 2, anomalies 20 to
//! 279) and Nordic's code that works around them. None of them concerns
//! receiving or sending on LE 1M or LE 2M, nor the turnaround between the
//! two.
//!
//! - **182** ("RADIO: Fixes for anomalies #102, #106, and #107 do not take
//!   effect", nrfx `system_nrf52.c`), **102**, **106** and **107**: nRF52832
//!   only. [`RADIO_FIX`] is `None`, so [`super::radio_trim`] writes nothing
//!   here, as Zephyr's `hal_radio_reset` for this chip ("Nothing to be done for
//!   this target").
//! - **192** (the RC oscillator after a calibration, nrfx
//!   `nrfx_clock_lfclk.c`): nRF52832 only. [`ANOMALY_192`] is `None`, so
//!   [`super::set_calibration_workaround`] writes nothing here.
//! - **201** (HFCLKSTARTED may come twice, nrfx `nrfx_clock_hfclk.c`) and
//!   **179** (an RTC compare event may come twice): nRF52832 only. The link
//!   layer's self-disabling PPI channels guard against both, and stay on the
//!   nRF52833, where they do no harm.
//! - **78** (TIMER: the STOP task leaves the timer drawing current, which nrfx
//!   avoids with SHUTDOWN, `doc/errata.dox`): applies. TIMER0 and TIMER1 are
//!   shut down as on the nRF52832.
//! - **36** ("CLOCK: Some registers are not reset when expected", nrfx
//!   `system_nrf52.c`: `EVENTS_DONE`, `EVENTS_CTTO`, `CTIV`): applies. The
//!   calibration clears `EVENTS_DONE` before it starts one, and the link layer
//!   uses neither the calibration timer nor its event.
//! - **66** ("TEMP: Linearity specification not met with default settings",
//!   nrfx `system_nrf52.c`): applies. embassy-nrf's `init` loads the TEMP
//!   coefficients from FICR on every nRF52.
//! - **20** (RTC registers invalid after the RTC was idle): applies.
//!   embassy-nrf's `init` starts the low frequency clock and waits for it
//!   before an RTC is used, as the workaround does.
//! - **225** (the RSSI depends on the temperature; Nordic's 802.15.4 driver,
//!   hal_nordic `nrf_802154_rssi.c`, corrects a sample by +3 dB at -30 °C or
//!   below down to -3 dB at 85 °C, and -4 dB above): applies, not corrected.
//!   Zephyr's Bluetooth controller does not correct it either; the power
//!   control's 12 dB between stepping down and up absorbs a few dB, and
//!   `Link::rssi` reports the uncorrected value.
//! - The radio's others: **228** (no interrupt for the SYNC event, which the
//!   link layer does not take), **245** (a wrong CRC with `SKIPADDR` set to
//!   include the address; `Radio::new` writes `Skip`), **248** (`DTX` of
//!   MODECNF0 read back; [`super::fast_ramp_up`] writes it and only `RU` is
//!   read), **258** and **263** (PHYEND and the CCM with direction finding,
//!   which the link layer does not use), **267** (the 802.15.4 energy
//!   detection) and **243** and **279** (LE Coded alone, which only the feature
//!   `coded-phy` uses; their workarounds are still to be checked for it).
//!   Configuration **255** is for an external front-end module, which the link
//!   layer does not drive.
//! - **87** (the CPU woken from System ON Idle after the FPU was used): the
//!   link layer does no float arithmetic, which Clippy's `float_arithmetic`
//!   denies, so it leaves no FPU exception pending.
//! - Outside the link layer: the other errata with an nRF52833 branch in nrfx
//!   concern peripherals this crate does not use, according to nrfx's
//!   `doc/errata.dox`, the errata document and the code that works around them:
//!   I2S (55, 170, 194, 196), GPIO and GPIOTE (173, 210), TWIM (219), PWM
//!   (183), SAADC (212, 237, 241, 252, 266), NFCT (190, 218), USBD (187, 211,
//!   223, 268), SPIS (271), NVMC (233), the debugger's access to the flash
//!   (176, 184, 251), RESETREAS (136) and the system (246, which the firmware
//!   works around).
//! - Not in the errata document of Revision 2: 236, which nrfx has for the
//!   first revision alone, and 250 and 259, which nrfx lists for the nRF52833.

use super::RadioFix;
use crate::radio::Phy;
#[cfg(feature = "defmt")]
use core::ptr::{read_volatile, with_exposed_provenance};
use embassy_nrf::pac::RADIO;

/// The register the errata document's workaround for anomaly 246 writes,
/// which the firmware applies; only logged here ([`log_registers`]).
#[cfg(feature = "defmt")]
const ANOMALY_246: usize = 0x4007_AC84;

/// No radio fix on any revision: anomaly 182 and the anomalies 102, 106 and
/// 107 it covers are nRF52832 errata, and the registers their fixes write
/// are not documented for the nRF52833. Zephyr's `hal_radio_reset` for this
/// chip (`radio_nrf52833.h`) writes nothing either.
pub const RADIO_FIX: Option<RadioFix> = None;
/// No workaround for anomaly 192: it is an nRF52832 erratum, and the
/// register its workaround writes is not documented for the nRF52833.
pub const ANOMALY_192: Option<usize> = None;
/// Transmit power levels in dBm, lowest first: every TXPOWER setting of the
/// nRF52833 PAC, -40 dBm and -20 to +8 dBm, but for -30 dBm, which the PAC
/// marks as deprecated and documents as -40 dBm. Zephyr's
/// `hal_radio_tx_power_floor` for this chip skips it too ("The -30 dBm power
/// level is deprecated so ignore it!").
///
/// Above +4 dBm the radio needs supply headroom, and the product's
/// regulatory approval has to cover the power: the power control stays at or
/// below [`crate::power_control::CEILING_DBM`] until the firmware raises the
/// ceiling.
pub const LEVELS_DBM: [i8; 14] = [-40, -20, -16, -12, -8, -4, 0, 2, 3, 4, 5, 6, 7, 8];

/// CLOCK `HFXODEBOUNCE` and the value [`super::crystal_debounce`] writes to
/// it before each start of the crystal: `Db1024us`, 1024 us, where the
/// register resets to 256 us (nRF52833 Product Specification v1.5,
/// 5.4.3.22). The crystal's start event comes the debounce time after its
/// power-up; the specification recommends 256 us for crystals of 1.6 x 2.0
/// mm and larger and 1024 us for 1.6 x 1.2 mm and smaller, and a start
/// event before the crystal settled leaves the radio off frequency for the
/// first packets. The crystal of a board is not known here, and the longer
/// time is right for every size: it only delays the start event, which the
/// adaptive crystal lead follows ([`super::CRYSTAL_LEAD_RANGE_US`], up to
/// 1500 us). The register must not change while the crystal starts, so it
/// is written while the crystal is stopped.
pub const HFXO_DEBOUNCE: Option<(usize, u32)> = Some((0x4000_0528, 0x40));

/// Time in ns from RXEN until the receiver is ready on `phy`, with the fast
/// ramp-up, that the timing allows for.
///
/// On LE 1M 40 us, `tRXEN,FAST,BLE,1M` of the nRF52833 Product
/// Specification (v1.5, 6.18.16.8). Zephyr's `radio_nrf52833.h` has 40.3 us
/// (`HAL_RADIO_NRF52833_RXEN_RXIDLE_RX_1M_FAST_NS` 40300, "40.1 + 0.2"),
/// which with the transmit chain rounds up to the same 41 us of the
/// turnaround ([`crate::radio::Phy::listen_offset_us`]).
///
/// On LE 2M an allowance of 100 us, not a measurement: the product
/// specification gives the fast ramp-up on LE 1M alone and no ready time on
/// LE 2M at all, and Zephyr's 40.3 us on LE 2M (`_2M_FAST_NS` 40300) is its
/// own empirical value. With 40 us, the nRF52832's, a device on hardware
/// never received an `AUX_CONNECT_REQ` on LE 2M, the one reception that follows
/// a packet of ours by one interframe space with its turnaround timed to the
/// microsecond, while every reception after a timed start with tens of
/// microseconds to spare and every reception on LE 1M worked. With 100 us
/// the turnaround on LE 2M enables the receiver 41 us after the END of our
/// packet, well after the transmitter is disabled (`tTXDIS,BLE,2M` 4 us), so
/// that a ready time up to 100 us still has the receiver ready before the
/// earliest packet; a connection's receive window on LE 2M opens 60 us
/// earlier than on LE 1M. A receiver ready sooner only listens longer, at
/// the radio's receive current. The READY time the connection and the
/// advertiser log is the measurement to replace it with.
#[cfg_attr(
    feature = "coded-phy",
    doc = "",
    doc = "On LE Coded 40 us, as on LE 1M: Zephyr's `HAL_RADIO_NRF52833_RXEN_RXIDLE_RX_S8_FAST_NS` and \
           `_S2_FAST_NS` 40300 round the same way."
)]
#[inline]
#[must_use = "the time is only computed"]
pub const fn rx_ready_ns(phy: Phy) -> u32 {
    match phy {
        Phy::M1 => 40_000,
        Phy::M2 => 100_000,
        #[cfg(feature = "coded-phy")]
        Phy::CodedS8 | Phy::CodedS2 => 40_000,
    }
}

/// Logs, once at boot, CLOCK `HFXODEBOUNCE` (0x40 for 1024 us, see
/// [`HFXO_DEBOUNCE`]) and the register of the firmware's workaround for
/// anomaly 246 ("System: Intermittent extra current consumption when going
/// to sleep", Nordic's errata document for the nRF52833, Revision 2), which
/// the link layer does not apply: 2 once the firmware's workaround ran. The
/// register is read, never written, here.
#[cfg(feature = "defmt")]
pub fn log_registers() {
    // SAFETY: CLOCK `HFXODEBOUNCE`, a word-aligned register; reading it has
    // no effect.
    let debounce = HFXO_DEBOUNCE.map(|(address, _)| unsafe { read_volatile(with_exposed_provenance::<u32>(address)) });
    // SAFETY: the word-aligned register the errata document's workaround for
    // anomaly 246 writes; reading it has no effect.
    let anomaly_246 = unsafe { read_volatile(with_exposed_provenance::<u32>(ANOMALY_246)) };
    info!("nRF52833: HFXODEBOUNCE {}, anomaly 246 register {=u32:#x}", debounce, anomaly_246);
}

/// Delay of the receive chain in ns on `phy`, from the last bit on air to
/// the radio's END event, as in Zephyr's Nordic HAL (`radio_nrf52833.h`):
/// `HAL_RADIO_NRF52833_RX_CHAIN_DELAY_1M_NS` 9400 ("9.4") and
/// `HAL_RADIO_NRF52833_RX_CHAIN_DELAY_2M_NS` 5000 ("5.0"). Not measured on
/// an nRF52833.
#[cfg_attr(
    feature = "coded-phy",
    doc = "",
    doc = "On LE Coded `HAL_RADIO_NRF52833_RX_CHAIN_DELAY_S8_NS` 29600 (\"29.6\") and \
           `HAL_RADIO_NRF52833_RX_CHAIN_DELAY_S2_NS` 24600, whose comment says \"19.6\" and whose `_S2_US` is 25 \
           (\"ceil(19.6)\"): the value is taken, as Zephyr's timing uses it, and which of the two is right is to \
           be measured. The END event of a packet on LE Coded comes this long after its last bit on air, TERM2 \
           included, as Zephyr times its turnarounds from END on this chip without direction finding \
           (`HAL_RADIO_IFS_EVENTS_END` in `radio_nrf5_resources.h`, whose comment calls PHYEND without a constant \
           tone extension \"generated in the same instant as EVENTS_END\")."
)]
#[inline]
#[must_use = "the delay is only computed"]
pub const fn rx_chain_ns(phy: Phy) -> u32 {
    match phy {
        Phy::M1 => 9400,
        Phy::M2 => 5000,
        #[cfg(feature = "coded-phy")]
        Phy::CodedS8 => 29_600,
        #[cfg(feature = "coded-phy")]
        Phy::CodedS2 => 24_600,
    }
}

/// Sets the radio's interframe space to `us`: TIFS has ten bits on the
/// nRF52833.
#[inline]
pub fn set_tifs(us: u8) { RADIO.tifs().write(|w| w.set_tifs(u16::from(us))); }

/// Time in ns from TXEN until the first bit of the packet is on air on
/// `phy`, with the fast ramp-up, as in Zephyr's Nordic HAL
/// (`radio_nrf52833.h`): `HAL_RADIO_NRF52833_TXEN_TXIDLE_TX_1M_FAST_NS`
/// 40900 ("40.1 + 0.8") and `HAL_RADIO_NRF52833_TXEN_TXIDLE_TX_2M_FAST_NS`
/// 40000 ("40.1 - 0.1"). Not measured on an nRF52833.
#[cfg_attr(
    feature = "coded-phy",
    doc = "",
    doc = "On LE Coded `HAL_RADIO_NRF52833_TXEN_TXIDLE_TX_S8_FAST_NS` and `_S2_FAST_NS` 42300 (\"40.1 + 2.2\")."
)]
#[inline]
#[must_use = "the time is only computed"]
pub const fn tx_ready_ns(phy: Phy) -> u32 {
    match phy {
        Phy::M1 => 40_900,
        Phy::M2 => 40_000,
        #[cfg(feature = "coded-phy")]
        Phy::CodedS8 | Phy::CodedS2 => 42_300,
    }
}

#[cfg(test)]
mod tests {
    use super::{ANOMALY_192, LEVELS_DBM, RADIO_FIX};
    use crate::{chip::txpower, radio::Phy};
    use embassy_nrf::pac::radio::vals::Txpower;

    #[test]
    fn no_nrf52832_workaround_writes_an_undocumented_register() {
        assert!(RADIO_FIX.is_none());
        assert!(ANOMALY_192.is_none());
    }

    /// Against the nRF52832, only the answer on LE 1M to a packet received
    /// on LE 2M moves, by 1 us: 40.9 us ready time and 5.0 us receive chain
    /// round to 46 us instead of 47. The receiver on LE 2M is enabled 60 us
    /// earlier, for its ready time of up to 100 us.
    #[test]
    fn turnaround_offsets_match_nrf52833_hal_timing_vectors() {
        assert_eq!(Phy::M2.response_offset_us(Phy::M1), 101);
        assert_eq!(Phy::M1.response_offset_us(Phy::M2), 104);
        assert_eq!(Phy::M1.response_offset_us(Phy::M1), 100);
        assert_eq!(Phy::M2.response_offset_us(Phy::M2), 105);
        // Ready 8 us before the earliest packet: 150 - 41 - 8, and on LE 2M
        // 150 - 101 - 8.
        assert_eq!(Phy::M1.listen_offset_us(), 101);
        assert_eq!(Phy::M2.listen_offset_us(), 41);
    }

    /// The answer to a packet on LE Coded, after its coding: 42.3 us ready
    /// time on LE Coded and 29.6 us receive chain after S=8 round to 72 us,
    /// after S=2 24.6 us to 67 us. An answer on LE 1M or LE 2M to a packet on
    /// LE Coded takes their ready times. The receiver is ready as on LE 1M.
    #[cfg(feature = "coded-phy")]
    #[test]
    fn turnaround_offsets_on_le_coded_follow_the_received_coding() {
        for tx in [Phy::CodedS8, Phy::CodedS2] {
            assert_eq!(tx.response_offset_us(Phy::CodedS8), 78);
            assert_eq!(tx.response_offset_us(Phy::CodedS2), 83);
            assert_eq!(tx.listen_offset_us(), 101);
        }
        // 40.9 + 29.6 = 70.5 rounds to 71; 40.0 + 24.6 = 64.6 to 65.
        assert_eq!(Phy::M1.response_offset_us(Phy::CodedS8), 79);
        assert_eq!(Phy::M2.response_offset_us(Phy::CodedS2), 85);
        // 42.3 + 9.4 = 51.7 rounds to 52.
        assert_eq!(Phy::CodedS8.response_offset_us(Phy::M1), 98);
    }

    /// A decryption on LE Coded starts at 125 kbit/s, the rate of S=8.
    #[cfg(feature = "coded-phy")]
    #[test]
    fn the_ccm_decrypts_le_coded_at_the_rate_of_s8() {
        use super::super::datarate;
        use embassy_nrf::pac::ccm::vals::{Datarate, Mode};
        assert!(datarate(Mode::Decryption, Phy::CodedS8) == Datarate::_125kbps);
        assert!(datarate(Mode::Decryption, Phy::CodedS2) == Datarate::_125kbps);
        assert!(datarate(Mode::Decryption, Phy::M1) == Datarate::_1mbit);
        assert!(datarate(Mode::Decryption, Phy::M2) == Datarate::_2mbit);
    }

    /// An encryption runs ahead of the packet at the fastest rate on every
    /// PHY, as in Zephyr's `radio_ccm_ext_tx_pkt_set`; a decryption at the
    /// rate of the packet.
    #[test]
    fn the_ccm_seals_at_2_mbit_on_every_phy() {
        use super::super::datarate;
        use embassy_nrf::pac::ccm::vals::{Datarate, Mode};
        assert!(datarate(Mode::Encryption, Phy::M1) == Datarate::_2mbit);
        assert!(datarate(Mode::Encryption, Phy::M2) == Datarate::_2mbit);
        assert!(datarate(Mode::Decryption, Phy::M1) == Datarate::_1mbit);
        #[cfg(feature = "coded-phy")]
        assert!(datarate(Mode::Encryption, Phy::CodedS8) == Datarate::_2mbit);
        #[cfg(feature = "coded-phy")]
        assert!(datarate(Mode::Encryption, Phy::CodedS2) == Datarate::_2mbit);
    }

    #[test]
    fn the_levels_leave_out_the_deprecated_minus_30_dbm() {
        assert!(!LEVELS_DBM.contains(&-30));
        assert_eq!(LEVELS_DBM.first(), Some(&-40));
        assert_eq!(LEVELS_DBM.last(), Some(&8));
    }

    /// The register takes the level in dBm, so the power control's own
    /// compile-time check cannot tell a level the radio lacks from one it
    /// has; this compares each level with the PAC's TXPOWER settings.
    #[test]
    fn every_level_is_a_txpower_setting_of_the_pac() {
        let settings = [
            Txpower::Neg40dBm,
            Txpower::Neg20dBm,
            Txpower::Neg16dBm,
            Txpower::Neg12dBm,
            Txpower::Neg8dBm,
            Txpower::Neg4dBm,
            Txpower::_0dBm,
            Txpower::Pos2dBm,
            Txpower::Pos3dBm,
            Txpower::Pos4dBm,
            Txpower::Pos5dBm,
            Txpower::Pos6dBm,
            Txpower::Pos7dBm,
            Txpower::Pos8dBm,
        ];
        assert_eq!(LEVELS_DBM.len(), settings.len());
        for (&level, setting) in LEVELS_DBM.iter().zip(settings) {
            assert!(txpower(level) == setting, "{level} dBm is not the PAC's setting");
        }
    }
}
