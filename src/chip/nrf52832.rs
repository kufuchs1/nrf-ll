//! What the nRF52832 alone needs: the radio fix of its revision (anomalies
//! 102, 106 and 107, or 182, by nrfx's errata table) and the workaround
//! of anomaly 192, whose registers its product specification does not
//! document, the turnaround timing of Zephyr's Nordic HAL for this chip, its
//! transmit power levels and its 8-bit TIFS register.

use super::{Codes, RadioFix};
use crate::radio::Phy;
use embassy_nrf::pac::RADIO;

/// Register of the workaround for nRF52832 anomaly 192: the RC oscillator's
/// frequency can be off by more than 500 ppm after a calibration during
/// which the CPU slept.
pub const ANOMALY_192: Option<usize> = Some(0x4000_0C34);
/// Transmit power levels in dBm, lowest first: every TXPOWER setting of the
/// nRF52832 PAC, -40 dBm and -20 to +4 dBm, but for -30 dBm, which the PAC
/// marks as deprecated and documents as -40 dBm. Zephyr's
/// `hal_radio_tx_power_floor` for this chip (`radio_nrf52832.h`) skips it
/// too, and its `hal_radio_tx_power_min_get` gives -40 dBm.
pub const LEVELS_DBM: [i8; 9] = [-40, -20, -16, -12, -8, -4, 0, 3, 4];
/// The radio fix by part and revision code, which [`super::radio_trim`]
/// applies once the radio is powered ([`radio_fix`]).
pub const RADIO_FIX: Option<RadioFix> = Some(radio_fix);
/// The workaround for anomalies 102, 106 and 107: bit 0 of `0x4000_1774`
/// cleared and bit 24 set, as Zephyr's `hal_radio_reset`
/// (`radio_nrf52832.h`) writes it.
const WORKAROUND_102_106_107: (usize, u32, u32) = (0x4000_1774, 1, 0x0100_0000);
/// The enable bit of the silicon fix that anomaly 182 leaves off: bit 10 of
/// `0x4000_173C`, as nrfx's `SystemInit` (`system_nrf52.c`) sets it.
const FIX_182: (usize, u32, u32) = (0x4000_173C, 0, 1_u32.strict_shl(10));

/// No HFXO debounce register: the nRF52832's crystal reports its start
/// after a time the chip fixes.
pub const HFXO_DEBOUNCE: Option<(usize, u32)> = None;

/// Logs nothing more at boot: the nRF52832 has neither the nRF52833's
/// debounce register nor its anomaly 246.
#[cfg(feature = "defmt")]
pub const fn log_registers() {}

/// The radio fix of the chip with the codes `codes` ([`Codes`]): the
/// register, the bits to clear and the bits to set, or `None`, exactly as
/// nrfx's errata checks for the nRF52832 (`nrf52_erratas.h`) choose. Every
/// check finds an nRF52832 only with the part code 0x06; by the revision code
/// then:
///
/// - Code 0x03: none of anomalies 102, 106, 107 and 182, and nothing to write.
/// - Codes 0x04 and 0x05: anomaly 102 (PAYLOAD and END may not come after
///   ADDRESS), and on 0x05 also 106 (a higher CRC error rate for some access
///   addresses) and 107 (an immediate address match for access addresses whose
///   most significant bits are 0x00): the workaround Zephyr's `hal_radio_reset`
///   (`radio_nrf52832.h`) writes, gated on `nrf52_errata_102`, `_106` or `_107`
///   ([`WORKAROUND_102_106_107`]).
/// - Codes 0x06, 0x07 and every other, as `nrf52_errata_182` defaults to true:
///   the silicon fixes those anomalies, but anomaly 182 ("Fixes for anomalies
///   #102, #106, and #107 do not take effect") leaves the fix off until its
///   enable bit is set, which nrfx's `SystemInit` does, gated on
///   `nrf52_errata_182` ([`FIX_182`]).
///
/// Where the FICR's part word is erased, the checks of anomalies 102, 106
/// and 107 take both codes from the ROM table ([`Codes::RomTable`]) and the
/// check of anomaly 182 finds no nRF52832: the workaround on codes 0x04 and
/// 0x05, and nothing on every other. Any other part code gets nothing.
///
/// No `SystemInit` runs under Embassy, and embassy-nrf writes neither
/// register.
#[inline]
#[must_use = "the fix is only chosen"]
const fn radio_fix(codes: Codes) -> Option<(usize, u32, u32)> {
    match codes {
        Codes::Ficr { part: 0x06, revision: 0x03 } => None,
        Codes::Ficr { part: 0x06, revision: 0x04 | 0x05 } | Codes::RomTable { part: 0x06, revision: 0x04 | 0x05 } => {
            Some(WORKAROUND_102_106_107)
        },
        Codes::Ficr { part: 0x06, revision: _ } => Some(FIX_182),
        Codes::Ficr { part: _, revision: _ } | Codes::RomTable { part: _, revision: _ } => None,
    }
}

/// Time in ns from RXEN until the receiver is ready on `phy`, with the fast
/// ramp-up: 40 us on LE 1M and LE 2M, the fast ramp-up of the product
/// specification. Zephyr's `radio_nrf52832.h` has 40.3 us on both
/// (`HAL_RADIO_NRF52832_RXEN_RXIDLE_RX_1M_FAST_NS` and `_2M_FAST_NS` 40300,
/// "40.1 + 0.2"), which with the transmit chain rounds up to the same 41 us
/// of the turnaround ([`crate::radio::Phy::listen_offset_us`]).
#[inline]
#[must_use = "the time is only computed"]
pub const fn rx_ready_ns(phy: Phy) -> u32 {
    match phy {
        Phy::M1 | Phy::M2 => 40_000,
    }
}

/// Delay of the receive chain in ns on `phy`, from the last bit on air to
/// the radio's END event, as in Zephyr's Nordic HAL (`radio_nrf52832.h`):
/// `HAL_RADIO_NRF52832_RX_CHAIN_DELAY_1M_NS` 9400 and
/// `HAL_RADIO_NRF52832_RX_CHAIN_DELAY_2M_NS` 5450 ("5.0 + 0.45").
#[inline]
#[must_use = "the delay is only computed"]
pub const fn rx_chain_ns(phy: Phy) -> u32 {
    match phy {
        Phy::M1 => 9400,
        Phy::M2 => 5450,
    }
}

/// Sets the radio's interframe space to `us`: TIFS has eight bits on the
/// nRF52832.
#[inline]
pub fn set_tifs(us: u8) { RADIO.tifs().write(|w| w.set_tifs(us)); }

/// Time in ns from TXEN until the first bit of the packet is on air on
/// `phy`, with the fast ramp-up, as in Zephyr's Nordic HAL
/// (`radio_nrf52832.h`): `HAL_RADIO_NRF52832_TXEN_TXIDLE_TX_1M_FAST_NS` 41050
/// ("40.1 + 0.95") and `HAL_RADIO_NRF52832_TXEN_TXIDLE_TX_2M_FAST_NS` 40000
/// ("40.1 - 0.1").
#[inline]
#[must_use = "the time is only computed"]
pub const fn tx_ready_ns(phy: Phy) -> u32 {
    match phy {
        Phy::M1 => 41_050,
        Phy::M2 => 40_000,
    }
}

#[cfg(test)]
mod tests {
    use super::{Codes, LEVELS_DBM, radio_fix};
    use crate::{chip::txpower, radio::Phy};
    use embassy_nrf::pac::radio::vals::Txpower;

    /// nrfx's table for the nRF52832 (`nrf52_erratas.h`): with the part code
    /// 0x06 in the FICR, nothing on revision code 0x03, Zephyr's workaround
    /// for anomalies 102, 106 and 107 on 0x04 and 0x05, and the anomaly 182
    /// enable bit on 0x06, 0x07 and every later code, as `nrf52_errata_182`
    /// defaults to true.
    #[test]
    fn each_revision_code_gets_the_radio_fix_of_nrfx_s_errata_table() {
        let ficr = |revision| radio_fix(Codes::Ficr { part: 0x06, revision });
        assert_eq!(ficr(0x03), None);
        for revision in [0x04, 0x05] {
            assert_eq!(ficr(revision), Some((0x4000_1774, 0x01, 0x0100_0000)), "{revision:#04x}");
        }
        for revision in [0x06, 0x07, 0x08, 0xFFFF_FFFF] {
            assert_eq!(ficr(revision), Some((0x4000_173C, 0, 0x400)), "{revision:#04x}");
        }
    }

    /// nrfx's checks find an nRF52832 only with the part code 0x06: another
    /// part code in the FICR gets nothing on every revision code. With the
    /// FICR's part word erased, the codes from the ROM table give the
    /// workaround on revision codes 0x04 and 0x05 and nothing else, as the
    /// check of anomaly 182 then finds no nRF52832.
    #[test]
    fn only_the_part_code_of_the_nrf52832_gets_a_radio_fix() {
        for part in [0x00, 0x05, 0x07, 0xFFFF_FFFF] {
            for revision in [0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xFFFF_FFFF] {
                assert_eq!(radio_fix(Codes::Ficr { part, revision }), None, "{part:#04x} {revision:#04x}");
            }
        }
        for revision in [0x04, 0x05] {
            let codes = Codes::RomTable { part: 0x06, revision };
            assert_eq!(radio_fix(codes), Some((0x4000_1774, 0x01, 0x0100_0000)), "{revision:#04x}");
            assert_eq!(radio_fix(Codes::RomTable { part: 0x05, revision }), None, "{revision:#04x}");
        }
        for revision in [0x00, 0x03, 0x06, 0x07, 0x0F] {
            assert_eq!(radio_fix(Codes::RomTable { part: 0x06, revision }), None, "{revision:#04x}");
        }
    }

    #[test]
    fn turnaround_offsets_match_nrf52832_hal_timing_vectors() {
        assert_eq!(Phy::M2.response_offset_us(Phy::M1), 101);
        assert_eq!(Phy::M1.response_offset_us(Phy::M2), 103);
        assert_eq!(Phy::M1.response_offset_us(Phy::M1), 100);
        assert_eq!(Phy::M2.response_offset_us(Phy::M2), 105);
        // Ready 8 us before the earliest packet: 150 - 41 - 8.
        assert_eq!(Phy::M1.listen_offset_us(), 101);
        assert_eq!(Phy::M2.listen_offset_us(), 101);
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
            Txpower::Pos3dBm,
            Txpower::Pos4dBm,
        ];
        assert_eq!(LEVELS_DBM.len(), settings.len());
        for (&level, setting) in LEVELS_DBM.iter().zip(settings) {
            assert!(txpower(level) == setting, "{level} dBm is not the PAC's setting");
        }
    }
}
