//! Register code of the nRF52832 and the nRF52833: the fast ramp-up, LE 2M,
//! the radio's S1 byte in RAM, the CCM's extended length mode and the AMLI
//! RAM priorities, which both chips share.
//!
//! Where the chips differ, the module of the chip built for (`variant`)
//! holds what differs, and the functions here apply it: the errata
//! workarounds, the radio's turnaround timing, the transmit power
//! levels and the width of the TIFS register.
//!
//! The nRF52833 PAC has fields and registers the nRF52832 lacks in the
//! peripherals the link layer drives. Each keeps a value that gives the
//! nRF52832's behaviour:
//!
//! - RADIO PCNF0: `CILEN`, `TERMLEN`, `CRCINC` and the second bit of `PLEN` are
//!   0 after `Radio::new` writes the register, which is LE 1M and LE 2M without
//!   a length field that counts the CRC; [`set_phy`] and [`set_packet_layout`]
//!   modify the register and keep them. With the feature `coded-phy`,
//!   [`set_phy`] writes `PLEN`, `CILEN` and `TERMLEN` for LE Coded and clears
//!   `CILEN` and `TERMLEN` for the other PHYs.
//! - RADIO CRCCNF: `SKIPADDR` has two bits, and `Radio::new` writes `Skip`.
//! - RADIO SHORTS: the shortcuts the nRF52832 lacks stay 0, as every write of
//!   the register leaves them.
//! - RADIO TIFS: ten bits, see [`set_tifs`].
//! - CCM MODE: `DATARATE` has two bits, and [`ccm_mode`] writes 2M for an
//!   encryption on every PHY; 1M, 2M or, with the feature `coded-phy`, 125
//!   kbit/s for a decryption.
//! - CCM `RATEOVERRIDE`: written only with the feature `coded-phy`, with 500
//!   kbit/s before a decryption on LE Coded.
//! - CCM `MAXPACKETSIZE` and `HEADERMASK`: never written, so they keep their
//!   reset values. `HEADERMASK` masks NESN, SN and MD out of the MIC, as BLE
//!   requires: Zephyr's `radio.c` writes 0xE3 for data PDUs and calls it the
//!   reset value. `MAXPACKETSIZE` is expected to reset to 251 octets, the value
//!   nrfx's workaround of nRF52840 erratum 103 restores and the one Zephyr's
//!   `radio.c` derives from a MAXLEN of 255; the nRF52833's product
//!   specification has not been checked for it. nrf-pac's `Default` for these
//!   registers is 0, not the reset value, so they must not be written with
//!   `write`.
//! - CCM ERROR: the nRF52833 PAC calls the event deprecated. The link layer
//!   only clears it and counts an operation without it as complete, which holds
//!   whether the event comes or not.
//! - CLOCK `HFXODEBOUNCE`: 1024 us on the nRF52833 before every start of the
//!   crystal ([`crystal_debounce`]); the crystal's start event comes after that
//!   debounce time, and the adaptive crystal lead ([`CRYSTAL_LEAD_US`]) absorbs
//!   it.

/// What the nRF52832 alone needs.
#[cfg(feature = "nrf52832")]
#[path = "nrf52832.rs"]
mod variant;
/// What the nRF52833 alone needs.
#[cfg(feature = "nrf52833")]
#[path = "nrf52833.rs"]
mod variant;

use crate::{
    clock::RC_PPM,
    radio::{LENGTH_BITS, Phy},
};
use core::ptr::{read_volatile, with_exposed_provenance, with_exposed_provenance_mut, write_volatile};
#[cfg(feature = "defmt")]
use embassy_nrf::pac::FICR;
#[cfg(feature = "coded-phy")]
use embassy_nrf::pac::ccm::vals::Rateoverride;
use embassy_nrf::pac::{
    CCM,
    PPI,
    RADIO,
    TEMP,
    ccm::vals::{Datarate, Length, Mode as CcmMode},
    radio::vals::{Dtx, Mode, Plen, Ru, S1incl, Txpower},
};

/// Length of the coding indicator in bits, in RADIO PCNF0 on LE Coded:
/// Zephyr's `radio_pkt_configure` writes 2.
#[cfg(feature = "coded-phy")]
const CODED_CILEN: u8 = 2;
/// Length of the TERM field in bits, in RADIO PCNF0 on LE Coded: Zephyr's
/// `radio_pkt_configure` writes 3, the three bits of TERM1 and TERM2.
#[cfg(feature = "coded-phy")]
const CODED_TERMLEN: u8 = 3;
/// The AMLI RAM priority registers and the priorities Zephyr writes to them
/// on the nRF52832 and the nRF52833 (`hal_radio_ram_prio_setup` in
/// `radio_nrf52832.h` and `radio_nrf52833.h`, zephyrproject-rtos/zephyr,
/// commit add26c03d61f469481fefca6256da82a3aff831a, the same on both): one
/// word per bus master from `0x4000_0E00`, with a priority field per RAM block,
/// 0 the highest. The radio and the CCM get the highest on every block, every
/// other master the lowest, `0xFFFF_FFFF`.
const AMLI_RAMPRI: [(usize, u32); 14] = [
    (0x4000_0E00, u32::MAX), // CPU0
    (0x4000_0E04, u32::MAX), // SPIS1
    (0x4000_0E08, 0),        // RADIO
    (0x4000_0E0C, u32::MAX), // ECB
    (0x4000_0E10, 0),        // CCM
    (0x4000_0E14, u32::MAX), // AAR
    (0x4000_0E18, u32::MAX), // SAADC
    (0x4000_0E1C, u32::MAX), // UARTE
    (0x4000_0E20, u32::MAX), // SERIAL0
    (0x4000_0E24, u32::MAX), // SERIAL2
    (0x4000_0E28, u32::MAX), // NFCT
    (0x4000_0E2C, u32::MAX), // I2S
    (0x4000_0E30, u32::MAX), // PDM
    (0x4000_0E34, u32::MAX), // PWM
];
/// FICR word that nrfx's errata checks read as `var1`, the part code, on
/// every nRF52 chip (`nrf52_erratas.h`): 0x06 on the nRF52832, and erased
/// (`0xFFFF_FFFF`) on the earliest nRF52832 samples, whose errata checks
/// read the ROM table instead ([`ROM_PART`], [`ROM_REVISION`]).
const PART: usize = 0x1000_0130;
/// FICR word that nrfx's errata checks read as `var2`, the revision code,
/// beside [`PART`]: [`variant::RADIO_FIX`] chooses by both.
const REVISION: usize = 0x1000_0134;
/// ROM table word whose low byte nrfx's checks of anomalies 102, 106 and
/// 107 read as the part code where [`PART`] is erased.
const ROM_PART: usize = 0xF000_0FE0;
/// ROM table word whose bits 4 to 7 nrfx's checks of anomalies 102, 106
/// and 107 read as the revision code where [`PART`] is erased.
const ROM_REVISION: usize = 0xF000_0FE8;
/// Time the high frequency crystal gets to start before TIMER0 restarts, at
/// first: the nRF52832's 32 MHz crystal typically starts in about 360 us.
/// The nRF52833 starts the same way, from the same lead; its crystal's start
/// time has not been measured.
pub const CRYSTAL_LEAD_US: u32 = 800;
/// Bounds of the crystal lead time.
pub const CRYSTAL_LEAD_RANGE_US: (u32, u32) = (300, 1500);
/// Largest advertising channel payload the radio accepts: as on the data
/// channels, which takes in the longest `AUX_ADV_IND` of extended
/// advertising.
pub const ADV_MAXLEN: u8 = MAX_PAYLOAD;
/// Busy-wait iterations for a decryption to finish after the packet end,
/// about 250 us at 64 MHz.
pub const DECRYPT_WAIT: u32 = 2000;
/// Busy-wait iterations for sealing a PDU, whose key stream the CCM
/// generates first: about 3 ms at 64 MHz and at least 8 cycles an iteration,
/// against about 1.1 ms for the longest seal, 258 octets (header, 251
/// octets of payload, MIC) at the 2 Mbit/s [`ccm_mode`] encrypts at, after
/// the key stream.
pub const SEAL_WAIT: u32 = 24_000;
/// Whether host data queued while the crystal started for an event, after
/// the sleep before it stopped listening for the host, is still prepared
/// once TIMER0 restarted, within the [`crate::clock::SETUP_US`] before the
/// radio's start: a plain preparation takes a few microseconds at 64 MHz,
/// the radio's setup after it about as long. A seal takes longer, the key
/// stream and 4 us an octet at 2 Mbit/s ([`ccm_mode`]): about 190 us for 27
/// octets of payload, about 1.1 ms for 251. One that runs past the radio's
/// start makes the start late, which counts as a missed event, and the PDU
/// goes out at the next.
pub const PREPARE_AFTER_RESTART: bool = true;
/// Whether the next PDU is prepared, and sealed, while our answer goes out,
/// so that one connection event carries several PDUs of ours. A plain
/// preparation takes a few microseconds at 64 MHz, well within our packet
/// and the interframe space after it. A seal takes as long as
/// [`PREPARE_AFTER_RESTART`] says, which a long answer of ours covers; after
/// a short one it can run past the turnaround to the central's next packet,
/// which is then missed, and the prepared PDU goes out at the next event.
pub const PREPARE_IN_EVENT: bool = true;
/// Transmit power levels in dBm, lowest first: those of the chip built for
/// ([`variant::LEVELS_DBM`]).
pub const LEVELS_DBM: [i8; variant::LEVELS_DBM.len()] = variant::LEVELS_DBM;
/// Largest payload the radio accepts on any channel.
const MAX_PAYLOAD: u8 = 255;
/// The most octets of a packet in RAM: S0, length, S1 and payload together
/// cannot exceed 258 bytes, whatever MAXLEN holds (nRF52832 Product
/// Specification v1.0, 23.3): every payload of 255 octets fits, also with
/// the data channels' S1 octet. The same limit is assumed on the nRF52833,
/// whose product specification has not been checked for it.
pub const PACKET_RAM_MAX: usize = 258;
/// Largest payload the radio accepts on any channel, for the size of the
/// packet buffers.
pub const PAYLOAD_MAX: usize = 255;
/// Whether the radio has LE 2M.
pub const PHY_2M: bool = true;
/// Delay of the transmit chain in ns, from the radio's start of a packet to
/// its first bit on air: 600 ns on both chips in Zephyr's Nordic HAL
/// (`HAL_RADIO_NRF52832_TX_CHAIN_DELAY_NS` in `radio_nrf52832.h`,
/// `HAL_RADIO_NRF52833_TX_CHAIN_DELAY_1M_NS` and `_2M_NS` in
/// `radio_nrf52833.h`).
pub const TX_CHAIN_NS: u32 = 600;
/// CCM scratch space for every value of an untrusted eight-bit length field:
/// RADIO MAXLEN bounds radio DMA but does not rewrite that field for the CCM.
pub const SCRATCH_LEN: usize = 16_usize.strict_add(255);

/// The part and revision codes of the chip, as nrfx's errata checks
/// (`nrf52_erratas.h`) read them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codes {
    /// From the FICR ([`PART`], [`REVISION`]), where the part word is not
    /// erased.
    Ficr {
        /// The part code, `var1`.
        part:     u32,
        /// The revision code, `var2`.
        revision: u32,
    },
    /// From the ROM table ([`ROM_PART`], [`ROM_REVISION`]), where the FICR's
    /// part word is erased: only the checks of anomalies 102, 106 and 107
    /// read it, and the check of anomaly 182 then finds no nRF52832.
    RomTable {
        /// The part code, the low byte of [`ROM_PART`].
        part:     u32,
        /// The revision code, bits 4 to 7 of [`ROM_REVISION`].
        revision: u32,
    },
}

/// A radio fix by chip codes ([`radio_trim`]): from nrfx's part and
/// revision codes ([`Codes`]), the register, the bits to clear and the bits
/// to set, or `None` where the chip needs none.
pub type RadioFix = fn(Codes) -> Option<(usize, u32, u32)>;

/// Sets the CCM mode for a packet on `phy`, in the extended length mode.
///
/// An encryption, which runs ahead of the packet, runs at 2 Mbit/s, the
/// fastest rate, on every PHY, as Zephyr's `radio_ccm_ext_tx_pkt_set` in
/// `radio.c` does ("use fastest data rate as tx data needs to be prepared
/// before radio Tx on any PHY"): the CCM runs in step with `DATARATE`, so on
/// LE 1M a seal at 1 Mbit/s would take twice as long. A decryption runs on
/// the fly at the rate of `phy`.
#[cfg_attr(
    feature = "coded-phy",
    doc = "",
    doc = "On LE Coded a decryption runs at 125 kbit/s, and `RATEOVERRIDE` holds 500 kbit/s for the RATEBOOST of a \
           packet sent with S=2 (`crate::crypto::PPI_RATE`), as Zephyr's `radio_ccm_ext_rx_pkt_set` sets them."
)]
#[inline]
pub fn ccm_mode(mode: CcmMode, phy: Phy) {
    let rate = datarate(mode, phy);
    #[cfg(feature = "coded-phy")]
    if rate == Datarate::_125kbps {
        CCM.rateoverride().write(|w| w.set_rateoverride(Rateoverride::_500kbps));
    }
    CCM.mode().write(|w| {
        w.set_mode(mode);
        w.set_datarate(rate);
        w.set_length(Length::Extended);
    });
}

/// The CCM data rate for `mode` on `phy`, as [`ccm_mode`] explains: 2 Mbit/s
/// for every encryption, the rate of `phy` for a decryption on the fly, on
/// LE Coded that of S=8, which the coding indicator of each packet comes
/// with.
const fn datarate(mode: CcmMode, phy: Phy) -> Datarate {
    if matches!(mode, CcmMode::Encryption) {
        return Datarate::_2mbit;
    }
    match phy {
        Phy::M1 => Datarate::_1mbit,
        Phy::M2 => Datarate::_2mbit,
        #[cfg(feature = "coded-phy")]
        Phy::CodedS8 | Phy::CodedS2 => Datarate::_125kbps,
    }
}

/// Sets the high frequency crystal's debounce time, on the chip that has the
/// register: the nRF52833, not the nRF52832 ([`variant::HFXO_DEBOUNCE`]).
/// Call it while the crystal is stopped, before it starts.
#[inline]
pub fn crystal_debounce() {
    let Some((address, value)) = variant::HFXO_DEBOUNCE else { return };
    // SAFETY: CLOCK `HFXODEBOUNCE`, a word-aligned register the product
    // specification documents, written while the crystal is stopped.
    unsafe { write_volatile(with_exposed_provenance_mut::<u32>(address), value) }
}

/// Disables PPI `channel` alone.
#[inline]
pub fn disable_channel(channel: usize) { PPI.chenclr().write(|w| w.set_ch(channel, true)); }

/// The fast ramp-up of 40 us instead of 140 us, with the carrier sent
/// between READY and START and between END and DISABLED: MODECNF0 as
/// Zephyr's `radio_phy_set` writes it after every write of MODE (`radio.c`,
/// zephyrproject-rtos/zephyr, commit
/// add26c03d61f469481fefca6256da82a3aff831a: `MODECNF0 = DTX_Center |
/// RU_Fast`), 0x201. `DTX` resets to `Center` (nRF52833 Product
/// Specification v1.5, 6.18.15.73, reset value 0x200), and only
/// concerns what the radio sends while it is not started; nrf-pac's
/// `Default` for the register is 0, `B1`, so it is written in full here.
/// `DTX` is never read back (nRF52833 anomaly 248); [`fast_ramp_up_on`]
/// reads `RU` alone.
#[inline]
pub fn fast_ramp_up() {
    RADIO.modecnf0().write(|w| {
        w.set_ru(Ru::Fast);
        w.set_dtx(Dtx::Center);
    });
}

/// Whether the radio holds the fast ramp-up: `RU` of MODECNF0, for the log.
#[inline]
#[must_use = "the setting is only read"]
pub fn fast_ramp_up_on() -> bool { RADIO.modecnf0().read().ru() == Ru::Fast }

/// Logs, once at boot, the commit of the link layer the firmware was built
/// with (`NRF_LL_COMMIT`, which the build script takes from git), the
/// chip's part, variant and package from FICR, and the registers of the
/// chip built for that the hardware logs are read against
/// ([`variant::log_registers`]).
#[cfg(feature = "defmt")]
pub fn log_identity() {
    let info = FICR.info();
    info!(
        "nrf-ll {=str}: part {=u32:x}, variant {=u32:#010x}, package {=u32:#x}",
        env!("NRF_LL_COMMIT"),
        info.part().read().0,
        info.variant().read().0,
        info.package().read().0
    );
    variant::log_registers();
}

/// Applies, after the radio was powered, the radio fix of the chip built for
/// and its revision ([`variant::RADIO_FIX`]): on the nRF52832 the workaround
/// for anomalies 102, 106 and 107 or the anomaly 182 enable bit, as nrfx's
/// errata table chooses by the part and revision codes ([`Codes`]), on the
/// nRF52833 nothing. The radio loses it whenever it is powered down.
#[inline]
pub fn radio_trim() {
    let Some(fix) = variant::RADIO_FIX else { return };
    // SAFETY: word-aligned FICR and ROM table words, which nrfx reads for
    // its errata checks on the nRF52832, the ROM table only where the
    // FICR's part word is erased.
    let read = |address: usize| unsafe { read_volatile(with_exposed_provenance::<u32>(address)) };
    let part = read(PART);
    let codes = if part == u32::MAX {
        Codes::RomTable { part: read(ROM_PART) & 0xFF, revision: (read(ROM_REVISION) & 0xF0).strict_shr(4) }
    } else {
        Codes::Ficr { part, revision: read(REVISION) }
    };
    let Some((address, clear, set)) = fix(codes) else { return };
    let register = with_exposed_provenance_mut::<u32>(address);
    // SAFETY: a word-aligned RADIO register, which Nordic documents for the
    // workaround of anomalies 102, 106 and 107 or the fix of anomaly 182.
    let value = unsafe { read_volatile(register) };
    // SAFETY: as for the read; Nordic documents this write.
    unsafe { write_volatile(register, (value & !clear) | set) }
}

/// Gives the radio and the CCM the highest priority on every RAM block and
/// every other bus master the lowest, as Zephyr does on the nRF52832 and the
/// nRF52833 ([`AMLI_RAMPRI`]). The CCM decrypts a packet while the radio
/// writes it to RAM; a radio write that waits behind the CPU or another DMA
/// master, such as SPIM, SAADC or PWM, lets the CCM read stale bytes and fail
/// a packet with a valid CRC on its MIC. The registers are not in the
/// nRF52833's product specification (v1.5); the writes are Zephyr's.
#[inline]
pub fn ram_priority() {
    for (register, priorities) in AMLI_RAMPRI {
        // SAFETY: the AMLI RAM priority registers Zephyr writes on both
        // chips, word-aligned, with one priority field per RAM block.
        unsafe { write_volatile(with_exposed_provenance_mut::<u32>(register), priorities) }
    }
}

/// Accuracy of the low frequency clock in ppm: the RC oscillator, which
/// [`crate::clock::calibrate_rc`] keeps calibrated.
#[inline]
pub const fn sleep_clock_ppm() -> u32 { RC_PPM }

/// The die temperature in units of 0.25 °C, once a measurement is ready.
#[inline]
pub fn read_temperature() -> i32 { TEMP.temp().read().cast_signed() }

/// Time in ns from RXEN until the receiver is ready on `phy`, with the fast
/// ramp-up, that the timing allows for: the chip's
/// ([`variant::rx_ready_ns`]).
#[inline]
#[must_use = "the time is only computed"]
pub const fn rx_ready_ns(phy: Phy) -> u32 { variant::rx_ready_ns(phy) }

/// Delay of the receive chain in ns on `phy`, from the last bit on air to
/// the radio's END event: the chip's ([`variant::rx_chain_ns`]).
#[inline]
#[must_use = "the delay is only computed"]
pub const fn rx_chain_ns(phy: Phy) -> u32 { variant::rx_chain_ns(phy) }

/// Makes PPI `channel` disable `group` on its event, with the channel alone
/// in the group: enabling the group arms the channel for one event.
#[inline]
pub fn self_disabling(channel: usize, group: usize) {
    PPI.chg(group).write(|w| w.set_ch(channel, true));
    PPI.fork(channel).tep().write_value(PPI.tasks_chg(group).dis().as_ptr().addr().strict_cast());
}

/// Sets the workaround for anomaly 192 while an RC calibration may run, and
/// clears it after, on the chip it concerns: the nRF52832, not the nRF52833
/// ([`variant::ANOMALY_192`]).
pub fn set_calibration_workaround(calibrating: bool) {
    let Some(address) = variant::ANOMALY_192 else { return };
    let register = with_exposed_provenance_mut::<u32>(address);
    // SAFETY: Nordic documents these writes for the anomaly 192 workaround.
    unsafe { write_volatile(register, if calibrating { 2 } else { 0 }) }
}

/// The most octets the radio writes to RAM for a packet received with the
/// packet layout of [`set_packet_layout`]: S0, length, the S1 byte on the
/// data channels, and as many octets as MAXLEN admits.
#[inline]
#[must_use = "the length is only computed"]
pub const fn packet_ram_len(data_channel: bool) -> usize {
    let s1: usize = if data_channel { 1 } else { 0 };
    2_usize.strict_add(s1).strict_add(MAX_PAYLOAD.strict_cast())
}

/// Sets whether packets in RAM carry the S1 byte, which the CCM needs on
/// data channels.
#[inline]
pub fn set_packet_layout(data_channel: bool) {
    // Data PDUs carry up to 251 payload octets and the four-byte MIC
    // with the data length extension, as advertising PDUs fit 255 too:
    // the radio receives and sends whole packets of either.
    RADIO.pcnf1().modify(|w| w.set_maxlen(MAX_PAYLOAD));
    RADIO.pcnf0().modify(|w| {
        w.set_lflen(LENGTH_BITS);
        w.set_s0len(true);
        w.set_s1len(0);
        w.set_s1incl(if data_channel { S1incl::Include } else { S1incl::Automatic });
    });
}

/// Sets the radio mode and preamble of `phy`, and the fast ramp-up again
/// after the mode, as Zephyr's `radio_phy_set` does ([`fast_ramp_up`]). The
/// radio must be disabled.
#[cfg_attr(
    feature = "coded-phy",
    doc = "",
    doc = "LE Coded sends with S=8 in `Ble_LR125Kbit` and with S=2 in `Ble_LR500Kbit`, and receives either coding in \
           both (\"Long range 125 kbps TX, 125 kbps and 500 kbps RX\" in the PAC), with the long range preamble, a \
           coding indicator of two bits and a TERM field of three, the values of Zephyr's `radio_pkt_configure` \
           (`CILEN` 2, `TERMLEN` 3). LE 1M and LE 2M clear `CILEN` and `TERMLEN`."
)]
#[inline]
pub fn set_phy(phy: Phy) {
    RADIO.mode().write(|w| {
        w.set_mode(match phy {
            Phy::M1 => Mode::Ble1mbit,
            Phy::M2 => Mode::Ble2mbit,
            #[cfg(feature = "coded-phy")]
            Phy::CodedS8 => Mode::BleLr125kbit,
            #[cfg(feature = "coded-phy")]
            Phy::CodedS2 => Mode::BleLr500kbit,
        });
    });
    RADIO.pcnf0().modify(|w| {
        w.set_plen(match phy {
            Phy::M1 => Plen::_8bit,
            Phy::M2 => Plen::_16bit,
            #[cfg(feature = "coded-phy")]
            Phy::CodedS8 | Phy::CodedS2 => Plen::LongRange,
        });
        #[cfg(feature = "coded-phy")]
        {
            let (indicator, term) = if phy.is_coded() { (CODED_CILEN, CODED_TERMLEN) } else { (0, 0) };
            w.set_cilen(indicator);
            w.set_termlen(term);
        }
    });
    fast_ramp_up();
}

/// Sets the radio's interframe space to `us`, in the chip's TIFS register
/// ([`variant::set_tifs`]).
#[inline]
pub fn set_tifs(us: u8) { variant::set_tifs(us); }

/// Time in ns from TXEN until the first bit of the packet is on air on
/// `phy`, with the fast ramp-up: the chip's ([`variant::tx_ready_ns`]).
#[inline]
#[must_use = "the time is only computed"]
pub const fn tx_ready_ns(phy: Phy) -> u32 { variant::tx_ready_ns(phy) }

/// The transmit power setting of `dbm`, one of the levels the radio
/// supports: the register takes the level in dBm.
#[inline]
pub const fn txpower(dbm: i8) -> Txpower { Txpower::from_bits(dbm.cast_unsigned()) }
