//! Link encryption on the CCM, and AES-128 on the ECB for everything else.
//!
//! The link derives its session key with the ECB and encrypts and decrypts
//! its packets with AES-CCM on the fly with the radio. [`encrypt_block`]
//! serves the resolvable private addresses and, with the feature `hci`, HCI's
//! LE Encrypt.
//!
//! The ECB shares its AES core with the CCM, which aborts a running ECB
//! operation. [`encrypt_block`] runs with interrupts off, so the link layer
//! cannot start one of its own in between, and retries with interrupts on, so
//! a radio event that aborted it is not delayed.

#[cfg(test)] extern crate std;

use crate::{
    chip,
    pdu::BUFFER_LEN,
    radio::{PacketBuffer, Phy},
    sleep,
};
#[cfg(test)] use core::cell::Cell;
use core::{
    hint::black_box,
    sync::atomic::{Ordering, compiler_fence},
};
use embassy_nrf::pac::{
    CCM,
    ECB,
    PPI,
    ccm::vals::{Enable, Micstatus, Mode},
};
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};

/// Size of a CCM configuration: key, packet counter, direction and IV.
pub(crate) const CONFIG_LEN: usize = 33;
/// Offset of the packet counter in a CCM configuration.
const COUNTER_OFFSET: usize = 16;
/// Octets of the packet counter in a CCM configuration: its 39 bits.
const COUNTER_LEN: usize = 5;
/// End of the packet counter in a CCM configuration.
const COUNTER_END: usize = COUNTER_OFFSET.strict_add(COUNTER_LEN);
/// Offset of the direction bit in a CCM configuration.
const DIRECTION_OFFSET: usize = 24;
/// Offset of the IV in a CCM configuration.
const IV_OFFSET: usize = 25;
/// Octets of the MIC the CCM appends to an encrypted payload, and adds to
/// its length.
pub(crate) const MIC_LEN: u8 = 4;
/// Fixed PPI channel: RADIO ADDRESS to CCM CRYPT.
pub(crate) const PPI_CRYPT: usize = 25;
/// Programmable PPI channel: RADIO RATEBOOST to CCM RATEOVERRIDE, which
/// moves a decryption on the fly from 125 to 500 kbit/s once a packet on LE
/// Coded announced S=2, as Zephyr's `HAL_TRIGGER_RATEOVERRIDE_PPI` does.
/// Zephyr takes channel 14; this crate takes 18, which the firmwares of
/// this crate's users leave free.
#[cfg(feature = "coded-phy")]
pub(crate) const PPI_RATE: usize = 18;
/// Scratch space for every length the CCM may take from a packet.
pub(crate) const SCRATCH_LEN: usize = chip::SCRATCH_LEN;

// The scratch space takes the longest key stream the CCM may generate, 27
// octets on the nRF51 and as many as the untrusted eight-bit length field
// announces on the nRF52 chips, after the 16 octets of the MIC and header.
const _: () = {
    let key_stream_max: usize = if cfg!(feature = "nrf51") { 27 } else { 255 };
    assert!(SCRATCH_LEN >= key_stream_max.saturating_add(16), "the CCM's key stream overruns its scratch space");
};
/// The packet counter is 39 bits; the next bit belongs to the direction.
pub(crate) const COUNTER_LIMIT: u64 = 1_u64.strict_shl(39);

#[cfg(test)]
std::thread_local! {
    /// Whether [`seal_stand_in`] fails on this thread, as the CCM does on an
    /// error: for the tests of a failed seal.
    pub(crate) static SEAL_FAILS: Cell<bool> = const { Cell::new(false) };
}

/// A received PDU as the CCM decrypts it ([`arm_decrypt`]): header, length,
/// the S1 byte and payload, without the MIC.
///
/// A whole [`PacketBuffer`], which takes what the CCM writes for any length
/// the untrusted length field announces, as that is at most the received
/// packet. A type of its own, so that it cannot be passed where the CCM
/// reads or the radio receives.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub(crate) struct Decrypted(PacketBuffer);

impl Decrypted {
    /// A decrypted PDU of zeros.
    pub(crate) const ZERO: Self = Self(PacketBuffer::ZERO);

    /// The octets of the PDU.
    #[inline]
    #[must_use = "the octets are only borrowed"]
    pub(crate) const fn bytes(&self) -> &[u8; BUFFER_LEN] { &self.0.0 }

    /// The octets of the PDU, to change.
    #[inline]
    #[must_use = "the octets are only borrowed"]
    pub(crate) const fn bytes_mut(&mut self) -> &mut [u8; BUFFER_LEN] { &mut self.0.0 }
}

/// Prepares the CCM to decrypt the next received packet from `input` into
/// `output` while it is received: starts its key stream, which
/// [`start_on_address`] waits for before the access address may start the
/// decryption. The CCM is disabled and enabled first, as in Zephyr, so that
/// an operation an earlier event left running cannot carry over.
///
/// # Safety
///
/// The CCM reads `config` and `input` and writes `output` and `scratch` by
/// DMA after this returns. All four must stay valid, and the CPU must not
/// access `output` or `scratch` while the CCM may, until the operation ends,
/// [`disarm`], [`stop`] or [`disable`].
#[inline]
pub(crate) unsafe fn arm_decrypt(
    config: &[u8; CONFIG_LEN],
    input: &PacketBuffer,
    output: &mut Decrypted,
    scratch: &mut [u8; SCRATCH_LEN],
    phy: Phy,
) {
    PPI.chenclr().write(|w| w.set_ch(PPI_CRYPT, true));
    CCM.enable().write(|w| w.set_enable(Enable::Disabled));
    CCM.enable().write(|w| w.set_enable(Enable::Enabled));
    chip::ccm_mode(Mode::Decryption, phy);
    // On LE Coded the decryption starts at 125 kbit/s, and RATEBOOST moves
    // it to 500 kbit/s for a packet sent with S=2.
    #[cfg(feature = "coded-phy")]
    if phy.is_coded() {
        PPI.chenset().write(|w| w.set_ch(PPI_RATE, true));
    } else {
        PPI.chenclr().write(|w| w.set_ch(PPI_RATE, true));
    }
    set_pointers(config, input, &mut output.0, scratch);
    CCM.shorts().write(|w| w.set_endksgen_crypt(false));
    CCM.events_endksgen().write_value(0);
    CCM.events_endcrypt().write_value(0);
    CCM.events_error().write_value(0);
    compiler_fence(Ordering::SeqCst);
    // The key stream for the longest payload the CCM takes is generated now,
    // before the access address starts the decryption, as in Zephyr.
    CCM.tasks_ksgen().write_value(1);
}

/// Waits awake until the key stream [`arm_decrypt`] started is complete, and
/// only then lets the radio's access address start the decryption. Returns
/// false, with the decryption not armed, if `heard` tells that the access
/// address came first or the key stream took longer than
/// [`chip::DECRYPT_WAIT`]: the packet then cannot be decrypted and is taken
/// as not received.
#[inline]
#[must_use = "a packet whose decryption did not start cannot be taken"]
pub(crate) fn start_on_address(heard: impl Fn() -> bool) -> bool {
    let mut remaining = chip::DECRYPT_WAIT;
    while CCM.events_endksgen().read() == 0 {
        if heard() || remaining == 0 {
            return false;
        }
        remaining = remaining.saturating_sub(1);
    }
    PPI.chenset().write(|w| w.set_ch(PPI_CRYPT, true));
    // An access address that came before the channel was on started nothing;
    // one right after it did, but cannot be told apart, so both count as not
    // armed.
    if heard() {
        PPI.chenclr().write(|w| w.set_ch(PPI_CRYPT, true));
        return false;
    }
    true
}

/// Encrypts the PDU at `input` into `output` now and waits until the CCM is
/// done: header, length with the MIC, the S1 byte, payload and MIC. The
/// answer within the interframe space then only patches the header's SN,
/// NESN and MD bits, which the MIC does not cover: the CCM masks them out of
/// the header it authenticates (Core, Vol 6, Part E). Returns
/// false if the CCM failed or did not finish in time.
///
/// Whatever the CCM still runs is ended first: a key stream [`arm_decrypt`]
/// started for a packet that never came, or a decryption an access address
/// started as the radio was disabled. Neither can then end into this
/// operation or mix with it.
///
/// # Safety
///
/// The CCM reads `config` and `input` and writes `output` and `scratch` by
/// DMA until this returns. `input` must be in RAM and hold a non-empty PDU
/// that with its MIC fits `output`. No decryption may be armed whose packet
/// is still to be used.
#[inline]
pub(crate) unsafe fn seal(
    config: &[u8; CONFIG_LEN],
    input: &PacketBuffer,
    output: &mut PacketBuffer,
    scratch: &mut [u8; SCRATCH_LEN],
    phy: Phy,
) -> bool {
    if cfg!(test) {
        seal_stand_in(config, input, output)
    } else {
        // SAFETY: the caller's guarantees are the CCM's.
        unsafe { seal_ccm(config, input, output, scratch, phy) }
    }
}

/// [`seal`] on the CCM. The CCM is stopped, disabled and enabled first, as
/// [`arm_decrypt`] does, and its events cleared, so that no other operation
/// runs that could end into this one.
///
/// The seal counts as complete only if its own key stream ended, its
/// encryption ended without an error, and the length octet of `output`,
/// cleared before the start, holds the input length plus the MIC. The CCM
/// writes that octet before the payload and the MIC, so the check shows only
/// that this encryption began to write `output`: it rejects an ENDCRYPT that
/// came before then, not one that came while the CCM still wrote. That the
/// MIC is written rests on the reset before the start.
///
/// # Safety
///
/// As for [`seal`].
#[inline]
unsafe fn seal_ccm(
    config: &[u8; CONFIG_LEN],
    input: &PacketBuffer,
    output: &mut PacketBuffer,
    scratch: &mut [u8; SCRATCH_LEN],
    phy: Phy,
) -> bool {
    PPI.chenclr().write(|w| w.set_ch(PPI_CRYPT, true));
    CCM.tasks_stop().write_value(1);
    CCM.enable().write(|w| w.set_enable(Enable::Disabled));
    CCM.enable().write(|w| w.set_enable(Enable::Enabled));
    CCM.shorts().write(|w| w.set_endksgen_crypt(false));
    CCM.events_endksgen().write_value(0);
    CCM.events_endcrypt().write_value(0);
    CCM.events_error().write_value(0);
    // SAFETY: the length octet of `output`, which nothing but the CPU
    // accesses until the CCM starts below.
    unsafe { (&raw mut output.0[1]).write_volatile(0) }
    chip::ccm_mode(Mode::Encryption, phy);
    set_pointers(config, input, output, scratch);
    CCM.shorts().write(|w| w.set_endksgen_crypt(true));
    compiler_fence(Ordering::SeqCst);
    CCM.tasks_ksgen().write_value(1);
    let mut remaining = chip::SEAL_WAIT;
    while CCM.events_endcrypt().read() == 0 && CCM.events_error().read() == 0 && remaining != 0 {
        remaining = remaining.saturating_sub(1);
    }
    compiler_fence(Ordering::SeqCst);
    let completed = CCM.events_endksgen().read() != 0
        && CCM.events_endcrypt().read() != 0
        && CCM.events_error().read() == 0
        // SAFETY: the length octet of `output`, read once the encryption
        // ended or the wait ran out. A CCM still running is stopped below,
        // and the seal then counts as failed whatever the octet holds.
        && unsafe { (&raw const output.0[1]).read_volatile() } == input.0[1].wrapping_add(MIC_LEN);
    disarm();
    if !completed {
        stop();
    }
    compiler_fence(Ordering::SeqCst);
    completed
}

/// [`seal`] for the host tests, on the PC, which has no CCM: copies the
/// header, adds the MIC to the length, flips the payload and puts the low
/// four octets of the packet counter where the MIC goes, so a test sees
/// which counter sealed a PDU. Returns false if the PDU with its MIC does
/// not fit `output`, or in a test that set `SEAL_FAILS`.
fn seal_stand_in(config: &[u8; CONFIG_LEN], input: &PacketBuffer, output: &mut PacketBuffer) -> bool {
    #[cfg(test)]
    if SEAL_FAILS.get() {
        return false;
    }
    let Some(&length) = input.0.get(1) else { return false };
    // The PDU is its header, its length octet's payload and the S1 octet.
    let plain_len = usize::from(length).saturating_add(3);
    let (Some(plain), Some(sealed)) =
        (input.0.get(..plain_len), output.0.get_mut(..plain_len.saturating_add(MIC_LEN.into())))
    else {
        return false;
    };
    let (Some((head, payload)), Some((sealed_head, sealed_rest))) =
        (plain.split_first_chunk::<3>(), sealed.split_first_chunk_mut::<3>())
    else {
        return false;
    };
    *sealed_head = *head;
    sealed_head[1] = length.wrapping_add(MIC_LEN);
    let Some((sealed_payload, mic)) = sealed_rest.split_at_mut_checked(payload.len()) else { return false };
    for (target, source) in sealed_payload.iter_mut().zip(payload) {
        *target = !*source;
    }
    let Some(counter) = config.get(COUNTER_OFFSET..).and_then(<[u8]>::first_chunk::<4>) else { return false };
    mic.copy_from_slice(counter);
    true
}

/// A CCM configuration for one direction.
#[inline]
#[must_use = "the configuration is only built"]
pub(crate) const fn config(key: [u8; 16], iv: [u8; 8], central_to_peripheral: bool) -> [u8; CONFIG_LEN] {
    let mut config: [u8; CONFIG_LEN] = [0; CONFIG_LEN];
    config[..16].copy_from_slice(&key);
    config[DIRECTION_OFFSET] = u8::from(central_to_peripheral);
    config[IV_OFFSET..].copy_from_slice(&iv);
    config
}

/// Stops starting the CCM from the radio, and with the feature `coded-phy`
/// moving its rate.
#[inline]
pub(crate) fn disarm() {
    PPI.chenclr().write(|w| {
        w.set_ch(PPI_CRYPT, true);
        #[cfg(feature = "coded-phy")]
        w.set_ch(PPI_RATE, true);
    });
    CCM.shorts().write(|w| w.set_endksgen_crypt(false));
}

/// The address of the CCM's RATEOVERRIDE task, for [`PPI_RATE`].
#[cfg(feature = "coded-phy")]
#[inline]
#[must_use = "the address is only computed"]
pub(crate) fn rate_override_task() -> u32 { CCM.tasks_rateoverride().as_ptr().addr().strict_cast() }

/// Enables the CCM.
#[inline]
pub(crate) fn enable() { CCM.enable().write(|w| w.set_enable(Enable::Enabled)); }

/// Releases the CCM after the link ends, including its fixed PPI channels.
pub(crate) fn disable() {
    disarm();
    CCM.enable().write(|w| w.set_enable(Enable::Disabled));
}

/// Session key from the long term key and the session key diversifier,
/// both least significant octet first. The result is in the byte order the
/// CCM expects.
#[inline]
#[must_use = "the key is only computed"]
pub(crate) fn session_key(ltk: [u8; 16], skd: [u8; 16]) -> Option<[u8; 16]> { derive_session_key(ltk, skd, ecb) }

/// `block` encrypted with `key` by the ECB, both most significant octet
/// first. Safe to call from any context below the link layer interrupt.
#[inline]
#[must_use = "the block is only computed"]
pub fn encrypt_block(key: [u8; 16], block: [u8; 16]) -> [u8; 16] {
    static ECB_LOCK: Mutex<CriticalSectionRawMutex, ()> = Mutex::new(());
    let mut data: [u8; 48] = [0; 48];
    data[..16].copy_from_slice(&key);
    data[16..32].copy_from_slice(&block);
    // An abort only happens during a radio event, which is over once the
    // link layer interrupt that the lock held back has run.
    while !ECB_LOCK.lock(|&mut ()| ecb(&mut data)) {}
    let mut result: [u8; 16] = [0; 16];
    result.copy_from_slice(&data[32..]);
    wipe(&mut data);
    result
}

/// Runs one ECB operation on `data`: key, cleartext, ciphertext. Returns
/// whether it completed.
fn ecb(data: &mut [u8; 48]) -> bool {
    ECB.events_endecb().write_value(0);
    ECB.events_errorecb().write_value(0);
    ECB.ecbdataptr().write_value(data.as_mut_ptr().addr().strict_cast());
    ECB.intenset().write(|w| {
        w.set_endecb(true);
        w.set_errorecb(true);
    });
    compiler_fence(Ordering::SeqCst);
    ECB.tasks_startecb().write_value(1);
    // The CPU sleeps until the ECB reports its end or an abort, woken by the
    // pending ECB interrupt, which stays disabled in the NVIC.
    sleep::until(|| ECB.events_endecb().read() != 0 || ECB.events_errorecb().read() != 0);
    ECB.intenclr().write(|w| {
        w.set_endecb(true);
        w.set_errorecb(true);
    });
    compiler_fence(Ordering::SeqCst);
    ECB.events_endecb().read() != 0 && ECB.events_errorecb().read() == 0
}

/// Formats the Nordic ECB transaction and rejects failed hardware results.
fn derive_session_key<Encrypt>(mut ltk: [u8; 16], skd: [u8; 16], encrypt: Encrypt) -> Option<[u8; 16]>
where
    Encrypt: FnOnce(&mut [u8; 48]) -> bool,
{
    // The ECB takes both most significant octet first.
    let mut data: [u8; 48] = [0; 48];
    data[..16].copy_from_slice(&u128::from_le_bytes(ltk).to_be_bytes());
    // The argument's copy of the key; `skd` crossed the air in clear.
    wipe(&mut ltk);
    data[16..32].copy_from_slice(&u128::from_le_bytes(skd).to_be_bytes());
    let completed = encrypt(&mut data);
    let key = completed.then(|| {
        let mut key: [u8; 16] = [0; 16];
        key.copy_from_slice(&data[32..]);
        key
    });
    wipe(&mut data);
    key
}

/// Sets the packet counter of a configuration: its low five octets, least
/// significant first. The array splits fix both ranges at compile time, so
/// the per-packet path stores the octets with no bounds check.
#[inline]
#[must_use = "counter exhaustion must end the connection before a nonce is reused"]
pub(crate) fn set_counter(config: &mut [u8; CONFIG_LEN], counter: u64) -> bool {
    if counter >= COUNTER_LIMIT {
        return false;
    }
    let (head, _) = config.split_array_mut::<COUNTER_END>();
    let (_, target) = head.rsplit_array_mut::<COUNTER_LEN>();
    *target = *counter.to_le_bytes().split_array_ref::<COUNTER_LEN>().0;
    true
}

/// Sets the configuration, data and scratch pointers.
fn set_pointers(
    config: &[u8; CONFIG_LEN],
    input: &PacketBuffer,
    output: &mut PacketBuffer,
    scratch: &mut [u8; SCRATCH_LEN],
) {
    compiler_fence(Ordering::SeqCst);
    CCM.cnfptr().write_value(config.as_ptr().addr().strict_cast());
    CCM.inptr().write_value(input.0.as_ptr().addr().strict_cast());
    CCM.outptr().write_value(output.0.as_mut_ptr().addr().strict_cast());
    CCM.scratchptr().write_value(scratch.as_mut_ptr().addr().strict_cast());
}

/// Stops the CCM: a decryption the radio started for a packet that is not
/// used, or the key stream [`arm_decrypt`] started for a packet that never
/// came.
#[inline]
pub(crate) fn stop() {
    CCM.tasks_stop().write_value(1);
    CCM.events_endcrypt().write_value(0);
    CCM.events_error().write_value(0);
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites key material with zeros once it is no longer needed, so it
/// does not outlive its use in RAM.
#[inline]
pub(crate) fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    // Keeps the compiler from dropping the stores to memory that is about
    // to be released.
    black_box(bytes);
    compiler_fence(Ordering::SeqCst);
}

/// Waits for the decryption of the received packet and returns whether its
/// MIC is valid. `None` means a hardware error or an incomplete transfer.
#[inline]
#[must_use = "the MIC status is only read"]
pub(crate) fn wait_decrypted() -> Option<bool> {
    let mut remaining = chip::DECRYPT_WAIT;
    while CCM.events_endcrypt().read() == 0 && CCM.events_error().read() == 0 && remaining != 0 {
        remaining = remaining.saturating_sub(1);
    }
    let completed = CCM.events_endcrypt().read() != 0 && CCM.events_error().read() == 0;
    compiler_fence(Ordering::SeqCst);
    completed.then(|| CCM.micstatus().read().micstatus() == Micstatus::CheckPassed)
}

/// Whether `address`, least significant octet first, is a resolvable
/// private address generated with the identity resolving key `irk`.
#[inline]
#[must_use = "the check is only computed"]
pub(crate) fn resolves(irk: [u8; 16], address: [u8; 6]) -> bool { resolves_with(irk, address, encrypt_block) }

/// [`resolves`] using `encrypt` for AES-128.
pub(crate) fn resolves_with<Encrypt>(
    irk: [u8; 16],
    [hash0, hash1, hash2, prand0, prand1, prand2]: [u8; 6],
    encrypt: Encrypt,
) -> bool
where
    Encrypt: FnOnce([u8; 16], [u8; 16]) -> [u8; 16],
{
    prand2 & 0xC0 == 0x40 && address_hash(irk, [prand0, prand1, prand2], encrypt) == [hash0, hash1, hash2]
}

/// A resolvable private address for the identity resolving key `irk` and the
/// random bytes `random`, both least significant octet first as on HCI
/// (Core, Vol 6, Part B, 1.3.2.2), using `encrypt` for AES-128 (on the chip
/// [`encrypt_block`]). The two top bits of the random part mark the address
/// as resolvable; random parts of all zeros or all ones are avoided as the
/// specification requires.
pub(crate) fn resolvable_address_with<Encrypt>(irk: [u8; 16], [low, mid, high]: [u8; 3], encrypt: Encrypt) -> [u8; 6]
where
    Encrypt: FnOnce([u8; 16], [u8; 16]) -> [u8; 16],
{
    let mut prand = [low, mid, (high & 0x3F) | 0x40];
    if prand == [0x00, 0x00, 0x40] || prand == [0xFF, 0xFF, 0x7F] {
        prand[0] ^= 0x01;
    }
    let [hash0, hash1, hash2] = address_hash(irk, prand, encrypt);
    let [prand0, prand1, prand2] = prand;
    [hash0, hash1, hash2, prand0, prand1, prand2]
}

/// The random address hash function ah (Core, Vol 3, Part H, 2.2.2), with
/// its inputs and output least significant octet first, using `encrypt`.
fn address_hash<Encrypt>(irk: [u8; 16], [prand0, prand1, prand2]: [u8; 3], encrypt: Encrypt) -> [u8; 3]
where
    Encrypt: FnOnce([u8; 16], [u8; 16]) -> [u8; 16],
{
    // AES takes keys and blocks most significant octet first.
    let mut key = irk;
    key.reverse();
    let mut block: [u8; 16] = [0; 16];
    block[13..].copy_from_slice(&[prand2, prand1, prand0]);
    let [.., hash2, hash1, hash0] = encrypt(key, block);
    [hash0, hash1, hash2]
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::{
        Aes128,
        cipher::{BlockCipherEncrypt as _, KeyInit as _},
    };
    use core::array::from_fn;

    /// Software AES-128 in place of the ECB.
    fn software(key: [u8; 16], block: [u8; 16]) -> [u8; 16] {
        let mut data = block.into();
        Aes128::new(&key.into()).encrypt_block(&mut data);
        data.into()
    }

    #[test]
    fn packet_counter_cannot_overwrite_the_direction_bit() {
        let mut bytes = config([1; 16], [2; 8], true);
        assert!(set_counter(&mut bytes, COUNTER_LIMIT - 1));
        assert_eq!(&bytes[16..21], &[0xFF, 0xFF, 0xFF, 0xFF, 0x7F]);
        assert_eq!(bytes[DIRECTION_OFFSET], 1);
        let previous = bytes;
        assert!(!set_counter(&mut bytes, COUNTER_LIMIT));
        assert_eq!(bytes, previous);
        assert!(!set_counter(&mut bytes, u64::MAX));
        assert_eq!(bytes, previous);
    }

    #[test]
    fn failed_ecb_transaction_never_becomes_an_all_zero_session_key() {
        assert!(derive_session_key([1; 16], [2; 16], |_| false).is_none());
    }

    #[test]
    fn session_key_byte_order_matches_a_nist_ecb_vector() {
        let ltk = from_fn(|index| 15_u8.strict_sub(index.strict_cast()));
        let skd = from_fn(|index| 15_u8.strict_sub(index.strict_cast()).strict_mul(17));
        let ciphertext =
            [0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30, 0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4, 0xC5, 0x5A];
        let key = derive_session_key(ltk, skd, |data| {
            assert_eq!(&data[..16], &from_fn::<u8, 16, _>(|index| index.strict_cast()));
            assert_eq!(&data[16..32], &from_fn::<u8, 16, _>(|index| index.strict_cast::<u8>().strict_mul(17)));
            data[32..].copy_from_slice(&ciphertext);
            true
        });
        assert_eq!(key, Some(ciphertext));
    }

    #[test]
    fn address_hash_matches_the_core_specification_sample() {
        // Core, Vol 3, Part H, D.7: IRK ec0234a357c8ad05341010a60a397d9b,
        // prand 708194, hash 0dfbaa.
        let mut irk = [0xEC, 0x02, 0x34, 0xA3, 0x57, 0xC8, 0xAD, 0x05, 0x34, 0x10, 0x10, 0xA6, 0x0A, 0x39, 0x7D, 0x9B];
        irk.reverse();
        assert_eq!(address_hash(irk, [0x94, 0x81, 0x70], software), [0xAA, 0xFB, 0x0D]);
        assert_eq!(resolvable_address_with(irk, [0x94, 0x81, 0x70], software), [0xAA, 0xFB, 0x0D, 0x94, 0x81, 0x70]);
    }

    #[test]
    fn only_the_right_key_resolves_an_address() {
        let mut irk = [0xEC, 0x02, 0x34, 0xA3, 0x57, 0xC8, 0xAD, 0x05, 0x34, 0x10, 0x10, 0xA6, 0x0A, 0x39, 0x7D, 0x9B];
        irk.reverse();
        let address = [0xAA, 0xFB, 0x0D, 0x94, 0x81, 0x70];
        assert!(resolves_with(irk, address, software));
        let mut other = irk;
        other[0] ^= 1;
        assert!(!resolves_with(other, address, software));
        assert!(!resolves_with(irk, [0xAB, 0xFB, 0x0D, 0x94, 0x81, 0x70], software));
        // The same bits without the resolvable type do not resolve.
        assert!(!resolves_with(irk, [0xAA, 0xFB, 0x0D, 0x94, 0x81, 0xF0], software));
        for random in [[1, 2, 3], [0xFF, 0xFF, 0xFF], [0x12, 0x34, 0x56]] {
            assert!(resolves_with([7; 16], resolvable_address_with([7; 16], random, software), software));
        }
    }

    #[test]
    fn resolvable_addresses_carry_the_type_bits_and_a_valid_random_part() {
        for random in [[0, 0, 0], [0xFF, 0xFF, 0xFF], [0x12, 0x34, 0xFF]] {
            let address = resolvable_address_with([7; 16], random, software);
            assert_eq!(address[5] & 0xC0, 0x40);
            let prand = u32::from_le_bytes([address[3], address[4], address[5] & 0x3F, 0]);
            assert!(prand != 0 && prand != 0x3F_FFFF);
        }
    }
}
