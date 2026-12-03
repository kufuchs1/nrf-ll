//! Seams of the link layer for a host's tests, with the feature `testing`.
//!
//! A host's tests run on the build machine, without the chip's ECB and RNG
//! and without the link layer task. These functions hand them the
//! advertising as the task would run it, and the address work of the link
//! layer with the AES and the random octets given by the test. They are for
//! `[dev-dependencies]` only, never for firmware.

use crate::{advertiser::Settings, crypto, link::Shared, pdu::Peer};
#[cfg(feature = "extended-advertising")]
use crate::{advertiser::extended, pdu::ConnectInd};

/// The advertising the link layer task would run: the host enabled it and
/// no connection exists. With the feature `extended-advertising` the task
/// takes it through [`renewed_advertising_with`] instead.
#[inline]
#[must_use = "the settings are only read"]
pub fn advertising(shared: &Shared) -> Option<Settings> { shared.advertising() }

/// [`advertising`] once the advertising set is renewed, as before each
/// advertising event, with `fill` drawing the random octets of the
/// renewal; the settings returned are taken as used.
#[cfg(feature = "extended-advertising")]
#[inline]
pub async fn renewed_advertising_with<Fill>(shared: &Shared, fill: Fill) -> Option<Settings>
where
    Fill: AsyncFnMut(&mut [u8]),
{
    shared.renewed_advertising_with(fill).await
}

/// A resolvable private address of the identity resolving key `irk` from
/// the random part `prand`, both least significant octet first, with
/// `encrypt` running AES-128 in place of the ECB.
#[inline]
#[must_use = "the address is only computed"]
pub fn resolvable_address_with<Encrypt>(irk: [u8; 16], prand: [u8; 3], encrypt: Encrypt) -> [u8; 6]
where
    Encrypt: FnOnce([u8; 16], [u8; 16]) -> [u8; 16],
{
    crypto::resolvable_address_with(irk, prand, encrypt)
}

/// Whether `address` is a resolvable private address of the identity
/// resolving key `irk`, with `encrypt` running AES-128 in place of the ECB.
#[inline]
#[must_use = "the check is only computed"]
pub fn resolves_with<Encrypt>(irk: [u8; 16], address: [u8; 6], encrypt: Encrypt) -> bool
where
    Encrypt: FnOnce([u8; 16], [u8; 16]) -> [u8; 16],
{
    crypto::resolves_with(irk, address, encrypt)
}

/// Whether the advertising of `settings` takes a connection request from
/// `central`, as its event checks it, with `resolves` deciding whether an
/// address resolves with a key.
#[inline]
#[must_use = "the check is only computed"]
pub fn accepts_connection_with<Resolves>(settings: &Settings, central: Peer, resolves: Resolves) -> bool
where
    Resolves: Fn([u8; 16], [u8; 6]) -> bool + Copy,
{
    settings.accepts_connection_with(central, resolves)
}

/// The `AUX_CONNECT_REQ` `pdu`, if it is addressed to the advertising of
/// `settings` and valid, and `accepts` takes its central, as the
/// advertising event checks it.
#[cfg(feature = "extended-advertising")]
#[inline]
#[must_use = "the request is only checked"]
pub fn accepted_request_with<Accepts>(settings: &Settings, pdu: &[u8], accepts: Accepts) -> Option<ConnectInd>
where
    Accepts: FnOnce(Peer) -> bool,
{
    extended::accepted_request_with(settings, pdu, accepts)
}

/// Records the start or the end of a connection as the link layer task
/// does, without its information or events: the host's calls then meet a
/// connection, and advertising stops at its start.
#[inline]
pub fn set_connected(shared: &Shared, connected: bool) { shared.set_connected(connected); }

#[cfg(test)]
mod tests {
    use super::{accepts_connection_with, advertising, resolvable_address_with, resolves_with, set_connected};
    use crate::{
        advertiser::Kind,
        link::{AdvParams, Error, Link, Shared},
        pdu::Peer,
        test_aes::software,
    };

    /// Our identity: a static random address.
    const IDENTITY: Peer = Peer::new([1, 2, 3, 4, 5, 0xC6], true);

    /// The seams give what the link layer runs and computes: the advertising
    /// the host enabled, which a connection stops and refuses, and the
    /// addresses and checks of the chip's AES.
    #[test]
    fn the_seams_give_the_advertising_and_the_address_work_of_the_link_layer() {
        let shared = Shared::new();
        let link = Link::new(&shared);
        assert!(advertising(&shared).is_none());
        assert_ok!(link.set_identity(IDENTITY.address));
        assert_ok!(link.advertise(&AdvParams::new(Kind::ConnectableUndirected).interval(32), &[2, 1, 6], &[]));
        let settings = assert_some!(advertising(&shared));
        assert!(settings.own == IDENTITY && settings.interval == 20_000);
        assert!(accepts_connection_with(&settings, Peer::new([9; 6], false), |_, _| false));
        let irk = [0x5A; 16];
        let address = resolvable_address_with(irk, [1, 2, 3], software);
        assert!(resolves_with(irk, address, software) && !resolves_with([0x77; 16], address, software));
        set_connected(&shared, true);
        assert!(advertising(&shared).is_none());
        assert_eq!(link.advertise(&AdvParams::new(Kind::ConnectableUndirected), &[], &[]), Err(Error::Disallowed));
        set_connected(&shared, false);
        link.stop_advertising();
        assert!(advertising(&shared).is_none());
    }

    /// The drawn advertising takes our private address from the first draw
    /// and the target of directed advertising from the second, each made
    /// with the key the resolving list holds for it.
    #[cfg(feature = "directed-advertising")]
    #[test]
    fn drawn_advertising_makes_our_address_and_the_target_from_the_drawn_octets() {
        let shared = Shared::new();
        let link = Link::new(&shared);
        let central = Peer::new([7; 6], false);
        let (central_irk, our_irk) = ([0x11; 16], [0x22; 16]);
        assert_ok!(link.set_identity(IDENTITY.address));
        assert_ok!(link.add_peer(central, central_irk, our_irk));
        let params = AdvParams::new(Kind::DirectedLowDuty).interval(32).peer(central).private(true);
        let mut draws = 0_u8;
        let fill = |bytes: &mut [u8]| {
            draws = draws.strict_add(1);
            bytes.fill(draws);
        };
        assert_ok!(link.advertise_drawn(&params, (&[], &[]), fill, software));
        let settings = assert_some!(advertising(&shared));
        assert_eq!(settings.own, Peer::new(resolvable_address_with(our_irk, [1; 3], software), true));
        assert_eq!(settings.target, Peer::new(resolvable_address_with(central_irk, [2; 3], software), true));
    }
}
