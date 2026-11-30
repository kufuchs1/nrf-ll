//! The filter accept list and the resolving list: which peers advertising
//! accepts, and the keys that resolve their private addresses.

use crate::{crypto, pdu::Peer};

/// Entries of the filter accept list.
pub const FILTER_LIST_SIZE: usize = 4;
/// Peers in the resolving list.
pub const RESOLVING_LIST_SIZE: usize = 2;

/// The filter accept list.
#[derive(Clone, Copy)]
pub struct FilterList {
    /// Entries.
    entries: [Option<Peer>; FILTER_LIST_SIZE],
}

impl FilterList {
    /// Adds a device. Returns false if the list is full.
    #[inline]
    pub fn add(&mut self, peer: Peer) -> bool {
        if self.contains(peer) {
            return true;
        }
        self.entries.iter_mut().find(|entry| entry.is_none()).is_some_and(|entry| {
            *entry = Some(peer);
            true
        })
    }

    /// Removes all devices.
    #[inline]
    pub const fn clear(&mut self) { self.entries = [None; FILTER_LIST_SIZE]; }

    /// Whether the list holds a device.
    #[inline]
    #[must_use = "the membership is only checked"]
    pub fn contains(&self, peer: Peer) -> bool { self.entries.contains(&Some(peer)) }

    /// An empty list.
    #[inline]
    #[must_use = "the list is only created"]
    pub const fn new() -> Self { Self { entries: [None; FILTER_LIST_SIZE] } }

    /// Removes a device.
    #[inline]
    pub fn remove(&mut self, peer: Peer) {
        for entry in &mut self.entries {
            if *entry == Some(peer) {
                *entry = None;
            }
        }
    }
}

impl Default for FilterList {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// Privacy state belonging to one peer identity.
#[derive(Clone, Copy)]
struct ResolvingEntry {
    /// Device privacy accepts identity addresses as well as RPAs.
    device: bool,
    /// Peer identity resolving key.
    irk:    [u8; 16],
    /// Local identity resolving key for this peer.
    local:  [u8; 16],
    /// Identity address.
    peer:   Peer,
}

/// Peers whose resolvable private addresses are resolved to their identity
/// address, with their identity resolving keys.
#[derive(Clone, Copy)]
pub struct ResolvingList {
    /// Identity address and key of each peer.
    entries: [Option<ResolvingEntry>; RESOLVING_LIST_SIZE],
}

impl ResolvingList {
    /// Whether an identity address is acceptable under its privacy mode.
    pub(super) fn accepts_identity(&self, peer: Peer) -> bool {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.peer == peer)
            .is_none_or(|entry| entry.device || entry.irk == [0; 16])
    }

    /// Adds or replaces the key of `identity`. Returns false if the list is
    /// full.
    #[inline]
    pub fn add(&mut self, identity: Peer, irk: [u8; 16]) -> bool { self.add_keys(identity, irk, [0; 16]) }

    /// Adds `identity` with its key and our local key for it, or replaces
    /// its entry, overwriting the old keys. The peer starts with network
    /// privacy, also where its entry had device privacy, until
    /// [`Self::set_mode`] changes it. Returns false if the list is full.
    #[inline]
    pub fn add_keys(&mut self, identity: Peer, irk: [u8; 16], local: [u8; 16]) -> bool {
        _ = self.remove(identity);
        let Some(slot) = self.entries.iter_mut().find(|slot| slot.is_none()) else { return false };
        *slot = Some(ResolvingEntry { peer: identity, irk, local, device: false });
        true
    }

    /// Whether a new entry or a replacement fits without changing the list.
    pub(crate) fn can_add(&self, peer: Peer) -> bool {
        self.entries.iter().any(|entry| entry.is_none_or(|listed| listed.peer == peer))
    }

    /// Removes every peer, overwriting their keys.
    #[inline]
    pub fn clear(&mut self) {
        for slot in &mut self.entries {
            Self::forget(slot);
        }
    }

    /// How adding `identity` with the keys `irk` and `local` meets the list:
    /// `Some(true)` if it is listed with exactly these keys, `Some(false)` if
    /// it is listed with other keys or another identity has the non-zero key
    /// `irk` (Core, Vol 4, Part E, 7.8.38: Invalid HCI Command Parameters
    /// should be returned), `None` if it is new.
    pub(crate) fn duplicate(&self, identity: Peer, irk: [u8; 16], local: [u8; 16]) -> Option<bool> {
        let mut listed = self.entries.iter().flatten();
        if let Some(entry) = listed.clone().find(|entry| entry.peer == identity) {
            return Some(entry.irk == irk && entry.local == local);
        }
        listed.any(|entry| irk != [0; 16] && entry.irk == irk).then_some(false)
    }

    /// Overwrites the key in `slot` and empties it.
    fn forget(slot: &mut Option<ResolvingEntry>) {
        if let Some(entry) = slot.as_mut() {
            crypto::wipe(&mut entry.irk);
            crypto::wipe(&mut entry.local);
        }
        *slot = None;
    }

    /// The identity address of `address`: the identity whose key generated
    /// it, if it is a resolvable private address of a listed peer, as
    /// `resolves` decides (on the chip [`crypto::resolves`]).
    pub(super) fn identity<Resolves>(&self, address: Peer, resolves: Resolves) -> Option<Peer>
    where
        Resolves: Fn([u8; 16], [u8; 6]) -> bool,
    {
        if !address.random {
            return None;
        }
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.irk != [0; 16] && resolves(entry.irk, address.address))
            .map(|entry| entry.peer)
    }

    /// Whether no peer is listed.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool { self.entries.iter().all(Option::is_none) }

    /// Local key of the resolvable private address that advertising to or
    /// for `peer`, directed if `directed`, uses: that of `peer`'s entry, or
    /// none if its entry has no local key, so that the identity address is
    /// used (Core, Vol 4, Part E, 7.8.5; Zephyr's `ll_adv_enable` finds the
    /// entry with `ull_filter_rl_find`, and `adva_update` takes its RPA only if
    /// it has a local key, `ull_adv.c`). Where `peer` is not listed, directed
    /// advertising uses no key, and undirected advertising that of the first
    /// entry with one. That is a deliberate deviation for hosts such as
    /// `TrouBLE`, which name no peer (the zero public address) and give
    /// every entry the same local key; the specification would use the
    /// identity address.
    #[inline]
    #[must_use = "the key is only read"]
    pub fn local_key(&self, peer: Peer, directed: bool) -> Option<[u8; 16]> {
        let mut listed = self.entries.iter().flatten();
        match listed.clone().find(|entry| entry.peer == peer) {
            Some(entry) => (entry.local != [0; 16]).then_some(entry.local),
            None if !directed => listed.find(|entry| entry.local != [0; 16]).map(|entry| entry.local),
            None => None,
        }
    }

    /// An empty list.
    #[inline]
    #[must_use = "the list is only created"]
    pub const fn new() -> Self { Self { entries: [None; RESOLVING_LIST_SIZE] } }

    /// The identity resolving key of the peer `identity`, if the list holds
    /// a non-zero one: directed advertising from a private address targets a
    /// resolvable private address made with it (Core, Vol 6, Part B, 6.2.2).
    /// The copy holds the key and is the caller's to wipe.
    #[cfg(feature = "directed-advertising")]
    #[inline]
    #[must_use = "the key is only read"]
    pub fn peer_key(&self, identity: Peer) -> Option<[u8; 16]> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.peer == identity && entry.irk != [0; 16])
            .map(|entry| entry.irk)
    }

    /// Removes `identity`; false if the list does not hold it.
    #[inline]
    pub fn remove(&mut self, identity: Peer) -> bool {
        let mut found = false;
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| entry.peer == identity) {
                Self::forget(slot);
                found = true;
            }
        }
        found
    }

    /// Changes the privacy mode of an existing identity.
    #[inline]
    pub fn set_mode(&mut self, peer: Peer, device: bool) -> bool {
        let Some(entry) = self.entries.iter_mut().flatten().find(|entry| entry.peer == peer) else { return false };
        entry.device = device;
        true
    }
}

impl Default for ResolvingList {
    #[inline]
    fn default() -> Self { Self::new() }
}
