# Moving from nrf-ble's host to TrouBLE: what the application has to do

## 1. What moves where, and how to read this

With nrf-ble, one crate held both halves of the stack. The link layer ran the radio, and the host (`src/host/*`: engine, SMP, ATT/GATT, L2CAP signalling, advertising modes, bonds, identity) took many security and policy decisions on its own. After the switch:

- **nrf-ll** is nrf-ble's link layer behind an in-process HCI transport. It keeps everything that lives below HCI: encryption, key refresh, LE Ping, RPA generation from the resolving list, the filter accept list, PHY, data length and power control.
- **TrouBLE** (`trouble-host`, git main, revision `1b10ba8`) is the host. It does pairing, bonds in RAM, ATT/GATT, L2CAP and advertising commands.
- **The application** sits between them, and now carries every policy nrf-ble's host applied for it: when pairing is allowed, which bond is kept, what is stored in flash, which identity the device has, when an unencrypted link is ended, and how GATT caching state survives a reconnection.

The sections below cover only places where the result would be **weaker** than nrf-ble if the application did nothing. For each item they say what nrf-ble did, what TrouBLE does, and what the application has to do. Some items cannot be fixed in the application at all. These are collected in section 4, with a proposal for TrouBLE. Section 5 lists the gaps that were closed in nrf-ll instead, so that no application works around them. Section 6 lists what TrouBLE already does on par or better, so it is not mistaken for a gap.

Conventions:

- TrouBLE paths are relative to the trouble repository at `1b10ba8` (e.g. `host/src/security_manager/mod.rs:275`).
- nrf-ble paths are relative to nrf-ble's repository (e.g. `src/host/smp.rs:1289`).
- nrf-ll paths are relative to nrf-ll at commit `0e4f08f`. Its line numbers drift as it changes. Check them against the commit you build with.
- "Confidence: medium/low" marks items that were reasoned from the code rather than observed on air.
- The Rust sketches use the real TrouBLE API names at `1b10ba8`. They are sketches: error handling, task layout and flash code are left out.

## 2. Checklist

| # | Area | Duty for the application | Why | Without it | Needs upstream |
|---|------|--------------------------|-----|------------|----------------|
| 1 | Setup | Build with `.set_random_address(identity)` and `.enable_privacy(irk)`, using the identity nrf-ble derived. Use nrf-ll at `0e4f08f` or later. | security | The static identity address goes on air, no IRK is distributed, and pairing has no local address on nrf-ll (READ_BD_ADDR is zero). | no |
| 2 | Setup | Keep `legacy-pairing` off (or call `set_secure_connections_only(true)`). Never call `set_passkey(Some(..))`. | security | Keys shorter than 16 octets become possible, or a static passkey is combined with the static key pair. | no |
| 3 | Setup | Build nrf-ll with its feature `embassy-crypto` (the hardware RNG as embassy-crypto's driver) and link embassy-crypto-rustcrypto with AES-128 ECB, AES-CMAC and P-256 ECDH. A hardware ECDH driver must validate peer points. | security | No invalid-curve protection: `PublicKey::from_xy` does not validate the point, only the registered driver does. | no |
| 4 | Setup | Set the watchdog period above one P-256 multiplication, or feed it from a higher-priority executor. Keep the p256 opt-level overrides. | robustness | Watchdog resets during pairing, and at every boot (the key pair is computed in `trouble_host::new`). | TrouBLE (lazy key pair, offloading) |
| 5 | Setup | Enable `connection-event-queue-size-8` (or larger), keep one task always awaiting `next()`, and reconcile `Stack::with_bond_information` with flash after each link. | security / robustness | `PairingComplete`/`Encrypted` are dropped on a full queue of 2, and the new bond is never persisted. | no |
| 6 | Setup | Size the packet pool and `L2CAP_TX_QUEUE_SIZE` for the notification burst plus RX plus replies, and rate-limit notifications. Match the transport to the pool (row 45). | robustness | Inbound ATT/SMP PDUs and host replies (MTU response, Command Reject) are dropped. Clients time out after 30 s, and pairing stalls. | TrouBLE (reserved slot) |
| 7 | Pairing | Keep a pairing-mode flag. Outside it, use the accept list (row 22), disconnect on `BondLost`/`PassKey*`/`OobRequest`, and treat a `PairingComplete` as hostile: disconnect and restore the stored bonds. | security | Any central can pair at any time and replace a stored bond, even an authenticated one. | TrouBLE (pairable flag, 0x05) |
| 8 | Pairing | Call `set_bondable(true)` as the first statement after `accept()`, in pairing mode only. Treat `PairingComplete { bond: None }` as a failure. | feature | Pairings are non-bonding by default, and nothing is stored. | TrouBLE (default and require-bonding) |
| 9 | Pairing | Refuse a second Just Works pairing on a link that already bonded, and any `Encrypted`-level pairing when MITM is required: disconnect, then restore the stored bond. | security | Just Works silently replaces authenticated keys. | TrouBLE (require_mitm, 0x03) |
| 10 | Pairing | Treat flash as the source of truth. After `PairingFailed`, an aborted pairing, or a `bond: None` pairing by a bonded peer, re-add the stored bond with `add_bond_information`. | robustness | The RAM bond table already holds the half-finished key, or has lost the old bond. | TrouBLE (commit after success) |
| 11 | Pairing | Run absolute deadlines that nothing restarts. After `accept()`, disconnect with 0x05 if the link is not encrypted within N s. Run a fixed 30-35 s pairing timer from the first pairing event. | security | Unencrypted links stay up forever. A pairing timeout raises no event, and Keypress Notifications extend TrouBLE's timer indefinitely. | no (TrouBLE event desirable) |
| 12 | Pairing | On `PairingFailed`, disconnect if `security_level()` is `NoEncryption`. | security | A failed or refused pairing leaves an unencrypted link up. | no |
| 13 | Pairing | Back off pairing attempts per identity, plus one shared interval: disconnect new links from backed-off peers unless `is_bonded_peer()`. | security | No Repeated Attempts throttling, and each attempt costs a P-256 multiplication on the runner. | TrouBLE (0x09 hook) |
| 14 | Pairing | Disconnect on `OobRequest`. Never answer with zero or fake OOB data. | security | A central's OOB flag starts OOB pairing, and fake data gives an "authenticated" link. | TrouBLE (0x02) |
| 15 | Pairing | Range-check passkeys (≤ 999 999) before `pass_key_input`. To abort, disconnect (`pass_key_cancel` does nothing in Passkey Entry). | interop | Out-of-range input, and an abort that is ignored. | TrouBLE (0x01) |
| 16 | Pairing | Treat `PairingFailed` as meaningful only if no `PairingComplete` came and the link is unencrypted. | robustness | Spurious `PairingFailed` after a key refresh. | TrouBLE |
| 17 | Bonds | Do not persist a bond whose identity is an RPA or a non-resolvable address without an IRK. Remove the RPA-keyed RAM entry after that link ends. | robustness | Bonds keyed to throwaway addresses, and duplicate entries. | no |
| 18 | Bonds | Persist a new bond only after evidence that the central has our identity keys: its own IRK arrived, or the link stays up and serves a later ATT request. | interop | The central's bond lacks our IRK, so every later reconnection fails. | TrouBLE (ack-based completion) |
| 19 | Bonds | Own the flash format. Migrate nrf-ble v2/v1 records (LTK, identity, IRK, level, CCCD bits, variant, client features, layout) at boot, before the runner starts. | interop | All existing bonds are lost at the switch, and bonds are lost at every reset. | no |
| 20 | Bonds | Evict bonds yourself (one-bond policy: remove all at pairing-mode entry). Keep at most eight bonds with an IRK. | robustness | A full table fails pairing after our DHKey check. A ninth IRK bond does not fit nrf-ll's resolving list, and TrouBLE's sync stops there. | no |
| 21 | Identity | Port nrf-ble's identity derivation (FICR ER/IR, variant, generation) using `nrf_ll::crypto::encrypt_block`. Reset and rebuild the stack to change identity. | interop / security | Existing bonds stop matching, and no new identity per pairing mode. | TrouBLE (runtime setter), optional |
| 22 | Advertising | Reconnection mode: `set_filter_accept_list(&[bond.identity.addr])`, `AdvFilterPolicy::FilterConnAndScan`, no name, no LE General Discoverable. | security | Anyone can connect, and the device is discoverable and named. | no |
| 23 | Advertising | Overwrite the scan response when switching to reconnection mode (empty `LeSetScanResponseData` via `stack.command`). | security | The pairing-mode name is still answered to SCAN_REQ. | no (TrouBLE fix desirable) |
| 24 | Advertising | Run the phase schedule yourself: one `advertise_ext` per phase with `timeout` (and `max_events` if wanted), which nrf-ll ends on its own (section 5), or with legacy advertising `with_timeout(advertiser.accept())` and drop to stop. Re-advertise for the rest of a phase if a link ends at once. | feature | No schedule of phases, and a legacy `timeout` ends nothing. | no |
| 25 | Advertising | Directed phase: only for bonds with an IRK (or add the resolving-list entry yourself). Keep `directed_works` in your own record. | security / interop | Directed advertising to an IRK-less bond goes out from the static identity address. | TrouBLE (list IRK-less bonds) |
| 26 | Advertising | Do not use `ExtConnectableNonscannableDirected`. Use extended undirected advertising with the accept list instead. | security | It is sent as undirected connectable advertising, so anyone may connect. | TrouBLE (one-line fix) |
| 27 | Advertising | After every bond change (pairing, restore, removal), let advertising go idle briefly, so TrouBLE syncs the resolving list. | robustness | For a bond missing from the controller's list, f5/f6 use the identity address instead of the on-air RPA, and the DHKey check fails. | TrouBLE (keep on-air address) |
| 28 | Advertising | Without privacy (row 1), if an advertising set gets an address of its own (`AdvertisementSet.address`), enable TrouBLE's `per-connection-address`. nrf-ll itself keeps the set's address apart (section 5). | interop | Pairing on a link that set made takes the stack's address as ours while the central saw the set's, and the DHKey check fails. | TrouBLE (the set's address as the link's) |
| 29 | GATT | Build GAP/GATT yourself (`Server::new(table)`, not `GapConfig`): Service Changed first, Client Supported Features per client, Database Hash = `table.hash().to_le_bytes()`. | interop | The GATT service is empty, and clients keep stale caches after a firmware update. | no |
| 30 | GATT | Keep a layout hash per bond, and indicate Service Changed once per link when it differs. | interop | Clients never rediscover. | no |
| 31 | GATT | Implement Robust Caching gating (Database Out Of Sync, aware transition, CSF rules) and suppress notifications to change-unaware clients. | interop | Robust-caching clients read stale handles. | no |
| 32 | GATT | Blank the CCCD table at connect, restore the stored one on `Encrypted { bond: Some }` (overlaying writes made on the link), and persist it on change. | security | A bonded peer's subscriptions are active before encryption, also for a device spoofing its identity address, and are lost at reset. | no |
| 33 | GATT | Give every protected notify/indicate characteristic an encrypted CCCD (macro `permissions(encrypted)`, builder `.cccd_permission(..)`). | security | Protected values are notified on unencrypted links. | no |
| 34 | GATT | Never use `AttributeServer::notify` / `write_and_notify`. Notify through `Characteristic` on a `GattConnection`. | security | It bypasses CCCD permissions, encryption and indication flow control. | no |
| 35 | GATT | Validate CCCD writes (length 2, offset 0, mask bits to the properties) and exact lengths of application values. | robustness | 1-octet CCCD writes, indications on notify-only characteristics, short writes. | no |
| 36 | GATT | Keep every client-specific attribute value at 19 octets or less. | robustness | A remote read panics the host. | TrouBLE (for larger values) |
| 37 | GATT | Run the GATT loop in its own task, keep it responsive (no flash writes or long work in it), always `reply.send().await`, never drop an `indicate` future, and check `should_notify` and the MTU yourself. | robustness / security | Dropped responses, indications that never time out, silent truncation. A request still queued when the Encryption Change arrives is served as encrypted (3.5). | TrouBLE (level per PDU) |
| 38 | GATT | Put a service with a fixed layout last. | interop | Layout changes inside the last service are invisible to caching clients (it ends at 0xFFFF). | no |
| 39 | GATT | Reject Read By Group Type for non-service types, and bad ranges with the right opcode, from `OtherEvent`. | robustness | Non-conforming answers. | no |
| 40 | GATT | Add the Peripheral Preferred Connection Parameters characteristic yourself, from the same constants as the update request. | feature | No PPCP in the GAP service. | no |
| 41 | Link | Enable `connection-params-update` and answer every `RequestConnectionParams` with `accept(None, &stack)`. A request that only moves the anchor points never reaches the application (section 5). | interop | Every LL_CONNECTION_PARAM_REQ from the central that changes the interval, the latency or the timeout is rejected with 0x1A. | no |
| 42 | Link | Ask for the preferred parameters yourself once GATT is idle about 1.5 s after encryption, once per link. Treat `ConnectionParamsUpdateFailed`, or 30 s of silence, as a rejection. | feature | The link stays on the central's parameters. | TrouBLE (L2CAP rejection event) |
| 43 | Link | Hold peripheral latency during discovery through a side `nrf_ll::link::Link::new(&SHARED).hold_latency(..)`, and release it at disconnect. | feature | Reconnections wait up to the latency per ATT round trip. | no |
| 44 | Link | Wrap every NVMC write/erase in `nrf_ll::maintenance::acquire().await`, one short operation per guard. | robustness | Flash writes collide with the radio. | no |
| 45 | L2CAP | Create the transport with `Hci::new` for a packet pool of up to 255 octets (TrouBLE's default), and with `Hci::<{ <P as PacketPool>::MTU }>::sized` for a larger one. | robustness | PDUs longer than 255 octets are dropped, and an ATT request among them goes unanswered until the ATT timeout ends the bearer. | no |
| 46 | L2CAP | Use a zeroizing `PacketPool` instead of `DefaultPacketPool`. | security | Freed packets keep SMP keys until reuse. | partly bt-hci/TrouBLE |
| 47 | L2CAP | Do not declare EATT (Server Supported Features bit 0). | feature | Only if nrf-ble's `eatt` feature was used: EATT is gone. | TrouBLE (ECFC) |
| 48 | Logs | Never log `BondInformation` or `LongTermKey`, and build release firmware without TrouBLE trace logging. | security | LTK and IRK end up in logs. | TrouBLE (no key Display) |

## 3. Details per area

### 3.1 Setup and configuration

**Identity and privacy (row 1).** nrf-ble always advertised from an RPA made with our IRK (`src/host/adv.rs:13-23`, `220-230`, `419-430`), and always distributed its IRK and static random identity address (`src/host/smp.rs:41-44`). TrouBLE uses own address type 0x03 only after `enable_privacy` (`host/src/host.rs:443-453`). It distributes identity keys only with a local IRK (`host/src/security_manager/pairing/peripheral.rs:495-501`), and the address it sends is the one from `set_random_address` (`host/src/security_manager/mod.rs:1303-1305`). nrf-ll answers READ_BD_ADDR with zeros (nrf-ll `src/hci/command.rs:842`), so without `set_random_address` TrouBLE has no local address for pairing (`host/src/host.rs:1956-1967`, `host/src/security_manager/mod.rs:221-240`).

With privacy on, TrouBLE's start-up sync adds a resolving-list entry with the local IRK under the all-zero public peer (`host/src/host.rs:633-641`). nrf-ll accepts that entry (nrf-ll `src/hci/command.rs:657-666`) and uses its local key for undirected advertising (nrf-ll `src/advertiser/privacy.rs:220-241`). Undirected advertising is then from an RPA in every mode, as with nrf-ble. The RPA timeout defaults to 900 s, the same as nrf-ble (`host/src/host.rs:185`, `1970-1977`).

```rust
let stack = trouble_host::new(controller, &mut resources)
    .set_random_address(Address::random(identity_addr))          // nrf-ble's derived identity (3.4)
    .enable_privacy(IdentityResolvingKey::from_le_bytes(irk).unwrap())
    .set_io_capabilities(io_caps)
    .set_secure_connections_only(true)
    .build();
// Before the runner starts:
for b in stored_bonds { stack.add_bond_information(b)?; }
assert!(stack.is_privacy_enabled());
```

**Secure Connections only and passkey (row 2).** With `legacy-pairing` off, TrouBLE refuses a request without SC (`pairing/peripheral.rs:478-481`) and a key shorter than 16 octets (`pairing/peripheral.rs:483-486`), as nrf-ble did (`src/host/smp.rs:1298-1303`). `set_passkey` exists on both the builder and `Stack` (`host/src/lib.rs:869`, `965`). Leave it at `None`: TrouBLE's key pair is static (section 4), so a fixed passkey would be static too.

**Crypto drivers (row 3).** TrouBLE builds the peer key with `PublicKey::from_xy`, which does not validate (`host/src/security_manager/crypto.rs:436-438`). embassy-crypto leaves validation to the registered ECDH driver. embassy-crypto-rustcrypto validates the point, but it is only a dev-dependency of trouble-host. The drivers are registered at link time: nrf-ll's feature `embassy-crypto` registers the hardware RNG (nrf-ll `src/hci/drivers.rs`), and the nrf-ll example links embassy-crypto-rustcrypto for AES, AES-CMAC and P-256 (`examples/trouble-peripheral/Cargo.toml`, `examples/trouble-peripheral/src/main.rs:18`). Keep both, or make sure any other ECDH driver rejects points that are off the curve or not below the field prime.

**P-256 cost (row 4).** nrf-ble made the key pair only before pairable advertising, and computed nothing on a reconnection (nrf-ble `readme.md`, "Pairing timing"; `src/host/smp.rs:135-149`). It ran multiplications as jobs with a watchdog hook. TrouBLE computes the key pair in `SecurityManager::new`, which runs inside `trouble_host::new` on every boot (`host/src/security_manager/mod.rs:638-641`, via `host/src/connection_manager.rs:151`). It computes the DHKey synchronously in the receive path, before sending our public key (`pairing/peripheral.rs:276-283`). nrf-ble measured (emulated) about 120-235 ms on the nRF52832 and about 3 s on the nRF51. The application must:

- set the watchdog period above that, or feed it from a task in a higher-priority interrupt executor gated on `nrf_ll::health::healthy()` plus a thread-mode liveness flag;
- check that boot-to-LTK-reply still meets its reconnection deadline after a wake from System OFF (on the nRF51 it likely does not);
- run latency-critical input in a higher-priority executor.

**Connection event queue (row 5).** The per-connection event channel holds `CONNECTION_EVENT_QUEUE_SIZE` events (default 2, `host/Cargo.toml` `connection-event-queue-size-2`). Events are posted with `try_send` and dropped when the channel is full. `Encrypted` is posted with `let _ = storage.events.try_send` (`host/src/security_manager/mod.rs:514-520`). `PairingComplete` and `Encrypted` fire together, and nrf-ll starts its feature exchange and PHY update right after encryption (nrf-ll `src/connection.rs:3850-3854`). All persistence and restore steps below hang on these two events, so:

- enable `connection-event-queue-size-8` or more;
- keep one task always awaiting `GattConnection::next()`, and hand flash writes to another task;
- do not rely on the event alone. After each link, and after each `next()`, compare `stack.with_bond_information(|b| ..)` with flash and persist missing bonds. Run the restore steps of 3.5 the first time `security_level()` is encrypted for an `is_bonded_peer()`, even without the event.

**Pool and queues (row 6).** Every received PDU needs `P::allocate()`. On an empty pool it is dropped (`host/src/host.rs:848-851`, `908-911`), and the controller has already acknowledged it, since controller-to-host flow control is off (`host/src/host.rs:1937-1945`). ATT requests go to a per-connection channel with `try_send` (`host/src/connection_manager.rs:277-285`). Command Rejects, the Exchange MTU response and ATT errors for undecodable PDUs go through `try_outbound` into the same 8-entry outbound queue as notifications (`host/src/channel_manager.rs:1109-1131`, `host/src/host.rs:974`, `1036`). nrf-ble reserved queue room for replies and SMP (`src/host/engine.rs:21-30`).

`notify().await` returns as soon as the PDU is queued (`host/src/attribute.rs:1044`), so awaiting it does not leave room. The application should:

- rate-limit notifications with its own timer, to well below `L2CAP_TX_QUEUE_SIZE` per connection interval;
- size `TROUBLE_HOST_DEFAULT_PACKET_POOL_SIZE` (or `default-packet-pool-size-N`) to at least `L2CAP_TX_QUEUE_SIZE + connections × (L2CAP_RX_QUEUE_SIZE + 1) +` a margin;
- answer GATT requests with `Reply::send().await`, not `try_send` (`host/src/gatt.rs:1018-1031`);
- create the transport for the pool's size (row 45, 3.6).

### 3.2 Pairing policy (SMP)

nrf-ble's SMP refused, with a reason code and while keeping the link, everything the product did not want. TrouBLE's peripheral starts a pairing for every Pairing Request on an idle security manager (`host/src/security_manager/mod.rs:275-305`) and has no policy hook. The application can therefore only react to events, usually by disconnecting. One pattern covers most rows:

```rust
use bt_hci::cmd::link_control::Disconnect;
use bt_hci::param::DisconnectReason;

async fn end_auth_failure<C: Controller, P: PacketPool>(stack: &Stack<'_, C, P>, conn: &Connection<'_, P>) {
    // nrf-ble ended such links with 0x05; Connection::disconnect() always sends 0x13 (host/src/connection.rs:829-832).
    let _ = stack.async_command(Disconnect::new(conn.handle(), DisconnectReason::AuthenticationFailure)).await;
}

let conn = advertiser.accept().await?;
if pairing_mode { conn.set_bondable(true)?; }            // first statement, see row 8
let gatt = conn.with_attribute_server(&server)?;
loop {
    match gatt.next().await {
        GattConnectionEvent::BondLost
        | GattConnectionEvent::PassKeyInput
        | GattConnectionEvent::PassKeyDisplay(_)
        | GattConnectionEvent::PassKeyConfirm(_) if !pairing_mode => end_auth_failure(&stack, gatt.raw()).await,
        GattConnectionEvent::OobRequest => end_auth_failure(&stack, gatt.raw()).await,
        GattConnectionEvent::PairingFailed(_) => {
            if !link.paired && gatt.raw().security_level()? == SecurityLevel::NoEncryption {
                end_auth_failure(&stack, gatt.raw()).await;
            }
            attempts.count(gatt.raw().peer_identity());
            restore_after_disconnect = true;                // row 10
        }
        GattConnectionEvent::PairingComplete { security_level, bond } => {
            vet_pairing(pairing_mode, &link, security_level, bond); // rows 7, 8, 9, 17, 18
        }
        GattConnectionEvent::Disconnected { .. } => break,
        _ => {}
    }
}
if restore_after_disconnect { restore_stored_bonds(&stack); }
```

**No "not pairable" state (row 7).** nrf-ble answered a Pairing Request outside pairing mode with Pairing Not Supported (0x05) (`src/host/smp.rs:1289-1290`; `src/host/engine.rs:695-697`). TrouBLE has no pairable switch (`host/src/lib.rs:948-1004`). For a known identity it emits `BondLost` and continues (`pairing/peripheral.rs:256-269`).

A bond is written twice. The first write is at the DHKey check, under the connection's identity, before the new key is used (`pairing/peripheral.rs:697-715`, `host/src/security_manager/mod.rs:1216-1243`). The second is at Success, under the identity the central distributed (`pairing/peripheral.rs:229-237`, `host/src/security_manager/mod.rs:1198-1207`). `add_bond` replaces any match with no check of the level (`host/src/security_manager/mod.rs:128-139`), and identities match on the address alone (`host/src/lib.rs:271-273`). So a central can also replace a stored bond by distributing that bond's identity address, with no `BondLost` at all.

The application duties are:

1. In reconnection mode, use the accept list (3.4), so strangers cannot connect at all.
2. Disconnect on `BondLost`/`PassKey*`/`OobRequest` outside pairing mode. `BondLost` is queued while the Pairing Request is handled, several round trips before the DHKey check, so this usually lands first. It is not guaranteed.
3. Treat any `PairingComplete` outside pairing mode as hostile: disconnect, then restore every flash bond with `add_bond_information` once the link has ended.
4. In any mode, if `PairingComplete { bond: Some(b) }` names a stored identity that is not this link's bond, or has a lower `security_level`, do not persist it. Restore the stored bond instead.
5. The resolving list resyncs only while advertising is idle (`host/src/lib.rs:1068-1072`), so let advertising stop briefly after a restore.

**Bondable (row 8).** nrf-ble refused a request without the Bonding flag (`src/host/smp.rs:1298-1300`). In TrouBLE a connection is not bondable by default (`host/src/connection.rs:771-786`, `host/src/connection_manager.rs:1417`). `set_bondable` works only once the connection is Connected, which `accept()` sets (`host/src/connection_manager.rs:921-931`), while SMP is already handled during Connecting (`host/src/connection_manager.rs:975-984`). A very early Pairing Request therefore gets NoBonding. Treat `PairingComplete { bond: None }` as a failure in pairing mode: disconnect, and the central retries.

**MITM and Just Works overwrite (row 9).** nrf-ble refused, with the `passkey` feature, a NoInputNoOutput central when `require_mitm` was set. It also refused Just Works on a link whose pairing had already bonded (`src/host/smp.rs:1312-1331`). This rule was per link, not per peer: a new link from a central that lost its keys could pair again when pairable. TrouBLE picks Just Works (`host/src/security_manager/pairing/util.rs:50-76`) at level `Encrypted` (`util.rs:42-47`), with no refusal option. Track per link whether a bonded `PairingComplete` has already happened. On a later `PairingComplete { security_level: SecurityLevel::Encrypted, .. }` on the same link, or on any `Encrypted`-level completion when MITM is required, disconnect, remove the new entry and re-add the stored bond. Do not refuse by peer: that would be stricter than nrf-ble.

**Bond table written too early (row 10).** nrf-ble built the bond only after encryption with the pairing's key and after key distribution (`src/host/smp.rs:1000-1024`, `src/host/engine.rs:1672-1739`). In TrouBLE, the entry written at the DHKey check stays after a later failure as long as it is marked bonded, because `disconnect()` drops only unbonded entries (`host/src/security_manager/mod.rs:997-999`). A non-bonding pairing by a bonded peer replaces the bonded entry with an unbonded one, which `disconnect()` then deletes. The application sees neither. Keep the flash bonds as the source of truth, and after any of these cases call `stack.add_bond_information(stored)` once the link has ended. It replaces by identity. If nothing was stored, call `stack.remove_bond_information(identity)`.

**Deadlines and timeouts (row 11).** nrf-ble ended a link that was not encrypted by the schedule's security deadline with 0x05 (`src/host/adv.rs:330-337`, `src/host/engine.rs:1637-1645`). After an SMP timeout it disconnected (`src/host/engine.rs:117-125`). TrouBLE's SMP timeout calls `mark_timeout`, which bypasses the state machine's `enter()`, so no `PairingFailed` is emitted (`pairing/peripheral.rs:73-78`, `224-252`). Later SMP PDUs are dropped (`host/src/connection_manager.rs:981-983`), and nothing disconnects. TrouBLE's timer restarts on every handled SMP PDU (`host/src/security_manager/mod.rs:906-911`), and Keypress Notifications are accepted in any state (`pairing/peripheral.rs:179`). A central can therefore hold a pairing open without end.

The application needs two timers that nothing restarts:

- after `accept()`: disconnect with 0x05 if the link is not encrypted after N s (nrf-ble's example used 60 s in pairing mode and 20 s in reconnection mode, nrf-ble `readme.md`);
- from the first of `BondLost`, `PassKeyInput`, `PassKeyDisplay`, `PassKeyConfirm` or `OobRequest` (also on an encrypted link): disconnect after 30-35 s unless `PairingComplete` or `PairingFailed` came.

```rust
match select(event_loop(&gatt), Timer::after(deadline)).await {
    Either::Second(_) if gatt.raw().security_level()? == SecurityLevel::NoEncryption =>
        end_auth_failure(&stack, gatt.raw()).await,
    _ => {}
}
```

**Failed pairing (row 12).** nrf-ble ended an unencrypted link after a failed or refused pairing, and kept an encrypted one (`src/host/engine.rs:117-126`, `1740-1765`). TrouBLE only sends Pairing Failed (`host/src/security_manager/mod.rs:914-955`). The sketch above does the same as nrf-ble.

**Repeated Attempts (row 13).** nrf-ble answered with Repeated Attempts (0x09) during a waiting interval of 2 s, doubling to 60 s, kept per central for 4 offenders plus a shared interval (`src/host/smp.rs:69-110`, `1292-1294`; `src/host/attempts.rs`). TrouBLE defines the code but never sends it (`host/src/security_manager/types.rs:32`, `62`, `87`). Keep an attempt table keyed by `peer_identity()`, plus one shared interval for unknown addresses. Count each `PairingFailed`, and each link that ended unencrypted without `PairingComplete`: Just Works emits no start event. While a peer is backed off, disconnect its new links right after `accept()`, unless `is_bonded_peer()` is true. Clear the entry on a bonded `PairingComplete`. The application cannot send 0x09 and keep the link, and it cannot know whether our public key went out.

**OOB (row 14).** nrf-ble refused a request with the OOB flag with OOB Not Available (`src/host/smp.rs:1304-1308`). TrouBLE chooses OOB if either side sets the flag (`util.rs:50-52`) and emits `OobRequest` (`pairing/peripheral.rs:296-300`). With all-zero peer data it skips the confirm check, and the result counts as `EncryptedAuthenticated` (`pairing/peripheral.rs:416-449`, `util.rs:42-47`). Disconnect on `OobRequest`, and never call `provide_oob_data` with zero or fake data.

**Passkey input (row 15).** nrf-ble failed `enter_passkey(None)` with Passkey Entry Failed, and refused values above 999 999 (`src/host/smp.rs:1360-1383`). TrouBLE ignores `pass_key_cancel` outside Numeric Comparison (`pairing/peripheral.rs:205-217`) and takes any `u32` (`pairing/peripheral.rs:401-414`). Check `value <= 999_999` before `gatt.pass_key_input(value)`. To abort, disconnect.

**Spurious PairingFailed (row 16, confidence medium).** The finished pairing state machine stays attached until disconnect (`host/src/security_manager/mod.rs:986-996`). A later Encryption Change or Key Refresh hits its catch-all (`pairing/peripheral.rs:191-194`, `220`). That emits `PairingFailed`, and TrouBLE sends SMP Pairing Failed on an encrypted link. Ignore `PairingFailed` after a `PairingComplete` on the same link, or while the link is encrypted. Disconnecting after a failed pairing on an unencrypted link (row 12) also prevents the case where a later encryption with a stored bond leaves the host at `NoEncryption`.

### 3.3 Bonds and persistence

**Peer identity checks (row 17).** nrf-ble dropped an identity address that was not an identity address, together with its IRK. A central without an identity got no bond, only a link key (`src/host/smp.rs:1057-1077`, `src/host/engine.rs:1686-1717`). TrouBLE accepts any random address as identity (`pairing/peripheral.rs:552-576`). Without Identity Address Information it stores the bond under the connection's identity, which is the RPA when it was not resolved (`host/src/security_manager/mod.rs:1226-1238`), and hands it out in `PairingComplete`.

Two cases need handling. If the central sends an identity address without an IRK, TrouBLE keeps two entries, one under the RPA and one under the identity. `BondAdded` is sent only with an IRK (`host/src/security_manager/mod.rs:1198-1207`). After the link ends, call `remove_bond_information(Identity::from(rpa))` for the RPA entry. Do not do it while the link is up: a key refresh looks up by that entry.

```rust
fn is_identity(addr: &Address) -> bool {
    addr.kind != AddrKind::RANDOM || (addr.addr.raw()[5] >> 6) == 0b11
}
// On PairingComplete { bond: Some(b), .. }:
if b.identity.irk.is_none() && !is_identity(&b.identity.addr) {
    // Link-only key, as nrf-ble: do not persist; remove it after the link ends.
}
```

**Acknowledged identity keys (row 18, confidence medium).** nrf-ble reported a bond only after the central acknowledged our Identity Address Information (`src/host/engine.rs:109-113`). TrouBLE reaches Success as soon as that PDU is queued when the central distributes nothing (`pairing/peripheral.rs:369-379`). Persist the bond only after the central's own IRK arrived (`b.identity.irk.is_some()`), or after the link has stayed up and served a later ATT request. If the link drops right after `PairingComplete`, stay in pairing mode.

**Flash format and migration (row 19).** nrf-ble defined a 53-octet v2 record and still loaded v1 (50 octets). It refused erased flash, zeros, other versions and contradictory flags (`src/host/bond.rs:28-55`, `148-232`). TrouBLE keeps bonds in RAM only (`host/src/lib.rs:666-679`) and leaves restoring them to the application (`host/src/connection.rs:778-781`). At boot, before the runner starts:

```rust
let identity = Identity {
    addr: Address { kind: if random { AddrKind::RANDOM } else { AddrKind::PUBLIC }, addr: BdAddr::new(addr_lsb_first) },
    irk: if has_irk { IdentityResolvingKey::from_le_bytes(irk) } else { None },
};
let level = if authenticated { SecurityLevel::EncryptedAuthenticated } else { SecurityLevel::Encrypted };
stack.add_bond_information(BondInformation::new(identity, LongTermKey::from_le_bytes(ltk), level, true))?;
```

The LTK and IRK are stored least significant octet first in both stacks (`host/src/security_manager/crypto.rs:40`, `98`). Keep the rest of nrf-ble's record in the application's own record next to the `BondInformation`: the CCCD bits (2 per descriptor index, mapped to TrouBLE CCCD handles), our identity variant, `client_features`, `layout` and `directed_works`. Write a versioned record with a checksum, or use two slots. Persist on a vetted `PairingComplete`, and erase the record when the bond is removed.

**Capacity and eviction (row 20).** nrf-ble kept one bond, and each new pairing replaced it (`src/host/engine.rs:1718-1726`). TrouBLE keeps `BONDS` entries (default 10, `host/src/lib.rs:671`). A full table makes `add_bond` fail with OutOfMemory after our DHKey check was sent, so the pairing fails (`host/src/security_manager/mod.rs:128-139`, `pairing/peripheral.rs:699-713`). For nrf-ble's behaviour, call `remove_bond_information` for every bond on entering pairing mode, and erase the flash record then, as nrf-ble's flow did. An application that keeps several bonds is bound by the resolving list: nrf-ll holds TrouBLE's local-IRK entry and eight peers (nrf-ll `src/advertiser/privacy.rs:8-44`), and refuses a tenth entry with Memory Capacity Exceeded. TrouBLE's full sync stops at the first failed add (`host/src/host.rs:650-660`), so a ninth bond with an IRK, and every bond after it in the table, is resolved by the host only (row 27), and its RPA does not pass the filter accept list (row 22). Keep at most eight bonds with an IRK, for instance with `HostResources<P, CONNS, CHANNELS, ADV_SETS, 8>` (the `BONDS` parameter, `host/src/lib.rs:666-672`).

### 3.4 Identity and advertising

**Identity derivation (row 21).** nrf-ble derived address = `static_random(AES(ER, block))` and IRK = `AES(IR, block)`, where `block = [slot, generation LE ×4, 0 ×11]`, ER and IR come from FICR, and an all-zero IRK is replaced by `irk[0] = 1` (`src/host/identity.rs:89-110`, `137-153`, `176-233`). Each entry into pairing mode bumped the generation, so the old central could not recognise the device. A bond kept its variant, and advertising refused a bond of another variant (`src/host/adv.rs:414-418`).

In TrouBLE the address and IRK exist only on `StackBuilder` (`host/src/lib.rs:809-836`). `Stack` has no runtime setter (`host/src/lib.rs:948-1004`). The application should:

- port the derivation using `nrf_ll::crypto::encrypt_block` (nrf-ll `src/crypto.rs:351`). This is the primitive nrf-ble used, so results are byte-identical; check against a known device;
- store the generation apart from the bond, and bump and store it before entering pairing mode;
- change identity by resetting the MCU and rebuilding the stack. A rebuild without a reset works only if `HostResources` lives inside a restart loop (the runner sends HCI Reset at init).

**Reconnection mode (rows 22, 23).** nrf-ble's reconnection mode had filter policy 0x03, only the bonded central in the accept and resolving lists, no name and no LE General Discoverable (`src/host/adv.rs:24-30`, `224-226`, `419-441`, `595-634`). TrouBLE offers the primitives (`host/src/peripheral.rs:42-53`, `host/src/advertise.rs:98-99`). It sends LE Set Scan Response Data only when `scan_data` is non-empty (`host/src/peripheral.rs:119-124`), and nrf-ll keeps the old data. Call `set_filter_accept_list` only while no `Advertiser` is alive: it does not check this itself. nrf-ll's filter accept list holds four devices (nrf-ll `src/advertiser/privacy.rs:6-7`).

```rust
// Reconnection mode, while not advertising:
peripheral.set_filter_accept_list(&[bond.identity.addr]).await?;
stack.command(LeSetScanResponseData::new(0, [0; 31])).await?;   // drop the pairing-mode name
let params = AdvertisementParameters { filter_policy: AdvFilterPolicy::FilterConnAndScan, ..Default::default() };
// adv data: Flags(BR_EDR_NOT_SUPPORTED) only, no name.
// Pairing mode: AdvFilterPolicy::Unfiltered, LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED, name.
```

**Phases (row 24).** nrf-ble ran a schedule of phases and returned `Timeout` after the last one (`src/host/adv.rs:307-337`; `src/host.rs:1063-1104`). It re-advertised for the rest of a phase if a link ended before it was claimed (`src/host.rs:1176-1201`). TrouBLE takes one interval. A legacy `timeout` is bookkeeping only (`host/src/peripheral.rs:126-134`): HCI gives legacy advertising no duration. With extended advertising, `timeout` and `max_events` go to LE Set Extended Advertising Enable (`host/src/peripheral.rs:284-285`). nrf-ll ends the set at either limit with LE Advertising Set Terminated (section 5), on which `accept()` returns `Err(Timeout)` (`host/src/host.rs:1519-1529`, `host/src/peripheral.rs:383-392`; nrf-ll's TrouBLE test `trouble_s_advertising_with_a_timeout_or_a_number_of_events_ends_accept`). Only the schedule of phases is left to the application. For each phase:

1. With extended advertising, call `peripheral.advertise_ext(&[set], &mut handles)` with `timeout: Some(phase.duration)` and await `advertiser.accept()`. With legacy advertising, call `peripheral.advertise(&params, data)` with `timeout: None` and run `with_timeout(phase.duration, advertiser.accept())`.
2. Dropping the `Advertiser` stops advertising (`host/src/peripheral.rs:406-413`).
3. If a link reports `Disconnected` before `Encrypted`/`PairingComplete`, advertise again for the rest of that phase, with what is left of it as the `timeout`.
4. After the last phase, `peripheral.try_accept()` collects a late link (`host/src/peripheral.rs:351-357`). Use it or disconnect it. nrf-ll refuses advertising while connected.

**Directed advertising (rows 25, 26).** nrf-ble's high duty directed phase went to the bond and, without an IRK, still carried our RPA, because nrf-ble listed the central with a zero peer IRK and our local IRK (`src/host/adv.rs:419-430`). TrouBLE leaves bonds without a peer IRK out of the resolving list (`host/src/host.rs:555`, `649-650`). nrf-ll then has no local key for that peer, so directed advertising to it goes out from the identity address. Use the directed phase only for IRK bonds, or add the entry yourself after every bond change with `stack.command(LeAddDeviceToResolvingList::new(kind, addr, [0; 16], local_irk))`. A merged full sync clears it again (`host/src/host.rs:625-629`).

On timeout, `ConnectableNonscannableDirectedHighDuty` ends with 0x3C, which `accept()` returns as `Err(Timeout)` (`host/src/host.rs:754-756`, `host/src/peripheral.rs:383-392`). Keep `directed_works` in your own record, and clear it when the bonded central connects to the undirected phase instead. Build nrf-ll with `directed-advertising`. `ExtConnectableNonscannableDirected` lacks `set_directed_adv(true)` (`host/src/advertise.rs:299-304`), and nrf-ll maps it to undirected connectable advertising: do not use it.

**Bonds missing from the controller's list (row 27, confidence medium).** f5/f6 must use on-air addresses (`src/host/smp.rs:27-32`). When only the host resolved the central's RPA, TrouBLE has no on-air peer RPA and falls back to the identity address (`host/src/security_manager/mod.rs:242-254`; nrf-ll reports a peer RPA only for a resolving-list hit, nrf-ll `src/hci/event.rs:151`). If such a central re-pairs, the DHKey check fails. This happens only for a bond with an IRK that the controller's list does not hold: a ninth one (row 20), or one added or restored since the last sync, as TrouBLE syncs the list only while advertising is idle (`host/src/lib.rs:1068-1072`). With at most eight IRK bonds, let advertising stop briefly after every bond change, so the list holds every bond.

**Advertising set address (row 28).** `advertise_ext` sends `set.address`, or the stack's address without one, as the set's random address (`host/src/peripheral.rs:235-262`). It sends the same commands with or without `per-connection-address`: that feature only records the set's address for the link the set made, once LE Advertising Set Terminated names it, and makes `accept()` wait for that event (`host/src/peripheral.rs:290-293`, `host/src/host.rs:1519-1528`, `host/src/connection_manager.rs:380-387`, `626-632`). nrf-ll sends the set from that address with own address type 0x01, and with 0x03 where the resolving list has no local IRK, and leaves the device's address alone (section 5). Without `per-connection-address`, SMP takes the stack's address as ours (`host/src/security_manager/mod.rs:225-240`) unless the controller reported a local RPA, which nrf-ll does only for one it generated (nrf-ll `src/hci/event.rs:150`). With privacy (row 1) a set goes out with own address type 0x03 unless `own_addr_kind` says otherwise (`host/src/peripheral.rs:234`, `host/src/host.rs:443-453`), so from an RPA that nrf-ll reports, and the row matters only without privacy. nrf-ll's TrouBLE test `trouble_s_advertising_set_goes_out_from_its_own_address` shows the set's address on air and, with `per-connection-address`, as the link's `local_address()`.

### 3.5 GATT

**Service Changed and the database hash (rows 29, 30).** nrf-ble kept the last-known layout per bond. Once the link was encrypted with the bond's key and the layout differed, it indicated Service Changed (0x0001-0xFFFF) once per link and stored the layout on confirmation (`src/host/engine.rs:1882-1900`, `1160-1165`; `src/host/bond.rs:186-249`). TrouBLE has none of this. `GapConfig` adds an empty GATT service (`host/src/gap.rs:97-104`). `AttributeTable::hash()` exists (`host/src/attribute.rs:672-676`, feature `security`) and returns a big-endian `u128`, so `to_le_bytes()` gives the order on air.

```rust
// GATT service built by hand, Service Changed first so its handle never moves.
let sc   = gatt_svc.add_characteristic_small(SERVICE_CHANGED, [CharacteristicProp::Indicate], [0u8; 4]).build();
let csf  = gatt_svc.add_characteristic_client::<u8, _, _>(CLIENT_SUPPORTED_FEATURES, [Read, Write]).build();
let hash = gatt_svc.add_characteristic_small(DATABASE_HASH, [Read], [0u8; 16]).build();
// ... rest of the table, then:
table.set(&hash, &table.hash().to_le_bytes())?;

// Per link, in a task separate from the next() loop, once it is change-unaware:
if sc.should_indicate(&gatt) {
    match sc.indicate_raw(&gatt, &[0x01, 0x00, 0xFF, 0xFF], false).await {
        Ok(()) => { /* confirmed: mark aware, store and persist the current hash */ }
        Err(_) => { /* TrouBLE disconnected after 30 s: keep the old hash */ }
    }
}
```

`indicate_raw` returns `Ok(())` without sending anything when the CCCD is not set (`host/src/attribute.rs:1145-1149`). That is why `should_indicate` must be checked right before the call. Store the current hash on a bonded `PairingComplete` (a freshly bonded client is change-aware). Mark the link change-unaware on `Encrypted { bond: Some }` when the stored hash differs, or None for an older bond.

**Robust Caching (row 31).** nrf-ble answered a change-unaware client with bit 0 set with Database Out Of Sync (0x12), once per bearer. This covered Read, Read Blob, Write, Prepare Write, and Read By Type except on includes, characteristic declarations or the full range. Write Commands were ignored, and the client became aware on the next request after the error or after reading the hash (`src/host/att.rs:725-776`). Client Supported Features bits 0-2 could not be cleared (0x13) (`src/host/att.rs:1119-1128`). It refused notifications to such clients (`src/host/att.rs:441-447`).

TrouBLE answers from the table regardless (`host/src/attribute_server.rs:716-776`). Implement the same state machine in the `next()` loop, using `event.payload().incoming()` and `reject(AttErrorCode::DATABASE_OUT_OF_SYNC)`. Wrap every notify/indicate in an `aware || csf & 1 == 0` check. Handle every CSF write by hand:

```rust
let new = data.first().copied().unwrap_or(0) & 0x07;
if old & !new != 0 { return event.reject(AttErrorCode::VALUE_NOT_ALLOWED); }
let mut t = server.get_client_att_table(gatt.raw()).unwrap();
t.write(csf_handle, 0, &[new]);
server.set_client_att_table(gatt.raw(), &t.view());
event.accept_unprocessed()?.send().await;   // Write Response without touching the table
```

TrouBLE has no EATT, so only the fixed bearer counts.

**CCCDs before encryption (row 32).** nrf-ble restored a bond's subscriptions only once the link was encrypted with the bond's key, keeping writes made earlier on the link (`src/host/engine.rs:1882-1900`). TrouBLE matches a client table by identity when the `GattConnection` is created, before encryption (`host/src/gatt.rs:186-193`, `host/src/attribute_server/client_att_table.rs:418-452`). It keeps a bonded peer's table across links in RAM only, and evicts it when slots run out (`client_att_table.rs:434-468`). A removed bond's table also survives. `set_client_att_table` overwrites and zeroes missing keys (`client_att_table.rs:86-109`). The application should:

1. right after `with_attribute_server`, blank the table: `server.set_client_att_table(gatt.raw(), &ClientAttTable::builder().build().view())`;
2. remember which CCCD handles were written on this link;
3. on `Encrypted { bond: Some }` (or the first encrypted check of row 5), load the stored raw table with `ClientAttTableView::try_from_raw`, overlay the values written on the link, and set it;
4. persist `get_client_att_table(..).raw()` only while the link is encrypted with the bond, and only on change;
5. drop the stored table (except Service Changed's CCCD) when the layout hash differs, since entries are keyed by handle.

**CCCD permission and stack-wide notify (rows 33, 34).** nrf-ble's `ccc;` took the characteristic's security (`src/host/gatt.rs:78-84`, `src/host/att.rs:1232-1243`). In TrouBLE the builder creates the CCCD open (`host/src/attribute.rs:791-801`). Only `.cccd_permission(..)` protects it, and only for writes (`host/src/attribute.rs:1416-1424`). Notification is authorized by the CCCD's write permission alone (`host/src/attribute.rs:1238-1273`). In the macro, `permissions(encrypted)` covers read, write and CCCD. A bare `cccd`, or no `permissions(..)` at all, leaves it open. `AttributeServer::notify` and `write_and_notify` check only the CCCD bits: no permission, no encryption, no indication slot (`host/src/attribute_server.rs:790-850`). Use only `Characteristic::notify`/`try_notify`/`indicate` on a `GattConnection`.

**Permissions checked late (row 37).** nrf-ble checked each ATT PDU against the encryption it arrived under: the reassembly marks a PDU encrypted only if all its fragments were (`src/host/l2cap.rs:287-321`), and the engine answers it at that level at once (`src/host/engine.rs:714-758`). TrouBLE checks ATT permissions when the application handles a request, not when the PDU arrived. Its receiver queues every ATT request and command unchanged in the connection's GATT channel (`host/src/host.rs:986-988`, `host/src/connection_manager.rs:277-286`) and takes the Encryption Change at once. `GattEvent::new` and the attribute server then check the request against the link's security level of that moment (`host/src/gatt.rs:448-463`, `host/src/attribute_server.rs:206-226`). A request still queued when the Encryption Change came is served as an encrypted one. nrf-ll's TrouBLE integration test shows it: a read of an encryption-only attribute sent before the encryption, still waiting when the event came, is answered with the value (nrf-ll `src/hci/trouble_tests.rs:177-208`, readme "Security"). nrf-ll's order is not the cause: the transport places the Encryption Change exactly between the data received before the key and the data under it, PDU by PDU.

The practical exposure is narrow, but real:

- Only PDUs sent before the central's `LL_ENC_REQ` are affected. From `LL_ENC_REQ` until the encryption has started, nrf-ll ends a link whose central sends data, with MIC Failure (0x3D), so nothing can be slipped in during the procedure. A PDU whose fragments straddle the start counts as data of the earlier key and reaches TrouBLE right before the event, so it is usually still queued.
- Reads leak little. The response goes out after the Encryption Change, encrypted with the session key, so only the key holder reads it.
- Writes are the exposure. Before encryption, a link is not authenticated, so a third party that injects packets can place a Write Request or Write Command for an attribute that needs encryption. If the bonded central then starts encryption while the PDU is still queued, the write is executed. The central's own early requests are harmless: they get the answer they would get a moment later.
- The window lasts from the PDU's arrival until the GATT task takes it. The encryption procedure spans several connection events (`LL_ENC_REQ`/`LL_ENC_RSP`, the key request to the host, `LL_START_ENC_REQ`/`LL_START_ENC_RSP`). A GATT task that takes each request within a connection event or two rejects it while the link is still unencrypted. One that lags, because it writes flash, runs a slow handler or is starved by a P-256 multiplication, serves it.

The application cannot close this reliably. A GATT event does not carry the level its PDU arrived under. `GattConnection::next()` prefers connection events over GATT PDUs (`host/src/gatt.rs:226`), so `Encrypted` can be seen before a request that arrived earlier. Checking `security_level()` in the handler repeats TrouBLE's own check. The application can only narrow the window: keep the GATT loop in its own task, never run flash writes or long work in it, and run it at a priority that P-256 does not starve. The fix belongs in TrouBLE: record the security level (and, with `legacy-pairing`, the key size) with each PDU when `post_gatt` queues it, and check permissions against that recorded level (section 4).

**Input validation and limits (rows 35-39).**

- CCCD writes: nrf-ble required length 2 and masked to the allowed bits (`src/host/att.rs:1111-1117`). TrouBLE takes 1-octet writes and any bits (`client_att_table.rs:61-79`). Reject other lengths with `INVALID_ATTRIBUTE_VALUE_LENGTH`. Otherwise mask, write the table yourself and `accept_unprocessed()`, as in the CSF sketch.
- Client-specific values longer than the response buffer panic in `copy_from_slice` (`client_att_table.rs:500-506`). Keep them at 19 octets or less. CCCD and CSF are safe.
- Run the GATT loop in its own task and always `reply.send().await`: a dropped `Reply` uses `try_send` (`host/src/gatt.rs:1043-1050`). Never drop an `indicate` future: its 30 s timeout and disconnect live inside it (`host/src/attribute.rs:1151-1165`). `notify` returns `Ok` when not subscribed and truncates to the MTU (`host/src/attribute.rs:1031-1035`, `host/src/gatt.rs:984-993`), so check `should_notify` and `att_mtu() - 3` yourself.
- The last service ends at 0xFFFF (`host/src/attribute.rs:1524-1536`), whereas nrf-ble reported its real end (`src/host/gatt.rs:35-38`). Put a fixed-layout service last.
- Read By Group Type accepts any type, and bad ranges are answered with opcode 0x08 (`host/src/attribute_server.rs:343-370`, `505`, `541`). Reject these from `OtherEvent`: `reject()` uses the real opcode (`host/src/gatt.rs:979-982`).
- Optional: for a bonded peer that is not yet encrypted, turn `INSUFFICIENT_AUTHENTICATION` from an encryption-only attribute into `INSUFFICIENT_ENCRYPTION` in `NotAllowed` (`host/src/attribute.rs:85-128`; nrf-ble `src/host/att.rs:1279-1286`). Use `permissions(authenticated)` only with IO capabilities that allow MITM: nrf-ble refused such a configuration at build time (`src/host/gatt.rs:132-160`), TrouBLE does not.

**PPCP (row 40).** nrf-ble could put PPCP in the GAP service from the same range its L2CAP request used (`src/host/gatt.rs:40-44`). `GapConfig` adds only the name, appearance and Central Address Resolution (`host/src/gap.rs:89-104`). Add `0x2A04` yourself, from the same constants as in 3.6.

### 3.6 Link layer and L2CAP

**Central's parameter requests (row 41).** nrf-ble's host never set "host decides", so the link layer accepted any valid LL_CONNECTION_PARAM_REQ (nrf-ble `readme.md:341-343`). nrf-ll's transport sets host-decides when it is created and on HCI Reset (nrf-ll `src/hci.rs:872-879`, `854-861`). A request that moves the anchor points alone is answered by nrf-ll's link layer and never reaches the host, masked or not (section 5). Each request that changes the interval, the latency or the timeout goes to the host as LE Remote Connection Parameter Request, and is rejected with Unsupported Remote Feature (0x1A) while the host masks that event (nrf-ll `src/hci.rs:707-718`, readme "Masked events"). TrouBLE unmasks the event only with feature `connection-params-update` (`host/src/host.rs:1848-1849`), which the nrf-ll example does not enable. Enable it, and answer every request:

```rust
GattConnectionEvent::RequestConnectionParams(req) => { req.accept(None, &stack).await?; }
```

Never drop the request: `Drop` only logs (`host/src/connection.rs:523-528`), and nrf-ll rejects an unanswered request after 30 s with Unacceptable Connection Parameters (0x3B) (nrf-ll `src/connection.rs:87-91`, `1838-1843`).

nrf-ll does not accept requests on its own while the host masks the event, because the specification gives the masked event a fixed meaning. For a request that changes the interval, the latency or the timeout, a peripheral's link layer may leave its host out only when the values lie within a range "provided by the local Host", and nrf-ll offers no command through which a host could provide one. Otherwise the request goes to the host, and "If the request is being indicated to the Host and the event to the Host is masked, then the Link Layer shall issue an LL_REJECT_EXT_IND PDU with the ErrorCode set to Unsupported Remote Feature (0x1A)" (Core v5.4, Vol 6, Part B, 5.1.7.2). Zephyr's controller does the same: `le_conn_param_req` rejects a masked request with `BT_HCI_ERR_UNSUPP_REMOTE_FEATURE` (Zephyr `subsys/bluetooth/controller/hci/hci.c:9154-9166`). Accepting instead would turn a host's mask into the opposite of what it means, for every host on nrf-ll.

With the feature, `update_connection_params` uses the LL procedure first (`host/src/connection.rs:958-975`). An LL request the central never answers ends the link with a response timeout, where nrf-ble's L2CAP request was only cancelled after 30 s. That needs a central that announces the procedure and then ignores it, which violates the procedure's response timeout.

**Own parameter request (row 42).** nrf-ble asked once per link, after ATT had been idle 1.5 s after discovery, and only if the parameters did not fit. It reported rejections (`src/host/engine.rs:250`, `1564-1577`, `1659-1665`). TrouBLE does nothing by itself, and only logs an L2CAP Connection Parameter Update Response (`host/src/channel_manager.rs:753-759`). Once the link is encrypted and GATT has been quiet about 1.5 s, compare `gatt.raw().params()` with the PPCP range, and call `gatt.raw().update_connection_params(&stack, &RequestedConnParams { .. })` once. Treat `ConnectionParamsUpdateFailed` as the rejection. A retry repeats the LL procedure, not L2CAP. If neither event arrives within 30 s, assume a silent L2CAP rejection. Keep a pending flag, so that only one request is open.

**Latency hold (row 43).** nrf-ble held peripheral latency off from connection until discovery was done (`src/host/engine.rs:894`, `946`, `1652-1658`). HCI has no such command. Use a side handle: `nrf_ll::link::Link::new(&SHARED).hold_latency(true)` at accept, then `hold_latency(false)` when your discovery-done rule holds (e.g. last CCCD written plus 100 ms idle, else 1 s idle on the encrypted link), and always at disconnect (nrf-ll `src/link.rs:2222-2229`). The flag is global, and only HCI Reset clears it (nrf-ll `src/link.rs:1308`).

**Flash maintenance (row 44).** TrouBLE does not persist anything, so the application writes flash. Wrap every NVMC write or erase in `let _g = nrf_ll::maintenance::acquire().await;`, and keep one short operation (a page erase, or a record's words) per guard: the CPU stops while the NVMC works, and connection events that pass meanwhile are skipped, as with peripheral latency. `acquire()` returns once the link layer has parked between two radio events: at once while it is idle or sleeps between advertising events, after the advertising event that runs, and within at most one connection interval while connected (section 5).

**Transport size (row 45).** nrf-ll's transport hands TrouBLE only whole L2CAP PDUs (section 5), gathered in a buffer of fixed size. `Hci::new` gathers PDUs of up to 255 octets with their basic header (nrf-ll `src/hci.rs:158-163`, `525-534`), enough for TrouBLE's default packet pool of 251 octets. A pool larger than 255 octets (`default-packet-pool-mtu-512` or `-1024`, or a pool of the application's own) lets the ATT MTU and the L2CAP MPS of credit-based channels grow beyond 251 octets. Create the transport with that size, which costs as many octets of RAM:

```rust
let hci = Hci::<{ <DefaultPacketPool as PacketPool>::MTU }>::sized(&SHARED);
let controller: ExternalController<_, 4> = ExternalController::new(hci);
```

With `Hci::new` and a larger pool, a longer PDU is dropped (nrf-ll `src/hci/reassembly.rs:125-140`), and an ATT request among them goes unanswered until the ATT timeout ends the bearer.

A PDU over 255 octets reaches TrouBLE in more than one ACL packet. If TrouBLE refuses the first one, because the pool is empty, the channel is not one it serves, or the PDU exceeds a channel's MPS, the continuations that follow find no reassembly and end the link (`host/src/host.rs:777-792`, `841-851`, `923-944`, `1439-1447`). TrouBLE announces 255-octet packets with Host Buffer Size (`host/src/host.rs:1925-1932`), so with `Hci::new` every PDU is one packet, and a refused one is only dropped. An application with a larger pool should therefore size it so that it is never empty (row 6). The fix belongs in TrouBLE (section 4).

**Wiping received buffers (row 46).** nrf-ble wiped its reassembly buffer after each PDU, because it may hold keys (`src/host/l2cap.rs:12-16`, `348-356`). TrouBLE's default pool zeroes a packet only when it is allocated (`host/src/packet_pool.rs:36-54`). Implement a `PacketPool` (`host/src/lib.rs:642-660`) whose packets zeroize on drop, and use it in `HostResources`. TrouBLE's internal SMP copies and `ExternalController`'s stack buffer stay out of reach.

**EATT (row 47).** This matters only if the old firmware used nrf-ble's optional `eatt` feature (`src/host/ecfc.rs`). TrouBLE answers ECFC requests with Command Reject (`host/src/channel_manager.rs:761-765`), and clients fall back to the fixed channel. Do not declare EATT in Server Supported Features.

**Logs (row 48).** `BondInformation`'s Display and defmt output print the LTK (`host/src/security_manager/mod.rs:93-104`). The peer IRK is logged at trace level (`pairing/peripheral.rs:548`).

## 4. Things the application cannot fix

**TrouBLE**

| Item | Proposal |
|------|----------|
| Reflection check compares the whole point (`host/src/security_manager/crypto.rs:427-433`), so our key or the debug key with Y negated passes. | Compare X only, against our X and the debug key's X. |
| One P-256 key pair per stack lifetime (`host/src/security_manager/mod.rs:186-191`, `638-641`). The same public key appears in every pairing, which links our RPAs. | Regenerate the key pair after each pairing that sent it, in a job outside the runner. |
| The key pair is computed at every boot, and both multiplications block the runner. | Generate lazily (first Pairing Request or pairable advertising), and offer an async/offloaded hook. |
| No pairing policy: no Pairing Not Supported (0x05), Repeated Attempts (0x09), Authentication Requirements for no-bonding or no-MITM (0x03), OOB Not Available (0x02), or Passkey Entry Failed (0x01). | A pairable flag plus a Pairing Request callback returning accept or a reason; `require_mitm`; `require_bonding`; a stack-wide bondable default. |
| Bond committed at the DHKey check, and replaced by any distributed identity collision. | Commit only after Success. Do not replace a stored bond with a weaker or unbonded key, or on a distributed-identity collision. |
| Any Encryption Change completes the pairing (confidence medium). | Complete only after an LTK reply with the pairing's own key. |
| LTK request ignores EDIV/Rand without `legacy-pairing` (`host/src/connection_manager.rs:1055-1057`). | Reply negatively unless EDIV = 0 and Rand = 0 for SC bonds. |
| SMP timeout emits no event, and Keypress Notifications extend the timer. | Emit `PairingFailed(Timeout)`, optionally disconnect, run the timer from our own PDUs only, and refuse keypress outside Passkey Entry. |
| Late encryption events reach the finished pairing state machine (spurious Pairing Failed on key refresh). | Ignore `LinkEncryptedResult` in Success/Error, or clear the state machine when it finishes. |
| No event on an LTK negative reply (key-missing). nrf-ll sends no Encryption Change for a refused first start. | A `ConnectionEvent` for the negative reply or the failed encryption. |
| `PairingComplete` before our identity keys are acknowledged. | Report completion after Number Of Completed Packets covers the last key PDU. |
| f5/f6 use the identity address when only the host resolved the RPA (confidence medium). | Keep the on-air peer address from the connection complete event for f5/f6. |
| IRK-less bonds are not in the resolving list, so directed advertising to them uses the identity address. | List them with a zero peer IRK and the local IRK. |
| `ExtConnectableNonscannableDirected` is sent undirected (`host/src/advertise.rs:299-304`). | Add `.set_directed_adv(true)`. |
| Without `per-connection-address`, a link made by a set with an address of its own pairs with the stack's address (`host/src/security_manager/mod.rs:225-240`). | Take the set's address as the link's local address whenever a set has one. |
| No runtime identity setter. | `Stack::set_identity(address, irk)` while idle. |
| Secrets are neither zeroized nor compared in constant time, and the LTK appears in Display/defmt output. | Zeroize on drop, constant-time compare of check values, redact keys in formatting. |
| ATT permissions are checked when the application handles a request, not when the PDU arrived (`host/src/host.rs:986-988`, `host/src/gatt.rs:448-463`, `host/src/attribute_server.rs:206-226`). A request queued before an Encryption Change is served as encrypted; nrf-ll's TrouBLE test shows it (3.5). | Record the security level (and key size) with each PDU when `post_gatt` queues it, and check permissions against that recorded level. |
| Host replies share the notification queue and can be dropped. | Reserve a slot, or use a priority queue, for signalling, MTU and ATT error replies. |
| L2CAP parameter update rejection is only logged. | Surface `ConnParamUpdateRes.result` as an event, and track identifier and RTX. |
| A continuation without a reassembly ends the link. nrf-ll hands over whole PDUs only, so this remains only for a PDU over 255 octets whose first packet TrouBLE refuses (empty pool, unserved channel, over the MPS) (3.6). | Remember a refused start and drop its continuations; drop a stray continuation instead of ending the link. |
| `ClientAttTables::read` panics on values longer than the buffer. | Copy `&value[..len]`. |
| `Encrypted` and other connection events are dropped on a full queue. | Use a blocking post for security events, or a bond-store callback. |
| LTK requests go through a 3-slot `try_send` channel, whose overflow ends the rx loop (confidence low). | A dedicated LTK slot, or a blocking send. |
| No EATT, Read Multiple Variable Length or Multiple Handle Value Notification. | ECFC signalling with hold-until-encrypted, and close-on-violation semantics. |
| Read By Type / Read By Group Type permission errors use 0x05 instead of 0x0F. | Return Insufficient Encryption for encryption-only attributes. |

**bt-hci:** `ExternalController`'s receive buffer on the runner stack is never wiped. A zeroizing buffer type would fix it.

## 5. What nrf-ll took over

These gaps were closed in the link layer and the transport, so the application has nothing to do for them beyond the rows named.

- **Random numbers in thread mode (`85d6b04`).** TrouBLE's security manager draws its keys and nonces from embassy-crypto's random number driver, which nrf-ll's feature `embassy-crypto` makes a synchronous fill from the hardware RNG in thread mode. That fill now arms the data-ready interrupt before every sleep (`ready_or_arm`, nrf-ll `src/rng.rs:78`, `110-120`), so a byte that the link layer's own asynchronous fill takes in between no longer leaves it asleep. Every wait in thread mode, the RNG fill and the transport's ECB block for LE Encrypt among them, ends with `SEV` (`restore_event`, nrf-ll `src/sleep.rs:87-94`), so Embassy's thread executor no longer sleeps with a woken task still queued.
- **Flash maintenance between radio events (`365c433`, `33a8824`).** `maintenance::acquire()` (row 44) no longer waits for the rest of an advertising interval, up to 10.24 s. Three sleeps end for a flash request: the idle wait while neither advertising nor connected (nrf-ll `src/controller.rs:276-281`); the sleep between two advertising events, which serves the request and then sleeps on to the same advertising event, so the interval and the 1.28 s limit of high duty cycle directed advertising hold however often flash is written (`src/controller.rs:88-103`, `186-206`); and a connection's sleep over the events it skips for peripheral latency (`src/connection.rs:3513-3514`). The sleep before each connection event does not end for it: a connection serves the request after its next event, at most one connection interval later (`src/connection.rs:3477-3481`), and an advertising event that runs finishes first. Connection events that pass during the pause are skipped as with peripheral latency, and the progress deadline of `health` is armed again afterwards. A request that was served leaves no wake behind that would cut the next sleep short (`src/maintenance.rs:78-95`).
- **Eight peers in the resolving list (`573bd5d`).** The list holds TrouBLE's local-IRK entry and eight peers, Zephyr's default size, and LE Read Resolving List Size reports 9; a tenth entry is refused with Memory Capacity Exceeded (0x07) (nrf-ll `src/advertiser/privacy.rs:8-44`). The checks within the interframe space try only the keys of the filter accept list's devices, or of the directed advertising's target, so their time does not grow with the list. One bond with an IRK is no longer the limit; eight are (row 20).
- **Whole L2CAP PDUs for the host (`e6ca2f0`, `9d36293`).** The transport gathers the received fragments up to the length the L2CAP basic header announces and hands TrouBLE only whole PDUs, in ACL packets back to back: the first marked as the first of an automatically flushable message, the rest as its continuations, each of 251 octets, or up to 255 when the host announced that much with Host Buffer Size, as TrouBLE does (nrf-ll `src/hci.rs:28-51`, `src/hci/reassembly.rs`). A fragment sequence that makes no PDU is dropped and the link goes on: a start while a PDU is gathered drops that PDU, a continuation without a start is dropped, and so is a PDU longer than its header announces or than the transport gathers. TrouBLE on its own ends the link on a stray start or continuation (`host/src/l2cap/sar.rs:98-116`, `host/src/host.rs:852-862`, `923-944`, `1439-1447`); Zephyr's host drops them as nrf-ll does, and as nrf-ble's host did (`src/host/l2cap.rs:287-321`). A PDU whose fragments straddle an encryption start or a key refresh, which the specification allows (Core, Vol 6, Part B, 5.1.3.1), is kept as data of the earlier key: the encryption event waits until the PDU is complete, or until a start under the new key or the link's end drops it, and the host gets the PDU before the event, as nrf-ble's host took it (nrf-ll `src/hci.rs:761-790`, `src/hci/reassembly.rs:108-118`). The gathered copy is overwritten once it is handed over or dropped. `Hci::new` gathers PDUs of up to 255 octets; a TrouBLE packet pool larger than that needs `Hci::<N>::sized` (row 45). No wrapper in front of `ExternalController` is needed.
- **A central's anchor point move, answered without the host (`0abf8e3`, `b933836`).** An LL_CONNECTION_PARAM_REQ whose longest interval, latency and timeout are those in use only moves the anchor points. The specification forbids indicating such a request to the host, and ignores the event mask for it (Core, Vol 6, Part B, 5.1.7.2). nrf-ll's link layer now answers it itself, also while the transport lets the host decide (row 41): LL_CONNECTION_PARAM_RSP names the interval in use as both the shortest and the longest, the latency and timeout in use, and the central's periodicity, reference event and offsets, so the central can move only the anchor points; a shorter interval stays the host's to allow (nrf-ll `src/connection.rs:624-635`, `1807-1827`). The answer waits while an encryption procedure runs, as any answer does. Zephyr's controller also answers such a request without its host (`cu_have_params_changed` and `rp_cu_st_wait_conn_param_req_available` in `ull_llcp_conn_upd.c`). The update that follows raises LE Connection Update Complete only if it changed something (5.1.1; nrf-ll `src/connection.rs:1291-1296`). Before, such a request went to the host too, and a host that masks LE Remote Connection Parameter Request, as TrouBLE does without `connection-params-update`, had it rejected with 0x1A.
- **The advertising set's duration and number of events (`14f2547`, `41d430f`).** LE Set Extended Advertising Enable with a Duration or a Max_Extended_Advertising_Events was refused with Unsupported Feature or Parameter Value (0x11). nrf-ll now ends the set itself (Core, Vol 4, Part E, 7.8.56; nrf-ll `src/hci/command.rs:440-452`). The duration starts with the first advertising event, no event starts that would not end within it, and once it has passed the set ends with LE Advertising Set Terminated, Advertising Timeout (0x3C). After its number of events the set ends with Limit Reached (0x43), which names the events sent; the count is reported only where the host set a number (7.7.65.18; nrf-ll `src/link.rs:939-991`, `src/controller.rs:107-156`, `235-249`, `src/hci.rs:540-546`, `652-659`). An enable of the set that runs starts both limits again. New advertising data keeps them, and never enables a set that ended: the data waits for the next enable (7.8.54; nrf-ll `src/hci/command.rs:993-1000`, `src/link.rs:2771-2798`). The end of an enable that the host disabled or enabled again before it read that end is not reported (nrf-ll `src/link.rs:2408-2416`). TrouBLE's `advertise_ext` passes its `timeout` and `max_events` (`host/src/peripheral.rs:284-285`), and `accept()` then returns `Err(Timeout)` (row 24).
- **The advertising set's own random address (`fc6e1af`, `0e4f08f`).** LE Set Advertising Set Random Address no longer replaces the device's random address. The set goes out from its own address, with own address type 0x01, and with 0x03 where the resolving list has no local IRK (Core, Vol 4, Part E, 7.8.52; nrf-ll `src/hci/command.rs:404-413`). With the extended advertising commands, LE Set Random Address names the device's address, which only scanning and initiating would use, and nrf-ll has neither. It no longer changes the set's address: it checks its parameters and succeeds, also while the set advertises, as Zephyr's `ll_addr_set` does, where it was refused with Command Disallowed (7.8.4; nrf-ll `src/hci/command.rs:543-553`). In a build without `extended-advertising` it stays the address of legacy advertising, and is refused while that runs (nrf-ll `src/hci/command.rs:535-542`). A removed or cleared set takes its address with it, and a set created again that would go out from it, with own address type 0x01 or with 0x03 where the resolving list has no local IRK, is refused with Invalid HCI Command Parameters (0x12) until it has one (7.8.56); with a local IRK it advertises from the RPA made with it (nrf-ll `src/hci/command.rs:473-489`, `src/link.rs:2006-2012`). LE Enhanced Connection Complete names our RPA only when the link layer generated it, never the host's random address, as Zephyr's `ull_periph_setup` (7.7.65.10; nrf-ll `src/hci/event.rs:150`). So `AdvertisementSet.address` is safe to use (row 28).

## 6. Already covered

TrouBLE `1b10ba8` with nrf-ll already matches nrf-ble, or does better, on these points:

- **Pairing basics.** LE Secure Connections only with `legacy-pairing` off. Key size 16 enforced. Out-of-range parameters refused. Point validation through the rustcrypto driver. The debug key and our own key are refused exactly. 20 Passkey Entry rounds with Confirm Value Failed. A Pairing Request during a pairing fails it. Unknown SMP codes and wrong lengths are refused as in nrf-ble.
- **Key distribution.** Identity keys only, ours first, the central's accepted only after encryption. A zero IRK counts as none. The identity address is sent, never the RPA. f5/f6 use the on-air addresses from LE Enhanced Connection Complete in the normal case.
- **Reconnection.** The LTK reply is found by identity or IRK. The level, including authenticated, comes from the bond. `Encrypted { bond }` tells the application. Key refresh is handled. An HCI encryption failure sends no SMP Pairing Failed.
- **Privacy.** The local-IRK zero entry (accepted by nrf-ll), up to eight bonded peers with IRKs in device privacy mode, controller-generated RPAs with a 900 s default timeout, and host-side resolution at connect.
- **Better than nrf-ble.** Numeric Comparison, Passkey Display, OOB, several bonds, sending a Security Request, `BondLost` as information, application-visible authorization via `reject()` with any code, indications for application characteristics, secondary services and includes, LE CoC channels, larger ATT MTU and reassembly (pool MTU 251 by default versus 72, more with a larger pool and `Hci::sized`).
- **ATT.** Read/Read Blob offsets, Prepare/Execute Write rules (feature `att-queued-writes`), Invalid PDU / Request Not Supported, no answer to commands or Signed Write, per-attribute permission checks in Read By Type and Find By Type Value, the 30 s indication timeout with disconnect, one outstanding indication per connection, and the Database Hash CMAC.
- **L2CAP signalling.** Command Reject for a central's Connection Parameter Update Request, Invalid CID handling, non-zero identifiers for our requests, header length validation, and single-fragment unknown CIDs dropped without ending the link.
- **HCI coverage.** Every HCI command TrouBLE needs for this profile is served by nrf-ll: LTK Reply and Negative Reply, LE Encrypt and Rand, resolving list and privacy mode, filter accept list, LE Connection Update, Remote Connection Parameter Request Reply, Read Buffer Size, Host Buffer Size, Set PHY, Set Data Length, Read RSSI and Write Authenticated Payload Timeout. P-256 runs in software, so nrf-ll needs no Read Local P-256 or Generate DHKey command.
- **Unchanged in the link layer.** Encryption-event ordering between data under different keys (now per whole PDU, section 5), LE Ping, supervision, PHY and data length procedures, TX power, counters, `health` and the RC calibration controls.
