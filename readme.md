# nrf-ll

A Bluetooth LE link layer for the nRF52832, the nRF52833 and the nRF51, written in Rust on Embassy. It drives the
radio directly, without a SoftDevice or MPSL, and acts as a peripheral with one link. A host reaches it in one of two
ways:

- through **HCI**, in process: [`hci::Hci`](src/hci.rs) implements `bt-hci`'s `Transport`, so `bt-hci`'s
  `ExternalController` and [TrouBLE](https://github.com/embassy-rs/trouble) run on top of it unchanged (feature
  `hci`, on by default);
- through the **typed link API** of [`link`](src/link.rs), with Rust types instead of encoded commands and events;
  a host that uses it alone builds without `hci`, and so without `bt-hci` and `embedded-io`.

The link layer started as the controller half of [nrf-ble](https://github.com/kufuchs1/nrf-ble), which pairs it with a
small host of its own. This crate keeps the link layer, drops that host and adds the HCI side, so any HCI host can
handle GATT, pairing and bonding.

A firmware that moves from nrf-ble's host to TrouBLE takes over some of that host's work itself: pairing policy,
bond storage, Service Changed and Robust Caching, among others.
[Moving from nrf-ble's host to TrouBLE](docs/moving-from-nrf-ble.md) lists those duties, what TrouBLE already does,
and what would need a change in TrouBLE.

## Status

Be clear about what has run where:

- **On hardware:** the link layer, driven by nrf-ble's host, on the nRF52832 (extended and directed advertising on
  LE 2M, pairing and reconnection with encryption) and on the nRF51. The code here is that link layer with the fixes
  listed under [Changes from nrf-ble](#changes-from-nrf-ble), which have not run on a board yet.
- **Host tests only:** the HCI transport and TrouBLE on top of it. The transport is tested command by command and
  event by event with `bt-hci`'s own types, and with TrouBLE's `main` itself on top
  ([`src/hci/trouble_tests.rs`](src/hci/trouble_tests.rs)): its initialisation, advertising, two links with ATT
  requests and responses in fragments, a malformed fragment sequence that leaves the link up, a key request refused
  without a bond and answered with one, the encryption and a key refresh, connection parameters, RSSI, PHY and data
  length, both ways of disconnecting, extended advertising with a timeout and with a number of events that ends
  TrouBLE's `accept()`, and an advertising set with an address of its own, with the link layer's side played by the
  test. A complete TrouBLE peripheral with LE Secure
  Connections builds and links against it ([`examples/trouble-peripheral`](examples/trouble-peripheral)). It has not
  run on a board yet.
- **Builds and host tests, never on a chip:** the nRF52833, and LE Coded on it (the feature `coded-phy`).

The first things to watch on a board are listed under [Bring-up](#bring-up).

## Running TrouBLE on it

```toml
[dependencies]
nrf-ll = { git = "https://github.com/kufuchs1/nrf-ll", branch = "main", features = ["embassy-crypto"] }
bt-hci = { git = "https://github.com/embassy-rs/bt-hci", branch = "main" }
trouble-host = { git = "https://github.com/embassy-rs/trouble", branch = "main", default-features = false,
    features = ["derive", "gatt", "peripheral", "security", "default-packet-pool"] }
embassy-crypto-rustcrypto = { git = "https://github.com/embassy-rs/embassy.git",
    rev = "bd35bd7a7d19147c8bcae9c2eda99b25e597294c",
    features = ["embassy-crypto-aes128-ecb", "embassy-crypto-aes128-cmac", "embassy-crypto-p256-ecdh"] }

[patch.crates-io]
bt-hci = { git = "https://github.com/embassy-rs/bt-hci", branch = "main" }
# ... and the rest of this crate's [patch.crates-io] section
```

On the nRF52833 add `default-features = false, features = ["nrf52833", "hci", ...]`, on the nRF51 `["nrf51", "hci",
...]` (`embassy-crypto` turns `hci` on as well).

TrouBLE's `main` depends on `bt-hci` 0.11 from crates.io; the patch points it at `bt-hci`'s `main`, which this crate
uses. `embassy-crypto` may exist only once in a binary (its manifest sets `links`), so its revision has to be the one
TrouBLE's `main` names; this crate's feature `embassy-crypto` uses that same revision. Patches apply only to the
workspace being built, so a firmware copies the `[patch.crates-io]` section of [`Cargo.toml`](Cargo.toml).

The firmware creates the shared state, the radio and the clock, runs the link layer in an interrupt executor and hands
the transport to TrouBLE:

```rust
use bt_hci::controller::ExternalController;
use nrf_ll::{clock::{self, Clock}, hci::Hci, link::Shared, radio::{self, Radio}};

static SHARED: Shared = Shared::new();
static LINK_LAYER: InterruptExecutor = InterruptExecutor::new();

#[embassy_executor::task]
async fn link_layer(mut radio: Radio<'static>, mut clock: Clock<'static>) -> ! {
    nrf_ll::controller::run::<false>(&mut radio, &mut clock, &SHARED).await
}

// in main, after embassy_nrf::init():
let clock_ppi = clock::Ppi::new(p.PPI_CH0, p.PPI_CH1, p.PPI_CH20, p.PPI_CH21, p.PPI_CH26, p.PPI_CH27, p.PPI_GROUP1);
let clock = Clock::new(p.TIMER0, p.RTC0, clock_ppi);
let radio = Radio::new(p.RADIO, p.TIMER1, radio::Ppi::new(p.PPI_CH4, p.PPI_CH5, p.PPI_GROUP4, p.PPI_CH25), p.RNG);
// RNG interrupt -> nrf_ll::rng::on_interrupt(); the link layer's executor above everything else.
LINK_LAYER.start(irq::EGU0_SWI0).spawn(link_layer(radio, clock).unwrap());

// Gathers L2CAP PDUs of up to 255 octets: with a TrouBLE packet pool larger than that, use
// Hci::<{ <DefaultPacketPool as PacketPool>::MTU }>::sized(&SHARED) instead.
let controller: ExternalController<Hci<'static>, 4> = ExternalController::new(Hci::new(&SHARED));
let stack = trouble_host::new(controller, &mut resources).set_random_address(address).build();
```

The example in [`examples/trouble-peripheral`](examples/trouble-peripheral) is the complete firmware: a battery
service whose value needs an encrypted link, Just Works pairing and a notification every two seconds. Build it with
`cargo build --release` in its directory (`--no-default-features --features nrf52833` for the nRF52833).

### Interrupts and peripherals

- Run the link layer in an interrupt executor above every other task: it answers the central within the 150 µs
  interframe space. `EGU0_SWI0` at `P1` works on the nRF52 chips; on the nRF51 use `SWI0`, and keep in mind that its
  Cortex-M0 has two priority bits, so `P2` and `P3` are the same level there.
- Bind the `RNG` interrupt to `nrf_ll::rng::on_interrupt` and enable it. Keep `RADIO`, `TIMER0`, `TIMER1` and `ECB`
  disabled in the NVIC: the link layer sleeps on their events with `WFE` and polls the ECB. The transport's ECB blocks
  and the synchronous RNG fills of the `embassy-crypto` driver sleep the same way in thread mode, and end with `SEV`,
  so a wake of a task that their `WFE` took is not lost to Embassy's thread executor.
- The link layer owns `RADIO`, `TIMER0`, `TIMER1` (nRF52), `RTC0`, `RNG`, the CCM and the ECB, the programmable PPI
  channels 0, 1, 3, 4 and 5 (18 with `coded-phy`, 9 and 11 on the nRF51), the fixed channels 20, 21, 25, 26 and 27,
  and the channel groups 0 and 1, and 4 on the nRF52 chips. It takes Embassy's tokens where they exist;
  `nrf_ll::PPI_CHANNELS` and `nrf_ll::PPI_GROUPS` hold the masks for a const assert against the firmware's own channels
  and groups. Use `time-driver-rtc1` for Embassy's clock.
- Wrap every NVMC write or erase, such as of the bonds TrouBLE hands the application, in
  `nrf_ll::maintenance::acquire()` and hold its guard until the flash is done: the link layer parks the radio
  between two events for it, also while it advertises.
- Start the 32.768 kHz crystal through Embassy's `lfclk_source`, or run `clock::calibrate_rc` with the RC
  oscillator (the link layer then counts on 500 ppm). On the nRF51, set the crystals with `Clock::with_config` and keep
  Embassy's `hfclk_source` internal.

## The HCI transport

`Hci` is a controller with one peripheral link. It speaks HCI in its wire form (Core, Vol 4, Part E), so the host side
is ordinary `bt-hci`, and turns each command into a call of the link API.

| Area | Commands |
|---|---|
| Controller | Reset, Set Event Mask, Set Event Mask Page 2, Read Local Version Information, Read Local Supported Commands, Read Local Supported Features, Read `BD_ADDR`, Set Controller To Host Flow Control (off only), Host Buffer Size, Host Number Of Completed Packets |
| Link | Disconnect, Read Remote Version Information, Read RSSI, Read and Write Authenticated Payload Timeout |
| LE controller | LE Set Event Mask, LE Read Buffer Size (v1 and v2), LE Read Local Supported Features, LE Read Supported States, LE Set Random Address, LE Rand, LE Encrypt |
| Advertising | Legacy: LE Set Advertising Parameters, Data, Scan Response Data, Enable, LE Read Advertising Physical Channel Tx Power. With `extended-advertising`: LE Set Advertising Set Random Address, LE Set Extended Advertising Parameters (v1), Data, Scan Response Data, Enable, LE Read Maximum Advertising Data Length, LE Read Number of Supported Advertising Sets, LE Remove and Clear Advertising Sets |
| Filter and privacy | LE Read Filter Accept List Size, LE Clear, Add and Remove Filter Accept List, LE Add, Remove and Clear Resolving List, LE Read Resolving List Size, LE Set Address Resolution Enable, LE Set Resolvable Private Address Timeout, LE Set Privacy Mode |
| Connection | LE Connection Update, LE Read Remote Features, LE Remote Connection Parameter Request Reply and Negative Reply, LE Set Data Length, LE Read and Write Suggested Default Data Length, LE Read Maximum Data Length, LE Read PHY, LE Set Default PHY, LE Set PHY |
| Security | LE Long Term Key Request Reply and Negative Reply |

Everything else, the central and observer roles among it, gets Unknown HCI Command (0x01), as from a controller built
without them, and Read Local Supported Commands lists exactly the table above.

Events: Disconnection Complete, Encryption Change, Encryption Key Refresh Complete, Read
Remote Version Information Complete, Number Of Completed Packets, Data Buffer Overflow, Authenticated Payload Timeout
Expired, and the LE events Connection Complete, Enhanced Connection Complete (v1, with the local and the peer's
resolvable private address), Connection Update Complete, Read Remote Features Complete, Long Term Key Request,
Remote Connection Parameter Request, Data Length Change, PHY Update Complete and, with extended advertising,
Advertising Set Terminated.

Behaviour worth knowing:

- **No public address.** Read `BD_ADDR` returns zero; the host sets a static random address with LE Set Random
  Address (TrouBLE's `set_random_address`). Own address type 0x02 is treated as 0x03.
- **The advertising set's own address.** With `extended-advertising` the set goes out from its own random address,
  that of LE Set Advertising Set Random Address (TrouBLE's `AdvertisementSet::address`, or its `set_random_address`
  without one), with own address type 0x01 and with 0x03 where the resolving list has no local key (Core, Vol 4, Part
  E, 7.8.52). LE Set Random Address then sets only the device's random address, which scanning and initiating would
  use: it changes no advertising and succeeds also while the set advertises (7.8.4), as in Zephyr's controller. The
  set, being connectable, keeps its address while it advertises (Command Disallowed, 0x0C); a removed or cleared set
  takes its address with it, and a set created again that would go out from it, with own address type 0x01 or with
  0x03 where the resolving list has no local key, is refused with Invalid HCI Command Parameters (0x12) until it has
  one (7.8.56); with a local key it advertises from the private address made with that key without one. Legacy
  advertising goes out from the device's random address, which LE Set Random Address cannot change while it runs, and
  likewise needs it only without a local key (7.8.9). LE Enhanced Connection Complete names our resolvable private
  address only where the link layer generated it, never the random address the host set, even where that is a
  resolvable private address of the host's own (7.7.65.10), as Zephyr's controller does.
- **Flow control:** LE Read Buffer Size reports the link layer's queue towards the air (27 octets and 4 packets, or
  251 and 2 with `data-length`). A packet counts as completed once the central acknowledged it, so a host within its
  credits always finds room; a packet beyond them is dropped with Data Buffer Overflow, where the host unmasked it
  (TrouBLE does not). There is no flow control
  towards the host: the link layer does not acknowledge a packet from the central while its queue towards the host is
  full, and the central sends it again. The host's read that frees a place in the full queue wakes the link layer,
  which then counts the room again before its next event, so the central's packets are taken there and do not wait
  another interval.
- **Received data** reaches the host as whole L2CAP PDUs: the transport gathers the start and continuation fragments
  up to the length the PDU's basic header announces, then hands the PDU over in ACL packets back to back, the first
  marked as the first of an automatically flushable message, the rest as its continuations, and overwrites its copy
  once the host read it. Each packet holds 251 octets, or up to 255, the most `bt-hci`'s `ExternalController` reads,
  if the host announced that much with Host Buffer Size, as TrouBLE does. `Hci::new` gathers PDUs of up to 255 octets
  with their header, enough for TrouBLE's default packet pool of 251 octets. **A TrouBLE packet pool larger than 255
  octets** (`default-packet-pool-mtu-512` or `-1024`, or a pool of its own) lets the ATT MTU and the L2CAP MPS of
  credit-based channels grow beyond 251 octets: create the transport with that size,
  `Hci::<{ <DefaultPacketPool as PacketPool>::MTU }>::sized(&SHARED)`, which costs that many octets of RAM, or the
  longer PDUs are dropped, and an ATT request among them is never answered until the ATT timeout ends the bearer.
  A fragment sequence that makes no PDU is dropped and the link goes on: a start while a PDU is gathered drops that
  PDU, a continuation without a start is dropped, and so is a PDU longer than its header announces or than the
  transport gathers. TrouBLE would end the link on a stray start or continuation (`host.rs` `handle_acl`); Zephyr's
  host drops them the same way (`conn.c` `bt_acl_recv`). Which channels a PDU may use stays the host's to check.
- **Handles** count up from 0 to 0x0EFF and wrap, so a command for a link that ended cannot reach the next one.
- **Masked events** are answered as Zephyr's controller does: a masked Long Term Key Request gets the negative reply,
  a masked Remote Connection Parameter Request is rejected with Unsupported Remote Feature (0x1A). A central's
  request that moves the anchor points alone (the longest interval, the latency and the timeout those in use) never
  reaches the host, masked or not: the link layer accepts it with the interval in use as the only one, as the
  specification says (Core, Vol 6, Part B, 5.1.7.2) and Zephyr's controller does. A link whose
  connection complete event the host masked is never reported, nor its data or its end. A link that ended before the
  host read its connection complete event is still reported, with Advertising Set Terminated, and then its end: the
  host learns from these that advertising stopped.
- **Encryption Change** is always the first version, as Zephyr's controller sends it, also when the host unmasks the
  second: it would add only the key size, which is always 16 octets here, and TrouBLE handles the first alone.
- **Advertising parameters** out of range are refused by the parameters command, as Zephyr's controller does, not
  first when advertising is enabled.
- **Legacy advertising** enabled again while it runs succeeds and changes nothing, as in Zephyr's controller. New
  advertising or scan response data during directed advertising is only kept, as `ADV_DIRECT_IND` carries none: high
  duty cycle directed advertising still ends 1.28 s after it was enabled, with Advertising Timeout (0x3C).
- **Extended advertising** has one set: connectable undirected, or connectable directed at low duty cycle, without
  scan response data. An interval range that does not reach 10.24 s or less is refused with 0x11; advertising runs at
  the range's minimum. A duration ends the set with LE Advertising Set Terminated and Advertising Timeout (0x3C), a
  maximum number of events with Limit Reached (0x43), each with the completed events where the host set a maximum, as
  the specification has them (Core, Vol 4, Part E, 7.8.56 and 7.7.65.18); enabling the set again while it runs starts
  both again with the new values, as in Zephyr's controller, and new data keeps them. New data for a set that ended,
  before the host read the end, is kept for the next enable and does not start the set again (7.8.54); an end the host
  had not read when it disabled the set, or disabled and enabled it again, is not reported. TrouBLE's `accept()` then
  ends with its timeout, so `AdvertisementParameters::timeout` and `max_events` work with `advertise_ext`. LE Set Extended
  Advertising Data takes up to 251 octets in one command, of which the set holds the 245 (242 on the nRF51) LE Read
  Maximum Advertising Data Length reports; more gets Memory Capacity Exceeded (0x07). Beside it the legacy advertising
  commands get Command Disallowed (0x0C), as the specification has it for the mix; disabling legacy advertising
  succeeds. With TrouBLE, enable its feature `extended-advertising` and advertise with `advertise_ext`.
- **Malformed packets.** A command's parameters are the octets its length octet names, as an H4
  transport frames them (Core, Vol 4, Part E, 5.4.1): octets after them are ignored, and a command whose length octet
  names more than its packet holds is not run but answered under its own opcode, where Zephyr's controller drops it
  without a response (`hci.c` `hci_cmd_handle`) and leaves the host waiting: with Invalid HCI Command Parameters (0x12)
  for a command the controller serves, with Unknown HCI Command (0x01) for any other, as an unserved command of any
  length is answered. A packet longer than the largest the controller takes is cut to it, header first, so such a
  command is answered the same way (every command it serves fits, so a cut one is mostly one it does not, such as LE
  Set Extended Advertising Data without the feature `extended-advertising`), and such an ACL packet, whose length field
  then names more than it holds, is dropped. Every command with its
  three header octets gets exactly one Command Complete or Command Status, Host Number Of Completed Packets none; a
  shorter one names no opcode to answer and is dropped, as in Zephyr.
- **The lock** around the transport's state is Embassy's `PanicRawMutex`, which holds no interrupts off, so the
  transport never delays the link layer. Use the transport from one executor in thread mode.

## Security

The link layer's security does not depend on the host, and the transport keeps it intact across HCI:

- **Order of data and encryption.** The link layer stamps every received fragment with the key generation it was
  decrypted under: 0 for none, 1 for the key of the first encryption start, one more for each key refresh. The
  transport puts Encryption Change and Encryption Key Refresh Complete exactly between the data received before the
  (new) key and the data received under it, PDU by PDU. A PDU whose fragments straddle the encryption start or a key
  refresh, which the specification allows, as the central finishes only its current LL PDU before it starts the
  encryption (Core, Vol 6, Part B, 5.1.3.1), counts as data of the earlier key: the event waits until the PDU is
  complete, or until a start under the new key or the link's end drops it, and the host gets the PDU before the event,
  as nrf-ble's host took it. A host that checks each request against the encryption state at the point
  it read the request can never take a write that arrived unencrypted, or under a key it has not yet seen confirmed,
  for one under the new key. Data under a key whose event never came, because the link ended first, is dropped.
  TrouBLE checks later: its ATT server checks a request against the link's state when the application handles it, so
  a request the central sent before it started the encryption, still waiting for the application when the
  Encryption Change came, is served as an encrypted one (the HCI test `trouble_tests` shows it). The central cannot
  send data during the procedure itself (next point).
- **The encryption procedure.** From the central's `LL_ENC_REQ` or `LL_PAUSE_ENC_REQ` until the procedure finished,
  the central may send only the procedure's next PDU or `LL_TERMINATE_IND` (Core, Vol 6, Part B, 5.1.3). Anything
  else ends the link with MIC Failure (0x3D), as the specification asks and Zephyr does; data is never acknowledged.
  The one exception is a refusal of a procedure this side started and that still waits (feature exchange, PHY, data
  length, connection parameters, ping): an `LL_UNKNOWN_RSP`, `LL_REJECT_EXT_IND` or `LL_REJECT_IND` the central sends
  for a request of ours that crossed its own. The specification names only the unknown response, after our
  `LL_ENC_RSP` (5.1.3.1); the rejections are taken as Zephyr's `ull_cp_rx` takes any of them in every phase
  (`pdu_is_any_reject`). It ends that procedure as at any other time, nothing answers it, and the encryption procedure
  goes on; one that names nothing of ours that runs still ends the link. It is taken plain as well, while encryption
  pauses and during a key refresh, as in Zephyr: a central that answers our request after its `LL_PAUSE_ENC_RSP`
  answers it plain, and the pause, `LL_ENC_REQ` and `LL_TERMINATE_IND` there are no more authenticated. A host
  without a key rejects the first start (`LL_REJECT_IND`, PIN or Key Missing, 0x06), and the link goes on unencrypted
  with no Encryption Change for the host, which gave the answer itself (as Zephyr; Core, Vol 6, Part D, 6.7); after a
  pause the link layer ends the link with `LL_TERMINATE_IND` and 0x06 instead (5.1.3.1), which the host learns from
  Disconnection Complete with that reason once the central acknowledges it or keeps the link alive until the
  termination's deadline, a supervision timeout after it was queued; the encryption procedure's own timeout no longer
  runs then. The key request reaches the host only after the link's connection complete event, also when a full event
  queue held that event back.
- **Keys.** The long term key of LE Long Term Key Request Reply goes to the link layer, which overwrites it once the
  session key is derived, or when the link ends. The session key, IVs and CCM state are overwritten when the link
  ends, the resolving list's identity resolving keys when the host removes them or on a reset. The transport overwrites
  its own copies of keys after each call. A copy the compiler makes on the stack is out of reach.
- **Authenticated payload timeout.** An encrypted link has to carry a packet with a valid MIC at least every 30 s, or
  as long as the host sets; the link layer pings the central in time and reports the timeout.
- **Random numbers.** With the feature `embassy-crypto` the hardware RNG, with its bias correction on, is
  embassy-crypto's global random number driver, which TrouBLE's security manager draws its keys, nonces and passkeys
  from: no software generator and no seed in between. A fill arms the data-ready interrupt before every sleep, so a
  byte that the link layer's own consumer took in between does not leave it asleep. AES, AES-CMAC and P-256 stay with
  a software driver such as embassy-crypto-rustcrypto, since the ECB has no decryption.
- **Privacy.** Resolvable private addresses from the identity resolving key in the resolving list, renewed at the
  timeout the host sets, also while advertising runs, together with the target of directed advertising; the central's
  resolvable private address is resolved for the filter accept list, directed advertising and the connection complete
  event. Directed advertising from a private address targets a resolvable private address made with the peer's key, also
  without address resolution, as in Zephyr, and a central that answers from that target counts as the peer; its other
  private addresses need address resolution. The local key is that of the peer the advertising parameters name, and
  without one the identity address goes on air. Where they name no listed peer, as TrouBLE's zero address does,
  undirected advertising takes the first local key in the list rather than the identity address, a deliberate deviation
  for hosts that give every peer the same key. Advertising whose local key the host removes moves to the identity
  address, or keeps its last private address where it has no identity address to move to; advertising that went on air
  from the identity for want of a local key moves to a private address once a peer brings one, directed advertising
  together with a new target. A peer added again with the same keys keeps its entry and privacy mode; with other keys, or with another
  peer's identity resolving key, it is refused with Invalid HCI Command Parameters (0x12). Any public or static random
  identity is listed, the zero public address included, which TrouBLE lists with only the local key before any bond
  exists (Core, Vol 4, Part E, 7.8.38; as Zephyr). Removing a peer the list does not hold answers Unknown Connection
  Identifier (0x02, 7.8.39). The list holds that entry and eight peers, Zephyr's default size, and LE Read Resolving
  List Size reports 9; a tenth entry is refused with Memory Capacity Exceeded (0x07). Addresses resolve in software, one
  AES block on the ECB per key, and the checks within the interframe space try only the keys that can pass: those of the
  filter accept list's devices, at most four, for its filter policy, and the target's alone for directed advertising. On
  the nRF52 chips four keys take about 55 µs of the about 140 µs before a scan response starts; on the nRF51 one key
  fits there, and a later refusal cuts the scan response short (`late_scan_decisions`). The whole list is resolved only
  for the identity in the connection complete event, before the first connection event (`RESOLVING_LIST_SIZE` in
  [`src/advertiser/privacy.rs`](src/advertiser/privacy.rs) has the figures).

What stays the host's job: pairing, bonding and their policy. TrouBLE's security manager handles LE Secure
Connections; limits on repeated pairing attempts, bond storage and the Service Changed and ATT timeouts are on the
host side.

## What the link layer does

- **Advertising:** legacy advertising on LE 1M with all five types, scan responses, the channel map and the filter
  accept list; or, with `extended-advertising`, an `ADV_EXT_IND` per primary channel pointing to one `AUX_ADV_IND` with
  up to 245 octets (242 on the nRF51) on LE 1M or LE 2M, and `AUX_CONNECT_REQ` answered within the interframe space.
  Extended advertising can end on its own (`Link::advertise_limited`): after a duration from the start of its first
  event, without starting an event that would not end within it, or after a number of events that ended without a
  connection. The duration and the count start again when the host enables the advertising again; a change of its
  data (`Link::update_advertising`) keeps them, and does not start advertising that ended. An end of an enable that
  the host stopped or enabled again before it took the end does not reach it.
- **Connections** as peripheral, with channel selection algorithm 1 or 2. Every LL control procedure a central starts
  is answered; the link layer starts the feature exchange, the PHY update to LE 2M (unless the central's features
  name neither LE 2M nor LE Coded) and, on request, the connection parameters request, data length, version exchange
  and LE ping. A central that answers a procedure of ours with `LL_UNKNOWN_RSP` ends it with Unsupported Remote
  Feature (0x1A), reported where the procedure reports, and is not asked for it again on the link: a later LE Set PHY
  or LE Read Remote Features completes at once with 0x1A, LE Connection Update is refused with 0x1A (the host can
  send the L2CAP request instead), and the data length is not offered again. Zephyr does the same for all but the
  feature exchange, which it asks for again; a central without it on the link refuses it again, so it is not asked
  here. LE Ping is asked again when it is due, as the unknown response is an authenticated packet too, and an unknown
  response to our `LL_VERSION_IND`, which every link layer has, ends the link with LMP PDU Not Allowed (0x24), as in
  Zephyr. A refusal that names nothing of ours that runs ends nothing of ours; one that names the parameter request
  or response still ends the central's own parameter request. A link whose central sends nothing in its first six
  intervals ends with 0x3E; the supervision timeout runs from the central's first packet, and starts again with the
  new timeout at the instant of a connection update (Core, Vol 6, Part B, 5.1.1; as Zephyr).
- **What the central sends** is taken as Zephyr takes it. A central's `LL_PHY_REQ` is answered with `LL_PHY_RSP` and
  our preferences also when it names no PHY this side has; the central then picks from both (Core, Vol 6, Part B,
  5.1.10). The reserved channel map bits 37 to 39 of a `CONNECT_IND`, `AUX_CONNECT_REQ` or `LL_CHANNEL_MAP_IND` are
  ignored, cleared from the map `ConnectInd` hands on, and do not count toward the two channels a map needs. A PDU of the reserved LLID 0b00 is
  acknowledged and dropped, and so is any PDU without payload, whatever its LLID: it carries no MIC on an encrypted
  link (2.4), uses no packet counter, and reaches neither the host nor the control procedures, in every encryption
  phase. A control PDU is acknowledged only while the queue towards the air has a place for its answer beside one
  kept for this side's own PDUs; otherwise the central sends it again, so a
  central that withholds its acknowledgements cannot overflow the queue and end the link with 0x22.
- **The answer within 150 µs:** two transmit slots hold the PDU on the air and the next one, copied and, on an
  encrypted link, sealed before the event. The answer only decides, switches the slot and patches the header flags,
  which the MIC does not cover. An answer that comes too late resends the previous PDU with its previous flags, which
  the central takes as a retransmission. On the nRF52 chips TIMER1 times the turnaround (the fast ramp-up does not
  work with the radio's own interframe timing), as Zephyr's software switch does: PPI starts it at a packet's END and
  its compare enables the radio, once for each turnaround the link layer arms, as group 4 holds that channel alone and
  the compare disables it, so the END of the packet a turnaround started never enables the radio a second time. The
  nRF51 uses the radio's shortcuts. The signal strength of the central's packet is read before the answer, and left
  out of the averaged RSSI and the power control with a late answer, as our own packet's access address may have
  measured it.
- **Late starts are losses, not hangs.** Every radio start and turnaround armed on a timer compare is checked after it
  was armed. One that was armed after its time, because the CPU was held up, counts as a missed packet: the
  connection event is missed (anchor unchanged, window widening grows, supervision timeout runs on), the advertising
  channel is skipped, the scan response or `AUX_CONNECT_RSP` is not sent. An answer whose start passed, also one
  with different PHYs per direction that TIMER0 starts once the radio switched PHY, is not sent, and the central sends
  its packet again; the power control does not take that loss for the path's. Within a connection event the
  turnaround after a packet is armed once the one before it enabled the radio; one armed only after its packet had
  ended, by a CPU held up for about 130 µs, stops the radio at once, before the nRF51's shortcut to send ramps up a
  second packet of ours, and ends the event: after our answer as without more data, before the central's next
  packet as for a packet not heard, which the central sends again. Every wait on the radio is bounded. The link's
  counters report these starts (`Counters::late_starts`).
- **A host that does not read** for a while, as during a P-256 multiplication in software of about 3 s, holds up
  neither the link nor the central's procedures. The link layer's queue towards the host holds 6 events, and the
  connection keeps 10 more, one for each event such a host can be owed at once; only more than that ends the link with
  Hardware Failure (0x03). A newer report of the connection parameters, the PHYs or the data lengths takes the place
  of one of its kind and status that still waits, so that the central may update the link as often as it likes
  meanwhile: the host learns the state the updates left, and still gets one Connection Update Complete per update,
  each with the parameters in use. Zephyr's peripheral keeps each update PDU's own receive buffer as its notification
  (`llcp_rx_node_retain`), so that the host holds up its procedures neither; with a bounded set of places, nrf-ll
  merges the waiting reports instead.
- **Peripheral latency** is used only while the link is quiet: not during the first second, not within 200 ms or 8
  events after a payload in either direction, and not while the host holds it off. After an event in which it heard
  nothing, the link layer listens at every event until it hears the central again, as Zephyr does.
- **Flash writes** run between two radio events: `maintenance::acquire` parks the radio, as the CPU stops while
  the NVMC writes or erases, and the guard it returns releases it. The idle wait, the sleep between two advertising
  events and a connection's sleep over events it skips for peripheral latency end for a request; the sleep between
  advertising events serves it and sleeps on to the same event, so the advertising interval and the 1.28 s of high
  duty cycle directed advertising hold however often flash is written. Otherwise a connection serves the request
  after its next event, at most one connection interval later. Connection events that pass meanwhile are skipped, as
  with peripheral latency, and the progress deadline of `health` is armed again after each pause.
- **Encryption:** AES-CCM, key refresh without disconnection, and the rules above.
- **Data length extension** (`data-length`, nRF52 only): payloads of up to 251 octets each way.
- **LE 2M** on the nRF52 chips, **LE Coded** on the nRF52833 with `coded-phy`.
- **LE power control:** the transmit power follows the link between -40 dBm (-20 dBm on the nRF51) and +4 dBm,
  and the central may ask for other levels and learns of changes. The nRF52833 can raise the ceiling to +8 dBm.
- **Counters** of the current or last link: events, missed and skipped events, CRC errors, retransmissions, late
  crystal starts and late radio starts, and the largest anchor drift.

## Optional features

Each is off by default but `nrf52832` and `hci`:

| Feature | What it adds |
|---|---|
| `nrf52832` (default), `nrf52833`, `nrf51` | The chip. Exactly one. |
| `hci` (default) | The HCI transport (`hci::Hci`) and its dependencies `bt-hci` and `embedded-io`, and a resolving list of eight peers and TrouBLE's local entry; without it the list holds two. |
| `coded-phy` | LE Coded on links and extended advertising. nRF52833 only. |
| `data-length` | Payloads of up to 251 octets. nRF52 chips only, about 1.5 KB more RAM. |
| `extended-advertising` | Extended advertising instead of legacy advertising. |
| `directed-advertising` | Directed advertising to a resolvable private address made with the peer's key. |
| `event-timing` | `Link::next_connection_event`: when the link layer listens next, for input timed to the events. |
| `embassy-crypto` | The hardware RNG as embassy-crypto's random number driver. Turns on `hci`. |
| `defmt` | Logs, and `defmt::Format` for the public types. |
| `testing` | Constructors and seams for a host's own tests, hidden from the docs: `Epoch::for_test`, `AclIn::for_test`, `Info::for_test`, `IdentityAddress::valid`, `Link::advertise_drawn` with `directed-advertising`, and the module `testing` (the advertising the link layer task would run, a connection's start and end, and address resolution with the AES in software). For `[dev-dependencies]` only. |

## The chips

**nRF52832.** The reference: it shares its code with the nRF52833 ([`src/chip/nrf52.rs`](src/chip/nrf52.rs)). Every
revision is covered as nrfx's errata table (`nrf52_erratas.h`) has it, by the part code at FICR `0x1000_0130`, which
must be 0x06, and the revision code at FICR `0x1000_0134`: code 0x03 needs nothing, codes 0x04 and 0x05 get the
workaround for anomalies 102, 106 and 107 that Zephyr's `hal_radio_reset` writes, and 0x06, 0x07 and later codes the
anomaly 182 bit that enables their silicon fix. Where the part word is erased, both codes come from the ROM table at
`0xF000_0FE0` and `0xF000_0FE8`, and only codes 0x04 and 0x05 get the workaround; any other part code gets nothing
([`src/chip/nrf52832.rs`](src/chip/nrf52832.rs)).

**nRF52833.** Same code, with its own errata handling, turnaround timing from Zephyr's `radio_nrf52833.h`, a receiver
ready allowance of 100 µs on LE 2M, a longer crystal debounce and transmit power up to +8 dBm with
`Link::set_max_tx_power` ([`src/chip/nrf52833.rs`](src/chip/nrf52833.rs)). With `coded-phy` also LE Coded with S=8
and S=2: the CCM's rate follows the radio's RATEBOOST through PPI channel 18, as in Zephyr.

**nRF51.** A 16 MHz Cortex-M0 with 16 or 32 KB of RAM. No LE 2M, no data length extension and no fast ramp-up; the
turnarounds use the radio's shortcuts, and `Radio::new` takes only `RADIO` and `RNG`. `link::Shared` takes 1264 bytes,
a `Connection` 1544 and the link layer task's future 2664 on thumbv6m ([`src/chip/nrf51.rs`](src/chip/nrf51.rs)).

## Changes from nrf-ble

- The host is gone; the HCI transport, the key generation on received data and the `embassy-crypto` driver are new.
- The transport hands the host whole L2CAP PDUs and drops a fragment sequence that makes none, so a stray start or
  continuation from the central no longer ends the link under TrouBLE; nrf-ble's host dropped such PDUs itself. It
  gathers PDUs of up to 255 octets, or of the size `Hci::sized` takes, which a TrouBLE packet pool larger than 255
  octets needs.
- A radio start or turnaround armed after its time is a lost packet instead of a wait that never ends, in the
  connection, legacy and extended advertising and the scan response; an answer with different PHYs per direction
  whose start passed is not sent instead of ending the link with Hardware Failure (0x03).
- On the nRF52 chips TIMER1 enables the radio once per turnaround: `radio::Ppi::new` takes PPI group 4, which holds
  channel 5 alone and which its compare disables, so a CPU held up past the end of our answer, scan response or
  `AUX_CONNECT_RSP` sends no second copy of it. A turnaround within a connection event armed after its packet ended
  stops the radio at once, on the nRF51 before its shortcut sends our answer a second time.
- The signal strength read with a late answer is left out of the averaged RSSI and the power control.
- The supervision timer starts again at the instant of a connection update, with the new timeout, instead of
  counting that timeout from the last packet before the instant.
- An `LL_UNKNOWN_RSP`, `LL_REJECT_EXT_IND` or `LL_REJECT_IND` for a procedure of ours that arrives while the
  central's encryption procedure runs ends that procedure instead of the link (the unknown response as Core, Vol 6,
  Part B, 5.1.3.1 says, the rejections as Zephyr's `ull_cp_rx` takes them), within the limits above, plain or
  encrypted in every phase; an unknown response that names the central's own PHY procedure no longer ends it.
- A PDU the encryption procedure does not allow ends the link with MIC Failure (0x3D) instead of 0x24.
- An encryption event the link layer held back for lack of room is queued before the link's end is reported, and
  holds back the next key request, so the kind of each start stays with its event.
- A procedure of ours the central answered as unknown is not asked for again on the link, and the host's requests
  for it complete at once with 0x1A; an unknown response to our version indication ends the link with 0x24. A
  refusal that names nothing of ours that runs no longer marks a procedure that never started as done.
- The key request waits behind a retained link start instead of overtaking it.
- A central's connection parameter request that moves the anchor points alone is accepted by the link layer instead
  of going to a host that decides on such requests (Core, Vol 6, Part B, 5.1.7.2), so a host that masked LE Remote
  Connection Parameter Request no longer has it rejected with 0x1A; the response names the interval in use as the
  only one, so the central cannot change the interval without the host.
- A central's `LL_PHY_REQ` that names no PHY this side has gets `LL_PHY_RSP` instead of `LL_REJECT_EXT_IND` with
  0x20. Reserved channel map bits no longer refuse a connection request or end the link, and are cleared from the
  map `ConnectInd` hands on. A PDU of the reserved LLID, or a Start or Control PDU without payload, is acknowledged and
  dropped instead of ending the link with 0x1E. A control PDU without a queue place for its answer is not acknowledged
  instead of overflowing the queue.
- While the host does not read, a newer report of the connection parameters, the PHYs or the data lengths takes the
  place of one of its kind that waits for room, and the connection keeps 10 events instead of 3, one for each the host
  can be owed, so a run of updates from the central no longer ends the link with Hardware Failure (0x03).
- A read that frees a place in the full queue towards the host wakes the link layer, which counts the room again
  before its next event, instead of leaving the central's data of that event unacknowledged.
- Private directed advertising accepts a connection request from the target on air also without address resolution,
  as Zephyr does, instead of refusing every central that does not answer from its identity.
- A flash request while advertising is served at once, and the sleep goes on to the same advertising event, instead
  of waiting for the rest of the advertising interval, up to 10.24 s; the progress deadline is armed again after it.
  A request that was served leaves no wake behind that would cut the link layer's next sleep short.
- With the feature `hci`, the resolving list holds eight peers beside TrouBLE's entry with only the local key instead
  of one, so an application with several bonds keeps resolving each of them; LE Read Resolving List Size reports 9.
  Without `hci` it keeps nrf-ble's two entries. The checks within the interframe space, of a scan request and of an
  `AUX_CONNECT_REQ`, try only the keys of the filter accept list's devices, or of the directed advertising's target,
  instead of every key in the list.
- Extended advertising can end after a duration or a number of events (`Link::advertise_limited`), as LE Set Extended
  Advertising Enable asks for, instead of running until a connection or the host's stop.
- `Link::update_advertising` changes only the data of advertising that runs: it never starts advertising that ended
  at its limits or at a connection, which `Link::advertise` would.
- `Link::advertise` with `AdvParams::private` needs no identity address (`Link::set_identity`) where the resolving
  list has a local key for it, as the specification and Zephyr's controller ask (Core, Vol 4, Part E, 7.8.9 and
  7.8.56), and advertising that then loses its key keeps its last private address rather than go out from none.
- `Info::local_generated` tells whether our address on the air is a resolvable private address the link layer made,
  rather than the random address the host set (`Link::set_identity`, now the address advertising goes out from: the
  device's for legacy advertising, the set's own for extended advertising).
- `IdentityAddress::new` also refuses a static random address whose 46 random bits are all 0 or all 1, such as the
  all-ones address erased flash reads as (Core, Vol 6, Part B, 1.3.2.1). LE Add Device To Resolving List checks only
  the kind, public or static random, so TrouBLE's zero entry is still taken.
- A wait in thread mode, such as a synchronous RNG fill of the host or an ECB block, ends with `SEV`, so the thread
  executor still runs a task whose wake its `WFE` took, and a synchronous RNG fill arms the data-ready interrupt before
  every sleep instead of once, so a byte the link layer's asynchronous fill takes no longer stalls it.

## Bring-up

On the first board, with `defmt` and `DEFMT_LOG=nrf_ll=info`:

- the boot line `nrf-ll <commit>: part, variant, package` names the commit and the chip;
- the 10 s connection report: missed and late events, the crystal's lead, the largest drift and its widening, the
  answer times;
- TrouBLE's own log of the initialisation: every command of its `ControlRunner` must complete without an error;
- pairing, then a key refresh (re-pair on an encrypted link), with a sniffer to confirm the interframe space and the
  MIC on both sides.

## Checks

[`ci/check.sh`](ci/check.sh) runs the whole matrix: the host tests for each chip with each feature set, Clippy with
every lint group (`restriction` included) on the host and on the chip's target, the release builds, `rustfmt` and
`rustdoc`. The crate's [`.cargo/config.toml`](.cargo/config.toml) makes the host the default target, so `cargo test`
runs on the PC. The crate needs the nightly toolchain its [`rust-toolchain.toml`](rust-toolchain.toml) names: it uses
const trait implementations, default field values and a few integer conversion features ([`src/lib.rs`](src/lib.rs)).

Beside the tests of each rule, random and mutated input goes into every parser and state machine that takes it:
every control opcode with every length in every encryption phase, and whole connection events with random headers,
lengths, CRC and MIC failures while a host makes random requests through the link API and now and then leaves its
queues full (`connection/tests/fuzz.rs`); and commands of every opcode with random, cut and mutated parameters and
wrong length octets, and ACL packets with random handles, flags and length fields, into the HCI transport while the
link layer's side starts and ends links and receives fragments, whole, cut short and stray (`hci/tests/fuzz.rs`).
Nothing may panic, overflow or stop making progress, every command gets exactly one response that names it, every
event parses in `bt-hci`, and every ACL packet for the host holds one whole PDU. The inputs come from a
fixed xorshift generator (`src/test_rng.rs`) with fixed seeds, so every run is the same and a failure repeats.

The crate follows the main branch of every dependency and commits no `Cargo.lock`.

## License

MIT or Apache-2.0, at your option.
