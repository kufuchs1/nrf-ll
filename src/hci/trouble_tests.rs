//! The transport under the real `TrouBLE` host: `trouble-host` runs on
//! `bt-hci`'s `ExternalController` over [`Hci`], as a firmware runs it, and
//! the test plays the link layer's side and the central through
//! [`Shared`], as the link layer task does.
//!
//! The commands the host writes and the events it reads pass through a
//! recorder, so the test checks every status `TrouBLE` would not report
//! itself: it carries on, with a warning only, after a failed Host Buffer
//! Size or a failed change of the resolving list.
//!
//! The futures run in `embassy_futures::block_on`, which polls them in a
//! busy loop: a step that waits for the host polls its condition again
//! after each round, up to [`PATIENCE`] rounds.

#![cfg(not(feature = "embassy-crypto"))]

extern crate alloc;

use super::{Hci, READ_MAX, ReadError, SUCCESS, UNKNOWN_CONNECTION};
use crate::{
    advertiser::Kind,
    link::{ACL_IN_BUFFERS, ACL_MAX, AclOut, ConnectionParams, Event, LtkAnswer, Shared},
    pdu::{Llid, Peer},
};
use alloc::vec::Vec;
#[cfg(feature = "extended-advertising")]
use bt_hci::param::{AdvHandle, AdvSet, Duration as HciDuration};
use bt_hci::{
    PacketKind,
    ReadHciError,
    controller::ExternalController,
    transport::{PacketToController, PacketToHost, Transport},
    uuid::BluetoothUuid16,
};
use core::{
    cell::RefCell,
    future::Future,
    sync::atomic::{AtomicU64, Ordering},
};
use embassy_crypto::driver::Rng;
// AES, AES-CMAC and P-256 for the security manager, in software.
use embassy_crypto_rustcrypto as _;
use embassy_futures::{
    block_on,
    join::join,
    select::{Either, select},
    yield_now,
};
use embassy_sync::blocking_mutex::{
    Mutex,
    raw::{CriticalSectionRawMutex, NoopRawMutex},
};
use embassy_time::Duration;
use embedded_io::{ErrorType, Read, ReadExactError};
#[cfg(feature = "extended-advertising")]
use trouble_host::prelude::AdvertisementSet;
use trouble_host::prelude::{
    AddrKind,
    Address,
    Advertisement,
    AdvertisementParameters,
    AttributeServer,
    AttributeTable,
    BdAddr,
    BondInformation,
    DefaultPacketPool,
    GattConnectionEvent,
    HostResources,
    Identity,
    IdentityResolvingKey,
    LongTermKey,
    PacketPool,
    PermissionLevel,
    PhyKind,
    SecurityLevel,
    Service,
};

/// The value of `$poll`, an `Option`, once it is `Some`, polled again after
/// the host ran; `None` once [`PATIENCE`] is spent.
macro_rules! wait_for {
    ($poll:expr) => {
        async {
            let mut found = None;
            for _ in 0..PATIENCE {
                found = $poll;
                if found.is_some() {
                    break;
                }
                yield_now().await;
            }
            found
        }
    };
}

/// Starts advertising as the application does: legacy advertising, or
/// with the feature `extended-advertising` one extended advertising set.
macro_rules! advertise {
    ($peripheral:expr) => {{
        let params = AdvertisementParameters::default();
        #[cfg(not(feature = "extended-advertising"))]
        let started = $peripheral
            .advertise(&params, Advertisement::ConnectableScannableUndirected { adv_data: &ADV_DATA, scan_data: &[] })
            .await;
        #[cfg(feature = "extended-advertising")]
        let started = {
            let mut handles = [AdvSet {
                adv_handle:         AdvHandle::new(0),
                duration:           HciDuration::from_u16(0),
                max_ext_adv_events: 0,
            }];
            let set = AdvertisementSet {
                params,
                data: Advertisement::ExtConnectableNonscannableUndirected { adv_data: &ADV_DATA },
                address: None,
            };
            $peripheral.advertise_ext(&[set], &mut handles).await
        };
        started
    }};
}

/// Serves the GATT requests of `$gatt` until its link ends, and notes what
/// else the application learns of it in `$seen`; gives the reason of the
/// end.
macro_rules! serve {
    ($gatt:expr, $seen:expr) => {
        async {
            loop {
                let next = $gatt.next().await;
                if let GattConnectionEvent::Disconnected { reason } = next {
                    break reason.into_inner();
                }
                if let GattConnectionEvent::ConnectionParamsUpdated {
                    conn_interval,
                    peripheral_latency,
                    supervision_timeout,
                } = next
                {
                    let (interval, timeout) = (conn_interval.as_micros(), supervision_timeout.as_micros());
                    $seen.borrow_mut().push(Seen::Params(interval, timeout, peripheral_latency));
                }
                if let GattConnectionEvent::PhyUpdated { tx_phy, rx_phy } = next {
                    $seen.borrow_mut().push(Seen::Phy(tx_phy, rx_phy));
                }
                if let GattConnectionEvent::DataLengthUpdated {
                    max_tx_octets,
                    max_tx_time,
                    max_rx_octets,
                    max_rx_time,
                } = next
                {
                    $seen.borrow_mut().push(Seen::DataLength([max_tx_octets, max_tx_time, max_rx_octets, max_rx_time]));
                }
                if let GattConnectionEvent::Gatt { event } = next
                    && let Ok(reply) = event.accept()
                {
                    reply.send().await;
                }
            }
        }
    };
}

/// The bonded central on its link: it starts the encryption with the
/// bond's key, refreshes the key and changes the connection parameters,
/// reading the secret value on the way.
macro_rules! bonded_central {
    ($bench:expr, $link:expr) => {{
        let Bench { handles, log, seen, shared } = $bench;
        let link = $link;
        let secret_value = [&[ATT_READ_RESPONSE][..], &SECRET].concat();
        assert!(shared.request_ltk([0; 8], [0; 2]), "the key request was not queued");
        let answer = assert_some!(wait_for!(shared.take_ltk()).await, "the key request was not answered");
        assert_eq!(answer, LtkAnswer::Key(LTK.to_le_bytes()), "not the bond's key");
        // A read received before the encryption started, the encryption,
        // and a read under its key, all waiting at once: the transport
        // passes them on in this order.
        let queued_at = log.lock(|entries| entries.borrow().len());
        assert!(att_in(shared, &read_request(handles.secret), 0, None), "the early read was not queued");
        let started = Event::Encryption { on: true, refresh: false, status: SUCCESS };
        assert!(shared.try_push_event(started), "the encryption was not queued");
        assert!(att_in(shared, &read_request(handles.secret), 1, None), "the read was not queued");
        let mut pdu = Vec::new();
        let early = assert_some!(wait_for!(att_out(shared, &mut pdu)).await, "no response to the early read");
        let read = assert_some!(wait_for!(att_out(shared, &mut pdu)).await, "no read response");
        assert_eq!(read, secret_value, "the encrypted link did not read the secret value");
        let order: Vec<Logged> = log.lock(|entries| {
            entries
                .borrow()
                .get(queued_at..)
                .unwrap_or_default()
                .iter()
                .copied()
                .filter(|entry| matches!(entry, Logged::AclIn | Logged::Event(ENCRYPTION_CHANGE)))
                .collect()
        });
        let expected = [Logged::AclIn, Logged::Event(ENCRYPTION_CHANGE), Logged::AclIn];
        assert_eq!(order, expected, "the encryption event does not part the reads");
        // `TrouBLE` checks a request's security when the application
        // handles it, not when it came in: its receiver queues the request
        // as it is (`host.rs` `handle_acl`, `post_gatt`) and takes the
        // Encryption Change at once, and the attribute server reads the
        // link's level of that moment (`attribute_server.rs` `can_read`).
        // The early read is served as an encrypted one, which no order of
        // the transport prevents.
        assert_eq!(early, secret_value, "TrouBLE now checks the early read as it came in");
        let encrypted = matches!(link.security_level(), Ok(SecurityLevel::Encrypted));
        assert!(encrypted, "the host did not take the encryption");
        // A key refresh: the host stays encrypted, and reads under the new
        // key.
        let refreshed = Event::Encryption { on: true, refresh: true, status: SUCCESS };
        assert!(shared.try_push_event(refreshed), "the key refresh was not queued");
        assert!(att_in(shared, &read_request(handles.secret), 2, None), "the read was not queued");
        let after = assert_some!(wait_for!(att_out(shared, &mut pdu)).await, "no read after the refresh");
        assert_eq!(after, secret_value, "the refreshed link did not read the secret value");
        // The central moves the link to new parameters: 45 ms and 5 s, at
        // the tick rate of `embassy-time`.
        let params = ConnectionParams::new(36, 2, 500);
        assert!(shared.try_push_event(Event::ParamsUpdated { params, status: SUCCESS }), "the update was not queued");
        let expected_params = Seen::Params(Duration::from_micros(45_000).as_micros(), 5_000_000, 2);
        let updated = wait_for!(seen.borrow().contains(&expected_params).then_some(())).await;
        assert!(updated.is_some(), "the host did not learn of the parameters: {:?}", seen.borrow());
    }};
}

/// The application's procedures on the bonded link, which it then ends:
/// the signal strength, the PHYs, with the nRF52 chips LE 2M, and with the
/// feature `data-length` longer packets.
macro_rules! link_procedures {
    ($bench:expr, $stack:expr, $link:expr) => {{
        let (bench, stack, link) = ($bench, $stack, $link);
        let shared = bench.shared;
        shared.set_rssi(Some(-60_i32));
        assert_eq!(assert_ok!(link.rssi(stack).await, "no signal strength"), -60, "not the signal strength");
        let phys = assert_ok!(link.read_phy(stack).await, "no PHYs");
        assert_eq!(phys, (PhyKind::Le1M, PhyKind::Le1M), "not LE 1M");
        #[cfg(feature = "_nrf52")]
        {
            assert_ok!(link.set_phy(stack, PhyKind::Le2M).await, "the PHY update did not start");
            assert_eq!(shared.take_phy_request(), Some([0b10, 0b10]), "not LE 2M both ways");
            let moved = Event::PhyUpdated { rx: 2, status: SUCCESS, tx: 2 };
            assert!(shared.try_push_event(moved), "the PHY update was not queued");
            let on_2m = wait_for!(bench.seen.borrow().contains(&Seen::Phy(PhyKind::Le2M, PhyKind::Le2M)).then_some(()));
            assert!(on_2m.await.is_some(), "the host did not learn of LE 2M");
        }
        #[cfg(feature = "data-length")]
        {
            assert_ok!(link.update_data_length(stack, 251, 2120).await, "the lengths were refused");
            assert_eq!(shared.take_data_length(), Some([251, 2120]), "not the lengths asked for");
            let lengths = [251, 2120, 251, 2120];
            assert!(shared.try_push_event(Event::DataLength(lengths)), "the lengths were not queued");
            let longer = wait_for!(bench.seen.borrow().contains(&Seen::DataLength(lengths)).then_some(()));
            assert!(longer.await.is_some(), "the host did not learn of the lengths");
        }
        link.disconnect();
        let asked = assert_some!(wait_for!(shared.take_disconnect()).await, "the host did not disconnect");
        assert_eq!(asked, REMOTE_USER_TERMINATED, "not TrouBLE's reason");
        assert!(disconnect(shared, LOCAL_HOST_TERMINATED), "the end was not queued");
    }};
}

/// Our static random address.
const OURS: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0xC6];
/// A central without a bond: a static random address.
const STRANGER: [u8; 6] = [0x21, 0x32, 0x43, 0x54, 0x65, 0xD7];
/// The address the application gives its advertising set
/// (`AdvertisementSet::address`): a static random address other than ours.
#[cfg(feature = "extended-advertising")]
const SET_ADDRESS: [u8; 6] = [0x31, 0x42, 0x53, 0x64, 0x75, 0xE8];
/// The bonded central's identity: a public address.
const CENTRAL: [u8; 6] = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
/// The bonded central's resolvable private address on the air.
const CENTRAL_RPA: [u8; 6] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x46];
/// The bonded central's identity resolving key.
const CENTRAL_IRK: u128 = 0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100;
/// The bond's long term key.
const LTK: u128 = 0x1F1E_1D1C_1B1A_1918_1716_1514_1312_1110;

/// The advertising data: flags, LE General Discoverable and no BR/EDR.
const ADV_DATA: [u8; 3] = [0x02, 0x01, 0x06];
/// The value anyone may read.
static OPEN: [u8; 3] = *b"nrf";
/// A value longer than an ACL packet without the feature `data-length`.
static LONG: [u8; 100] = [0xC3; 100];
/// The value only an encrypted link may read.
static SECRET: [u8; 2] = [0x5A, 0xA5];

/// ATT Exchange MTU Request.
const ATT_MTU_REQUEST: u8 = 0x02;
/// ATT Exchange MTU Response.
const ATT_MTU_RESPONSE: u8 = 0x03;
/// ATT Error Response.
const ATT_ERROR: u8 = 0x01;
/// ATT Read Request.
const ATT_READ_REQUEST: u8 = 0x0A;
/// ATT Read Response.
const ATT_READ_RESPONSE: u8 = 0x0B;
/// ATT Write Request.
const ATT_WRITE_REQUEST: u8 = 0x12;
/// ATT error: Write Not Permitted, which `TrouBLE` answers for a write to
/// a read-only value.
const ATT_WRITE_NOT_PERMITTED: u8 = 0x03;
/// ATT error: Insufficient Authentication, which `TrouBLE` answers for an
/// attribute that needs encryption on a link without it.
const ATT_INSUFFICIENT_AUTHENTICATION: u8 = 0x05;
/// The ATT MTU the central asks for: the largest `TrouBLE`'s packet pool
/// takes ([`POOL`] octets less the L2CAP header), more than one ACL packet
/// for the host holds.
const MTU: u16 = 508;
/// The size of `TrouBLE`'s packet pool, which the transport gathers PDUs
/// up to.
const POOL: usize = <DefaultPacketPool as PacketPool>::MTU;
/// The L2CAP channel of ATT.
const ATT_CHANNEL: u16 = 0x0004;

/// Remote User Terminated Connection.
const REMOTE_USER_TERMINATED: u8 = 0x13;
/// Connection Terminated By Local Host.
const LOCAL_HOST_TERMINATED: u8 = 0x16;
/// The Encryption Change event (v1).
const ENCRYPTION_CHANGE: u8 = 0x08;

/// Reset.
const RESET: u16 = 0x0C03;
/// Set Event Mask.
const SET_EVENT_MASK: u16 = 0x0C01;
/// Set Event Mask Page 2.
const SET_EVENT_MASK_2: u16 = 0x0C63;
/// Host Buffer Size.
const HOST_BUFFER_SIZE: u16 = 0x0C33;
/// Read `BD_ADDR`.
const READ_BD_ADDR: u16 = 0x1009;
/// Disconnect.
const DISCONNECT: u16 = 0x0406;
/// Read RSSI.
const READ_RSSI: u16 = 0x1405;
/// LE Read Local Supported Features Page 0.
#[cfg(feature = "data-length")]
const LE_READ_LOCAL_FEATURES: u16 = 0x2003;
/// LE Set Data Length.
#[cfg(feature = "data-length")]
const LE_SET_DATA_LENGTH: u16 = 0x2022;
/// LE Read PHY.
const LE_READ_PHY: u16 = 0x2030;
/// LE Set PHY.
#[cfg(feature = "_nrf52")]
const LE_SET_PHY: u16 = 0x2032;
/// LE Set Event Mask.
const LE_SET_EVENT_MASK: u16 = 0x2001;
/// LE Read Buffer Size.
const LE_READ_BUFFER_SIZE: u16 = 0x2002;
/// LE Set Random Address.
const LE_SET_RANDOM_ADDRESS: u16 = 0x2005;
/// LE Set Advertising Parameters.
#[cfg(not(feature = "extended-advertising"))]
const LE_SET_ADV_PARAMS: u16 = 0x2006;
/// LE Set Advertising Data.
#[cfg(not(feature = "extended-advertising"))]
const LE_SET_ADV_DATA: u16 = 0x2008;
/// LE Set Advertising Enable.
#[cfg(not(feature = "extended-advertising"))]
const LE_SET_ADV_ENABLE: u16 = 0x200A;
/// LE Read Filter Accept List Size.
const LE_READ_ACCEPT_LIST_SIZE: u16 = 0x200F;
/// LE Long Term Key Request Reply.
const LE_LTK_REPLY: u16 = 0x201A;
/// LE Long Term Key Request Negative Reply.
const LE_LTK_NEGATIVE_REPLY: u16 = 0x201B;
/// LE Add Device To Resolving List.
const LE_ADD_RESOLVING_LIST: u16 = 0x2027;
/// LE Remove Device From Resolving List.
const LE_REMOVE_RESOLVING_LIST: u16 = 0x2028;
/// LE Set Address Resolution Enable.
const LE_SET_RESOLUTION: u16 = 0x202D;
/// LE Set Resolvable Private Address Timeout.
const LE_SET_RPA_TIMEOUT: u16 = 0x202E;
/// LE Set Advertising Set Random Address.
#[cfg(feature = "extended-advertising")]
const LE_SET_SET_ADDRESS: u16 = 0x2035;
/// LE Set Extended Advertising Parameters (v1).
#[cfg(feature = "extended-advertising")]
const LE_SET_EXT_ADV_PARAMS: u16 = 0x2036;
/// LE Set Extended Advertising Data.
#[cfg(feature = "extended-advertising")]
const LE_SET_EXT_ADV_DATA: u16 = 0x2037;
/// LE Set Extended Advertising Enable.
#[cfg(feature = "extended-advertising")]
const LE_SET_EXT_ADV_ENABLE: u16 = 0x2039;
/// LE Read Number Of Supported Advertising Sets.
#[cfg(feature = "extended-advertising")]
const LE_READ_SETS: u16 = 0x203B;
/// LE Clear Advertising Sets.
#[cfg(feature = "extended-advertising")]
const LE_CLEAR_SETS: u16 = 0x203D;
/// LE Set Privacy Mode.
const LE_SET_PRIVACY_MODE: u16 = 0x204E;

/// What `TrouBLE`'s runner sends before it reports the host initialised,
/// with the feature `security` and without privacy (`host.rs`
/// `ControlRunner::run`): no LE Rand, which this `TrouBLE` never sends.
const INIT: [u16; 10] = [
    RESET,
    LE_SET_RANDOM_ADDRESS,
    SET_EVENT_MASK,
    SET_EVENT_MASK_2,
    LE_SET_EVENT_MASK,
    LE_READ_ACCEPT_LIST_SIZE,
    LE_READ_BUFFER_SIZE,
    HOST_BUFFER_SIZE,
    READ_BD_ADDR,
    LE_SET_RPA_TIMEOUT,
];

/// The commands that start legacy advertising without scan response data
/// (`peripheral.rs` `Peripheral::advertise`).
#[cfg(not(feature = "extended-advertising"))]
const ADVERTISE: [u16; 3] = [LE_SET_ADV_PARAMS, LE_SET_ADV_DATA, LE_SET_ADV_ENABLE];

/// The commands that start one extended advertising set
/// (`peripheral.rs` `Peripheral::advertise_ext`).
#[cfg(feature = "extended-advertising")]
const ADVERTISE: [u16; 6] = [
    LE_READ_SETS,
    LE_CLEAR_SETS,
    LE_SET_EXT_ADV_PARAMS,
    LE_SET_SET_ADDRESS,
    LE_SET_EXT_ADV_DATA,
    LE_SET_EXT_ADV_ENABLE,
];

/// The commands that add a bond with an identity resolving key to the
/// resolving list (`host.rs` `sync_resolving_list_unchecked`).
const RESOLVING_LIST_ADD: [u16; 5] =
    [LE_SET_RESOLUTION, LE_REMOVE_RESOLVING_LIST, LE_ADD_RESOLVING_LIST, LE_SET_PRIVACY_MODE, LE_SET_RESOLUTION];

/// How often a wait polls before it gives up: each poll lets the host and
/// the transport run.
const PATIENCE: u32 = 10_000;

/// The state of the security manager's random numbers.
static RANDOM: AtomicU64 = AtomicU64::new(0);

/// What the steps of the test share.
#[derive(Clone, Copy)]
struct Bench<'test> {
    /// The attributes' handles.
    handles: Handles,
    /// What passed through the transport.
    log:     &'test Log,
    /// What the application learned of the links besides their requests.
    seen:    &'test RefCell<Vec<Seen>>,
    /// The link layer's side.
    shared:  &'test Shared,
}

/// What passed through the transport.
type Log = Mutex<CriticalSectionRawMutex, RefCell<Vec<Logged>>>;

/// The controller `TrouBLE` runs on: the transport behind the recorder.
type Controller<'test> = ExternalController<Recorder<'test>, 4>;

/// The handles of the attributes' values.
#[derive(Clone, Copy)]
struct Handles {
    /// [`LONG`].
    long:   u16,
    /// [`OPEN`].
    open:   u16,
    /// [`SECRET`].
    secret: u16,
}

/// What passed between the host and the transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Logged {
    /// ACL data for the host.
    AclIn,
    /// ACL data from the host.
    AclOut,
    /// A command with its opcode.
    Command(u16),
    /// An event other than a command's response, with its code.
    Event(u8),
    /// Command Complete or Command Status for the opcode, with the status.
    Response(u16, u8),
}

/// The security manager's random numbers: `SplitMix64`, which is no
/// cryptographic generator, but the host the tests run on has no RNG
/// peripheral for the link layer's own driver.
struct Random;

impl Rng for Random {
    fn fill_bytes(buf: &mut [u8]) {
        /// The generator's increment.
        const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
        for chunk in buf.chunks_mut(8) {
            let state = RANDOM.fetch_add(GAMMA, Ordering::Relaxed).wrapping_add(GAMMA);
            let mixed = (state ^ (state >> 30_u32)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let mixed_again = (mixed ^ (mixed >> 27_u32)).wrapping_mul(0x94D0_49BB_1331_11EB);
            let output = (mixed_again ^ (mixed_again >> 31_u32)).to_le_bytes();
            for (target, &octet) in chunk.iter_mut().zip(&output) {
                *target = octet;
            }
        }
    }
}

embassy_crypto::rng_impl!(Random);

/// A packet as the transport wrote it, copied whole.
struct Raw {
    /// What it is.
    kind: PacketKind,
    /// Octets used.
    len:  usize,
}

impl<'buffer> PacketToHost<'buffer> for Raw {
    fn read_hci<R>(kind: PacketKind, data: &mut R, buf: &'buffer mut [u8]) -> Result<Self, ReadHciError<R::Error>>
    where
        R: Read,
    {
        let mut len = 0;
        while let Some(rest) = buf.get_mut(len..) {
            let read = data.read(rest).map_err(|error| ReadHciError::Read(ReadExactError::Other(error)))?;
            if read == 0 {
                break;
            }
            len = len.saturating_add(read);
        }
        Ok(Self { kind, len })
    }

    async fn read_hci_async<R>(
        kind: PacketKind,
        data: &mut R,
        buf: &'buffer mut [u8],
    ) -> Result<Self, ReadHciError<R::Error>>
    where
        R: embedded_io_async::Read,
    {
        let mut len = 0;
        while let Some(rest) = buf.get_mut(len..) {
            let read = data.read(rest).await.map_err(|error| ReadHciError::Read(ReadExactError::Other(error)))?;
            if read == 0 {
                break;
            }
            len = len.saturating_add(read);
        }
        Ok(Self { kind, len })
    }
}

/// The transport with a log of what passes through it.
struct Recorder<'test> {
    /// The transport.
    hci: &'test Hci<'test, POOL>,
    /// The log.
    log: &'test Log,
}

impl ErrorType for Recorder<'_> {
    type Error = ReadError;
}

impl Transport for Recorder<'_> {
    async fn read<'buffer, P>(&self, rx: &'buffer mut [u8]) -> Result<P, Self::Error>
    where
        P: PacketToHost<'buffer>,
    {
        let mut bytes = [0_u8; READ_MAX];
        let raw: Raw = self.hci.read(&mut bytes).await?;
        let packet = bytes.get(..raw.len).unwrap_or_default();
        // Command Complete: code, length, commands allowed, opcode,
        // status; Command Status: code, length, status, commands
        // allowed, opcode.
        let entry = match (raw.kind, packet) {
            (PacketKind::Event, &[0x0E, _, _, low, high, status, ..] | &[0x0F, _, status, _, low, high, ..]) => {
                Some(Logged::Response(u16::from_le_bytes([low, high]), status))
            },
            (PacketKind::Event, &[code, ..]) => Some(Logged::Event(code)),
            (PacketKind::AclData, _) => Some(Logged::AclIn),
            _ => None,
        };
        if let Some(logged) = entry {
            self.log.lock(|entries| entries.borrow_mut().push(logged));
        }
        let mut reader = packet;
        Ok(P::read_hci(raw.kind, &mut reader, rx)?)
    }

    fn write<P>(&self, tx: &P) -> impl Future<Output = Result<(), Self::Error>>
    where
        P: PacketToController,
    {
        let mut bytes = [0_u8; 3];
        // The opcode is all the log needs: a longer packet does not fit.
        _ = tx.write_hci(bytes.as_mut_slice());
        let [low, high, _] = bytes;
        let entry = match P::KIND {
            PacketKind::Cmd => Logged::Command(u16::from_le_bytes([low, high])),
            PacketKind::AclData | PacketKind::SyncData | PacketKind::Event | PacketKind::IsoData => Logged::AclOut,
        };
        self.log.lock(|entries| entries.borrow_mut().push(entry));
        self.hci.write(tx)
    }
}

/// What the application learned of a link besides its GATT requests.
#[derive(Debug, Eq, PartialEq)]
enum Seen {
    /// New lengths: transmit octets and time, receive octets and time.
    DataLength([u16; 4]),
    /// New connection parameters: interval and supervision timeout in
    /// microseconds, and peripheral latency.
    Params(u64, u64, u16),
    /// New PHYs: transmit and receive.
    Phy(PhyKind, PhyKind),
}

/// An ATT PDU from the central, received under the key generation `key`,
/// in two fragments when `split` octets of it go into the first. Returns
/// false if the link layer's queue is full.
fn att_in(shared: &Shared, att: &[u8], key: u32, split: Option<usize>) -> bool {
    let [len_low, len_high] = att.len().saturating_cast::<u16>().to_le_bytes();
    let [channel_low, channel_high] = ATT_CHANNEL.to_le_bytes();
    let mut pdu = [len_low, len_high, channel_low, channel_high].to_vec();
    pdu.extend_from_slice(att);
    let (first, rest) = pdu.split_at(split.map_or(pdu.len(), |octets| octets.saturating_add(4)).min(pdu.len()));
    shared.push_acl_in(Llid::Start, first, key)
        && (rest.is_empty() || shared.push_acl_in(Llid::Continuation, rest, key))
}

/// The ATT PDU of the L2CAP message the host queues for the air, once its
/// last fragment came, `None` before: `pdu` gathers the fragments, each of
/// which the central acknowledges.
fn att_out(shared: &Shared, pdu: &mut Vec<u8>) -> Option<Vec<u8>> {
    let AclOut { data, epoch: _, len, llid } = shared.next_acl_out()?;
    shared.acknowledged(1);
    assert_eq!(llid == Llid::Start, pdu.is_empty(), "a message starts with its first fragment");
    pdu.extend_from_slice(data.get(..usize::from(len)).unwrap_or_default());
    let (&[len_low, len_high, channel_low, channel_high], att) = pdu.split_first_chunk::<4>()?;
    let total = usize::from(u16::from_le_bytes([len_low, len_high]));
    if att.len() < total {
        return None;
    }
    assert_eq!(att.len(), total, "a fragment beyond the message");
    assert_eq!(u16::from_le_bytes([channel_low, channel_high]), ATT_CHANNEL, "a message on another channel");
    let whole = att.to_vec();
    pdu.clear();
    Some(whole)
}

/// The attribute server: one service with the open, the long and the
/// secret value.
fn attributes() -> (AttributeServer<'static, NoopRawMutex, DefaultPacketPool, 8, 1>, Handles) {
    let mut table: AttributeTable<'_, NoopRawMutex, 8> = AttributeTable::new();
    let mut service = table.add_service(Service::new(BluetoothUuid16::new(0x180F)));
    let open = service.add_characteristic_ro(BluetoothUuid16::new(0x2A00), &OPEN).build().handle;
    let long = service.add_characteristic_ro(BluetoothUuid16::new(0x2A24), &LONG).build().handle;
    let secret = service
        .add_characteristic_ro(BluetoothUuid16::new(0x2A19), &SECRET)
        .read_permission(PermissionLevel::EncryptionRequired)
        .build()
        .handle;
    service.build();
    (AttributeServer::new(table), Handles { long, open, secret })
}

/// The commands logged from index `from` on.
fn commands_from(log: &Log, from: usize) -> Vec<u16> {
    log.lock(|entries| {
        entries
            .borrow()
            .get(from..)
            .unwrap_or_default()
            .iter()
            .filter_map(|entry| if let Logged::Command(opcode) = *entry { Some(opcode) } else { None })
            .collect()
    })
}

/// Checks that every command was answered, and succeeded but the removal
/// of a peer the resolving list did not hold.
fn check_responses(log: &Log) {
    let responses: Vec<(u16, u8)> = log.lock(|entries| {
        entries
            .borrow()
            .iter()
            .filter_map(
                |entry| if let Logged::Response(opcode, status) = *entry { Some((opcode, status)) } else { None },
            )
            .collect()
    });
    let answered: Vec<u16> = responses.iter().map(|&(opcode, _)| opcode).collect();
    assert_eq!(answered, commands_from(log, 0), "not every command was answered in order");
    for (opcode, status) in responses {
        let expected = if opcode == LE_REMOVE_RESOLVING_LIST { UNKNOWN_CONNECTION } else { SUCCESS };
        assert_eq!(status, expected, "the status of {opcode:#06X}");
    }
}

/// Checks the advertising the link layer runs: our static random address,
/// the data, 160 ms and all channels, as `TrouBLE`'s default parameters
/// ask.
fn check_advertising(shared: &Shared) {
    let settings = assert_some!(shared.advertising(), "no advertising reached the link layer");
    assert!(settings.kind == Kind::ConnectableUndirected, "not connectable undirected advertising");
    assert_eq!(settings.address, Peer::new(OURS, true), "not our identity");
    assert_eq!(settings.own, Peer::new(OURS, true), "not our address on the air");
    let data = settings.data.get(..usize::from(settings.len));
    assert_eq!(data, Some(&ADV_DATA[..]), "not the advertising data");
    assert_eq!(settings.interval, 160_000, "not TrouBLE's interval");
    assert_eq!(settings.channel_map, 0b111, "not all channels");
}

/// Starts a link from `peer` on the air, resolved to `identity`, to our
/// address on the air of the advertising that runs, and reports it to the
/// host; false without advertising or room for the event.
fn connect(shared: &Shared, peer: Peer, identity: Option<Peer>) -> bool {
    let Some(settings) = shared.advertising() else { return false };
    shared.set_connected(true);
    let epoch = shared.set_info((peer, identity, settings.own, false), ConnectionParams::new(24, 0, 400), (0, false));
    shared.try_push_event(Event::Connected(epoch))
}

/// Ends the link with `reason`.
fn disconnect(shared: &Shared, reason: u8) -> bool {
    shared.set_connected(false);
    shared.try_push_event(Event::Disconnected(reason))
}

/// An ATT Read Request of the attribute `handle`.
const fn read_request(handle: u16) -> [u8; 3] {
    let [low, high] = handle.to_le_bytes();
    [ATT_READ_REQUEST, low, high]
}

/// The central without a bond on its link: the MTU exchange, which the host
/// answers itself, a malformed fragment sequence, a refused write longer
/// than an ACL packet for the host, a read of the open value, of
/// the long one, which goes out in fragments of up to `ACL_MAX` octets, with a
/// request that came in two, a refused read of the secret one, and a key
/// request the host has no key for; then it ends the link.
fn stranger_central(bench: Bench<'_>) -> impl Future<Output = ()> {
    let Bench { handles, log: _, seen: _, shared } = bench;
    let [mtu_low, mtu_high] = MTU.to_le_bytes();
    let [secret_low, secret_high] = handles.secret.to_le_bytes();
    async move {
        let mut pdu = Vec::new();
        assert!(att_in(shared, &[ATT_MTU_REQUEST, mtu_low, mtu_high], 0, None), "the MTU request was not queued");
        let mtu = assert_some!(wait_for!(att_out(shared, &mut pdu)).await, "no MTU response");
        assert_eq!(mtu, [ATT_MTU_RESPONSE, mtu_low, mtu_high], "not the MTU asked for");
        // A continuation without a start, a start that the next start cuts
        // short, a PDU longer than the transport gathers and one longer than
        // its header announces: `TrouBLE` ends the link on the first two
        // (`host.rs` `handle_acl`), the transport drops them all, and the
        // read after them is served.
        let [open_low, open_high] = handles.open.to_le_bytes();
        let malformed: [(Llid, &[u8]); 6] = [
            (Llid::Continuation, &[ATT_READ_REQUEST, open_low, open_high]),
            (Llid::Start, &[3, 0, 4, 0, ATT_READ_REQUEST]),
            (Llid::Start, &[0x00, 0x03, 4, 0, ATT_READ_REQUEST]),
            (Llid::Continuation, &[open_low, open_high]),
            (Llid::Start, &[3, 0, 4, 0, ATT_READ_REQUEST, open_low]),
            (Llid::Continuation, &[open_high, 0]),
        ];
        for (llid, fragment) in malformed {
            let queued = wait_for!(shared.push_acl_in(llid, fragment, 0).then_some(())).await;
            assert_some!(queued, "the malformed fragment was not queued");
        }
        let drained = wait_for!((shared.acl_room() == ACL_IN_BUFFERS).then_some(())).await;
        assert_some!(drained, "the malformed fragments were not read");
        // A write of 300 octets, which the MTU allows: an L2CAP PDU longer
        // than the 255 octets of an ACL packet for the host, which gets it
        // in two and answers it.
        let mut write = [ATT_WRITE_REQUEST, open_low, open_high].to_vec();
        write.resize(303, 0x77);
        let mut long_pdu = (write.len().saturating_cast::<u16>()).to_le_bytes().to_vec();
        long_pdu.extend_from_slice(&ATT_CHANNEL.to_le_bytes());
        long_pdu.extend_from_slice(&write);
        for (index, fragment) in long_pdu.chunks(ACL_MAX).enumerate() {
            let llid = if index == 0 { Llid::Start } else { Llid::Continuation };
            let queued = wait_for!(shared.push_acl_in(llid, fragment, 0).then_some(())).await;
            assert_some!(queued, "the long write was not queued");
        }
        let refused_write = assert_some!(wait_for!(att_out(shared, &mut pdu)).await, "no answer to the long write");
        let expected_refusal = [ATT_ERROR, ATT_WRITE_REQUEST, open_low, open_high, ATT_WRITE_NOT_PERMITTED];
        assert_eq!(refused_write, expected_refusal, "the long write was not answered");
        assert!(att_in(shared, &read_request(handles.open), 0, None), "the read was not queued");
        let read = assert_some!(wait_for!(att_out(shared, &mut pdu)).await, "no read response");
        assert_eq!(read, [&[ATT_READ_RESPONSE][..], &OPEN].concat(), "not the open value");
        assert!(att_in(shared, &read_request(handles.long), 0, Some(1)), "the long read was not queued");
        let long_read = assert_some!(wait_for!(att_out(shared, &mut pdu)).await, "no long read response");
        assert_eq!(long_read, [&[ATT_READ_RESPONSE][..], &LONG].concat(), "not the long value");
        assert!(att_in(shared, &read_request(handles.secret), 0, None), "the read was not queued");
        let refused = assert_some!(wait_for!(att_out(shared, &mut pdu)).await, "no error response");
        let expected = [ATT_ERROR, ATT_READ_REQUEST, secret_low, secret_high, ATT_INSUFFICIENT_AUTHENTICATION];
        assert_eq!(refused, expected, "the secret value was not refused");
        assert!(shared.request_ltk([7; 8], [0x34, 0x12]), "the key request was not queued");
        let answer = assert_some!(wait_for!(shared.take_ltk()).await, "the key request was not answered");
        assert_eq!(answer, LtkAnswer::Missing, "a key without a bond");
        assert!(disconnect(shared, REMOTE_USER_TERMINATED), "the end was not queued");
    }
}

#[test]
fn trouble_initialises_advertises_serves_gatt_and_encrypts_with_its_bond() {
    let shared = Shared::new();
    let hci = Hci::<POOL>::sized(&shared);
    let (log, seen) = (Mutex::new(RefCell::new(Vec::new())), RefCell::new(Vec::new()));
    let controller: Controller<'_> = ExternalController::new(Recorder { hci: &hci, log: &log });
    let mut resources: HostResources<DefaultPacketPool, 1, 2> = HostResources::new();
    let stack = trouble_host::new(controller, &mut resources).set_random_address(Address::random(OURS)).build();
    let (mut runner, mut peripheral) = (stack.runner(), stack.peripheral());
    let (server, handles) = attributes();
    let bench = Bench { handles, log: &log, seen: &seen, shared: &shared };
    let script = async {
        // The runner's first command resets the link layer; its
        // initialisation runs to its end before the advertising commands,
        // which wait for it.
        assert_some!(wait_for!(shared.take_reset().then_some(())).await, "TrouBLE sent no Reset");
        shared.complete_reset();
        let advertiser = assert_ok!(advertise!(peripheral), "advertising did not start");
        assert_eq!(commands_from(&log, 0), [&INIT[..], &ADVERTISE].concat());
        let masks = hci.state.lock(|state| state.masks);
        assert_eq!(masks.connection(), Some(true));
        assert!(masks.le(super::LE_MASK_LTK_REQUEST) && masks.page1 & super::MASK_ENCRYPTION_CHANGE != 0);
        check_advertising(&shared);

        // A central without a bond.
        let first = log.lock(|entries| entries.borrow().len());
        assert!(connect(&shared, Peer::new(STRANGER, true), None));
        let link = assert_ok!(advertiser.accept().await, "the link was not accepted");
        assert_eq!((link.peer_address(), link.handle().raw()), (Address::random(STRANGER), 0));
        let gatt = assert_ok!(link.with_attribute_server(&server));
        let (reason, ()) = join(serve!(gatt, seen), stranger_central(bench)).await;
        assert_eq!(reason, REMOTE_USER_TERMINATED);
        drop(gatt);
        // Legacy advertising is disabled once the link is accepted, which
        // succeeds although the link layer stopped it with the connection.
        #[cfg(not(feature = "extended-advertising"))]
        assert_eq!(commands_from(&log, first), [LE_SET_ADV_ENABLE, LE_LTK_NEGATIVE_REPLY]);
        #[cfg(feature = "extended-advertising")]
        assert_eq!(commands_from(&log, first), [LE_LTK_NEGATIVE_REPLY]);

        // A bond with the central's identity and key: the host adds it to
        // the resolving list while it does not advertise.
        let bonded_at = log.lock(|entries| entries.borrow().len());
        let identity = Identity {
            addr: Address::new(AddrKind::PUBLIC, BdAddr::new(CENTRAL)),
            irk:  IdentityResolvingKey::new(CENTRAL_IRK),
        };
        let bond = BondInformation::new(identity, LongTermKey::new(LTK), SecurityLevel::Encrypted, true);
        assert_ok!(stack.add_bond_information(bond));
        let synced = wait_for!(commands_from(&log, bonded_at).ends_with(&RESOLVING_LIST_ADD).then_some(())).await;
        assert_some!(synced, "the resolving list was not synchronised: {:?}", commands_from(&log, bonded_at));
        let advertiser_again = assert_ok!(advertise!(peripheral), "advertising did not start again");
        assert_eq!(commands_from(&log, bonded_at), [&RESOLVING_LIST_ADD[..], &ADVERTISE].concat());
        check_advertising(&shared);
        // Listed with its key and the zero local key: we have no privacy.
        let settings = assert_some!(shared.advertising());
        let listed = settings.resolving.duplicate(Peer::new(CENTRAL, false), CENTRAL_IRK.to_le_bytes(), [0; 16]);
        assert_eq!((settings.resolution_enabled, listed), (true, Some(true)));

        // The bonded central, from a private address the link layer
        // resolved.
        let second = log.lock(|entries| entries.borrow().len());
        assert!(connect(&shared, Peer::new(CENTRAL_RPA, true), Some(Peer::new(CENTRAL, false))));
        let bonded = assert_ok!(advertiser_again.accept().await, "the bonded link was not accepted");
        let identity_address = Address::new(AddrKind::PUBLIC, BdAddr::new(CENTRAL));
        assert_eq!((bonded.peer_address(), bonded.handle().raw()), (identity_address, 1));
        let secure = assert_ok!(bonded.with_attribute_server(&server));
        let central = async {
            bonded_central!(bench, secure.raw());
            link_procedures!(bench, &stack, secure.raw());
        };
        let (bonded_reason, ()) = join(serve!(secure, seen), central).await;
        assert_eq!(bonded_reason, LOCAL_HOST_TERMINATED);
        let mut procedures = Vec::new();
        #[cfg(not(feature = "extended-advertising"))]
        procedures.push(LE_SET_ADV_ENABLE);
        procedures.extend_from_slice(&[LE_LTK_REPLY, READ_RSSI, LE_READ_PHY]);
        #[cfg(feature = "_nrf52")]
        procedures.push(LE_SET_PHY);
        #[cfg(feature = "data-length")]
        procedures.extend_from_slice(&[LE_READ_LOCAL_FEATURES, LE_SET_DATA_LENGTH]);
        procedures.push(DISCONNECT);
        assert_eq!(commands_from(&log, second), procedures);
    };
    let outcome = block_on(select(runner.run(), script));
    assert!(matches!(outcome, Either::Second(())), "the host stopped: {outcome:?}");
    check_responses(&log);
}

/// `TrouBLE`'s extended advertising with a timeout, and then with a number
/// of events: the link layer ends the set when the limit is reached, and
/// `accept()` ends with `TrouBLE`'s timeout, with no timer of the
/// application.
#[cfg(feature = "extended-advertising")]
#[test]
fn trouble_s_advertising_with_a_timeout_or_a_number_of_events_ends_accept() {
    use embassy_time::Instant;
    use trouble_host::Error;

    let shared = Shared::new();
    let hci = Hci::<POOL>::sized(&shared);
    let log = Mutex::new(RefCell::new(Vec::new()));
    let controller: Controller<'_> = ExternalController::new(Recorder { hci: &hci, log: &log });
    let mut resources: HostResources<DefaultPacketPool, 1, 2> = HostResources::new();
    let stack = trouble_host::new(controller, &mut resources).set_random_address(Address::random(OURS)).build();
    let (mut runner, mut peripheral) = (stack.runner(), stack.peripheral());
    let length = Duration::from_millis(3);
    let script = async {
        assert_some!(wait_for!(shared.take_reset().then_some(())).await, "TrouBLE sent no Reset");
        shared.complete_reset();
        let limits = [
            AdvertisementParameters { timeout: Some(Duration::from_millis(500)), ..AdvertisementParameters::default() },
            AdvertisementParameters { max_events: Some(2), ..AdvertisementParameters::default() },
        ];
        for params in limits {
            let mut handles = [AdvSet {
                adv_handle:         AdvHandle::new(0),
                duration:           HciDuration::from_u16(0),
                max_ext_adv_events: 0,
            }];
            let set = AdvertisementSet {
                params,
                data: Advertisement::ExtConnectableNonscannableUndirected { adv_data: &ADV_DATA },
                address: None,
            };
            let advertiser = assert_ok!(peripheral.advertise_ext(&[set], &mut handles).await, "no advertising");
            check_advertising(&shared);
            // The link layer's events: 100 ms apart from the first, until
            // the duration or the number of events ends the set.
            let first = Instant::from_secs(1);
            let mut end = None;
            for index in 0_u64..10 {
                let at = first.saturating_add(Duration::from_millis(index.saturating_mul(100)));
                let counted =
                    shared.begin_advertising_event(at, length).and_then(|run| shared.advertising_event_sent(run));
                if let Err(ended) = counted {
                    end = Some(ended);
                    break;
                }
            }
            assert!(shared.try_push_event(assert_some!(end, "the set did not end")));
            let patience = async {
                for _ in 0..PATIENCE {
                    yield_now().await;
                }
            };
            let accepted = select(advertiser.accept(), patience).await;
            assert!(matches!(accepted, Either::First(Err(Error::Timeout))), "accept() did not end with the set");
        }
    };
    let outcome = block_on(select(runner.run(), script));
    assert!(matches!(outcome, Either::Second(())), "the host stopped: {outcome:?}");
    check_responses(&log);
}

/// `TrouBLE`'s advertising set with an address of its own
/// (`AdvertisementSet::address`): the commands are those of any set, the set
/// goes out from that address, not from the stack's, with `TrouBLE`'s
/// `per-connection-address` the link's local address is the set's, and the
/// next set without an address goes out from the stack's again.
#[cfg(feature = "extended-advertising")]
#[test]
fn trouble_s_advertising_set_goes_out_from_its_own_address() {
    let shared = Shared::new();
    let hci = Hci::<POOL>::sized(&shared);
    let log = Mutex::new(RefCell::new(Vec::new()));
    let controller: Controller<'_> = ExternalController::new(Recorder { hci: &hci, log: &log });
    let mut resources: HostResources<DefaultPacketPool, 1, 2> = HostResources::new();
    let stack = trouble_host::new(controller, &mut resources).set_random_address(Address::random(OURS)).build();
    let (mut runner, mut peripheral) = (stack.runner(), stack.peripheral());
    let script = async {
        assert_some!(wait_for!(shared.take_reset().then_some(())).await, "TrouBLE sent no Reset");
        shared.complete_reset();
        let mut handles = [AdvSet {
            adv_handle:         AdvHandle::new(0),
            duration:           HciDuration::from_u16(0),
            max_ext_adv_events: 0,
        }];
        let set = AdvertisementSet {
            params:  AdvertisementParameters::default(),
            data:    Advertisement::ExtConnectableNonscannableUndirected { adv_data: &ADV_DATA },
            address: Some(BdAddr::new(SET_ADDRESS)),
        };
        let advertiser = assert_ok!(peripheral.advertise_ext(&[set], &mut handles).await, "no advertising");
        assert_eq!(commands_from(&log, 0), [&INIT[..], &ADVERTISE].concat());
        let settings = assert_some!(shared.advertising());
        let own = Peer::new(SET_ADDRESS, true);
        assert_eq!((settings.address, settings.own), (own, own), "not the set's address");
        assert!(connect(&shared, Peer::new(STRANGER, true), None));
        let link = assert_ok!(advertiser.accept().await, "the link was not accepted");
        assert_eq!(link.local_address(), Some(BdAddr::new(SET_ADDRESS)), "not the set's address");
        assert!(disconnect(&shared, REMOTE_USER_TERMINATED));
        drop(link);
        let again = assert_ok!(advertise!(peripheral), "advertising did not start again");
        check_advertising(&shared);
        drop(again);
    };
    let outcome = block_on(select(runner.run(), script));
    assert!(matches!(outcome, Either::Second(())), "the host stopped: {outcome:?}");
    check_responses(&log);
}
