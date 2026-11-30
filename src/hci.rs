//! The in-process HCI transport: the link layer as a Bluetooth controller
//! behind `bt-hci`'s [`Transport`] trait.
//!
//! [`Hci`] turns the HCI commands a host writes into calls of the typed link
//! API ([`crate::link::Link`]) and the link layer's events and received data
//! into HCI events and ACL packets, in their wire form (Core, Vol 4, Part E).
//! `bt-hci`'s `ExternalController` runs on top of it, and `TrouBLE`
//! (`trouble-host`) on top of that:
//!
//! ```ignore
//! static SHARED: link::Shared = link::Shared::new();
//! // The link layer task, in an interrupt executor:
//! //     nrf_ll::controller::run::<false>(&mut radio, &mut clock, &SHARED).await
//! let hci = nrf_ll::hci::Hci::new(&SHARED);
//! let controller: ExternalController<_, 4> = ExternalController::new(hci);
//! let stack = trouble_host::new(controller, &mut resources).set_random_address(address);
//! ```
//!
//! The controller is a peripheral with one link: it advertises, legacy or
//! with the feature `extended-advertising` extended (one set), accepts a
//! connection and serves it. Commands of the central and observer roles
//! (scanning, creating connections) are answered with Unknown HCI Command
//! (0x01), as by a controller built without them, so a host learns of them
//! from the status and from the supported commands. It has no public
//! address: Read `BD_ADDR` gives zero, and the host sets a static random
//! address with LE Set Random Address.
//!
//! # Received data
//!
//! The host gets each L2CAP PDU whole: the transport gathers the fragments
//! the link layer received, a start and its continuations, up to the length
//! the PDU's basic header announces, and only then hands the PDU over, in
//! ACL packets back to back, the first marked as the first of an
//! automatically flushable message, the rest as its continuations (Core,
//! Vol 4, Part E, 5.4.2). Each packet holds 251 octets, or up to 255, the
//! most `ExternalController` reads, if the host announced that much with
//! Host Buffer Size, as `TrouBLE` does; a PDU of up to that length goes in
//! one. The transport gathers PDUs of up to [`PDU_DEFAULT`] octets with
//! their header, or of the size [`Hci::sized`] was given: a host whose
//! ATT MTU or L2CAP MPS allows more than 251 octets, as `TrouBLE` with a
//! packet pool of more than 255 octets does, needs a transport of its
//! pool's size, or the longer PDUs are dropped and an ATT request among
//! them goes unanswered until the ATT timeout ends the bearer.
//!
//! What makes no PDU is dropped, and the link goes on: a start while a PDU
//! is gathered drops that PDU, a continuation without a start is dropped,
//! and so is a PDU longer than its header announces or than the transport
//! gathers. `TrouBLE` would end the link on a stray start or continuation
//! (`host.rs` `handle_acl`); Zephyr's host drops them as the transport does
//! (`conn.c` `bt_acl_recv`). Which channels a PDU may use stays the host's
//! to check.
//!
//! # Order and security
//!
//! The link layer queues events and received data separately
//! ([`crate::link`]). The transport merges them in the order HCI requires:
//! a connection complete event before the link's first data, a
//! disconnection complete event after its last, and an Encryption Change or
//! Encryption Key Refresh Complete exactly between the PDUs received before
//! the encryption (re)started and the PDUs received under its key. It tells
//! the two apart by the key generation the link layer stamps on each
//! fragment ([`crate::link::AclIn::key`]). A PDU whose fragments straddle an
//! encryption start or key refresh, which the specification allows, as the
//! central finishes only its current LL PDU before it starts the encryption
//! (Core, Vol 6, Part B, 5.1.3.1), counts as data of the earlier key: the
//! event waits until the PDU is complete, or until a start under the new
//! key or the link's end drops it, and the host gets the PDU before the
//! event, as nrf-ble's host took it. A host that checks each request
//! against the encryption state these events reported when it read the
//! request can therefore never take a write that came in unencrypted, or
//! under a key it has not yet authenticated, for one under the new key.
//!
//! `TrouBLE` does not check at that point: its receiver queues an ATT
//! request as it is and takes the Encryption Change at once (`host.rs`
//! `handle_acl`), and its attribute server checks the request against the
//! link's state when the application handles it (`attribute_server.rs`
//! `can_read`, `can_write`). A request the central sent before the
//! encryption started, still waiting for the application when the
//! encryption event came, is then served as an encrypted one, whatever the
//! order of the transport; the test `trouble_tests` shows it. Requests sent
//! during the procedure cannot be affected: from the central's `LL_ENC_REQ`
//! until the encryption started, the link layer ends a link whose central
//! sends data (Core, Vol 6, Part B, 5.1.3.1; `crate::connection`).
//!
//! Keys pass through as the link API takes them: the long term key of LE
//! Long Term Key Request Reply goes to the link layer, which overwrites it
//! once the session key is derived; the identity resolving keys of LE Add
//! Device To Resolving List go to the resolving list; the transport's own
//! copies, of the command, of each packet it reads out and of each PDU it
//! gathered, are overwritten after use. A key request the
//! host masked is answered negatively at once, and a central's connection
//! parameter request it masked is rejected with Unsupported Remote Feature
//! (0x1A), as Zephyr's controller does. A request that moves the anchor
//! points alone never reaches the host: the link layer accepts it (Core,
//! Vol 6, Part B, 5.1.7.2).
//!
//! # Flow control
//!
//! LE Read Buffer Size reports [`ACL_MAX`] octets and
//! [`ACL_OUT_BUFFERS`](crate::link::ACL_OUT_BUFFERS) packets: the link layer's queue towards the air. A packet counts as
//! completed (Number Of Completed Packets) once the central acknowledged
//! it, so a host that keeps to its credits always finds room in the queue.
//! There is no flow control towards the host: the link layer does not
//! acknowledge a packet from the central while its queue towards the host is
//! full, so the central sends it again later.
//!
//! One task reads ([`Transport::read`]) and the commands and data come one
//! at a time, as `ExternalController` issues them. The transport reports
//! one command packet allowed (`Num_HCI_Command_Packets` 1). It is the only
//! reader of the link layer: a firmware that uses it does not call
//! [`crate::link::Link::next`] or [`crate::link::Link::tx_room_changed`].

/// The commands.
mod command;
/// The embassy-crypto drivers.
#[cfg(feature = "embassy-crypto")]
mod drivers;
/// The events in their wire form.
mod event;
/// L2CAP reassembly towards the host.
mod reassembly;
#[cfg(test)] mod tests;
/// The transport under the real `TrouBLE` host. Its security manager draws
/// on embassy-crypto's random number driver, which the tests register in
/// software, without the feature `embassy-crypto` only: with it the driver
/// is the RNG peripheral, which the host the tests run on does not have.
#[cfg(test)]
mod trouble_tests;

#[cfg(feature = "extended-advertising")]
use crate::link::AdvLimit;
use crate::{
    advertiser::DATA_MAX,
    crypto,
    link::{ACL_MAX, AclIn, AdvParams, Epoch, Error as LinkError, Event, Link, Shared},
};
use bt_hci::{
    PacketKind,
    ReadHciError,
    transport::{PacketToController, PacketToHost, Transport},
};
use core::{
    convert::Infallible,
    error::Error as CoreError,
    fmt::{self, Display, Formatter, Write as FmtWrite},
    mem,
};
use embassy_futures::select::select;
use embassy_sync::{
    blocking_mutex::{Mutex, raw::PanicRawMutex},
    channel::Channel,
    signal::Signal,
};
use embedded_io::{Error as IoError, ErrorKind, ErrorType, Write, WriteFmtError};
use event::{EVENT_MAX, Packet};
use reassembly::{HOST_PACKET_MAX, Reassembly};

/// The longest L2CAP PDU, with its basic header, that [`Hci::new`] gathers.
///
/// 255 octets are enough for `TrouBLE`'s packet pools of up to 255 octets,
/// its default among them. A host with a larger pool takes a transport of
/// [`Hci::sized`] with its pool's size.
pub const PDU_DEFAULT: usize = 255;

/// The ACL data header: handle with flags, and length.
const ACL_HEADER_LEN: usize = 4;
/// Largest packet of the host's but extended advertising data: a command,
/// none longer than an event, or an ACL header with [`ACL_MAX`] octets.
const PACKET_MAX: usize =
    if EVENT_MAX > ACL_HEADER_LEN.strict_add(ACL_MAX) { EVENT_MAX } else { ACL_HEADER_LEN.strict_add(ACL_MAX) };
/// Largest packet for the host: an event, or an ACL header with
/// [`HOST_PACKET_MAX`] octets of data.
const READ_MAX: usize = if EVENT_MAX > ACL_HEADER_LEN.strict_add(HOST_PACKET_MAX) {
    EVENT_MAX
} else {
    ACL_HEADER_LEN.strict_add(HOST_PACKET_MAX)
};
/// Largest command the controller takes: LE Set Extended Advertising Data
/// with an opcode and length (3), its fixed parameters (4) and 251 octets
/// (Core, Vol 4, Part E, 7.8.54), which Zephyr's controller takes whole
/// (`hci.c` `le_set_ext_adv_data`). Every other command fits in
/// [`PACKET_MAX`].
#[cfg(feature = "extended-advertising")]
const COMMAND_MAX: usize = 3 + 4 + 251;
/// Largest packet from the host: a command, or an ACL header with
/// [`ACL_MAX`] octets.
#[cfg(feature = "extended-advertising")]
const WRITE_MAX: usize = if COMMAND_MAX > PACKET_MAX { COMMAND_MAX } else { PACKET_MAX };
/// Largest packet from the host: every command fits in [`PACKET_MAX`]
/// without extended advertising.
#[cfg(not(feature = "extended-advertising"))]
const WRITE_MAX: usize = PACKET_MAX;
/// The connection handle in the first two octets of an ACL packet.
const HANDLE_MASK: u16 = 0x0FFF;
/// Highest connection handle (Core, Vol 4, Part E, 5.4.2).
const HANDLE_MAX: u16 = 0x0EFF;
/// Packet boundary flag: a continuing fragment.
const PB_CONTINUING: u16 = 0b01;
/// Packet boundary flag towards the host: the first fragment of an L2CAP
/// message, automatically flushable.
const PB_FIRST_FLUSHABLE: u16 = 0b10;

/// Status: success.
const SUCCESS: u8 = 0x00;
/// Status: Unknown HCI Command.
const UNKNOWN_COMMAND: u8 = 0x01;
/// Status: Unknown Connection Identifier.
const UNKNOWN_CONNECTION: u8 = 0x02;
/// Status: Memory Capacity Exceeded.
const MEMORY_FULL: u8 = 0x07;
/// Status: Command Disallowed.
const DISALLOWED: u8 = 0x0C;
/// Status: Unsupported Feature or Parameter Value.
const UNSUPPORTED: u8 = 0x11;
/// Status: Invalid HCI Command Parameters.
const INVALID_PARAMETERS: u8 = 0x12;
/// Status: Unsupported Remote Feature.
const UNSUPPORTED_REMOTE: u8 = 0x1A;
/// Status: Unspecified Error.
const UNSPECIFIED: u8 = 0x1F;
/// Status: Advertising Timeout.
const ADVERTISING_TIMEOUT: u8 = 0x3C;
/// Status: Limit Reached.
#[cfg(feature = "extended-advertising")]
const LIMIT_REACHED: u8 = 0x43;

/// Event mask: Disconnection Complete.
const MASK_DISCONNECTION: u64 = 1 << 4;
/// Event mask: Encryption Change (v1).
const MASK_ENCRYPTION_CHANGE: u64 = 1 << 7;
/// Event mask: Read Remote Version Information Complete.
const MASK_REMOTE_VERSION: u64 = 1 << 11;
/// Event mask: Data Buffer Overflow.
const MASK_DATA_BUFFER_OVERFLOW: u64 = 1 << 25;
/// Event mask: Encryption Key Refresh Complete.
const MASK_KEY_REFRESH: u64 = 1 << 47;
/// Event mask: LE Meta event.
const MASK_LE_META: u64 = 1 << 61;
/// The event mask after a reset (Core, Vol 4, Part E, 7.3.1).
const MASK_DEFAULT: u64 = 0x0000_1FFF_FFFF_FFFF;
/// Event mask page 2: Authenticated Payload Timeout Expired.
const MASK2_PAYLOAD_TIMEOUT: u64 = 1 << 23;
/// LE event mask: LE Connection Complete.
const LE_MASK_CONNECTION: u64 = 1 << 0;
/// LE event mask: LE Connection Update Complete.
const LE_MASK_CONNECTION_UPDATE: u64 = 1 << 2;
/// LE event mask: LE Read Remote Features Complete.
const LE_MASK_REMOTE_FEATURES: u64 = 1 << 3;
/// LE event mask: LE Long Term Key Request.
const LE_MASK_LTK_REQUEST: u64 = 1 << 4;
/// LE event mask: LE Remote Connection Parameter Request.
const LE_MASK_PARAMS_REQUEST: u64 = 1 << 5;
/// LE event mask: LE Data Length Change.
const LE_MASK_DATA_LENGTH: u64 = 1 << 6;
/// LE event mask: LE Enhanced Connection Complete (v1).
const LE_MASK_ENHANCED_CONNECTION: u64 = 1 << 9;
/// LE event mask: LE PHY Update Complete.
const LE_MASK_PHY_UPDATE: u64 = 1 << 11;
/// LE event mask: LE Advertising Set Terminated.
#[cfg(feature = "extended-advertising")]
const LE_MASK_SET_TERMINATED: u64 = 1 << 17;
/// The LE event mask after a reset (Core, Vol 4, Part E, 7.8.1).
const LE_MASK_DEFAULT: u64 = 0x1F;

/// Why the transport failed. It does not fail on its own: the only error is
/// a packet the host's buffer cannot take, which `bt-hci` reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ReadError(ReadHciError<Infallible>);

impl From<ReadHciError<Infallible>> for ReadError {
    #[inline]
    fn from(error: ReadHciError<Infallible>) -> Self { Self(error) }
}

impl IoError for ReadError {
    #[inline]
    fn kind(&self) -> ErrorKind { IoError::kind(&self.0) }
}

impl Display for ReadError {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result { Display::fmt(&self.0, f) }
}

impl CoreError for ReadError {
    #[inline]
    fn cause(&self) -> Option<&dyn CoreError> { self.source() }

    #[inline]
    fn description(&self) -> &'static str { "HCI packet does not fit the buffer" }

    #[inline]
    fn source(&self) -> Option<&(dyn CoreError + 'static)> { Some(&self.0) }
}

/// Advertising data or scan response data as the host set it.
#[derive(Clone, Copy)]
struct Data {
    /// The octets.
    bytes: [u8; DATA_MAX],
    /// Octets used.
    len:   usize,
}

impl Data {
    /// No data.
    const EMPTY: Self = Self { bytes: [0; DATA_MAX], len: 0 };

    /// Appends `octets`, or returns false if they do not fit.
    const fn append(&mut self, octets: &[u8]) -> bool {
        let end = self.len.saturating_add(octets.len());
        let Some(target) = self.bytes.get_mut(self.len..end) else { return false };
        target.copy_from_slice(octets);
        self.len = end;
        true
    }

    /// The octets used.
    const fn get(&self) -> &[u8] { self.bytes.get(..self.len).unwrap_or_default() }
}

/// The link the host knows of.
#[derive(Clone, Copy)]
struct Current {
    /// The fragments the central had acknowledged when the host last
    /// learned of completed packets.
    acked:    u32,
    /// The link's epoch at the link API.
    epoch:    Epoch,
    /// Its connection handle.
    handle:   u16,
    /// The key generations whose encryption events the host received: data
    /// of a later generation waits for its event.
    keys:     u32,
    /// Whether the host learned of the link. A link whose connection
    /// complete event the host masked is never reported, nor its data and
    /// its end.
    reported: bool,
}

/// A writer that keeps the octets that fit its buffer and drops the rest:
/// a packet longer than any the controller takes keeps its header, and the
/// transport sees that its length field names more than it holds. A plain
/// slice would drop a whole write that does not fit (`embedded-io`'s
/// `write_all`), so a packet written in one go would arrive as zeros: a
/// command of opcode 0, an empty fragment for the handle 0.
struct Cut<'buffer>(&'buffer mut [u8]);

impl ErrorType for Cut<'_> {
    type Error = Infallible;
}

impl FmtWrite for Cut<'_> {
    #[inline]
    fn write_char(&mut self, c: char) -> fmt::Result { self.write_str(c.encode_utf8(&mut [0; 4])) }

    #[inline]
    fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> fmt::Result { fmt::write(self, args) }

    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let Ok(()) = Write::write_all(self, s.as_bytes());
        Ok(())
    }
}

impl Write for Cut<'_> {
    #[inline]
    fn flush(&mut self) -> Result<(), Self::Error> { Ok(()) }

    #[inline]
    fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        let fit = buf.len().min(self.0.len());
        if let (Some((head, tail)), Some(source)) = (mem::take(&mut self.0).split_at_mut_checked(fit), buf.get(..fit)) {
            head.copy_from_slice(source);
            self.0 = tail;
        }
        Ok(buf.len())
    }

    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        let Ok(_) = self.write(buf);
        Ok(())
    }

    #[inline]
    fn write_fmt(&mut self, fmt: fmt::Arguments<'_>) -> Result<(), WriteFmtError<Self::Error>> {
        fmt::write(self, fmt).map_err(|_error| WriteFmtError::FmtError)
    }
}

/// The three event masks.
#[derive(Clone, Copy)]
struct Masks {
    /// LE Set Event Mask.
    le:    u64,
    /// Set Event Mask.
    page1: u64,
    /// Set Event Mask Page 2.
    page2: u64,
}

impl Masks {
    /// The masks after a reset.
    const DEFAULT: Self = Self { le: LE_MASK_DEFAULT, page1: MASK_DEFAULT, page2: 0 };

    /// Whether the connection complete events are reported, and whether as
    /// the enhanced one.
    const fn connection(self) -> Option<bool> {
        if self.le(LE_MASK_ENHANCED_CONNECTION) {
            Some(true)
        } else if self.le(LE_MASK_CONNECTION) {
            Some(false)
        } else {
            None
        }
    }

    /// Whether the LE Meta event and the LE event `bit` are unmasked.
    const fn le(self, bit: u64) -> bool { self.page1 & MASK_LE_META != 0 && self.le & bit != 0 }
}

/// The transport's state, gathering L2CAP PDUs of up to `PDU` octets.
struct State<const PDU: usize> {
    /// The advertising data.
    adv_data:    Data,
    /// Whether the host enabled advertising.
    adv_enabled: bool,
    /// The advertising parameters, once set.
    adv_params:  Option<AdvParams>,
    /// A second event that one event of the link layer gave.
    extra:       Option<Packet>,
    /// The octets of ACL data the host announced it takes in one packet
    /// with Host Buffer Size, 0 before it did.
    host_acl:    u16,
    /// The link the host knows of, or the one it was not told of until it
    /// ends.
    link:        Option<Current>,
    /// The event masks.
    masks:       Masks,
    /// The handle the next link gets.
    next_handle: u16,
    /// Whether the host sent a packet beyond its credits since it last
    /// learned of one: Data Buffer Overflow.
    overflow:    bool,
    /// The L2CAP PDU gathered from the received fragments, or a complete
    /// one that waits for the host, possibly for its encryption event.
    rx:          Reassembly<PDU>,
    /// The scan response data.
    scan_data:   Data,
    /// The handle of the advertising set, once the host created it.
    #[cfg(feature = "extended-advertising")]
    set:         Option<u8>,
    /// An event taken from the link layer that waits for the data received
    /// before it.
    stash_event: Option<Event>,
}

impl<const PDU: usize> State<PDU> {
    /// Whether an encryption event waits for the rest of a PDU received
    /// before it: the reader then waits for a fragment, not for the events
    /// behind that one.
    const fn holds_event(&self) -> bool {
        let keys = if let Some(current) = self.link { current.keys } else { 0 };
        self.stash_event.is_some() && self.rx.gathers(keys)
    }

    /// The state after power-on or a reset.
    const fn new() -> Self {
        Self {
            adv_data: Data::EMPTY,
            adv_enabled: false,
            adv_params: None,
            extra: None,
            host_acl: 0,
            link: None,
            masks: Masks::DEFAULT,
            next_handle: 0,
            overflow: false,
            rx: Reassembly::new(),
            scan_data: Data::EMPTY,
            #[cfg(feature = "extended-advertising")]
            set: None,
            stash_event: None,
        }
    }

    /// Takes a fragment received on the link towards the PDU it belongs to.
    fn take(&mut self, acl: &AclIn) { self.rx.push(acl); }
}

/// What the transport reports next.
enum Output {
    /// The next packet of the complete PDU in [`State::rx`] for the link
    /// with the handle.
    Acl(u16),
    /// An event.
    Event(Packet),
}

/// The link layer as an HCI controller: see the module documentation. It
/// gathers L2CAP PDUs of up to `PDU` octets with their basic header for the
/// host, [`PDU_DEFAULT`] unless created with [`Hci::sized`].
///
/// Its state sits behind Embassy's `PanicRawMutex`, which holds no
/// interrupts off: the transport copies advertising data and received
/// fragments under its lock, which must never delay the link layer's
/// interrupt. It is used from thread mode, or from one executor; a lock
/// taken again from inside its own lock, or from an interrupt that preempts
/// it, panics.
pub struct Hci<'shared, const PDU: usize = PDU_DEFAULT> {
    /// The link API.
    link:      Link<'shared>,
    /// Command Complete and Command Status events for the host.
    responses: Channel<PanicRawMutex, Packet, 2>,
    /// The transport's state.
    state:     Mutex<PanicRawMutex, State<PDU>>,
    /// A command's response or an event of the transport's own waits: wakes
    /// the reader, which otherwise waits only on the link layer.
    written:   Signal<PanicRawMutex, ()>,
}

impl<'shared> Hci<'shared> {
    /// Creates the transport on the link layer's shared state, gathering
    /// L2CAP PDUs of up to [`PDU_DEFAULT`] octets for the host.
    ///
    /// The link layer task runs on the same [`Shared`]. A firmware creates
    /// one transport: it is the link layer's only reader.
    #[inline]
    #[must_use = "the transport is only created"]
    pub fn new(shared: &'shared Shared) -> Self { Self::sized(shared) }
}

impl<'shared, const PDU: usize> Hci<'shared, PDU> {
    /// Advertising ended without a connection, with `status`: the set's
    /// end with the completed events `events`.
    #[cfg(feature = "extended-advertising")]
    fn advertising_ended(&self, masks: Masks, status: u8, events: u8) -> Option<Packet> {
        let set = self.state.lock(|state| {
            state.adv_enabled = false;
            state.set
        });
        set.filter(|_| masks.le(LE_MASK_SET_TERMINATED)).map(|handle| event::set_terminated(status, handle, 0, events))
    }

    /// High duty cycle directed advertising ended without a connection: the
    /// connection complete event with Advertising Timeout, or with extended
    /// advertising the set's end.
    fn advertising_timeout(&self, masks: Masks) -> Option<Packet> {
        #[cfg(not(feature = "extended-advertising"))]
        {
            self.state.lock(|state| state.adv_enabled = false);
            masks.connection().map(|enhanced| event::connection_failed(ADVERTISING_TIMEOUT, enhanced))
        }
        #[cfg(feature = "extended-advertising")]
        self.advertising_ended(masks, ADVERTISING_TIMEOUT, 0)
    }

    /// Number Of Completed Packets for the fragments the central
    /// acknowledged since the host last learned of them.
    fn completed(&self) -> Option<Packet> {
        let acked = self.link.acked();
        let epoch = self.link.info().map(|info| info.epoch);
        self.state.lock(|state| {
            let current = state.link.as_mut().filter(|current| current.reported && Some(current.epoch) == epoch)?;
            let count = acked.wrapping_sub(current.acked);
            if count == 0 {
                return None;
            }
            let reported: u16 = count.saturating_cast();
            current.acked = current.acked.wrapping_add(u32::from(reported));
            Some(event::completed_packets(current.handle, reported))
        })
    }

    /// A central connected: the link gets the next handle, and the host the
    /// connection complete event, and with extended advertising the set's
    /// end. A link that ended before this event was read is reported all
    /// the same, and its end after it: the host learns that advertising
    /// stopped only from these events (Core, Vol 4, Part E, 7.7.65.1 and
    /// 7.8.9), as Zephyr's controller builds its connection complete event
    /// from the connection's node rather than from the live link (`hci.c`
    /// `le_conn_complete`).
    fn connected(&self, epoch: Epoch) -> Option<Packet> {
        let found = self.link.info_of(epoch);
        let acked = self.link.acked();
        let (masks, handle) = self.state.lock(|state| {
            let handle = state.next_handle;
            state.next_handle = if handle >= HANDLE_MAX { 0 } else { handle.saturating_add(1) };
            state.adv_enabled = false;
            // A link the host does not learn of, as it masked the connection
            // complete events, is not reported later either.
            let reported = found.is_some() && state.masks.connection().is_some();
            state.link = Some(Current { acked, epoch, handle, keys: 0, reported });
            (state.masks, handle)
        });
        let info = found?;
        // The set ended with the connection, whether or not the host hears
        // of the link: Advertising Set Terminated comes after the connection
        // complete event.
        #[cfg(feature = "extended-advertising")]
        self.state.lock(|state| {
            state.extra = state
                .set
                .filter(|_| masks.le(LE_MASK_SET_TERMINATED))
                .map(|set| event::set_terminated(SUCCESS, set, handle, 0));
        });
        let enhanced = masks.connection()?;
        Some(event::connection_complete(handle, &info, enhanced))
    }

    /// Encryption Change, or Encryption Key Refresh Complete for a key
    /// refresh, of the link with `handle`.
    ///
    /// Always the first version of Encryption Change, as Zephyr's controller
    /// sends it: the second adds only the key size, which is always 16 octets
    /// here, and `TrouBLE` handles the first alone, although it unmasks the
    /// second.
    fn encryption(masks: Masks, handle: u16, (on, refresh, status): (bool, bool, u8)) -> Option<Packet> {
        if refresh && status == SUCCESS {
            return (masks.page1 & MASK_KEY_REFRESH != 0).then(|| event::key_refresh(status, handle));
        }
        // As Zephyr: a link that did not come out encrypted without an
        // error of its own reports Unspecified Error.
        let reported = if status != SUCCESS || on { status } else { UNSPECIFIED };
        (masks.page1 & MASK_ENCRYPTION_CHANGE != 0).then(|| event::encryption_change(reported, handle, on))
    }

    /// The epoch of the link with `handle`, if the host knows of it.
    fn epoch(&self, handle: u16) -> Result<Epoch, u8> {
        self.state.lock(|state| {
            state
                .link
                .filter(|current| current.reported && current.handle == handle)
                .map(|current| current.epoch)
                .ok_or(UNKNOWN_CONNECTION)
        })
    }

    /// The event for the link layer's `received` event, if the host is to
    /// learn of it; answers what the host masked.
    fn event(&self, received: Event) -> Option<Packet> {
        let (masks, link) = self.state.lock(|state| (state.masks, state.link));
        if let Event::Connected(epoch) = received {
            return self.connected(epoch);
        }
        if received == Event::AdvertisingTimeout {
            return self.advertising_timeout(masks);
        }
        #[cfg(feature = "extended-advertising")]
        if let Event::AdvertisingLimit { events, limit, run: _ } = received {
            let status = match limit {
                AdvLimit::Duration => ADVERTISING_TIMEOUT,
                AdvLimit::Events => LIMIT_REACHED,
            };
            return self.advertising_ended(masks, status, events);
        }
        let Some(current) = link.filter(|known| known.reported) else {
            // A request of a link the host does not know of is refused at
            // once rather than left to the link layer's timeouts.
            if let Some(unknown) = link {
                match received {
                    Event::LtkRequest { ediv: _, rand: _ } => _ = self.link.ltk_reply(unknown.epoch, None),
                    #[cfg(feature = "extended-advertising")]
                    Event::AdvertisingLimit { events: _, limit: _, run: _ } => {},
                    Event::ParamsRequested(_) => {
                        _ = self.link.reply_params(unknown.epoch, Err(UNSUPPORTED_REMOTE));
                    },
                    Event::AdvertisingTimeout
                    | Event::Connected(_)
                    | Event::DataLength(_)
                    | Event::Disconnected(_)
                    | Event::Encryption { on: _, refresh: _, status: _ }
                    | Event::ParamsUpdated { params: _, status: _ }
                    | Event::PayloadTimeout
                    | Event::PhyUpdated { rx: _, status: _, tx: _ }
                    | Event::RemoteFeatures { features: _, status: _ }
                    | Event::RemoteVersion(_) => {},
                }
            }
            if matches!(received, Event::Disconnected(_)) {
                self.state.lock(|state| state.link = None);
            }
            return None;
        };
        let handle = current.handle;
        match received {
            Event::AdvertisingTimeout | Event::Connected(_) => None,
            #[cfg(feature = "extended-advertising")]
            Event::AdvertisingLimit { events: _, limit: _, run: _ } => None,
            Event::DataLength(lengths) => masks.le(LE_MASK_DATA_LENGTH).then(|| event::data_length(handle, lengths)),
            Event::Disconnected(reason) => {
                self.state.lock(|state| state.link = None);
                (masks.page1 & MASK_DISCONNECTION != 0).then(|| event::disconnection(handle, reason))
            },
            Event::Encryption { on, refresh, status } => Self::encryption(masks, handle, (on, refresh, status)),
            Event::LtkRequest { ediv, rand } => {
                if masks.le(LE_MASK_LTK_REQUEST) {
                    return Some(event::ltk_request(handle, rand, ediv));
                }
                // A host that does not want key requests has no keys.
                _ = self.link.ltk_reply(current.epoch, None);
                None
            },
            Event::ParamsRequested(range) => {
                if masks.le(LE_MASK_PARAMS_REQUEST) {
                    return Some(event::params_request(handle, [
                        range.interval_min,
                        range.interval_max,
                        range.latency,
                        range.timeout,
                    ]));
                }
                _ = self.link.reply_params(current.epoch, Err(UNSUPPORTED_REMOTE));
                None
            },
            Event::ParamsUpdated { params, status } => {
                masks.le(LE_MASK_CONNECTION_UPDATE).then(|| event::connection_update(status, handle, params))
            },
            Event::PayloadTimeout => (masks.page2 & MASK2_PAYLOAD_TIMEOUT != 0).then(|| event::payload_timeout(handle)),
            Event::PhyUpdated { rx, status, tx } => {
                masks.le(LE_MASK_PHY_UPDATE).then(|| event::phy_update(status, handle, tx, rx))
            },
            Event::RemoteFeatures { features, status } => {
                masks.le(LE_MASK_REMOTE_FEATURES).then(|| event::remote_features(status, handle, features))
            },
            Event::RemoteVersion(version) => {
                (masks.page1 & MASK_REMOTE_VERSION != 0).then(|| event::remote_version(handle, version))
            },
        }
    }

    /// Whether the link the host knows of still runs.
    fn link_runs(&self) -> bool {
        let epoch = self.link.info().map(|info| info.epoch);
        self.state.lock(|state| state.link.is_some_and(|current| Some(current.epoch) == epoch))
    }

    /// The next PDU or event in the order the module documentation gives, if
    /// one waits.
    fn next_ordered(&self) -> Option<Output> {
        loop {
            // A complete PDU goes first once its key generation was
            // announced: it is older than any event not yet reported.
            let ready = self.state.lock(|state| state.rx.ready(state.link.map_or(0, |current| current.keys)));
            if ready {
                if let Some(handle) = self.reported_handle() {
                    return Some(Output::Acl(handle));
                }
                // No link the host knows of: the PDU may belong to a link
                // whose connection event the link layer queued after its
                // fragments were taken. That event goes first.
                let Some(next) = self.link.try_event() else {
                    self.state.lock(|state| state.rx.clear());
                    continue;
                };
                self.state.lock(|state| state.stash_event = Some(next));
            }
            let taken = self.state.lock(|state| state.stash_event.take()).or_else(|| self.link.try_event());
            if let Some(next) = taken {
                let advances = matches!(next, Event::Encryption { on: true, refresh: _, status: SUCCESS });
                if advances && !self.state.lock(|state| state.rx.is_complete()) {
                    // Data received before the encryption event, under the
                    // previous key or none, goes first: the fragments that
                    // wait are gathered until one completes a PDU or none is
                    // left.
                    if let Some(acl) = self.link.try_acl() {
                        self.state.lock(|state| {
                            state.take(&acl);
                            state.stash_event = Some(next);
                        });
                        continue;
                    }
                    // A PDU it started is still gathered: the central
                    // finishes only its current LL PDU before it starts the
                    // encryption (Core, Vol 6, Part B, 5.1.3.1 and 5.1.3.2)
                    // and sends the rest under the new key. The event waits
                    // for it, so the host gets the PDU whole before it, as
                    // data of the earlier key. A link that ended sends no
                    // more: its PDU is dropped.
                    if self.state.lock(|state| state.rx.gathers(state.link.map_or(0, |current| current.keys))) {
                        if self.link_runs() {
                            self.state.lock(|state| state.stash_event = Some(next));
                            return None;
                        }
                        self.state.lock(|state| state.rx.clear());
                    }
                }
                self.state.lock(|state| {
                    if let Some(current) = state.link.as_mut().filter(|_| advances) {
                        current.keys = current.keys.saturating_add(1);
                    }
                    if matches!(next, Event::Disconnected(_)) {
                        // A PDU the link did not complete, or one of a key
                        // whose event never came: the link ended before the
                        // link layer could report it.
                        state.rx.clear();
                    }
                });
                if let Some(packet) = self.event(next) {
                    return Some(Output::Event(packet));
                }
                continue;
            }
            if self.state.lock(|state| state.rx.is_complete()) {
                // The PDU waits for the encryption event of its key. Should
                // the link have ended without one, nothing announces the
                // key: the PDU and the rest of the link's data are dropped,
                // so the link layer, which reports the end only once the
                // host read all data, is never held up.
                if self.link_runs() {
                    return None;
                }
                self.state.lock(|state| state.rx.clear());
                continue;
            }
            let acl = self.link.try_acl()?;
            self.state.lock(|state| state.take(&acl));
        }
    }

    /// What the host gets next, if anything waits: a command's response, a
    /// second event, completed packets, then the link layer's events and
    /// data in order.
    fn next_output(&self) -> Option<Output> {
        if let Ok(response) = self.responses.try_receive() {
            return Some(Output::Event(response));
        }
        if let Some(extra) = self.state.lock(|state| state.extra.take()) {
            return Some(Output::Event(extra));
        }
        // A masked overflow is forgotten all the same, as in Zephyr's
        // `data_buf_overflow` (`hci.c`).
        if self.state.lock(|state| mem::take(&mut state.overflow) && state.masks.page1 & MASK_DATA_BUFFER_OVERFLOW != 0)
        {
            return Some(Output::Event(event::buffer_overflow()));
        }
        if let Some(packet) = self.completed() {
            return Some(Output::Event(packet));
        }
        self.next_ordered()
    }

    /// The handle of the link received data belongs to, if the host knows of
    /// it.
    fn reported_handle(&self) -> Option<u16> {
        self.state.lock(|state| state.link.filter(|current| current.reported).map(|current| current.handle))
    }

    /// Clears the state after a reset: masks, advertising, the link, the
    /// host's buffer size, and the PDU gathered, which is overwritten.
    fn reset_state(&self) {
        self.state.lock(|state| {
            state.rx.clear();
            *state = State::new();
        });
        self.link.set_host_decides_params(true);
        while self.responses.try_receive().is_ok() {}
    }

    /// Creates the transport on the link layer's shared state, gathering
    /// L2CAP PDUs of up to `PDU` octets with their basic header for the
    /// host: at least the host's largest, which for `TrouBLE` is its packet
    /// pool's size (`PacketPool::MTU`). A longer PDU is dropped.
    ///
    /// The link layer task runs on the same [`Shared`]. A firmware creates
    /// one transport: it is the link layer's only reader.
    #[inline]
    #[must_use = "the transport is only created"]
    pub fn sized(shared: &'shared Shared) -> Self {
        let link = Link::new(shared);
        // A central's connection parameter requests that change parameters
        // go to the host, which answers them, or has them rejected by
        // masking their event.
        link.set_host_decides_params(true);
        Self { link, responses: Channel::new(), state: Mutex::new(State::new()), written: Signal::new() }
    }

    /// Takes one ACL packet from the host: the fragment goes to the link
    /// layer for the link the handle names. A packet for a link that ended,
    /// or of a length the controller did not announce, is dropped.
    ///
    /// A host that keeps to its credits always finds room: the queue holds as
    /// many fragments as LE Read Buffer Size announced, and a fragment counts
    /// as completed only once the central acknowledged it. A packet beyond
    /// the credits is dropped and reported with Data Buffer Overflow (Core,
    /// Vol 4, Part E, 7.7.26).
    fn write_acl(&self, packet: &[u8]) {
        let Some((&header, data)) = packet.split_first_chunk::<ACL_HEADER_LEN>() else { return };
        let [first, second, low, high] = header;
        let raw = u16::from_le_bytes([first, second]);
        let len = usize::from(u16::from_le_bytes([low, high]));
        let Some(payload) = data.get(..len) else { return };
        let Ok(epoch) = self.epoch(raw & HANDLE_MASK) else { return };
        let start = (raw >> 12_u16) & 0b11 != PB_CONTINUING;
        if self.link.try_send(epoch, start, payload) == Err(LinkError::Full) {
            self.state.lock(|state| state.overflow = true);
            self.written.signal(());
        }
    }
}

impl<const PDU: usize> ErrorType for Hci<'_, PDU> {
    type Error = ReadError;
}

impl<const PDU: usize> Transport for Hci<'_, PDU> {
    #[inline]
    async fn read<'buffer, P>(&self, rx: &'buffer mut [u8]) -> Result<P, Self::Error>
    where
        P: PacketToHost<'buffer>,
    {
        let output = loop {
            if let Some(next) = self.next_output() {
                break next;
            }
            // An encryption event that waits for the rest of a PDU must not
            // wake the reader for the events queued behind it: it waits for
            // that fragment, or for the link's end, which frees the room
            // towards the air.
            let (acl, events) = self.state.lock(|state| (!state.rx.is_complete(), !state.holds_event()));
            _ = select(self.link.output_changed(acl, events), self.written.wait()).await;
        };
        let mut bytes = [0_u8; READ_MAX];
        let (kind, len) = match output {
            Output::Event(packet) => {
                let octets = packet.bytes();
                bytes.get_mut(..octets.len()).unwrap_or_default().copy_from_slice(octets);
                (PacketKind::Event, octets.len())
            },
            Output::Acl(handle) => {
                // The PDU's first packet starts an automatically flushable
                // message, as the link layer receives no other; the rest
                // continue it.
                let end = self.state.lock(|state| {
                    let (start, octets) = state.rx.next_packet(state.host_acl).unwrap_or_default();
                    let boundary = if start { PB_FIRST_FLUSHABLE } else { PB_CONTINUING };
                    let [first, second] = (handle | (boundary << 12_u16)).to_le_bytes();
                    let [low, high] = octets.len().saturating_cast::<u16>().to_le_bytes();
                    let packet_end = ACL_HEADER_LEN.saturating_add(octets.len());
                    if let Some((head, body)) =
                        bytes.get_mut(..packet_end).and_then(|target| target.split_first_chunk_mut::<ACL_HEADER_LEN>())
                    {
                        *head = [first, second, low, high];
                        body.copy_from_slice(octets);
                    }
                    // Handed over: once the last packet is, the gathered
                    // copy is overwritten.
                    let handed = octets.len();
                    state.rx.handed(handed);
                    packet_end
                });
                (PacketKind::AclData, end)
            },
        };
        let mut reader = bytes.get(..len).unwrap_or_default();
        let packet = P::read_hci(kind, &mut reader, rx);
        // The copy may hold data the link received encrypted.
        crypto::wipe(&mut bytes);
        Ok(packet?)
    }

    #[inline]
    fn write<P>(&self, tx: &P) -> impl Future<Output = Result<(), Self::Error>>
    where
        P: PacketToController,
    {
        // The packet is copied before the future starts, so the future does
        // not hold the host's packet. A packet longer than any the
        // controller takes is cut: its length field then names more than it
        // holds, and it is refused or dropped.
        let mut bytes = [0_u8; WRITE_MAX];
        let size = tx.size().min(WRITE_MAX);
        if let Some(buffer) = bytes.get_mut(..size) {
            _ = tx.write_hci(Cut(buffer));
        }
        let kind = P::KIND;
        async move {
            let packet = bytes.get(..size).unwrap_or_default();
            match kind {
                PacketKind::Cmd => {
                    let Some((&[low, high, len], rest)) = packet.split_first_chunk::<3>() else { return Ok(()) };
                    let opcode = u16::from_le_bytes([low, high]);
                    // The parameters are as many octets as the length octet
                    // names (Core, Vol 4, Part E, 5.4.1). A packet without
                    // its header names no opcode to answer, and is dropped as
                    // Zephyr's controller drops it (`hci.c` `hci_cmd_handle`).
                    if let Some(response) = self.command(opcode, rest.get(..usize::from(len))).await {
                        self.responses.send(response).await;
                        self.written.signal(());
                    }
                },
                PacketKind::AclData => self.write_acl(packet),
                PacketKind::SyncData | PacketKind::Event | PacketKind::IsoData => {},
            }
            // The copy holds the keys of LE Long Term Key Request Reply, LE
            // Add Device To Resolving List and LE Encrypt.
            crypto::wipe(&mut bytes);
            Ok(())
        }
    }
}

/// The HCI status for a refusal of the link API.
const fn status(error: LinkError) -> u8 {
    match error {
        LinkError::Disallowed => DISALLOWED,
        LinkError::Full => MEMORY_FULL,
        LinkError::Gone => UNKNOWN_CONNECTION,
        LinkError::Invalid => INVALID_PARAMETERS,
        LinkError::Unsupported => UNSUPPORTED,
        LinkError::UnsupportedRemote => UNSUPPORTED_REMOTE,
    }
}
