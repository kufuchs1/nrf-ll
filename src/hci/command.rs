//! The HCI commands the controller serves, each mapped onto the link API.

#[cfg(feature = "extended-advertising")]
use super::MEMORY_FULL;
use super::{
    DISALLOWED,
    Data,
    Hci,
    INVALID_PARAMETERS,
    SUCCESS,
    UNKNOWN_COMMAND,
    UNSUPPORTED,
    event::{self, Packet},
    status,
};
#[cfg(feature = "extended-advertising")]
use crate::{advertiser::DATA_MAX, link::AdvLimits, radio::Phy};
use crate::{
    advertiser::{Kind, privacy::RESOLVING_LIST_SIZE},
    connection::{FEATURES, VERSION},
    crypto,
    link::{
        ACCEPT_LIST_SIZE,
        ACL_MAX,
        ACL_OUT_BUFFERS,
        ADV_INTERVAL_MAX,
        AdvParams,
        Error as LinkError,
        LENGTH_MAX,
        ParamRange,
    },
    pdu::{self, Peer},
    rng,
};

/// Disconnect.
const DISCONNECT: u16 = 0x0406;
/// Read Remote Version Information.
const READ_REMOTE_VERSION: u16 = 0x041D;
/// Set Event Mask.
const SET_EVENT_MASK: u16 = 0x0C01;
/// Reset.
const RESET: u16 = 0x0C03;
/// Set Controller To Host Flow Control.
const SET_FLOW_CONTROL: u16 = 0x0C31;
/// Host Buffer Size.
const HOST_BUFFER_SIZE: u16 = 0x0C33;
/// Host Number Of Completed Packets.
const HOST_COMPLETED_PACKETS: u16 = 0x0C35;
/// Set Event Mask Page 2.
const SET_EVENT_MASK_2: u16 = 0x0C63;
/// Read Authenticated Payload Timeout.
const READ_PAYLOAD_TIMEOUT: u16 = 0x0C7B;
/// Write Authenticated Payload Timeout.
const WRITE_PAYLOAD_TIMEOUT: u16 = 0x0C7C;
/// Read Local Version Information.
const READ_LOCAL_VERSION: u16 = 0x1001;
/// Read Local Supported Commands.
const READ_LOCAL_COMMANDS: u16 = 0x1002;
/// Read Local Supported Features.
const READ_LOCAL_FEATURES: u16 = 0x1003;
/// Read `BD_ADDR`.
const READ_BD_ADDR: u16 = 0x1009;
/// Read RSSI.
const READ_RSSI: u16 = 0x1405;
/// LE Set Event Mask.
const LE_SET_EVENT_MASK: u16 = 0x2001;
/// LE Read Buffer Size (v1).
const LE_READ_BUFFER_SIZE: u16 = 0x2002;
/// LE Read Local Supported Features Page 0.
const LE_READ_LOCAL_FEATURES: u16 = 0x2003;
/// LE Set Random Address.
const LE_SET_RANDOM_ADDRESS: u16 = 0x2005;
/// LE Set Advertising Parameters.
const LE_SET_ADV_PARAMS: u16 = 0x2006;
/// LE Read Advertising Physical Channel Tx Power.
const LE_READ_ADV_TX_POWER: u16 = 0x2007;
/// LE Set Advertising Data.
const LE_SET_ADV_DATA: u16 = 0x2008;
/// LE Set Scan Response Data.
const LE_SET_SCAN_DATA: u16 = 0x2009;
/// LE Set Advertising Enable.
const LE_SET_ADV_ENABLE: u16 = 0x200A;
/// LE Read Filter Accept List Size.
const LE_READ_ACCEPT_LIST_SIZE: u16 = 0x200F;
/// LE Clear Filter Accept List.
const LE_CLEAR_ACCEPT_LIST: u16 = 0x2010;
/// LE Add Device To Filter Accept List.
const LE_ADD_ACCEPT_LIST: u16 = 0x2011;
/// LE Remove Device From Filter Accept List.
const LE_REMOVE_ACCEPT_LIST: u16 = 0x2012;
/// LE Connection Update.
const LE_CONNECTION_UPDATE: u16 = 0x2013;
/// LE Read Remote Features Page 0.
const LE_READ_REMOTE_FEATURES: u16 = 0x2016;
/// LE Encrypt.
const LE_ENCRYPT: u16 = 0x2017;
/// LE Rand.
const LE_RAND: u16 = 0x2018;
/// LE Enable Encryption, which only a central sends: unknown here, as to a
/// Zephyr controller built without the central role, but answered with
/// Command Status as Zephyr answers an unknown command (`hci.c`).
const LE_ENABLE_ENCRYPTION: u16 = 0x2019;
/// LE Long Term Key Request Reply.
const LE_LTK_REPLY: u16 = 0x201A;
/// LE Long Term Key Request Negative Reply.
const LE_LTK_NEGATIVE_REPLY: u16 = 0x201B;
/// LE Read Supported States.
const LE_READ_STATES: u16 = 0x201C;
/// LE Remote Connection Parameter Request Reply.
const LE_PARAMS_REPLY: u16 = 0x2020;
/// LE Remote Connection Parameter Request Negative Reply.
const LE_PARAMS_NEGATIVE_REPLY: u16 = 0x2021;
/// LE Set Data Length.
const LE_SET_DATA_LENGTH: u16 = 0x2022;
/// LE Read Suggested Default Data Length.
const LE_READ_SUGGESTED_LENGTH: u16 = 0x2023;
/// LE Write Suggested Default Data Length.
const LE_WRITE_SUGGESTED_LENGTH: u16 = 0x2024;
/// LE Add Device To Resolving List.
const LE_ADD_RESOLVING_LIST: u16 = 0x2027;
/// LE Remove Device From Resolving List.
const LE_REMOVE_RESOLVING_LIST: u16 = 0x2028;
/// LE Clear Resolving List.
const LE_CLEAR_RESOLVING_LIST: u16 = 0x2029;
/// LE Read Resolving List Size.
const LE_READ_RESOLVING_LIST_SIZE: u16 = 0x202A;
/// LE Set Address Resolution Enable.
const LE_SET_RESOLUTION: u16 = 0x202D;
/// LE Set Resolvable Private Address Timeout.
const LE_SET_RPA_TIMEOUT: u16 = 0x202E;
/// LE Read Maximum Data Length.
const LE_READ_MAX_LENGTH: u16 = 0x202F;
/// LE Read PHY.
const LE_READ_PHY: u16 = 0x2030;
/// LE Set Default PHY.
const LE_SET_DEFAULT_PHY: u16 = 0x2031;
/// LE Set PHY.
const LE_SET_PHY: u16 = 0x2032;
/// LE Set Advertising Set Random Address.
#[cfg(feature = "extended-advertising")]
const LE_SET_SET_ADDRESS: u16 = 0x2035;
/// LE Set Extended Advertising Parameters (v1).
#[cfg(feature = "extended-advertising")]
const LE_SET_EXT_ADV_PARAMS: u16 = 0x2036;
/// LE Set Extended Advertising Data.
#[cfg(feature = "extended-advertising")]
const LE_SET_EXT_ADV_DATA: u16 = 0x2037;
/// LE Set Extended Scan Response Data.
#[cfg(feature = "extended-advertising")]
const LE_SET_EXT_SCAN_DATA: u16 = 0x2038;
/// LE Set Extended Advertising Enable.
#[cfg(feature = "extended-advertising")]
const LE_SET_EXT_ADV_ENABLE: u16 = 0x2039;
/// LE Read Maximum Advertising Data Length.
#[cfg(feature = "extended-advertising")]
const LE_READ_MAX_ADV_LENGTH: u16 = 0x203A;
/// LE Read Number of Supported Advertising Sets.
#[cfg(feature = "extended-advertising")]
const LE_READ_SETS: u16 = 0x203B;
/// LE Remove Advertising Set.
#[cfg(feature = "extended-advertising")]
const LE_REMOVE_SET: u16 = 0x203C;
/// LE Clear Advertising Sets.
#[cfg(feature = "extended-advertising")]
const LE_CLEAR_SETS: u16 = 0x203D;
/// LE Set Privacy Mode.
const LE_SET_PRIVACY_MODE: u16 = 0x204E;
/// LE Read Buffer Size (v2), with the isochronous buffers.
const LE_READ_BUFFER_SIZE_2: u16 = 0x2060;

/// Status: Unknown Advertising Identifier.
#[cfg(feature = "extended-advertising")]
const UNKNOWN_SET: u8 = 0x42;
/// The LMP features of an LE only controller: BR/EDR Not Supported (bit 37)
/// and LE Supported (Controller) (bit 38).
const LMP_FEATURES: [u8; 8] = [0, 0, 0, 0, 0x60, 0, 0, 0];
/// The link layer's features as the host learns them: with LL Privacy (bit
/// 6), which the controller has (the resolving list and address
/// resolution) but which is not exchanged with the central, as Zephyr masks
/// it from its feature exchange (`LL_FEAT_BIT_MASK_VALID`).
const HOST_FEATURES: [u8; 8] = {
    let mut features = FEATURES;
    features[0] |= 0x40;
    features
};
/// The supported states (Core, Vol 4, Part E, 7.8.27): one at a time, never
/// two together. Legacy advertising: non-connectable (bit 0), scannable (1),
/// connectable (2) and high duty cycle directed advertising (3); extended
/// advertising: connectable alone. Low duty cycle directed advertising (29)
/// and the peripheral's connection state (7) with either.
const STATES: u64 = if cfg!(feature = "extended-advertising") {
    (1 << 2_u32) | (1 << 7_u32) | (1 << 29_u32)
} else {
    0x0F | (1 << 7_u32) | (1 << 29_u32)
};
/// HCI and LMP subversion.
const SUBVERSION: [u8; 2] = [0, 0];
/// Own address type: random.
const OWN_RANDOM: u8 = 0x01;
/// Own address type: resolvable private address, falling back to the public
/// address, which the controller does not have and so treats as
/// [`OWN_PRIVATE_RANDOM`].
const OWN_PRIVATE_PUBLIC: u8 = 0x02;
/// Own address type: resolvable private address, falling back to the
/// random address.
const OWN_PRIVATE_RANDOM: u8 = 0x03;

/// The supported commands: (octet, bit) of each in Read Local Supported
/// Commands (Core, Vol 4, Part E, 6.27), in the order of the table.
const COMMANDS: &[(usize, u8)] = &[
    (0, 5),  // Disconnect
    (2, 7),  // Read Remote Version Information
    (5, 6),  // Set Event Mask
    (5, 7),  // Reset
    (10, 5), // Set Controller To Host Flow Control
    (10, 6), // Host Buffer Size
    (10, 7), // Host Number Of Completed Packets
    (14, 3), // Read Local Version Information
    (14, 5), // Read Local Supported Features
    (15, 1), // Read BD_ADDR
    (15, 5), // Read RSSI
    (22, 2), // Set Event Mask Page 2
    (25, 0), // LE Set Event Mask
    (25, 1), // LE Read Buffer Size
    (25, 2), // LE Read Local Supported Features
    (25, 4), // LE Set Random Address
    (26, 6), // LE Read Filter Accept List Size
    (26, 7), // LE Clear Filter Accept List
    (27, 0), // LE Add Device To Filter Accept List
    (27, 1), // LE Remove Device From Filter Accept List
    (27, 2), // LE Connection Update
    (27, 5), // LE Read Remote Features
    (27, 6), // LE Encrypt
    (27, 7), // LE Rand
    (28, 1), // LE Long Term Key Request Reply
    (28, 2), // LE Long Term Key Request Negative Reply
    (28, 3), // LE Read Supported States
    (32, 4), // Read Authenticated Payload Timeout
    (32, 5), // Write Authenticated Payload Timeout
    (33, 4), // LE Remote Connection Parameter Request Reply
    (33, 5), // LE Remote Connection Parameter Request Negative Reply
    (33, 6), // LE Set Data Length
    (33, 7), // LE Read Suggested Default Data Length
    (34, 0), // LE Write Suggested Default Data Length
    (34, 3), // LE Add Device To Resolving List
    (34, 4), // LE Remove Device From Resolving List
    (34, 5), // LE Clear Resolving List
    (34, 6), // LE Read Resolving List Size
    (35, 1), // LE Set Address Resolution Enable
    (35, 2), // LE Set Resolvable Private Address Timeout
    (35, 3), // LE Read Maximum Data Length
    (35, 4), // LE Read PHY
    (35, 5), // LE Set Default PHY
    (35, 6), // LE Set PHY
    (39, 2), // LE Set Privacy Mode
    (41, 5), // LE Read Buffer Size v2
];
/// The advertising commands of legacy advertising.
#[cfg(not(feature = "extended-advertising"))]
const ADV_COMMANDS: &[(usize, u8)] = &[
    (25, 5), // LE Set Advertising Parameters
    (25, 6), // LE Read Advertising Physical Channel Tx Power
    (25, 7), // LE Set Advertising Data
    (26, 0), // LE Set Scan Response Data
    (26, 1), // LE Set Advertising Enable
];
/// The advertising commands of extended advertising.
#[cfg(feature = "extended-advertising")]
const ADV_COMMANDS: &[(usize, u8)] = &[
    (36, 1), // LE Set Advertising Set Random Address
    (36, 2), // LE Set Extended Advertising Parameters
    (36, 3), // LE Set Extended Advertising Data
    (36, 4), // LE Set Extended Scan Response Data
    (36, 5), // LE Set Extended Advertising Enable
    (36, 6), // LE Read Maximum Advertising Data Length
    (36, 7), // LE Read Number of Supported Advertising Sets
    (37, 0), // LE Remove Advertising Set
    (37, 1), // LE Clear Advertising Sets
];
/// Read Local Supported Commands' bit field.
const SUPPORTED_COMMANDS: [u8; 64] = supported_commands();

/// A command's parameters, read front to back. A command with fewer
/// parameters than it needs is refused with Invalid HCI Command Parameters.
struct Params<'params>(&'params [u8]);

impl Params<'_> {
    /// The next `N` octets.
    const fn array<const N: usize>(&mut self) -> Result<[u8; N], u8> {
        let (&array, rest) = self.0.split_first_chunk::<N>().ok_or(INVALID_PARAMETERS)?;
        self.0 = rest;
        Ok(array)
    }

    /// The next address with its type, public (0) or random (1).
    fn peer(&mut self) -> Result<Peer, u8> {
        let kind = self.u8()?;
        let address = self.array::<6>()?;
        if kind > 1 {
            return Err(INVALID_PARAMETERS);
        }
        Ok(Peer::new(address, kind == 1))
    }

    /// The next 16-bit value.
    fn u16(&mut self) -> Result<u16, u8> { self.array::<2>().map(u16::from_le_bytes) }

    /// The next 64-bit value.
    fn u64(&mut self) -> Result<u64, u8> { self.array::<8>().map(u64::from_le_bytes) }

    /// The next octet.
    fn u8(&mut self) -> Result<u8, u8> { self.array::<1>().map(|[octet]| octet) }
}

impl<const PDU: usize> Hci<'_, PDU> {
    /// Runs a legacy advertising command.
    #[cfg(not(feature = "extended-advertising"))]
    fn advertising(&self, opcode: u16, params: &mut Params<'_>) -> Result<Packet, u8> {
        match opcode {
            LE_SET_ADV_PARAMS => {
                let interval_min = params.u16()?;
                let interval_max = params.u16()?;
                let kind = Kind::from_hci(params.u8()?).ok_or(INVALID_PARAMETERS)?;
                let private = own_private(params.u8()?)?;
                let peer = params.peer()?;
                let (channel_map, filter_policy) = (params.u8()?, params.u8()?);
                // Parameters out of range are refused here, not first at the
                // enable, as in Zephyr's `le_set_adv_param` (`hci.c`; Core,
                // Vol 4, Part E, 7.8.5). The maximum is not kept: advertising
                // runs at the minimum.
                if !kind.is_high_duty() && (interval_min > interval_max || interval_max > ADV_INTERVAL_MAX) {
                    return Err(INVALID_PARAMETERS);
                }
                let adv = AdvParams::new(kind)
                    .interval(interval_min)
                    .channel_map(channel_map)
                    .filter_policy(filter_policy)
                    .peer(peer)
                    .private(private);
                if !adv.is_valid() {
                    return Err(INVALID_PARAMETERS);
                }
                self.state.lock(|state| {
                    if state.adv_enabled {
                        return Err(DISALLOWED);
                    }
                    state.adv_params = Some(adv);
                    Ok(done(opcode, SUCCESS))
                })
            },
            // Advertising always goes out at 0 dBm.
            LE_READ_ADV_TX_POWER => Ok(with_status(opcode, &[0])),
            LE_SET_ADV_DATA | LE_SET_SCAN_DATA => {
                let len = usize::from(params.u8()?);
                let octets = params.array::<31>()?;
                let mut data = Data::EMPTY;
                if !data.append(octets.get(..len).ok_or(INVALID_PARAMETERS)?) {
                    return Err(INVALID_PARAMETERS);
                }
                let (enabled, directed) = self.state.lock(|state| {
                    if opcode == LE_SET_ADV_DATA {
                        state.adv_data = data;
                    } else {
                        state.scan_data = data;
                    }
                    (state.adv_enabled, state.adv_params.is_some_and(|adv| adv.kind.is_directed()))
                });
                // Advertising that runs takes the new data at once. Directed
                // advertising sends none, so it only keeps it, as Zephyr's
                // ll_adv_data_set backs it up for ADV_DIRECT_IND (ull_adv.c).
                Ok(done(opcode, if enabled && !directed { self.update_data() } else { SUCCESS }))
            },
            LE_SET_ADV_ENABLE => match params.u8()? {
                0 => {
                    self.link.stop_advertising();
                    self.state.lock(|state| state.adv_enabled = false);
                    Ok(done(opcode, SUCCESS))
                },
                // Enabling advertising that runs succeeds and changes nothing,
                // as in Zephyr's ll_adv_enable without
                // CONFIG_BT_CTLR_ADV_ENABLE_STRICT (ull_adv.c): high duty
                // cycle directed advertising keeps the 1.28 s it started with
                // (Core, Vol 6, Part B, 4.4.2.4.3).
                1 => {
                    if self.state.lock(|state| state.adv_enabled) {
                        return Ok(done(opcode, SUCCESS));
                    }
                    Ok(done(opcode, self.start_advertising()))
                },
                _ => Err(INVALID_PARAMETERS),
            },
            _ => Err(UNKNOWN_COMMAND),
        }
    }

    /// Runs an extended advertising command. The controller has one
    /// advertising set, connectable, undirected or with the feature
    /// `directed-advertising` directed, without scan response data.
    #[cfg(feature = "extended-advertising")]
    fn advertising(&self, opcode: u16, params: &mut Params<'_>) -> Result<Packet, u8> {
        match opcode {
            LE_SET_EXT_ADV_PARAMS => self.set_params(opcode, params),
            // The set's own random address, of its PDUs with own address
            // type 0x01 and of those with 0x03 without a local key: not the
            // device's (LE Set Random Address). The set is connectable, so it
            // keeps its address while it advertises (Core, Vol 4, Part E,
            // 7.8.52).
            LE_SET_SET_ADDRESS => {
                self.known_set(params.u8()?)?;
                let address = params.array::<6>()?;
                Ok(done(opcode, status_of(self.link.set_identity(address))))
            },
            LE_SET_EXT_ADV_DATA => self.set_data(opcode, params),
            LE_SET_EXT_SCAN_DATA => {
                self.known_set(params.u8()?)?;
                let _operation = params.u8()?;
                let _fragments = params.u8()?;
                // The set's advertising is never scannable.
                if params.u8()? != 0 {
                    return Err(INVALID_PARAMETERS);
                }
                Ok(done(opcode, SUCCESS))
            },
            LE_SET_EXT_ADV_ENABLE => {
                let enable = params.u8()?;
                let count = params.u8()?;
                if enable == 0 && count == 0 {
                    self.link.stop_advertising();
                    self.state.lock(|state| state.adv_enabled = false);
                    return Ok(done(opcode, SUCCESS));
                }
                if count == 0 || enable > 1 {
                    return Err(INVALID_PARAMETERS);
                }
                if count > 1 {
                    return Err(MEMORY_FULL);
                }
                self.known_set(params.u8()?)?;
                let (duration, events) = (params.u16()?, params.u8()?);
                if enable == 0 {
                    self.link.stop_advertising();
                    self.state.lock(|state| state.adv_enabled = false);
                    return Ok(done(opcode, SUCCESS));
                }
                // The link layer ends the set after the duration or the
                // number of events, and an enable of the set that runs starts
                // both again (Core, Vol 4, Part E, 7.8.56), as in Zephyr's
                // `ll_adv_enable` (`ull_adv.c`). The rules for high duty cycle
                // directed advertising do not apply: the set has none.
                let limits = AdvLimits::NONE.duration(duration).max_events(events);
                Ok(done(opcode, self.start_advertising_by(|set, adv, _| self.link.advertise_limited(set, adv, limits))))
            },
            LE_READ_MAX_ADV_LENGTH => Ok(with_status(opcode, &DATA_MAX.saturating_cast::<u16>().to_le_bytes())),
            LE_READ_SETS => Ok(with_status(opcode, &[1])),
            LE_REMOVE_SET => {
                self.known_set(params.u8()?)?;
                self.clear_set(opcode)
            },
            LE_CLEAR_SETS => self.clear_set(opcode),
            // Legacy advertising commands besides the extended ones: the
            // specification refuses the mix with Command Disallowed (Core,
            // Vol 4, Part E, 3.1.1). Disabling, which a host sends when it
            // gives up on advertising, succeeds, as there is nothing to stop.
            LE_SET_ADV_ENABLE if params.u8()? == 0 => Ok(done(opcode, SUCCESS)),
            LE_SET_ADV_PARAMS | LE_READ_ADV_TX_POWER | LE_SET_ADV_DATA | LE_SET_SCAN_DATA | LE_SET_ADV_ENABLE => {
                Err(DISALLOWED)
            },
            _ => Err(UNKNOWN_COMMAND),
        }
    }

    /// Forgets the advertising set, unless it advertises, with its random
    /// address: a set created anew has none until the host gives it one,
    /// and its enable is refused with Invalid HCI Command Parameters until
    /// then (Core, Vol 4, Part E, 7.8.56).
    #[cfg(feature = "extended-advertising")]
    fn clear_set(&self, opcode: u16) -> Result<Packet, u8> {
        if self.state.lock(|state| state.adv_enabled) {
            return Err(DISALLOWED);
        }
        self.link.set_identity([0; 6]).map_err(status)?;
        self.state.lock(|state| {
            state.set = None;
            state.adv_params = None;
            state.adv_data = Data::EMPTY;
        });
        Ok(done(opcode, SUCCESS))
    }

    /// Runs the command `opcode` with `params` and returns its Command
    /// Complete or Command Status event; Host Number Of Completed Packets
    /// has none. A command whose length octet named more parameters than
    /// its packet holds, `None` for `params`, is not run: the host still
    /// gets its response, Invalid HCI Command Parameters for a command the
    /// controller serves and Unknown HCI Command for any other.
    pub(super) async fn command(&self, opcode: u16, params: Option<&[u8]>) -> Option<Packet> {
        if opcode == HOST_COMPLETED_PACKETS {
            return None;
        }
        let Some(octets) = params else {
            return Some(failed(opcode, if serves(opcode) { INVALID_PARAMETERS } else { UNKNOWN_COMMAND }));
        };
        if opcode == RESET {
            self.link.reset().await;
            self.reset_state();
            return Some(done(opcode, SUCCESS));
        }
        Some(self.run(opcode, &mut Params(octets)).unwrap_or_else(|failure| failed(opcode, failure)))
    }

    /// Refuses a handle other than the advertising set's.
    #[cfg(feature = "extended-advertising")]
    fn known_set(&self, handle: u8) -> Result<(), u8> {
        if self.state.lock(|state| state.set) == Some(handle) { Ok(()) } else { Err(UNKNOWN_SET) }
    }

    /// Runs an LE command of the controller and the link: buffers,
    /// features, addresses, the accept list, the connection's procedures and
    /// its keys.
    fn le(&self, opcode: u16, params: &mut Params<'_>) -> Result<Packet, u8> {
        match opcode {
            LE_READ_BUFFER_SIZE | LE_READ_BUFFER_SIZE_2 => {
                let [low, high] = ACL_MAX.saturating_cast::<u16>().to_le_bytes();
                let count: u8 = ACL_OUT_BUFFERS.saturating_cast();
                if opcode == LE_READ_BUFFER_SIZE {
                    Ok(event::command_complete(opcode, &[SUCCESS, low, high, count]))
                } else {
                    // No isochronous buffers.
                    Ok(event::command_complete(opcode, &[SUCCESS, low, high, count, 0, 0, 0]))
                }
            },
            LE_READ_LOCAL_FEATURES => Ok(with_status(opcode, &HOST_FEATURES)),
            LE_READ_STATES => Ok(with_status(opcode, &STATES.to_le_bytes())),
            // The device's random address is the address of legacy
            // advertising, which it cannot change while it runs (Core, Vol 4,
            // Part E, 7.8.4).
            #[cfg(not(feature = "extended-advertising"))]
            LE_SET_RANDOM_ADDRESS => {
                let address = params.array::<6>()?;
                Ok(done(opcode, status_of(self.link.set_identity(address))))
            },
            // With the extended advertising commands it is only the address
            // of scanning and initiating, which this controller has neither
            // of: the advertising set goes out from its own random address,
            // and keeps it, also while it advertises (Core, Vol 4, Part E,
            // 7.8.4 and 7.8.52), as in Zephyr's `ll_addr_set` (`ll_addr.c`)
            // and `adva_update` (`ull_adv.c`).
            #[cfg(feature = "extended-advertising")]
            LE_SET_RANDOM_ADDRESS => {
                _ = params.array::<6>()?;
                Ok(done(opcode, SUCCESS))
            },
            LE_READ_ACCEPT_LIST_SIZE => Ok(with_status(opcode, &[ACCEPT_LIST_SIZE.saturating_cast()])),
            LE_CLEAR_ACCEPT_LIST => Ok(done(opcode, status_of(self.link.accept_list_clear()))),
            LE_ADD_ACCEPT_LIST => {
                let peer = params.peer()?;
                Ok(done(opcode, status_of(self.link.accept_list_add(peer))))
            },
            LE_REMOVE_ACCEPT_LIST => {
                let peer = params.peer()?;
                Ok(done(opcode, status_of(self.link.accept_list_remove(peer))))
            },
            LE_CONNECTION_UPDATE => {
                let epoch = self.epoch(params.u16()?)?;
                let range = range(params)?;
                Ok(event::command_status(opcode, status_of(self.link.request_params(epoch, range))))
            },
            LE_READ_REMOTE_FEATURES => {
                let epoch = self.epoch(params.u16()?)?;
                Ok(event::command_status(opcode, status_of(self.link.read_remote_features(epoch))))
            },
            LE_ENCRYPT => Ok(encrypt(opcode, params)?),
            LE_RAND => {
                let mut random = [0; 8];
                rng::fill(&mut random);
                Ok(with_status(opcode, &random))
            },
            LE_LTK_REPLY => {
                let handle = params.u16()?;
                let epoch = match self.epoch(handle) {
                    Ok(epoch) => epoch,
                    Err(refusal) => return Ok(refused_for(opcode, refusal, handle)),
                };
                let mut key = params.array::<16>()?;
                let result = self.link.ltk_reply(epoch, Some(key));
                crypto::wipe(&mut key);
                Ok(done_for(opcode, status_of(result), handle))
            },
            LE_LTK_NEGATIVE_REPLY => {
                let handle = params.u16()?;
                let epoch = match self.epoch(handle) {
                    Ok(epoch) => epoch,
                    Err(refusal) => return Ok(refused_for(opcode, refusal, handle)),
                };
                Ok(done_for(opcode, status_of(self.link.ltk_reply(epoch, None)), handle))
            },
            LE_PARAMS_REPLY => {
                let handle = params.u16()?;
                let epoch = match self.epoch(handle) {
                    Ok(epoch) => epoch,
                    Err(refusal) => return Ok(refused_for(opcode, refusal, handle)),
                };
                let range = range(params)?;
                Ok(done_for(opcode, status_of(self.link.reply_params(epoch, Ok(range))), handle))
            },
            LE_PARAMS_NEGATIVE_REPLY => {
                let handle = params.u16()?;
                let epoch = match self.epoch(handle) {
                    Ok(epoch) => epoch,
                    Err(refusal) => return Ok(refused_for(opcode, refusal, handle)),
                };
                let reason = params.u8()?;
                Ok(done_for(opcode, status_of(self.link.reply_params(epoch, Err(reason))), handle))
            },
            _ => self.le_link(opcode, params),
        }
    }

    /// Runs an LE command of data length and privacy.
    fn le_link(&self, opcode: u16, params: &mut Params<'_>) -> Result<Packet, u8> {
        match opcode {
            LE_SET_DATA_LENGTH => {
                let handle = params.u16()?;
                let epoch = match self.epoch(handle) {
                    Ok(epoch) => epoch,
                    Err(refusal) => return Ok(refused_for(opcode, refusal, handle)),
                };
                let (octets, time) = (params.u16()?, params.u16()?);
                Ok(done_for(opcode, status_of(self.link.set_data_length(epoch, octets, time)), handle))
            },
            LE_READ_SUGGESTED_LENGTH => {
                let [octets, time] = self.link.suggested_length();
                let ([octets_low, octets_high], [time_low, time_high]) = (octets.to_le_bytes(), time.to_le_bytes());
                Ok(event::command_complete(opcode, &[SUCCESS, octets_low, octets_high, time_low, time_high]))
            },
            LE_WRITE_SUGGESTED_LENGTH => {
                let (octets, time) = (params.u16()?, params.u16()?);
                Ok(done(opcode, status_of(self.link.set_suggested_length(octets, time))))
            },
            LE_READ_MAX_LENGTH => {
                let [octets, time] = LENGTH_MAX;
                let ([octets_low, octets_high], [time_low, time_high]) = (octets.to_le_bytes(), time.to_le_bytes());
                Ok(event::command_complete(opcode, &[
                    SUCCESS,
                    octets_low,
                    octets_high,
                    time_low,
                    time_high,
                    octets_low,
                    octets_high,
                    time_low,
                    time_high,
                ]))
            },
            LE_ADD_RESOLVING_LIST => {
                // An identity address's kind, public or static random, whose
                // value is not limited (Core, Vol 4, Part E, 7.8.38; Zephyr's
                // `ll_rl_add` in `ull_filter.c` checks none): `TrouBLE` lists
                // the zero public address with only the local identity
                // resolving key, so that the link layer makes resolvable
                // private addresses before any bond exists.
                let peer = params.peer()?;
                if !pdu::identity_kind(peer) {
                    return Err(INVALID_PARAMETERS);
                }
                let mut peer_irk = params.array::<16>()?;
                let mut local_irk = params.array::<16>()?;
                let result = self.link.add_peer(peer, peer_irk, local_irk);
                crypto::wipe(&mut peer_irk);
                crypto::wipe(&mut local_irk);
                Ok(done(opcode, status_of(result)))
            },
            LE_REMOVE_RESOLVING_LIST => {
                let peer = params.peer()?;
                // A peer the resolving list does not hold is an unknown
                // identifier (Core, Vol 4, Part E, 7.8.39), as in Zephyr's
                // `ll_rl_remove` (`ull_filter.c`).
                let result = self.link.remove_peer(peer).map_err(|error| match error {
                    LinkError::Invalid => LinkError::Gone,
                    other @ (LinkError::Disallowed
                    | LinkError::Full
                    | LinkError::Gone
                    | LinkError::Unsupported
                    | LinkError::UnsupportedRemote) => other,
                });
                Ok(done(opcode, status_of(result)))
            },
            LE_CLEAR_RESOLVING_LIST => Ok(done(opcode, status_of(self.link.clear_peers()))),
            LE_READ_RESOLVING_LIST_SIZE => Ok(with_status(opcode, &[RESOLVING_LIST_SIZE.saturating_cast()])),
            LE_SET_RESOLUTION => {
                let enable = params.u8()?;
                if enable > 1 {
                    return Err(INVALID_PARAMETERS);
                }
                Ok(done(opcode, status_of(self.link.set_address_resolution(enable == 1))))
            },
            LE_SET_RPA_TIMEOUT => {
                let seconds = params.u16()?;
                Ok(done(opcode, status_of(self.link.set_rpa_timeout(seconds))))
            },
            LE_SET_PRIVACY_MODE => {
                let peer = params.peer()?;
                let mode = params.u8()?;
                if mode > 1 {
                    return Err(INVALID_PARAMETERS);
                }
                // A peer the resolving list does not hold is an unknown
                // identifier (Core, Vol 4, Part E, 7.8.77).
                let result = self.link.set_privacy_mode(peer, mode == 1).map_err(|error| match error {
                    LinkError::Invalid => LinkError::Gone,
                    other @ (LinkError::Disallowed
                    | LinkError::Full
                    | LinkError::Gone
                    | LinkError::Unsupported
                    | LinkError::UnsupportedRemote) => other,
                });
                Ok(done(opcode, status_of(result)))
            },
            _ => self.le_phy(opcode, params),
        }
    }

    /// Runs an LE command of the PHY.
    fn le_phy(&self, opcode: u16, params: &mut Params<'_>) -> Result<Packet, u8> {
        match opcode {
            LE_READ_PHY => {
                let handle = params.u16()?;
                let epoch = match self.epoch(handle) {
                    Ok(epoch) => epoch,
                    Err(refusal) => return Ok(refused_for(opcode, refusal, handle)),
                };
                let [rx, tx] = match self.link.phy(epoch) {
                    Ok(phys) => phys,
                    Err(error) => return Ok(refused_for(opcode, status(error), handle)),
                };
                let [low, high] = handle.to_le_bytes();
                Ok(event::command_complete(opcode, &[SUCCESS, low, high, tx, rx]))
            },
            LE_SET_DEFAULT_PHY => {
                let (all, tx, rx) = (params.u8()?, params.u8()?, params.u8()?);
                let (tx_phys, rx_phys) = preferences(all, tx, rx);
                Ok(done(opcode, status_of(self.link.set_default_phy(tx_phys, rx_phys))))
            },
            LE_SET_PHY => {
                let epoch = self.epoch(params.u16()?)?;
                let (all, tx, rx) = (params.u8()?, params.u8()?, params.u8()?);
                // The coding this side sends with on LE Coded is the link
                // layer's own choice (`Link::set_coding`), for new links.
                _ = params.u16()?;
                let (tx_phys, rx_phys) = preferences(all, tx, rx);
                Ok(event::command_status(opcode, status_of(self.link.set_phy(epoch, tx_phys, rx_phys))))
            },
            _ => self.advertising(opcode, params),
        }
    }

    /// Runs a command other than Reset and Host Number Of Completed Packets.
    fn run(&self, opcode: u16, params: &mut Params<'_>) -> Result<Packet, u8> {
        match opcode {
            DISCONNECT => {
                let epoch = self.epoch(params.u16()?)?;
                let reason = params.u8()?;
                Ok(event::command_status(opcode, status_of(self.link.disconnect(epoch, reason))))
            },
            READ_REMOTE_VERSION => {
                let epoch = self.epoch(params.u16()?)?;
                Ok(event::command_status(opcode, status_of(self.link.read_remote_version(epoch))))
            },
            SET_EVENT_MASK => {
                let mask = params.u64()?;
                self.state.lock(|state| state.masks.page1 = mask);
                Ok(done(opcode, SUCCESS))
            },
            SET_EVENT_MASK_2 => {
                let mask = params.u64()?;
                self.state.lock(|state| state.masks.page2 = mask);
                Ok(done(opcode, SUCCESS))
            },
            LE_SET_EVENT_MASK => {
                let mask = params.u64()?;
                self.state.lock(|state| state.masks.le = mask);
                Ok(done(opcode, SUCCESS))
            },
            // No flow control towards the host: only off is accepted.
            SET_FLOW_CONTROL => Ok(done(opcode, if params.u8()? == 0 { SUCCESS } else { UNSUPPORTED })),
            // The host's ACL packet length bounds the packets a PDU goes in
            // (`reassembly::packet_len`); its packet count is of no use
            // without flow control towards it.
            HOST_BUFFER_SIZE => {
                let host_acl = params.u16()?;
                self.state.lock(|state| state.host_acl = host_acl);
                Ok(done(opcode, SUCCESS))
            },
            READ_PAYLOAD_TIMEOUT => {
                let handle = params.u16()?;
                let epoch = match self.epoch(handle) {
                    Ok(epoch) => epoch,
                    Err(refusal) => return Ok(refused_for(opcode, refusal, handle)),
                };
                let timeout = match self.link.payload_timeout(epoch) {
                    Ok(timeout) => timeout,
                    Err(error) => return Ok(refused_for(opcode, status(error), handle)),
                };
                let ([low, high], [timeout_low, timeout_high]) = (handle.to_le_bytes(), timeout.to_le_bytes());
                Ok(event::command_complete(opcode, &[SUCCESS, low, high, timeout_low, timeout_high]))
            },
            WRITE_PAYLOAD_TIMEOUT => {
                let handle = params.u16()?;
                let epoch = match self.epoch(handle) {
                    Ok(epoch) => epoch,
                    Err(refusal) => return Ok(refused_for(opcode, refusal, handle)),
                };
                let timeout = params.u16()?;
                Ok(done_for(opcode, status_of(self.link.set_payload_timeout(epoch, timeout)), handle))
            },
            READ_LOCAL_VERSION => {
                let [version, company_low, company_high, ..] = VERSION;
                let [sub_low, sub_high] = SUBVERSION;
                Ok(event::command_complete(opcode, &[
                    SUCCESS,
                    version,
                    sub_low,
                    sub_high,
                    version,
                    company_low,
                    company_high,
                    sub_low,
                    sub_high,
                ]))
            },
            READ_LOCAL_COMMANDS => {
                let mut response = [0; 65];
                if let Some((first, rest)) = response.split_first_mut() {
                    *first = SUCCESS;
                    rest.copy_from_slice(&SUPPORTED_COMMANDS);
                }
                Ok(event::command_complete(opcode, &response))
            },
            READ_LOCAL_FEATURES => Ok(with_status(opcode, &LMP_FEATURES)),
            // No public address.
            READ_BD_ADDR => Ok(with_status(opcode, &[0; 6])),
            READ_RSSI => {
                let handle = params.u16()?;
                let epoch = match self.epoch(handle) {
                    Ok(epoch) => epoch,
                    Err(refusal) => return Ok(refused_for(opcode, refusal, handle)),
                };
                let [low, high] = handle.to_le_bytes();
                let rssi = self.link.rssi(epoch).unwrap_or(127);
                Ok(event::command_complete(opcode, &[SUCCESS, low, high, rssi.cast_unsigned()]))
            },
            _ => self.le(opcode, params),
        }
    }

    /// LE Set Extended Advertising Data: whole, or in fragments while the
    /// set does not advertise.
    #[cfg(feature = "extended-advertising")]
    fn set_data(&self, opcode: u16, params: &mut Params<'_>) -> Result<Packet, u8> {
        /// Operation: an intermediate fragment.
        const INTERMEDIATE: u8 = 0;
        /// Operation: the first fragment.
        const FIRST: u8 = 1;
        /// Operation: the last fragment.
        const LAST: u8 = 2;
        /// Operation: the complete data.
        const COMPLETE: u8 = 3;
        /// Operation: the same data with a new advertising data ID.
        const UNCHANGED: u8 = 4;
        self.known_set(params.u8()?)?;
        let operation = params.u8()?;
        let _fragments = params.u8()?;
        let len = usize::from(params.u8()?);
        let octets = params.0.get(..len).ok_or(INVALID_PARAMETERS)?;
        let enabled = self.state.lock(|state| {
            if state.adv_enabled && !matches!(operation, COMPLETE | UNCHANGED) {
                return Err(DISALLOWED);
            }
            match operation {
                FIRST | COMPLETE => {
                    let mut data = Data::EMPTY;
                    if !data.append(octets) {
                        return Err(MEMORY_FULL);
                    }
                    state.adv_data = data;
                },
                INTERMEDIATE | LAST => {
                    if !state.adv_data.append(octets) {
                        return Err(MEMORY_FULL);
                    }
                },
                UNCHANGED if len == 0 => {},
                _ => return Err(INVALID_PARAMETERS),
            }
            Ok(state.adv_enabled)
        })?;
        // Advertising that runs takes the new data, with a new advertising
        // data ID, at once.
        Ok(done(opcode, if enabled { self.update_data() } else { SUCCESS }))
    }

    /// LE Set Extended Advertising Parameters (v1) of the one set.
    #[cfg(feature = "extended-advertising")]
    fn set_params(&self, opcode: u16, params: &mut Params<'_>) -> Result<Packet, u8> {
        /// Properties: connectable.
        const CONNECTABLE: u16 = 0x0001;
        /// Properties: connectable and directed, low duty cycle.
        const DIRECTED: u16 = 0x0005;
        let handle = params.u8()?;
        let properties = params.u16()?;
        let [min_low, min_mid, min_high] = params.array::<3>()?;
        let [max_low, max_mid, max_high] = params.array::<3>()?;
        let channel_map = params.u8()?;
        let private = own_private(params.u8()?)?;
        let peer = params.peer()?;
        let filter_policy = params.u8()?;
        let _tx_power = params.u8()?;
        let primary = params.u8()?;
        let _skip = params.u8()?;
        let secondary = params.u8()?;
        let _sid = params.u8()?;
        let _notify = params.u8()?;
        let kind = match properties {
            CONNECTABLE => Kind::ConnectableUndirected,
            DIRECTED => Kind::DirectedLowDuty,
            _ => return Err(UNSUPPORTED),
        };
        // Advertising runs at the minimum, and the link layer's intervals
        // end at 10.24 s: a range that does not reach them is unsupported
        // (Core, Vol 4, Part E, 7.8.53), and so is a reversed one, as in
        // Zephyr's `le_set_ext_adv_param` (`hci.c`). Zephyr also refuses a
        // maximum beyond its own; the specification takes any range that
        // overlaps.
        let interval_min = u32::from_le_bytes([min_low, min_mid, min_high, 0]);
        let interval_max = u32::from_le_bytes([max_low, max_mid, max_high, 0]);
        if interval_min > interval_max || interval_min > u32::from(ADV_INTERVAL_MAX) {
            return Err(UNSUPPORTED);
        }
        let adv = with_primary(
            AdvParams::new(kind)
                .interval(interval_min.saturating_cast())
                .channel_map(channel_map)
                .filter_policy(filter_policy)
                .peer(peer)
                .private(private)
                .secondary_phy(phy(secondary)?),
            primary,
        )?;
        // The rest is checked here, not first at the enable: the interval's
        // minimum, the channels, the filter policy, and the PHYs this chip
        // has (LE 2M neither on the primary channels nor on the nRF51).
        if !adv.is_valid() {
            return Err(INVALID_PARAMETERS);
        }
        self.state.lock(|state| {
            if state.set.is_some_and(|set| set != handle) {
                return Err(MEMORY_FULL);
            }
            if state.adv_enabled {
                return Err(DISALLOWED);
            }
            state.set = Some(handle);
            state.adv_params = Some(adv);
            // The selected transmit power: advertising goes out at 0 dBm.
            Ok(event::command_complete(opcode, &[SUCCESS, 0]))
        })
    }

    /// Starts advertising with the parameters and data the host set, or
    /// gives the reason it does not start.
    #[cfg(not(feature = "extended-advertising"))]
    fn start_advertising(&self) -> u8 {
        self.start_advertising_by(|params, adv, scan| self.link.advertise(params, adv, scan))
    }

    /// Starts advertising through `advertise`, which takes the parameters,
    /// the advertising data and the scan response data the host set, or
    /// gives the reason it does not start.
    fn start_advertising_by<Advertise>(&self, advertise: Advertise) -> u8
    where
        Advertise: FnOnce(&AdvParams, &[u8], &[u8]) -> Result<(), LinkError>,
    {
        let (set, adv, scan) = self.state.lock(|state| (state.adv_params, state.adv_data, state.scan_data));
        let Some(params) = set else { return DISALLOWED };
        let result = advertise(&params, adv.get(), scan.get());
        if result.is_ok() {
            self.state.lock(|state| state.adv_enabled = true);
        }
        status_of(result)
    }

    /// Gives the advertising that runs the data the host set. Advertising
    /// the link layer ended, whose end the host has not read yet, stays off
    /// and gets the data at its next enable: new data enables nothing (Core,
    /// Vol 4, Part E, 7.8.7 and 7.8.54).
    fn update_data(&self) -> u8 {
        let (adv, scan) = self.state.lock(|state| (state.adv_data, state.scan_data));
        status_of(self.link.update_advertising(adv.get(), scan.get()).map(|_runs| ()))
    }
}

/// LE Encrypt: the key and the data come least significant octet first, the
/// ECB takes them most significant octet first. The key's copies are
/// overwritten.
fn encrypt(opcode: u16, params: &mut Params<'_>) -> Result<Packet, u8> {
    let mut key = params.array::<16>()?;
    let mut block = params.array::<16>()?;
    key.reverse();
    block.reverse();
    let mut encrypted = crypto::encrypt_block(key, block);
    crypto::wipe(&mut key);
    encrypted.reverse();
    let packet = with_status(opcode, &encrypted);
    crypto::wipe(&mut encrypted);
    crypto::wipe(&mut block);
    Ok(packet)
}

/// Whether the own address type asks for a resolvable private address: 0x01
/// does not, 0x02 and 0x03 do; the public address 0x00 does not exist.
const fn own_private(kind: u8) -> Result<bool, u8> {
    match kind {
        OWN_RANDOM => Ok(false),
        OWN_PRIVATE_PUBLIC | OWN_PRIVATE_RANDOM => Ok(true),
        _ => Err(INVALID_PARAMETERS),
    }
}

/// The PHY of an HCI PHY value: 1 for LE 1M, 2 for LE 2M, 3 for LE Coded
/// with S=8.
#[cfg(feature = "extended-advertising")]
const fn phy(value: u8) -> Result<Phy, u8> {
    match value {
        1 => Ok(Phy::M1),
        2 => Ok(Phy::M2),
        #[cfg(feature = "coded-phy")]
        3 => Ok(Phy::CodedS8),
        _ => Err(UNSUPPORTED),
    }
}

/// The transmit and receive PHY preferences of `ALL_PHYS`, `TX_PHYS` and
/// `RX_PHYS`: `None` where the host has none.
const fn preferences(all: u8, tx: u8, rx: u8) -> (Option<u8>, Option<u8>) {
    (if all & 0b01 != 0 { None } else { Some(tx) }, if all & 0b10 != 0 { None } else { Some(rx) })
}

/// The interval range, latency and timeout of a connection update or a
/// parameter reply; the connection event lengths after them are hints the
/// link layer does not take.
fn range(params: &mut Params<'_>) -> Result<ParamRange, u8> {
    let range = ParamRange::new(params.u16()?, params.u16()?, params.u16()?, params.u16()?);
    let _event_length = (params.u16()?, params.u16()?);
    Ok(range)
}

/// Whether the controller serves the command `opcode`, as `run`
/// dispatches it: an opcode it does not serve is Unknown HCI Command (Core,
/// Vol 1, Part F, 2.1) however long its parameters are, as in Zephyr's
/// `hci_cmd_handle` (`hci.c`). With extended advertising, the legacy
/// advertising commands are served and refused with Command Disallowed.
const fn serves(opcode: u16) -> bool {
    #[cfg(feature = "extended-advertising")]
    if matches!(
        opcode,
        LE_SET_SET_ADDRESS
            | LE_SET_EXT_ADV_PARAMS
            | LE_SET_EXT_ADV_DATA
            | LE_SET_EXT_SCAN_DATA
            | LE_SET_EXT_ADV_ENABLE
            | LE_READ_MAX_ADV_LENGTH
            | LE_READ_SETS
            | LE_REMOVE_SET
            | LE_CLEAR_SETS
    ) {
        return true;
    }
    matches!(
        opcode,
        DISCONNECT
            | READ_REMOTE_VERSION
            | SET_EVENT_MASK
            | RESET
            | SET_FLOW_CONTROL
            | HOST_BUFFER_SIZE
            | HOST_COMPLETED_PACKETS
            | SET_EVENT_MASK_2
            | READ_PAYLOAD_TIMEOUT
            | WRITE_PAYLOAD_TIMEOUT
            | READ_LOCAL_VERSION
            | READ_LOCAL_COMMANDS
            | READ_LOCAL_FEATURES
            | READ_BD_ADDR
            | READ_RSSI
            | LE_SET_EVENT_MASK
            | LE_READ_BUFFER_SIZE
            | LE_READ_LOCAL_FEATURES
            | LE_SET_RANDOM_ADDRESS
            | LE_SET_ADV_PARAMS
            | LE_READ_ADV_TX_POWER
            | LE_SET_ADV_DATA
            | LE_SET_SCAN_DATA
            | LE_SET_ADV_ENABLE
            | LE_READ_ACCEPT_LIST_SIZE
            | LE_CLEAR_ACCEPT_LIST
            | LE_ADD_ACCEPT_LIST
            | LE_REMOVE_ACCEPT_LIST
            | LE_CONNECTION_UPDATE
            | LE_READ_REMOTE_FEATURES
            | LE_ENCRYPT
            | LE_RAND
            | LE_LTK_REPLY
            | LE_LTK_NEGATIVE_REPLY
            | LE_READ_STATES
            | LE_PARAMS_REPLY
            | LE_PARAMS_NEGATIVE_REPLY
            | LE_SET_DATA_LENGTH
            | LE_READ_SUGGESTED_LENGTH
            | LE_WRITE_SUGGESTED_LENGTH
            | LE_ADD_RESOLVING_LIST
            | LE_REMOVE_RESOLVING_LIST
            | LE_CLEAR_RESOLVING_LIST
            | LE_READ_RESOLVING_LIST_SIZE
            | LE_SET_RESOLUTION
            | LE_SET_RPA_TIMEOUT
            | LE_READ_MAX_LENGTH
            | LE_READ_PHY
            | LE_SET_DEFAULT_PHY
            | LE_SET_PHY
            | LE_SET_PRIVACY_MODE
            | LE_READ_BUFFER_SIZE_2
    )
}

/// `adv` with the primary channels' PHY of the HCI value `primary`: LE 1M,
/// or with the feature `coded-phy` LE Coded with S=8.
#[cfg(all(feature = "extended-advertising", feature = "coded-phy"))]
const fn with_primary(adv: AdvParams, primary: u8) -> Result<AdvParams, u8> {
    match phy(primary) {
        Ok(selected) => Ok(adv.primary_phy(selected)),
        Err(status) => Err(status),
    }
}

/// `adv`, whose primary channels are on LE 1M, the only PHY they take
/// without the feature `coded-phy`.
#[cfg(all(feature = "extended-advertising", not(feature = "coded-phy")))]
const fn with_primary(adv: AdvParams, primary: u8) -> Result<AdvParams, u8> {
    if primary == 1 { Ok(adv) } else { Err(UNSUPPORTED) }
}

/// A Command Complete event with status success and `values`.
const fn with_status(opcode: u16, values: &[u8]) -> Packet {
    let mut response = [0; 33];
    let len = values.len().saturating_add(1);
    if let Some((first, rest)) = response.get_mut(..len).and_then(<[u8]>::split_first_mut) {
        *first = SUCCESS;
        rest.copy_from_slice(values);
    }
    event::command_complete(opcode, response.get(..len).unwrap_or_default())
}

/// A Command Complete event with only the status.
const fn done(opcode: u16, status: u8) -> Packet { event::command_complete(opcode, &[status]) }

/// A Command Complete event with the status and the connection handle.
const fn done_for(opcode: u16, status: u8, handle: u16) -> Packet {
    let [low, high] = handle.to_le_bytes();
    event::command_complete(opcode, &[status, low, high])
}

/// The event of a command that failed with `status`: Command Status for the
/// commands that complete with an event of their own, Command Complete
/// otherwise.
const fn failed(opcode: u16, status: u8) -> Packet {
    match opcode {
        DISCONNECT
        | READ_REMOTE_VERSION
        | LE_CONNECTION_UPDATE
        | LE_READ_REMOTE_FEATURES
        | LE_SET_PHY
        | LE_ENABLE_ENCRYPTION => event::command_status(opcode, status),
        _ => done(opcode, status),
    }
}

/// The Command Complete event of a command that returns the connection
/// handle and failed for that link with `status`: the handle, and zeros for
/// the values it would have returned (Read RSSI's strength, Read
/// Authenticated Payload Timeout's timeout, LE Read PHY's two PHYs).
const fn refused_for(opcode: u16, status: u8, handle: u16) -> Packet {
    let [low, high] = handle.to_le_bytes();
    match opcode {
        READ_RSSI => event::command_complete(opcode, &[status, low, high, 0]),
        READ_PAYLOAD_TIMEOUT | LE_READ_PHY => event::command_complete(opcode, &[status, low, high, 0, 0]),
        _ => event::command_complete(opcode, &[status, low, high]),
    }
}

/// The status of a result of the link API.
const fn status_of(result: Result<(), LinkError>) -> u8 {
    match result {
        Ok(()) => SUCCESS,
        Err(error) => status(error),
    }
}

/// The bit field of [`COMMANDS`] and [`ADV_COMMANDS`].
const fn supported_commands() -> [u8; 64] {
    let mut octets = [0; 64];
    let mut lists: &[&[(usize, u8)]] = &[COMMANDS, ADV_COMMANDS];
    while let Some((&list, more)) = lists.split_first() {
        let mut rest = list;
        while let Some((&(octet, bit), tail)) = rest.split_first() {
            if let Some(target) = octets.get_mut(octet) {
                *target |= 1 << bit;
            }
            rest = tail;
        }
        lists = more;
    }
    octets
}
