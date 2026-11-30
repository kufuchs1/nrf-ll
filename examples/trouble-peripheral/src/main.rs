//! A GATT peripheral on TrouBLE over nrf-ll: a battery service whose
//! characteristics need an encrypted link, LE Secure Connections pairing
//! (Just Works), and a notification every two seconds.
//!
//! The link layer runs in an interrupt executor above the thread executor
//! that runs TrouBLE, and the two meet in the link layer's shared state:
//! TrouBLE talks HCI to `nrf_ll::hci::Hci` through bt-hci's
//! `ExternalController`. The security manager's random numbers come from the
//! link layer's hardware generator (nrf-ll's feature `embassy-crypto`), its
//! AES, AES-CMAC and P-256 from embassy-crypto-rustcrypto.

#![no_std]
#![no_main]

use bt_hci::controller::ExternalController;
use defmt::{info, warn};
use defmt_rtt as _;
use embassy_crypto_rustcrypto as _;
use embassy_executor::{InterruptExecutor, Spawner};
use embassy_futures::{join::join, select::select};
use embassy_nrf::{
    config::{Config, HfclkSource, LfclkSource},
    interrupt::{self as irq, InterruptExt, Priority},
    pac::{self, interrupt},
};
use embassy_time::Timer;
use nrf_ll::{
    clock::{Clock, Ppi as ClockPpi},
    hci::Hci,
    link::Shared,
    radio::{Ppi as RadioPpi, Radio},
};
use panic_probe as _;
use trouble_host::prelude::*;

/// One link, as the link layer serves one.
const CONNECTIONS_MAX: usize = 1;
/// L2CAP channels: signalling and ATT.
const L2CAP_CHANNELS_MAX: usize = 2;

/// The state the link layer and the HCI transport share.
static SHARED: Shared = Shared::new();
/// The link layer's executor, on a software interrupt above the thread
/// executor.
static LINK_LAYER: InterruptExecutor = InterruptExecutor::new();

/// The GATT server.
#[gatt_server]
struct Server {
    /// The battery service.
    battery: BatteryService,
}

/// The battery service, readable and notified only on an encrypted link.
#[gatt_service(uuid = service::BATTERY)]
struct BatteryService {
    /// The battery level.
    #[characteristic(uuid = characteristic::BATTERY_LEVEL, read, notify, value = 100, permissions(encrypted))]
    level: u8,
}

#[interrupt]
unsafe fn EGU0_SWI0() {
    // SAFETY: the interrupt runs the executor it was started for.
    unsafe { LINK_LAYER.on_interrupt() }
}

#[interrupt]
fn RNG() { nrf_ll::rng::on_interrupt(); }

/// The link layer: advertises and serves the link as the host asks.
#[embassy_executor::task]
async fn link_layer(mut radio: Radio<'static>, mut clock: Clock<'static>) -> ! {
    nrf_ll::controller::run::<false>(&mut radio, &mut clock, &SHARED).await
}

/// The chip's static random address from FICR, with the two most
/// significant bits set as a static address needs.
fn static_address() -> Address {
    let low = pac::FICR.deviceaddr(0).read().to_le_bytes();
    let high = pac::FICR.deviceaddr(1).read().to_le_bytes();
    let address = [low[0], low[1], low[2], low[3], high[0], high[1] | 0xC0];
    Address::random(address)
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let mut config = Config::default();
    config.hfclk_source = HfclkSource::ExternalXtal;
    config.lfclk_source = LfclkSource::ExternalXtal;
    let p = embassy_nrf::init(config);

    let clock = Clock::new(
        p.TIMER0,
        p.RTC0,
        ClockPpi::new(p.PPI_CH0, p.PPI_CH1, p.PPI_CH20, p.PPI_CH21, p.PPI_CH26, p.PPI_CH27, p.PPI_GROUP1),
    );
    let radio =
        Radio::new(p.RADIO, p.TIMER1, RadioPpi::new(p.PPI_CH4, p.PPI_CH5, p.PPI_GROUP4, p.PPI_CH25), p.RNG);

    irq::RNG.set_priority(Priority::P3);
    // SAFETY: the handler above only wakes the generator's waiter.
    unsafe { irq::RNG.enable() };
    irq::EGU0_SWI0.set_priority(Priority::P1);
    let link_layer_spawner = LINK_LAYER.start(irq::EGU0_SWI0);
    link_layer_spawner.spawn(link_layer(radio, clock).expect("the link layer task spawns once"));
    let _ = spawner;

    let controller: ExternalController<Hci<'static>, 4> = ExternalController::new(Hci::new(&SHARED));
    let mut resources: HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX> = HostResources::new();
    let address = static_address();
    info!("address {}", address);
    let stack = trouble_host::new(controller, &mut resources).set_random_address(address).build();
    let mut runner = stack.runner();
    let mut peripheral = stack.peripheral();
    let server = Server::new_with_config(GapConfig::Peripheral(PeripheralConfig {
        name:       "nrf-ll",
        appearance: &appearance::power_device::GENERIC_POWER_DEVICE,
    }))
    .expect("the attribute table fits");

    let host = async {
        loop {
            if let Err(error) = runner.run().await {
                warn!("host stopped: {}", defmt::Debug2Format(&error));
            }
        }
    };
    let app = async {
        loop {
            let Ok(conn) = advertise(&mut peripheral, &server).await else {
                Timer::after_secs(1).await;
                continue;
            };
            select(gatt_events(&conn), notify(&server, &conn)).await;
        }
    };
    join(host, app).await;
}

/// Advertises until a central connects, and serves it the attribute table.
async fn advertise<'values, 'server, C: Controller>(
    peripheral: &mut Peripheral<'values, C, DefaultPacketPool>,
    server: &'server Server<'values>,
) -> Result<GattConnection<'values, 'server, DefaultPacketPool>, BleHostError<C::Error>> {
    let mut data = [0; 31];
    let len = AdStructure::encode_slice(
        &[
            AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
            AdStructure::IncompleteServiceUuids16(&[[0x0F, 0x18]]),
            AdStructure::CompleteLocalName(b"nrf-ll"),
        ],
        &mut data[..],
    )?;
    let advertiser = peripheral
        .advertise(&AdvertisementParameters::default(), Advertisement::ConnectableScannableUndirected {
            adv_data:  &data[..len],
            scan_data: &[],
        })
        .await?;
    info!("advertising");
    let conn = advertiser.accept().await?.with_attribute_server(server)?;
    info!("connected");
    Ok(conn)
}

/// Serves the link's GATT requests until it ends.
async fn gatt_events(conn: &GattConnection<'_, '_, DefaultPacketPool>) {
    loop {
        match conn.next().await {
            GattConnectionEvent::Disconnected { reason } => {
                info!("disconnected: {}", reason);
                return;
            },
            GattConnectionEvent::PairingComplete { security_level, .. } => {
                info!("paired: {}", security_level);
            },
            GattConnectionEvent::PairingFailed(error) => warn!("pairing failed: {}", error),
            GattConnectionEvent::Gatt { event } => match event.accept() {
                Ok(reply) => reply.send().await,
                Err(error) => warn!("response not sent: {}", error),
            },
            _ => {},
        }
    }
}

/// Notifies the battery level every two seconds while the link lasts.
async fn notify(server: &Server<'_>, conn: &GattConnection<'_, '_, DefaultPacketPool>) {
    let mut level: u8 = 100;
    loop {
        Timer::after_secs(2).await;
        level = if level == 0 { 100 } else { level - 1 };
        if server.battery.level.notify(conn, &level, true).await.is_err() {
            return;
        }
    }
}
