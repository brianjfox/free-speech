//! The packet tunnel over a TUN device.
//!
//! This is the tunnel for Linux, and for a Mac when run as root from a
//! terminal. It makes a network interface whose addresses cover the
//! tunnel's DNS address and its synthetic addresses, so that the system
//! routes exactly those into it. Pointing the system's resolver at the
//! DNS address is what sends traffic this way, and is left to whoever
//! starts the program.

use std::io;
use std::net::Ipv4Addr;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread;

use fsp_tunnel::Counters;
use tun_rs::DeviceBuilder;

use crate::bridge::Bridge;

/// The interface's own address: the one beside the DNS address.
pub const INTERFACE_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

/// The interface's prefix, which covers the DNS address (198.18.0.1) and
/// the synthetic addresses (198.19.0.0/16).
pub const INTERFACE_PREFIX: u8 = 15;

/// What a running tunnel shows of itself.
#[derive(Clone)]
pub struct TunHandle {
    /// The interface's name.
    pub name: String,
    counters: Arc<Mutex<Counters>>,
}

impl TunHandle {
    /// What has been carried and what has not, as of a moment ago.
    pub fn counters(&self) -> Counters {
        self.counters.lock().map(|c| *c).unwrap_or_default()
    }
}

/// Makes the interface and starts carrying its packets through `bridge`.
/// Needs the right to make network interfaces.
pub fn start(mut bridge: Bridge, name: Option<&str>, mtu: u16) -> io::Result<TunHandle> {
    let mut builder = DeviceBuilder::new()
        .ipv4(INTERFACE_ADDRESS, INTERFACE_PREFIX, None)
        .mtu(mtu);
    if let Some(name) = name {
        builder = builder.name(name);
    }
    // Reading and writing take the device by reference, so two threads
    // can share it.
    let device = Arc::new(builder.build_sync()?);
    let name = device.name()?;
    let reader = device.clone();
    let counters = Arc::new(Mutex::new(Counters::default()));
    let shared = counters.clone();

    // One thread waits on the device. The other owns the bridge, and
    // must also wake for the client, which speaks over channels.
    let (packets, arriving) = channel::<Vec<u8>>();
    thread::spawn(move || {
        let mut buffer = vec![0u8; 65536];
        while let Ok(n) = reader.recv(&mut buffer) {
            if packets.send(buffer[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    thread::spawn(move || {
        crate::bridge::run(&mut bridge, &arriving, &shared, |packet| {
            device.send(packet).is_ok()
        });
    });
    Ok(TunHandle { name, counters })
}
