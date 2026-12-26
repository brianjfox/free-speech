//! SOCKS5 for local programs (RFC 1928), as far as this client can serve
//! it: TCP connections to named hosts, with no authentication, from this
//! machine only.
//!
//! A request that names an IP address is refused. A proxy carries
//! connections to named hosts and nothing else, and a program that
//! resolves names itself has already told the local network where it is
//! going. Programs must be set to resolve names through the proxy
//! (`socks5h` in the notation many use).

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use fsp_wire::message::EndReason;

/// Most local connections served at once.
pub const CONNECTIONS_MAX: usize = 256;

/// Largest piece of data handed to the client at once.
const CHUNK: usize = 16 * 1024;

/// What a local connection tells the client.
pub enum FromLocal {
    /// A program asks for a connection.
    Open {
        /// The connection's number.
        id: u64,
        /// The host, in lowercase.
        host: String,
        /// The port.
        port: u16,
        /// How the client answers and delivers data.
        to_local: Sender<ToLocal>,
        /// What the program sends. It ends when the program closes.
        upstream: Receiver<Vec<u8>>,
    },
    /// Data from the far side has been written to the program.
    Delivered {
        /// The connection's number.
        id: u64,
    },
    /// The connection is finished at this end.
    Gone {
        /// The connection's number.
        id: u64,
    },
}

/// What the client tells a local connection.
pub enum ToLocal {
    /// The far side connected.
    Connected,
    /// The connection could not be made.
    Refused(Option<EndReason>),
    /// Bytes from the far side.
    Data(Vec<u8>),
    /// The far side closed.
    End,
}

/// The SOCKS5 reply code for a refusal.
fn reply_code(reason: Option<EndReason>) -> u8 {
    match reason {
        // Not allowed by the rule set.
        Some(EndReason::Refused | EndReason::NotPublic) => 0x02,
        // Host unreachable.
        Some(EndReason::NotFound) => 0x04,
        // Connection refused.
        Some(EndReason::Failed) => 0x05,
        // Network unreachable: there is no server to carry it.
        None => 0x03,
        Some(_) => 0x01,
    }
}

fn reply(stream: &mut TcpStream, code: u8) -> io::Result<()> {
    // The bound address is not known to this proxy and not needed by any
    // program that asked for a connection.
    stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
}

/// Reads the two SOCKS5 messages a program sends and returns the host and
/// port it wants, having answered anything that is refused outright.
fn negotiate(stream: &mut TcpStream) -> io::Result<Option<(String, u16)>> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head)?;
    if head[0] != 5 {
        return Ok(None);
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods)?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 0xFF])?;
        return Ok(None);
    }
    stream.write_all(&[5, 0])?;

    let mut request = [0u8; 4];
    stream.read_exact(&mut request)?;
    if request[0] != 5 {
        return Ok(None);
    }
    // Read the address whatever its kind, so that the refusal is read by
    // a program that has finished writing.
    let host = match request[3] {
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name)?;
            Some(name)
        }
        1 => {
            stream.read_exact(&mut [0u8; 4])?;
            None
        }
        4 => {
            stream.read_exact(&mut [0u8; 16])?;
            None
        }
        _ => {
            reply(stream, 0x08)?;
            return Ok(None);
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port)?;
    if request[1] != 1 {
        // Only CONNECT. No listening, no UDP.
        reply(stream, 0x07)?;
        return Ok(None);
    }
    let Some(host) = host.and_then(|h| String::from_utf8(h).ok()) else {
        reply(stream, 0x08)?;
        return Ok(None);
    };
    Ok(Some((host.to_ascii_lowercase(), u16::from_be_bytes(port))))
}

fn serve(mut stream: TcpStream, id: u64, events: Sender<FromLocal>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_nodelay(true);
    let Ok(Some((host, port))) = negotiate(&mut stream) else {
        return;
    };
    let (to_local, from_client) = channel();
    // A few chunks of slack and no more: when the client cannot send, the
    // reader below blocks, the socket fills, and the program slows down.
    let (to_client, upstream): (SyncSender<Vec<u8>>, _) = sync_channel(4);
    if events
        .send(FromLocal::Open {
            id,
            host,
            port,
            to_local,
            upstream,
        })
        .is_err()
    {
        let _ = reply(&mut stream, 0x01);
        return;
    }
    match from_client.recv_timeout(Duration::from_secs(30)) {
        Ok(ToLocal::Connected) => {}
        Ok(ToLocal::Refused(reason)) => {
            let _ = reply(&mut stream, reply_code(reason));
            let _ = events.send(FromLocal::Gone { id });
            return;
        }
        _ => {
            let _ = reply(&mut stream, 0x01);
            let _ = events.send(FromLocal::Gone { id });
            return;
        }
    }
    if reply(&mut stream, 0).is_err() || stream.set_read_timeout(None).is_err() {
        let _ = events.send(FromLocal::Gone { id });
        return;
    }

    // One thread reads what the program sends. This one writes what
    // comes back.
    let Ok(mut reading) = stream.try_clone() else {
        let _ = events.send(FromLocal::Gone { id });
        return;
    };
    let reader = thread::spawn(move || {
        let mut buffer = vec![0u8; CHUNK];
        loop {
            match reading.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if to_client.send(buffer[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
        // Dropping the sender tells the client the program is done.
    });
    while let Ok(message) = from_client.recv() {
        match message {
            ToLocal::Data(data) => {
                if stream.write_all(&data).is_err() {
                    break;
                }
                if events.send(FromLocal::Delivered { id }).is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
    let _ = reader.join();
    let _ = events.send(FromLocal::Gone { id });
}

/// The local listener.
pub struct Socks {
    address: SocketAddr,
    open: Arc<AtomicUsize>,
}

impl Socks {
    /// Listens on `address`, which must be on this machine alone, and
    /// reports connections on the returned channel.
    ///
    /// The sender returned with it reports on the same channel, for
    /// another source of connections such as the packet tunnel. Drop it
    /// if there is none.
    pub fn listen(
        address: SocketAddr,
    ) -> io::Result<(Self, Receiver<FromLocal>, Sender<FromLocal>)> {
        if !address.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the proxy listens on this machine only: anyone who could reach it could use it",
            ));
        }
        let listener = TcpListener::bind(address)?;
        let address = listener.local_addr()?;
        let (events, receiver) = channel();
        let also = events.clone();
        let open = Arc::new(AtomicUsize::new(0));
        let counter = open.clone();
        // The sender is shared with every connection's thread.
        let events = Arc::new(Mutex::new(events));
        thread::spawn(move || {
            let mut next = 1u64;
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                if counter.load(Ordering::Relaxed) >= CONNECTIONS_MAX {
                    continue;
                }
                let Ok(events) = events.lock().map(|e| e.clone()) else {
                    return;
                };
                let id = next;
                next += 1;
                let counter = counter.clone();
                counter.fetch_add(1, Ordering::Relaxed);
                thread::spawn(move || {
                    serve(stream, id, events);
                    counter.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });
        Ok((Self { address, open }, receiver, also))
    }

    /// The address programs connect to.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Local connections now open.
    pub fn open(&self) -> usize {
        self.open.load(Ordering::Relaxed)
    }
}
