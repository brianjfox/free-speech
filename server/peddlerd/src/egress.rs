//! The TCP connections a proxy makes on behalf of customers.
//!
//! Each connection gets a thread that connects and then reads, and a
//! thread that writes. They report to the server's main loop over a
//! channel, so the main loop never blocks on the network.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::thread;
use std::time::Duration;

use fsp_seller::{Seller, StreamRef};
use fsp_wire::message::EndReason;
use fsp_wire::payload::PAYLOAD_DATA_MAX;

use crate::address::is_public;

/// How long a connection attempt may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Most bytes read from a connection at once.
const READ_CHUNK: usize = 16 * PAYLOAD_DATA_MAX;

enum Io {
    Connected(StreamRef, TcpStream),
    Failed(StreamRef, EndReason),
    Data(StreamRef, Vec<u8>),
    Flushed(StreamRef),
    Closed(StreamRef, EndReason),
}

enum Conn {
    Connecting,
    Open {
        tcp: TcpStream,
        writer: Sender<Vec<u8>>,
        /// Lets the reader read once more.
        permit: SyncSender<()>,
        /// Bytes read that the seller has not yet taken.
        pending: Option<(Vec<u8>, usize)>,
    },
}

/// The proxy's connections.
pub struct Egress {
    conns: HashMap<StreamRef, Conn>,
    tx: Sender<Io>,
    rx: Receiver<Io>,
    allow_private: bool,
}

/// Lists the addresses a name resolves to that may be connected to, or
/// the reason there are none.
fn choose(host: &str, port: u16, allow_private: bool) -> Result<Vec<SocketAddr>, EndReason> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| EndReason::NotFound)?
        .collect();
    if addrs.is_empty() {
        return Err(EndReason::NotFound);
    }
    let allowed: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|a| allow_private || is_public(a.ip()))
        .collect();
    if allowed.is_empty() {
        Err(EndReason::NotPublic)
    } else {
        Ok(allowed)
    }
}

/// Connects to the first address that accepts.
fn connect_any(addrs: &[SocketAddr]) -> Result<TcpStream, EndReason> {
    // A name may have several addresses, some unreachable from here. The
    // time allowed is for the whole attempt, not for each address.
    let deadline = std::time::Instant::now() + CONNECT_TIMEOUT;
    for addr in addrs {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        if let Ok(tcp) = TcpStream::connect_timeout(addr, left) {
            return Ok(tcp);
        }
    }
    Err(EndReason::Failed)
}

impl Egress {
    /// Creates the set of connections. `allow_private` turns off the
    /// refusal of addresses that are not public. It exists for tests on
    /// one machine and must never be set on a server that others can
    /// reach.
    pub fn new(allow_private: bool) -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            conns: HashMap::new(),
            tx,
            rx,
            allow_private,
        }
    }

    /// The number of connections, open or being opened.
    pub fn len(&self) -> usize {
        self.conns.len()
    }

    /// Whether there are no connections.
    pub fn is_empty(&self) -> bool {
        self.conns.is_empty()
    }

    /// Starts connecting a stream.
    pub fn connect(&mut self, stream: StreamRef, host: String, port: u16) {
        self.conns.insert(stream, Conn::Connecting);
        let tx = self.tx.clone();
        let allow_private = self.allow_private;
        thread::spawn(move || {
            // The address that was checked is the address connected to.
            // Resolving twice would let a name change its answer between
            // the check and the connection.
            let result = choose(&host, port, allow_private).and_then(|addrs| connect_any(&addrs));
            let _ = tx.send(match result {
                Ok(tcp) => Io::Connected(stream, tcp),
                Err(reason) => Io::Failed(stream, reason),
            });
        });
    }

    /// Queues bytes to be written to a stream's connection.
    pub fn write(&mut self, stream: StreamRef, data: Vec<u8>) {
        if let Some(Conn::Open { writer, .. }) = self.conns.get(&stream) {
            let _ = writer.send(data);
        }
    }

    /// Closes a stream's connection, or abandons the attempt to open it.
    pub fn shutdown(&mut self, stream: StreamRef) {
        if let Some(Conn::Open { tcp, .. }) = self.conns.remove(&stream) {
            let _ = tcp.shutdown(Shutdown::Both);
        }
    }

    /// Offers a stream's pending bytes to the seller again, after the
    /// customer has granted credit.
    pub fn resume(&mut self, stream: StreamRef, seller: &mut Seller) {
        let Some(Conn::Open {
            pending, permit, ..
        }) = self.conns.get_mut(&stream)
        else {
            return;
        };
        if let Some((data, offset)) = pending {
            *offset += seller.stream_data(stream, &data[*offset..]);
            if *offset == data.len() {
                *pending = None;
                let _ = permit.try_send(());
            }
        }
    }

    /// Handles everything the connection threads have reported.
    pub fn poll(&mut self, seller: &mut Seller) {
        while let Ok(io) = self.rx.try_recv() {
            match io {
                Io::Connected(stream, tcp) => self.on_connected(stream, tcp, seller),
                Io::Failed(stream, reason) => {
                    if self.conns.remove(&stream).is_some() {
                        seller.stream_failed(stream, reason);
                    }
                }
                Io::Data(stream, data) => {
                    if let Some(Conn::Open { pending, .. }) = self.conns.get_mut(&stream) {
                        *pending = Some((data, 0));
                        self.resume(stream, seller);
                    }
                }
                Io::Flushed(stream) => seller.stream_flushed(stream, 1),
                Io::Closed(stream, reason) => {
                    if let Some(Conn::Open { tcp, .. }) = self.conns.remove(&stream) {
                        let _ = tcp.shutdown(Shutdown::Both);
                        seller.stream_closed(stream, reason);
                    }
                }
            }
        }
    }

    fn on_connected(&mut self, stream: StreamRef, tcp: TcpStream, seller: &mut Seller) {
        // The customer may have ended the stream while it was connecting.
        if !matches!(self.conns.get(&stream), Some(Conn::Connecting)) {
            let _ = tcp.shutdown(Shutdown::Both);
            return;
        }
        let (Ok(mut read_half), Ok(mut write_half)) = (tcp.try_clone(), tcp.try_clone()) else {
            self.conns.remove(&stream);
            seller.stream_failed(stream, EndReason::Failed);
            return;
        };
        let _ = tcp.set_nodelay(true);

        let (permit, permitted) = mpsc::sync_channel::<()>(1);
        let tx = self.tx.clone();
        thread::spawn(move || {
            let mut buf = vec![0u8; READ_CHUNK];
            loop {
                match read_half.read(&mut buf) {
                    Ok(0) => {
                        let _ = tx.send(Io::Closed(stream, EndReason::Done));
                        return;
                    }
                    Ok(n) => {
                        if tx.send(Io::Data(stream, buf[..n].to_vec())).is_err() {
                            return;
                        }
                        // Wait until the seller has taken it all. This is
                        // what pushes a slow customer's delay back onto
                        // the TCP connection.
                        if permitted.recv().is_err() {
                            return;
                        }
                    }
                    Err(_) => {
                        let _ = tx.send(Io::Closed(stream, EndReason::Failed));
                        return;
                    }
                }
            }
        });

        let (writer, to_write) = mpsc::channel::<Vec<u8>>();
        let tx = self.tx.clone();
        thread::spawn(move || {
            for data in to_write {
                if write_half.write_all(&data).is_err() {
                    let _ = tx.send(Io::Closed(stream, EndReason::Failed));
                    return;
                }
                if tx.send(Io::Flushed(stream)).is_err() {
                    return;
                }
            }
        });

        self.conns.insert(
            stream,
            Conn::Open {
                tcp,
                writer,
                permit,
                pending: None,
            },
        );
        seller.stream_connected(stream);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_literals_resolve_and_are_judged() {
        // Names are not looked up in this test, so it needs no network.
        assert_eq!(
            choose("127.0.0.1", 80, false).unwrap_err(),
            EndReason::NotPublic
        );
        assert_eq!(
            choose("192.168.1.1", 80, false).unwrap_err(),
            EndReason::NotPublic
        );
        assert!(choose("127.0.0.1", 80, true).is_ok());
        assert_eq!(
            choose("8.8.8.8", 53, false).unwrap(),
            vec!["8.8.8.8:53".parse().unwrap()]
        );
    }
}
