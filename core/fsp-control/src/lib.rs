//! The local control channel.
//!
//! A daemon listens on a Unix socket that only its own user can open. A
//! control program connects, writes one request as a line of JSON, and
//! reads one line of JSON in answer. A request is an object with a
//! `command` string and whatever else that command takes. An answer is an
//! object that always has `ok`, and has `error` when `ok` is false.
//!
//! The channel carries no secrets and no peer addresses. Access is by the
//! permissions of the socket file alone, so the directory it lives in
//! must not be writable by other users.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use serde_json::{Value, json};

/// Longest request or answer, in bytes.
pub const LINE_MAX: usize = 64 * 1024;

/// Most control programs served at once.
const CLIENTS_MAX: usize = 16;

/// The directory in which the daemon named `program` keeps its state, and
/// with it its control socket, when not told otherwise. `None` if the
/// user has no home directory.
pub fn default_dir(program: &str) -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    Some(if cfg!(target_os = "macos") {
        home.join("Library/Application Support/FreeSpeech")
            .join(program)
    } else {
        home.join(".local/state/free-speech").join(program)
    })
}

/// The name of the control socket inside a daemon's directory.
pub const SOCKET_NAME: &str = "control.sock";

/// Reads JSON text. `None` if it is not JSON.
pub fn parse(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok()
}

/// An answer that says a request succeeded, with nothing more to say.
pub fn ok() -> Value {
    json!({ "ok": true })
}

/// An answer that says why a request failed.
pub fn error(message: &str) -> Value {
    json!({ "ok": false, "error": message })
}

struct Client {
    stream: UnixStream,
    buffer: Vec<u8>,
}

/// The daemon's end of the channel. It never blocks: the daemon calls
/// [`ControlServer::poll`] from its own loop.
pub struct ControlServer {
    listener: UnixListener,
    path: PathBuf,
    clients: Vec<Client>,
}

impl ControlServer {
    /// Listens at `path`. A socket file left behind by a daemon that is
    /// no longer running is replaced. One that a running daemon still
    /// answers on is an error.
    pub fn bind(path: &Path) -> io::Result<Self> {
        if path.exists() {
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another daemon is already answering on this socket",
                ));
            }
            std::fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            path: path.to_owned(),
            clients: Vec::new(),
        })
    }

    /// Where the server is listening.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Serves whatever requests have arrived, answering each with what
    /// `handle` returns for it.
    pub fn poll(&mut self, handle: &mut dyn FnMut(&Value) -> Value) {
        while let Ok((stream, _)) = self.listener.accept() {
            if self.clients.len() >= CLIENTS_MAX || stream.set_nonblocking(true).is_err() {
                continue;
            }
            self.clients.push(Client {
                stream,
                buffer: Vec::new(),
            });
        }
        self.clients.retain_mut(|client| {
            let mut chunk = [0u8; 4096];
            loop {
                match client.stream.read(&mut chunk) {
                    Ok(0) => return false,
                    Ok(n) => client.buffer.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return false,
                }
                if client.buffer.len() > LINE_MAX {
                    return false;
                }
            }
            while let Some(end) = client.buffer.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = client.buffer.drain(..=end).collect();
                let answer = match serde_json::from_slice::<Value>(&line) {
                    Ok(request) if request.is_object() => handle(&request),
                    _ => error("a request is one JSON object on one line"),
                };
                let mut out = answer.to_string().into_bytes();
                out.push(b'\n');
                // Answers are small and the peer is waiting for them. A
                // peer that will not take one is dropped.
                let _ = client.stream.set_nonblocking(false);
                let _ = client
                    .stream
                    .set_write_timeout(Some(Duration::from_millis(200)));
                let written = client.stream.write_all(&out);
                let _ = client.stream.set_nonblocking(true);
                if written.is_err() {
                    return false;
                }
            }
            true
        });
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Sends one request to the daemon listening at `path` and returns its
/// answer.
pub fn call(path: &Path, request: &Value, timeout: Duration) -> io::Result<Value> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut out = request.to_string().into_bytes();
    out.push(b'\n');
    stream.write_all(&out)?;
    let mut line = String::new();
    BufReader::new(stream.take(LINE_MAX as u64)).read_line(&mut line)?;
    serde_json::from_str(&line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Sends a command that takes no arguments.
pub fn command(path: &Path, name: &str) -> io::Result<Value> {
    call(path, &json!({ "command": name }), Duration::from_secs(3))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socket(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fsp-control-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("control.sock")
    }

    /// Runs a server on a thread until `requests` have been answered.
    fn serve(path: &Path, requests: usize) -> std::thread::JoinHandle<()> {
        let mut server = ControlServer::bind(path).unwrap();
        std::thread::spawn(move || {
            let mut served = 0;
            while served < requests {
                server.poll(&mut |request| {
                    served += 1;
                    match request["command"].as_str() {
                        Some("echo") => json!({ "ok": true, "said": request["say"] }),
                        _ => error("unknown command"),
                    }
                });
                std::thread::sleep(Duration::from_millis(2));
            }
        })
    }

    #[test]
    fn a_request_is_answered() {
        let path = socket("answer");
        // The third request below is refused before the handler sees it.
        let server = serve(&path, 3);
        let timeout = Duration::from_secs(2);
        let answer = call(
            &path,
            &json!({ "command": "echo", "say": "hello" }),
            timeout,
        )
        .unwrap();
        assert_eq!(answer, json!({ "ok": true, "said": "hello" }));
        assert_eq!(command(&path, "nonsense").unwrap()["ok"], false);
        // What is not a JSON object is refused, not ignored.
        let mut raw = UnixStream::connect(&path).unwrap();
        raw.write_all(b"[1, 2]\n").unwrap();
        let mut line = String::new();
        BufReader::new(raw).read_line(&mut line).unwrap();
        assert!(line.contains("\"ok\":false"), "{line}");
        command(&path, "echo").unwrap();
        server.join().unwrap();
        // The socket file goes when the server does.
        assert!(!path.exists());
    }

    #[test]
    fn the_socket_is_private_and_not_taken_from_a_running_daemon() {
        let path = socket("private");
        let server = ControlServer::bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(
            ControlServer::bind(&path).err().map(|e| e.kind()),
            Some(io::ErrorKind::AddrInUse)
        );
        // A file left by a daemon that died is replaced.
        std::mem::forget(server);
    }

    #[test]
    fn a_stale_socket_file_is_replaced() {
        let path = socket("stale");
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        ControlServer::bind(&path).unwrap();
    }
}

/// The public description of a test Market, which its members and their
/// customers must agree on: the proof-of-work parameters and the value
/// that stands for a block hash. It holds no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestMarket {
    /// Equihash parameter n.
    pub n: u32,
    /// Equihash parameter k.
    pub k: u32,
    /// The value Medallions are bound to in place of a block hash.
    pub block_hash: [u8; 32],
}

/// Writes bytes as lowercase hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Reads hexadecimal, ignoring surrounding space.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok())
        .collect()
}

impl TestMarket {
    /// The description as JSON.
    pub fn to_json(&self) -> Value {
        json!({
            "market": "test",
            "n": self.n,
            "k": self.k,
            "block_hash": hex(&self.block_hash),
        })
    }

    /// Reads a description.
    pub fn from_json(value: &Value) -> Option<Self> {
        if value["market"].as_str() != Some("test") {
            return None;
        }
        Some(Self {
            n: u32::try_from(value["n"].as_u64()?).ok()?,
            k: u32::try_from(value["k"].as_u64()?).ok()?,
            block_hash: unhex(value["block_hash"].as_str()?)?.try_into().ok()?,
        })
    }
}
