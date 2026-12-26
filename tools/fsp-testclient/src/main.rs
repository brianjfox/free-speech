//! Fetches something through a Free Speech server.
//!
//! ```text
//! fsp-testclient <contact record in hex> <host> <port> [path]
//! ```
//!
//! Sends a plain HTTP/1.0 request for `path` and writes the reply to
//! standard output. A real customer runs TLS inside the stream. This tool
//! does not, so use it against test servers only.

use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (record, host, port, path) = match &args[..] {
        [record, host, port] => (record, host, port, "/"),
        [record, host, port, path] => (record, host, port, path.as_str()),
        _ => {
            eprintln!("usage: fsp-testclient <contact record hex> <host> <port> [path]");
            return ExitCode::FAILURE;
        }
    };
    let Some(record) = fsp_testclient::contact_from_hex(record) else {
        eprintln!("the contact record is not 171 bytes of hexadecimal");
        return ExitCode::FAILURE;
    };
    let Ok(port) = port.parse::<u16>() else {
        eprintln!("bad port");
        return ExitCode::FAILURE;
    };
    let request = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    match fsp_testclient::fetch(
        &record,
        host,
        port,
        request.as_bytes(),
        Duration::from_secs(30),
    ) {
        Ok(fetched) => {
            eprintln!(
                "{} bytes, stream ended: {:?}",
                fetched.response.len(),
                fetched.end
            );
            let _ = std::io::stdout().write_all(&fetched.response);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
