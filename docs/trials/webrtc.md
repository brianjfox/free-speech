# WebRTC library trial (WP 0.2)

Date: 2026-12-24. Platform: macOS (Darwin 27.4), Rust 1.100.1, loopback interface only.

## Result

`str0m` 0.26.0 can do direct connection as Appendix G.2 specifies. No patch to the library and no change to its source was needed. Two workarounds live in our own code and are described below. `webrtc` (webrtc-rs) and libdatachannel were not tried.

Dependency line: `str0m = { version = "0.26.0", default-features = false, features = ["rust-crypto"] }`. Related crates at the versions resolved: `is` 0.12.1 (ICE), `dimpl` 0.9.0 (DTLS), `sctp-proto` 0.10.9, `str0m-proto` 0.8.0, `str0m-rust-crypto` 0.7.0.

Code:

- `core/fsp-link/src/credentials.rs`: credential derivation, with unit tests that pin the output for a fixed knock value.
- `core/fsp-link/src/direct.rs`: `Listener` (Peddler end), `Dialer` (client end), `Certificate`. Blocking, single-threaded trial code.
- `core/fsp-link/tests/direct.rs`: the trial, as seven integration tests over real UDP sockets on loopback, with the Peddler end on its own thread.
- `core/fsp-link/examples/direct.rs`: the same exchange between two processes, with the contact record passed as 171 bytes of hexadecimal.

## The five requirements

| | Requirement | Met | Shown by |
|---|---|---|---|
| a | One UDP port, a fixed certificate, a knock value | Yes | `certificate_survives_a_restart`, and every other test |
| b | Client connects from address, port, fingerprint, and knock alone; server learns `u` from USERNAME; many clients on one port | Yes | `cells_flow_both_ways_in_order`, `two_clients_share_one_port` |
| c | One pre-negotiated, reliable, ordered, binary channel, stream 0, carrying 1,024-byte messages both ways | Yes | `cells_flow_both_ways_in_order` (4,000 cells each way at once, every byte and the order checked) |
| d | Wrong credentials get no reply | Yes | `wrong_credentials_get_silence`, `wrong_knock_never_connects` |
| e | Client checks the server's fingerprint; server accepts any client certificate | Yes | `wrong_fingerprint_is_refused`, and the fingerprint assertion at the end of `cells_flow_both_ways_in_order` |

### How each was done

**(a)** `RtcConfig::set_dtls_cert` takes a `DtlsCert`, which is two public fields: the certificate and the private key, both DER. Saving and reloading them gives the same fingerprint. The test stops a listener, rebuilds one from the saved bytes on the same port, and a client connects with the old fingerprint and knock. The test keeps the bytes in memory and does not write a file.

**(b)** The direct API (`Rtc::direct_api()`) sets everything without SDP: `RtcConfig::set_local_ice_credentials`, `set_remote_ice_credentials`, `set_remote_fingerprint`, `set_ice_controlling`, `start_dtls`, `start_sctp`, `create_data_channel`. The server runs ICE-lite (`set_ice_lite(true)`) and is DTLS-passive. The client is controlling and DTLS-active.

Serving many clients on one socket uses `Rtc::accepts`, which str0m provides for this purpose. Learning `u` needed a small arrangement in our code (first workaround). The listener keeps one spare `Rtc` that has the Peddler's credentials and no remote credentials. For a datagram that no existing connection accepts, the listener parses the STUN message with `str0m::ice::StunMessage` (a public export), reads `u` from `split_username()`, checks that `u` is 16 lowercase hexadecimal characters, and asks the spare whether it `accepts` the datagram. With no remote credentials set, `IceAgent::accepts_message` checks the Peddler's user name fragment and the MESSAGE-INTEGRITY code and nothing else. If it accepts, the listener sets the derived client credentials on the spare, hands it the datagram, and makes a new spare. The server's remote candidate is learned from the request as a peer-reflexive candidate. Nothing about the client is configured ahead of time.

**(c)** `ChannelConfig { negotiated: Some(0), .. }` on both ends. Ordered and reliable are the defaults. Messages are written with `binary = true`.

**(d)** Silence comes from two places. A datagram that no connection accepts is dropped by our listener. A datagram from an address that already has a connection goes to that connection, where `IceAgent::handle_packet` checks integrity again and returns without sending when it fails. The test sends each of the following from a raw UDP socket and waits 400 ms for a reply that must not come: right user name with wrong password; wrong Peddler fragment with right password; credentials of another knock; a malformed client fragment; no integrity code; an integrity code with one bit changed; a DTLS-like datagram; 100 zero bytes; one byte. A control request with the right credentials, built by the same function, gets a binding success response. A bad request sent afterward from that same, now known, address also gets silence.

**(e)** On the client, `set_remote_fingerprint` with the value from the contact record. With a wrong value the handshake fails with `RtcError::RemoteSdp("remote fingerprint no match")` and the channel never opens. On the server, `set_fingerprint_verification(false)`. That alone is not enough (second workaround): `Rtc` disconnects with "no a=fingerprint before dtls" if no expected fingerprint was ever set, even with verification off (`src/lib.rs`, the `DtlsOutput::PeerCert` arm). The listener sets a dummy fingerprint of 32 zero bytes to get past that check. The test confirms that the server completes the handshake with a client certificate generated moments earlier and that the fingerprint the server observed is the client's.

## Measurements

All on loopback, one run each, so treat them as rough.

- 4,000 cells each way at the same time: 0.88 s in a debug build (37 Mbit/s per direction), 0.62 s in a release build (53 Mbit/s per direction). The trial loop is simple (one datagram per step, a 5 ms wait cap, the default 128 KiB send buffer), so this is a floor, not what the library can do.
- Each 1,024-byte cell left as one UDP payload of 1,089 bytes (8,000 of 8,000 data datagrams in the bulk test). That is 1,117 bytes with IPv4 and UDP headers, or 1,137 with IPv6, which supports the claim in G.3 that a cell fits one datagram. str0m's default MTU target is 1,150 bytes of UDP payload.
- Time from first packet to an open channel: 47 ms between two processes (debug build).
- Two-process run: `direct listen 127.0.0.1:0` printed a 342-character record; `direct connect <record> 2000` reported 2,000 cells echoed in order in 0.43 s.

## Limits and findings

- **The listening address must be specific.** ICE drops a request whose destination is not a local candidate, and a socket bound to `0.0.0.0` does not report the destination of each datagram through the standard library. The listener refuses an unspecified address. A Peddler behind one-to-one address translation would probably declare its public address as the candidate and pass that same address as the destination of every datagram. That was not tried.
- **IPv6** works on loopback (`ipv6_loopback_works`). One socket per address family is needed. Dual-stack on one socket was not tried.
- **STUN FINGERPRINT is not verified.** The `is` parser stores the CRC-32 attribute and never checks it. A request with a correct integrity code and a damaged CRC is answered. This does not break (d), since the integrity code is what guards the port, but a strict STUN receiver would discard such a message.
- **Message size.** str0m's default receive limit is 256 KiB per message and the default send buffer is 128 KiB. `Channel::write` returns `false` when the buffer is full, and the caller must try again later. Only 1,024-byte messages were sent. Nothing in our code enforces the cell size yet.
- **DTLS version.** The default is DTLS 1.2 only. 1.3 and auto-detection exist (`set_dtls_version`) and were not tried.
- **Not pure Rust.** With the `rust-crypto` feature, the handshake and record ciphers come from RustCrypto, but `str0m-rust-crypto` turns on dimpl's `rcgen` feature, which turns on dimpl's `aws-lc-rs` feature. `aws-lc-sys` (C, needs a C compiler) is therefore still built. It built without trouble here. Cross-compiling for iOS and Linux targets was not tried.
- **A media stack is compiled in.** str0m has no feature to leave out RTP, codecs, and bandwidth estimation. The code is unused. The normal dependency tree of `fsp-link` is 109 crates.
- **Closing.** The `Dialer` has no orderly close. When a client process exits, the server keeps the connection until ICE declares it disconnected. How long that takes with ICE-lite was not measured.
- **Scaling.** The trial listener asks each connection in turn whether it accepts a datagram, which is linear in the number of connections. Production code should index connections by source address and by `u`. Building the spare `Rtc` clones the certificate and sets up DTLS state, and happens once per accepted client, not once per stray datagram.
- **The direct API can panic on inconsistent use**, according to its documentation. Our use follows str0m's own `data-channel-direct` test.
- Packet loss, reordering, address translation, and long-lived connections were not tested. Everything ran on loopback.

## Where Appendix G.2 needs attention

None of these blocks implementation. The first two are gaps in the text; the third is a design observation.

1. **Case of the hexadecimal digits.** G.2 does not say. Both ends must agree, since the strings are compared and used as keys. The trial uses lowercase, and the server ignores a client fragment that is not 16 lowercase hexadecimal characters.
2. **How `u` enters the hash.** `h("FSP1/ice-client" || knock || u)` should say that `u` is its 16 ASCII bytes as sent in USERNAME. The trial does this.
3. **The client password is never used when the Peddler runs ICE-lite.** A STUN request and its response are both keyed with the password of the agent that receives the request. An ICE-lite server only receives requests, so everything on the wire is keyed with the Peddler's password, and the client's password would matter only if the Peddler sent checks of its own (full ICE). It follows that the integrity code proves possession of the knock value and nothing about which client is sending. Anyone who holds the contact record and sees a `u` on the wire (USERNAME is not encrypted) can form a valid check carrying that `u` from another address. DTLS still protects the channel, so this is at most a way to disturb another client's connection. Whether str0m would move the connection to the new address in that case was not tested. G.2 could either note this or say that the Peddler runs ICE-lite and drop the client password.

Also worth stating in G.2 or the build plan: the user name in a check is `<Peddler ufrag>:<u>`, which is standard ICE, and is where the server reads `u`.
