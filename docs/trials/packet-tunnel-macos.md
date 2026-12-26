# Trial: A Signed Packet Tunnel on macOS

| | |
|---|---|
| Date | December 25, 2026 |
| Question | Can a packet tunnel extension, signed for development with the project owner's team, be installed and started on a Mac, and pass packets both ways? |
| Answer | Yes |
| Machine | macOS 27.4, Xcode 27.0, Apple silicon, System Integrity Protection on |

## Method

`clients/macos/project.yml` describes an application and a packet tunnel provider packaged as an application extension, both sandboxed, both with the `packet-tunnel-provider` value of the Network Extensions entitlement. The Xcode project is generated with `xcodegen` and built from the command line with automatic signing:

```text
cd clients/macos && xcodegen
xcodebuild -project FreeSpeechVPN.xcodeproj -scheme FreeSpeechVPN \
    -allowProvisioningUpdates -allowProvisioningDeviceRegistration \
    -derivedDataPath ../../target/xcode build
```

The extension claims the route `198.18.0.0/15`, a range reserved for testing that nothing on the Internet uses, and answers ICMP echo requests sent into it. It does not claim the default route.

## Result

- The application ran from the build directory. It did not need to be in `/Applications`.
- Saving the configuration raised the system's prompt once. After it was allowed, the configuration appeared under VPN in System Settings and in `scutil --nc list`.
- `scutil --nc start "Free Speech"` connected in under a second. The range was routed to a `utun` interface.
- `ping` into the range: 4 of 4 answered, 0.4 to 0.65 ms, so packets pass from the system to the extension and back.
- Traffic outside the range kept its usual route, and a fetch over it succeeded while the tunnel was up.

## What Was Needed

- A paid Apple Developer Program membership. With a lapsed membership Xcode reports the team as a personal team, which cannot have the Network Extensions capability.
- The Mac registered as a development device in the account. `-allowProvisioningDeviceRegistration` does this.
- Swift 6: the `async` overrides of `startTunnel` do not compile under strict concurrency checking, because the options dictionary is not `Sendable`. The overrides that take a completion handler do.

## With the Client Core Linked In

The same day, the extension was rebuilt around the client core (`core/fsp-ffi`, a Rust static library of about 32 MB before linking) and pointed at a server installed by `tools/linux/deploy.sh` on a Debian 13 host in New York, from a Mac in Europe. Only names under three test domains were sent into the tunnel.

- A name under those domains resolved to a stand-in address (198.19.0.1), and `curl` with no proxy settings fetched a page over TLS in 0.55 s.
- A site that reports the caller's address reported the server's, not the Mac's.
- 25 MB down and 5 MB up arrived with the right sizes, at about 1 MB and 0.9 MB a second. Six fetches at once all succeeded.
- Plain HTTP to one of the domains was refused and counted as not TLS.
- A site outside those domains kept its usual route.

Three faults found by these runs were fixed afterward:

- **Speed.** The WebRTC library holds at most 128 KiB of unacknowledged data on a link unless told otherwise, which caps a link at that much per round trip: 1.1 MB a second over this 115 ms path. With the limit at 2 MiB, and the stream window raised from 256 cells to 1,024, downloads ran at 7 to 8 MB a second (11 without the tunnel). Uploads did not improve as much: 1 to 2.5 MB a second against 10 without the tunnel, and four at once were slower in total than one.
- **Uploads.** Part of the cause was at the server. Its UDP socket had the system's default receive buffer (208 KiB on Linux), and it read one datagram per turn of its loop, so a burst from a fast sender overflowed the buffer: the kernel counted 415 datagrams dropped during one 20 MB upload. Both ends now read every waiting datagram each turn and ask for 4 MiB socket buffers, and the installer raises the kernel's limit so that the server gets them. Drops went to none. Five uploads of 20 MB then ran at 4.7, 0.5, 2.6, 3.0, and 3.3 MB a second, against 10.5 without the tunnel. The rest of the gap, and the spread between runs, has not been explained. Neither end was short of processor, nothing was dropped at either socket, and the same upload in containers on one machine runs at 10 MB a second, which points at how the link's congestion control behaves over distance in that direction. Finding out needs measurements from inside the WebRTC library.
- **The first connection after a quiet spell.** The server kept a connection object ready for its next customer. One kept for more than some seconds never completed, so a customer arriving at an idle server waited out a timeout and tried again: 6 s to connect, against 1 s. The server now makes the object when the customer arrives.
- **"Connected" too soon.** The extension told the system the tunnel was up before the server had been reached. It now waits, so the system shows Connecting until traffic can pass: 1.2 s in four starts out of four.

With every name sent into the tunnel instead of three domains, nothing was carried on this Mac: Tailscale was running, and its resolver took precedence over the tunnel's for names in general. Names under listed domains still reached the tunnel. This was not tried with Tailscale off.

A server on the same Mac as the extension cannot be used for this: its own lookups go through the tunnel, and it rightly refuses the stand-in addresses as not public.

## Everything Through the Tunnel

The application now has a setting to route everything into the tunnel, IPv4 and IPv6, with two more beneath it: block everything while the VPN is on but not connected (the system's `includeAllNetworks`, the kill switch of TUN-6), and reach the local network directly (TUN-9). In this mode the core also carries a connection made to an address, under the server name in its TLS greeting (TUN-4).

What has been run is the core's side, on Linux in containers (`tools/e2e/run.sh`): with the default route pointed at the tunnel, a TLS connection to an address was carried under its name, one with no name was refused, and a DNS query sent to another resolver got no answer. The Mac settings build and are saved into the VPN configuration, and have never been turned on: doing so stops everything on the Mac that is not TLS, SSH sessions included, so it is left for a person to try on purpose. Two things in particular are unknown. The first is whether the extension's own link to the server still gets out with the block on, since it uses an ordinary UDP socket and Apple's block has treated those differently from its own network interfaces on some releases. The second is how the mode behaves beside Tailscale.

## Not Tested

- A system extension, which distribution outside the App Store requires (TUN-1). This trial used an application extension, which is enough for development and for the App Store.
- On a Mac: claiming the default route, the kill switch (TUN-6), the local network setting (TUN-9), and captive portals (MAC-1).
- The extension's memory use, and every name on the Mac sent into the tunnel at once.
- Behavior across sleep, network changes, and extension restarts.
