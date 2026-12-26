// The packet tunnel.
//
// The system hands this extension the packets of every connection to an
// address in the tunnel's range, and asks it to resolve names. All of the
// work is done by the client core, in Rust (core/fsp-ffi): this file
// tells the system what to route here and passes packets both ways.
//
// There are two ways to run it. By default, what is routed here is the
// range the tunnel hands out as stand-ins for host names. A name looked
// up while the tunnel is on resolves to an address in that range, so
// connections by name come here and are carried, and nothing else is
// touched. With "everything" set, the default routes for IPv4 and IPv6
// come here as well: a connection made to an address is carried under
// the server name in its TLS greeting, and what the protocol cannot
// carry goes nowhere. Blocking traffic while the tunnel is down (the
// kill switch) is the system's doing, asked for by the application in
// the VPN configuration.

import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private var tunnel: OpaquePointer?

    private struct Failure: LocalizedError {
        let errorDescription: String?
    }

    override func startTunnel(
        options: [String: NSObject]?, completionHandler: @escaping @Sendable (Error?) -> Void
    ) {
        let configuration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
        guard let contact = configuration["contact"] as? String, !contact.isEmpty else {
            completionHandler(Failure(errorDescription: "No server has been chosen."))
            return
        }
        // Names under these domains alone are resolved by the tunnel.
        // With none listed, every name is.
        let domains = configuration["domains"] as? [String] ?? []
        let requireTLS = configuration["requireTLS"] as? Bool ?? true
        let everything = configuration["everything"] as? Bool ?? false
        // What to pay a server that charges with, if a wallet is set up.
        let wallet = WalletSettings(from: configuration).described(owner: false)

        var address = [CChar](repeating: 0, count: 64)
        guard fsp_contact_address(contact, &address, address.count) == 1 else {
            completionHandler(Failure(errorDescription: "The server's contact record is not valid."))
            return
        }
        let server = String(decoding: address.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: server)
        let ipv4 = NEIPv4Settings(addresses: [FSP_INTERFACE_ADDRESS], subnetMasks: ["255.255.255.255"])
        if everything {
            ipv4.includedRoutes = [NEIPv4Route.default()]
            // The link to the server is this process's own and the system
            // keeps it out of the tunnel. This says so again for the
            // routing table.
            if server.contains(".") {
                ipv4.excludedRoutes = [NEIPv4Route(destinationAddress: server, subnetMask: "255.255.255.255")]
            }
            // Names are given IPv4 addresses only, but a program can
            // still connect to an IPv6 address, and that must come here
            // too instead of going around.
            let ipv6 = NEIPv6Settings(
                addresses: [FSP_INTERFACE_ADDRESS_V6], networkPrefixLengths: [NSNumber(value: FSP_INTERFACE_PREFIX_V6)])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            settings.ipv6Settings = ipv6
        } else {
            ipv4.includedRoutes = [NEIPv4Route(destinationAddress: FSP_ROUTE_ADDRESS, subnetMask: FSP_INTERFACE_MASK)]
        }
        settings.ipv4Settings = ipv4
        let dns = NEDNSSettings(servers: [FSP_DNS_ADDRESS])
        dns.matchDomains = domains.isEmpty || everything ? [""] : domains
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: FSP_MTU)

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self, error == nil else {
                completionHandler(error)
                return
            }
            var why = [CChar](repeating: 0, count: 256)
            // The core calls back on its own thread, until it is stopped
            // in stopTunnel, and the system keeps this object until then.
            let context = Unmanaged.passUnretained(self).toOpaque()
            let flags = (requireTLS ? FSP_REQUIRE_TLS : 0) | (everything ? FSP_CARRY_ADDRESSES : 0)
            self.tunnel = fsp_tunnel_start(
                contact, wallet, flags,
                { context, packet, length in
                    guard let context, let packet, length > 0 else { return }
                    let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(context).takeUnretainedValue()
                    let family = packet.pointee >> 4 == 6 ? AF_INET6 : AF_INET
                    provider.packetFlow.writePackets(
                        [Data(bytes: packet, count: length)], withProtocols: [NSNumber(value: family)])
                },
                context, &why, why.count)
            guard self.tunnel != nil else {
                let reason = String(decoding: why.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)
                completionHandler(Failure(errorDescription: reason))
                return
            }
            self.readPackets()
            self.waitUntilConnected(completionHandler)
        }
    }

    /// Tells the system the tunnel is up only when the server has been
    /// reached, so that "Connected" means what a person takes it to mean.
    /// Gives up, and says why, if the server cannot be used or does not
    /// answer in time.
    private func waitUntilConnected(_ completionHandler: @escaping @Sendable (Error?) -> Void) {
        DispatchQueue.global().async { [weak self] in
            let deadline = Date().addingTimeInterval(30)
            while let self, self.tunnel != nil {
                let state = self.state()
                switch state["state"] as? String {
                case "connected":
                    completionHandler(nil)
                    return
                case "unusable":
                    self.fail(state["detail"] as? String ?? "The server cannot be used.", completionHandler)
                    return
                default:
                    if Date() > deadline {
                        self.fail("The server did not answer.", completionHandler)
                        return
                    }
                }
                Thread.sleep(forTimeInterval: 0.1)
            }
        }
    }

    private func fail(_ reason: String, _ completionHandler: @escaping @Sendable (Error?) -> Void) {
        let stopping = tunnel
        tunnel = nil
        fsp_tunnel_stop(stopping)
        completionHandler(Failure(errorDescription: reason))
    }

    /// The core's account of itself.
    private func state() -> [String: Any] {
        guard let tunnel else { return [:] }
        var buffer = [CChar](repeating: 0, count: 2048)
        let length = min(fsp_tunnel_status(tunnel, &buffer, buffer.count), buffer.count - 1)
        let json = Data(buffer.prefix(length).map(UInt8.init(bitPattern:)))
        return (try? JSONSerialization.jsonObject(with: json) as? [String: Any]) ?? [:]
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let stopping = tunnel
        tunnel = nil
        fsp_tunnel_stop(stopping)
        completionHandler()
    }

    /// The application asks how the tunnel is. Any message gets the
    /// core's state, as JSON.
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let tunnel else {
            completionHandler?(nil)
            return
        }
        var buffer = [CChar](repeating: 0, count: 2048)
        let length = min(fsp_tunnel_status(tunnel, &buffer, buffer.count), buffer.count - 1)
        completionHandler?(Data(buffer.prefix(length).map(UInt8.init(bitPattern:))))
    }

    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, let tunnel = self.tunnel else { return }
            for packet in packets {
                packet.withUnsafeBytes { bytes in
                    fsp_tunnel_packet(tunnel, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
                }
            }
            self.readPackets()
        }
    }
}
