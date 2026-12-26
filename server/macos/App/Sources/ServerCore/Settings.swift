import Foundation

/// How the person has asked the server to run.
public struct ServerSettings: Equatable, Sendable {
    /// The address customers send to. It goes into the contact record, so
    /// it must be one that customers can reach.
    public var address: String
    public var port: Int
    /// Proxy to any host, rather than only to the hosts listed.
    public var openProxy: Bool
    /// The hosts a proxy that is not open may connect to: names, or
    /// `*.suffix`, separated by spaces or commas.
    public var hosts: String
    /// Keep the Mac from idle sleep while serving.
    public var stayAwake: Bool

    public init(address: String, port: Int = 47600, openProxy: Bool = false, hosts: String = "", stayAwake: Bool = true) {
        self.address = address
        self.port = port
        self.openProxy = openProxy
        self.hosts = hosts
        self.stayAwake = stayAwake
    }

    public var hostList: [String] {
        hosts.split(whereSeparator: { $0 == "," || $0.isWhitespace }).map(String.init)
    }

    /// What is wrong with these settings, if anything.
    public var problem: String? {
        if address.isEmpty { return "Give the address customers will send to." }
        if address == "0.0.0.0" || address == "::" {
            return "Give the one address customers will send to, not every address."
        }
        if !(1...65535).contains(port) { return "The port must be between 1 and 65535." }
        if !openProxy && hostList.isEmpty {
            return "List at least one host to proxy to, or choose to proxy to any host."
        }
        return nil
    }

    /// The daemon's arguments for these settings.
    public var arguments: [String] {
        let listen = address.contains(":") ? "[\(address)]:\(port)" : "\(address):\(port)"
        var arguments = ["run", "--listen", listen]
        if openProxy {
            arguments.append("--open-proxy")
        } else {
            arguments.append("--proxy")
            for host in hostList { arguments += ["--allow", host] }
        }
        if stayAwake { arguments.append("--stay-awake") }
        return arguments
    }

    // Kept in the user's defaults.

    public static func load(from defaults: UserDefaults = .standard) -> ServerSettings {
        ServerSettings(
            address: defaults.string(forKey: "address") ?? localAddress() ?? "",
            port: defaults.object(forKey: "port") as? Int ?? 47600,
            openProxy: defaults.bool(forKey: "openProxy"),
            hosts: defaults.string(forKey: "hosts") ?? "",
            stayAwake: defaults.object(forKey: "stayAwake") as? Bool ?? true)
    }

    public func save(to defaults: UserDefaults = .standard) {
        defaults.set(address, forKey: "address")
        defaults.set(port, forKey: "port")
        defaults.set(openProxy, forKey: "openProxy")
        defaults.set(hosts, forKey: "hosts")
        defaults.set(stayAwake, forKey: "stayAwake")
    }
}

/// This Mac's address on its local network: the first IPv4 address of an
/// interface that is up and is not the loopback. A server behind a home
/// router is reached from outside at the router's address, which this
/// cannot know.
public func localAddress() -> String? {
    var list: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&list) == 0, let first = list else { return nil }
    defer { freeifaddrs(list) }
    for interface in sequence(first: first, next: { $0.pointee.ifa_next }) {
        let flags = Int32(interface.pointee.ifa_flags)
        guard flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0,
            let address = interface.pointee.ifa_addr, address.pointee.sa_family == sa_family_t(AF_INET),
            String(cString: interface.pointee.ifa_name).hasPrefix("en")
        else { continue }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        if getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
            return String(decoding: host.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)
        }
    }
    return nil
}
