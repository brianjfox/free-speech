import Foundation
import FreeSpeechControl
import Observation

/// What the client daemon says about itself.
public struct ClientStatus: Decodable, Sendable, Equatable {
    public let version: String
    /// `disconnected`, `connecting`, `connected`, `waiting`, or `unusable`.
    public let state: String
    /// What went wrong, when something did.
    public let detail: String?
    public let server: String?
    /// Where programs connect.
    public let socks: String
    public let connections: Int
    public let carried: UInt64
    public let refused: UInt64
    public let bytesUp: UInt64
    public let bytesDown: UInt64
    /// Whether the server is kept from knowing both who the customer is
    /// and where the customer connects. With one server, it is not.
    public let `private`: Bool
}

/// The client as the application sees it.
@MainActor
@Observable
public final class ClientModel {
    /// The daemon's last answer. `nil` when it is not running.
    public private(set) var status: ClientStatus?
    /// Why the last thing asked for did not happen.
    public private(set) var problem: String?

    private let client: ControlClient
    private let directory: URL
    private let program: URL?
    private let socks: String

    /// - Parameters:
    ///   - socks: where programs are to connect, on this Mac.
    ///   - directory: where the daemon keeps its settings and its control
    ///     channel. `nil` for the place it uses when not told otherwise.
    ///   - program: the daemon. `nil` for the one in the application.
    public init(socks: String = "127.0.0.1:1080", directory: URL? = nil, program: URL? = nil) {
        self.socks = socks
        self.directory = directory ?? ControlClient.directory(program: "speech")
        self.program = program ?? Daemon.program(named: "speech")
        self.client = ControlClient(socketPath: self.directory.appendingPathComponent("control.sock").path)
    }

    public var isRunning: Bool { status != nil }
    public var isConnected: Bool { status?.state == "connected" }
    public var hasServer: Bool { status?.server != nil }

    /// One line for the head of the menu.
    public var headline: String {
        guard let status else { return "Free Speech is off" }
        let server = status.server ?? "a server"
        switch status.state {
        case "connected": return "Connected to \(server)"
        case "connecting": return "Connecting to \(server)…"
        case "waiting": return "Lost \(server). Trying again…"
        case "unusable": return "Cannot use \(server)"
        default: return "No server chosen"
        }
    }

    /// What to give a program so that it uses the proxy. The `h` asks it
    /// to leave host names for the proxy to look up, which this proxy
    /// requires.
    public var proxyAddress: String? {
        status.map { "socks5h://\($0.socks)" }
    }

    public var log: URL { directory.appendingPathComponent("speech.log") }

    private func ask<Answer: Decodable & Sendable>(
        _ command: String, _ arguments: [String: String] = [:], as type: Answer.Type
    ) async throws -> Answer {
        let client = client
        return try await Task.detached { try client.call(command, arguments, as: type) }.value
    }

    /// Asks the daemon how it is.
    public func refresh() async {
        status = try? await ask("status", as: ClientStatus.self)
    }

    /// Starts the daemon. It goes back to the server it used last.
    public func start() async {
        problem = nil
        await refresh()
        guard !isRunning else { return }
        guard let program else {
            problem = "The client program is missing from this application."
            return
        }
        do {
            try Daemon.start(
                program: program, arguments: ["run", "--socks", socks, "--state", directory.path], log: log)
        } catch {
            problem = error.localizedDescription
            return
        }
        for _ in 0..<40 {
            try? await Task.sleep(for: .milliseconds(100))
            await refresh()
            if isRunning { return }
        }
        problem = Daemon.lastLine(of: log) ?? "The client did not start."
    }

    private func tell(_ command: String, _ arguments: [String: String] = [:]) async {
        problem = nil
        do {
            _ = try await ask(command, arguments, as: Done.self)
        } catch {
            problem = error.localizedDescription
        }
        await refresh()
    }

    /// Stops the daemon. Programs using the proxy lose their connections.
    public func stop() async {
        await tell("quit")
        for _ in 0..<20 where isRunning {
            try? await Task.sleep(for: .milliseconds(100))
            await refresh()
        }
    }

    /// Whether `text` has the form of a contact record. Whether it is a
    /// true one is for the daemon to say.
    public nonisolated static func looksLikeContactRecord(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.count == 342 && trimmed.allSatisfy(\.isHexDigit)
    }

    /// Uses the server with this contact record, leaving any other.
    public func connect(contactRecord: String) async {
        guard Self.looksLikeContactRecord(contactRecord) else {
            problem = "That is not a contact record. Copy one from a server first."
            return
        }
        if !isRunning { await start() }
        guard isRunning else { return }
        await tell("connect", ["contact": contactRecord.trimmingCharacters(in: .whitespacesAndNewlines)])
    }

    /// Stops using the server and forgets it.
    public func disconnect() async { await tell("disconnect") }
}
