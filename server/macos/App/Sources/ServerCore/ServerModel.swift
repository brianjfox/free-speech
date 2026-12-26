import Foundation
import FreeSpeechControl
import Observation

/// What the daemon says about itself.
public struct ServerStatus: Decodable, Sendable, Equatable {
    public let version: String
    public let listening: String
    public let roles: String
    public let paused: Bool
    public let stayingAwake: Bool
    public let uptimeSeconds: UInt64
    public let links: Int
    public let routes: Int
    public let connections: Int
    public let cellsIn: UInt64
    public let cellsOut: UInt64
    public let winningTickets: UInt64
    public let charging: Bool
}

private struct Contact: Decodable, Sendable {
    let contact: String
}

/// The server as the application sees it.
@MainActor
@Observable
public final class ServerModel {
    /// The daemon's last answer. `nil` when it is not running.
    public private(set) var status: ServerStatus?
    /// Why the last thing asked for did not happen.
    public private(set) var problem: String?
    public var settings: ServerSettings

    private let client: ControlClient
    private let directory: URL
    private let program: URL?

    /// - Parameters:
    ///   - directory: where the daemon keeps its keys and its control
    ///     channel. `nil` for the place it uses when not told otherwise.
    ///   - program: the daemon. `nil` for the one in the application.
    public init(settings: ServerSettings, directory: URL? = nil, program: URL? = nil) {
        self.settings = settings
        self.directory = directory ?? ControlClient.directory(program: "peddlerd")
        self.program = program ?? Daemon.program(named: "peddlerd")
        self.client = ControlClient(socketPath: self.directory.appendingPathComponent("control.sock").path)
    }

    public var isRunning: Bool { status != nil }

    /// One line for the head of the menu.
    public var headline: String {
        guard let status else { return "Server stopped" }
        return status.paused ? "Paused: taking no new customers" : "Serving on \(status.listening)"
    }

    public var log: URL { directory.appendingPathComponent("peddlerd.log") }

    private func ask<Answer: Decodable & Sendable>(_ command: String, as type: Answer.Type) async throws -> Answer {
        let client = client
        return try await Task.detached { try client.call(command, as: type) }.value
    }

    /// Asks the daemon how it is.
    public func refresh() async {
        status = try? await ask("status", as: ServerStatus.self)
    }

    /// Starts the daemon with the current settings.
    public func start() async {
        problem = nil
        await refresh()
        guard !isRunning else { return }
        if let wrong = settings.problem {
            problem = wrong
            return
        }
        guard let program else {
            problem = "The server program is missing from this application."
            return
        }
        do {
            try Daemon.start(
                program: program, arguments: settings.arguments + ["--state", directory.path], log: log)
        } catch {
            problem = error.localizedDescription
            return
        }
        // The first start makes keys and a certificate before it listens.
        for _ in 0..<40 {
            try? await Task.sleep(for: .milliseconds(100))
            await refresh()
            if isRunning { return }
        }
        problem = Daemon.lastLine(of: log) ?? "The server did not start."
    }

    private func tell(_ command: String) async {
        problem = nil
        do {
            _ = try await ask(command, as: Done.self)
        } catch {
            problem = error.localizedDescription
        }
        await refresh()
    }

    /// Stops the daemon. Customers' connections end.
    public func stop() async {
        await tell("quit")
        for _ in 0..<20 where isRunning {
            try? await Task.sleep(for: .milliseconds(100))
            await refresh()
        }
    }

    /// Stops taking new customers, leaving those being served.
    public func pause() async { await tell("pause") }

    public func resume() async { await tell("resume") }

    /// The record a customer needs in order to use this server.
    public func contactRecord() async -> String? {
        do {
            return try await ask("contact", as: Contact.self).contact
        } catch {
            problem = error.localizedDescription
            return nil
        }
    }
}
