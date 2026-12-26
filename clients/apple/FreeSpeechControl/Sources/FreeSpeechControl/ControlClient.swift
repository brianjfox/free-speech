// The local control channel, from an application's side.
//
// A Free Speech daemon listens on a Unix socket that only its own user
// can open. A request is one line of JSON with a `command`; the answer is
// one line of JSON that always has `ok`, and has `error` when `ok` is
// false. The Rust side of this is the `fsp-control` crate.

import Foundation

/// Why a request to a daemon failed.
public enum ControlError: Error, LocalizedError, Sendable, Equatable {
    /// Nothing is listening: the daemon is not running.
    case notRunning
    /// The daemon did not answer in time, or the channel failed.
    case failed(String)
    /// The daemon answered that it would not do what was asked.
    case refused(String)

    public var errorDescription: String? {
        switch self {
        case .notRunning: "Not running"
        case .failed(let why), .refused(let why): why
        }
    }
}

/// An answer that carries nothing but success.
public struct Done: Decodable, Sendable {}

/// A way to send requests to one daemon.
public struct ControlClient: Sendable {
    /// Longest answer accepted, in bytes. The daemon's own limit.
    static let lineMax = 64 * 1024

    public let socketPath: String

    public init(socketPath: String) {
        self.socketPath = socketPath
    }

    /// The channel of the daemon named `program`, where it keeps it when
    /// not told otherwise.
    public init(program: String) {
        self.init(socketPath: Self.directory(program: program).appendingPathComponent("control.sock").path)
    }

    /// The directory in which the daemon named `program` keeps its state.
    public static func directory(program: String) -> URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/FreeSpeech")
            .appendingPathComponent(program)
    }

    private struct Envelope: Decodable {
        let ok: Bool
        let error: String?
    }

    /// Sends one request and waits for its answer. This blocks, for at
    /// most `timeout` seconds at each step, so call it off the main thread.
    public func call<Answer: Decodable>(
        _ command: String,
        _ arguments: [String: String] = [:],
        as: Answer.Type = Done.self,
        timeout: TimeInterval = 3
    ) throws -> Answer {
        var request = arguments
        request["command"] = command
        var line = try JSONEncoder().encode(request)
        line.append(0x0A)
        let answer = try exchange(line, timeout: timeout)
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        guard let envelope = try? decoder.decode(Envelope.self, from: answer) else {
            throw ControlError.failed("The answer was not understood")
        }
        guard envelope.ok else {
            throw ControlError.refused(envelope.error ?? "Refused")
        }
        do {
            return try decoder.decode(Answer.self, from: answer)
        } catch {
            throw ControlError.failed("The answer was not understood")
        }
    }

    private func exchange(_ line: Data, timeout: TimeInterval) throws -> Data {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ControlError.failed("No socket") }
        defer { close(fd) }

        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        var limit = timeval(
            tv_sec: Int(timeout),
            tv_usec: Int32((timeout - timeout.rounded(.down)) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))

        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let path = Array(socketPath.utf8)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard path.count < capacity else { throw ControlError.failed("The socket's path is too long") }
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            buffer.copyBytes(from: path)
        }
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connected == 0 else {
            // No socket file, or a file that nothing listens on.
            if errno == ENOENT || errno == ECONNREFUSED { throw ControlError.notRunning }
            throw ControlError.failed(String(cString: strerror(errno)))
        }

        var sent = 0
        while sent < line.count {
            let n = line.withUnsafeBytes { write(fd, $0.baseAddress! + sent, line.count - sent) }
            guard n > 0 else { throw ControlError.failed("The request could not be sent") }
            sent += n
        }

        var answer = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while !answer.contains(0x0A) {
            let n = read(fd, &buffer, buffer.count)
            guard n > 0 else { throw ControlError.failed("No answer") }
            answer.append(contentsOf: buffer[..<n])
            guard answer.count <= Self.lineMax else { throw ControlError.failed("The answer was too long") }
        }
        return answer.prefix(while: { $0 != 0x0A })
    }
}
