// Starting a daemon that ships inside an application.

import Foundation

public enum Daemon {
    /// Where the daemon program named `name` is: beside the application's
    /// own program in its bundle, or, for a build run outside a bundle,
    /// wherever the environment variable `FREESPEECH_BIN` says.
    public static func program(named name: String) -> URL? {
        if let bundled = Bundle.main.url(forAuxiliaryExecutable: name),
            FileManager.default.isExecutableFile(atPath: bundled.path)
        {
            return bundled
        }
        if let directory = ProcessInfo.processInfo.environment["FREESPEECH_BIN"] {
            let candidate = URL(fileURLWithPath: directory).appendingPathComponent(name)
            if FileManager.default.isExecutableFile(atPath: candidate.path) {
                return candidate
            }
        }
        return nil
    }

    /// Starts the daemon and returns at once. The daemon is not tied to
    /// the application: it goes on running when the application quits,
    /// and is stopped by asking it to quit over its control channel.
    ///
    /// What the daemon writes goes to `log`, which is started afresh.
    public static func start(program: URL, arguments: [String], log: URL) throws {
        try FileManager.default.createDirectory(
            at: log.deletingLastPathComponent(), withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        FileManager.default.createFile(atPath: log.path, contents: nil, attributes: [.posixPermissions: 0o600])
        let output = try FileHandle(forWritingTo: log)
        let process = Process()
        process.executableURL = program
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = output
        try process.run()
    }

    /// The last lines of a daemon's log, for saying why it did not start.
    public static func lastLine(of log: URL) -> String? {
        guard let text = try? String(contentsOf: log, encoding: .utf8) else { return nil }
        return text.split(separator: "\n").last.map(String.init)
    }
}

/// A number of bytes, in words.
public func megabytes(_ bytes: UInt64) -> String {
    if bytes < 1_000_000 { return String(format: "%.0f kB", Double(bytes) / 1e3) }
    if bytes < 1_000_000_000 { return String(format: "%.1f MB", Double(bytes) / 1e6) }
    return String(format: "%.2f GB", Double(bytes) / 1e9)
}

/// A length of time, in words.
public func duration(seconds: UInt64) -> String {
    switch seconds {
    case ..<60: "\(seconds) s"
    case ..<3600: "\(seconds / 60) min"
    case ..<86400: "\(seconds / 3600) h \(seconds % 3600 / 60) min"
    default: "\(seconds / 86400) d \(seconds % 86400 / 3600) h"
    }
}
