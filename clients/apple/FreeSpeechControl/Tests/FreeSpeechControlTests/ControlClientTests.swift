import Foundation
import Testing

@testable import FreeSpeechControl

/// A daemon's end of the channel, answering one request with a fixed line.
private func serveOnce(at path: String, answer: String) -> Thread {
    unlink(path)
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: Array(path.utf8)) }
    let bound = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    precondition(bound == 0 && listen(fd, 1) == 0)
    let thread = Thread {
        let conn = accept(fd, nil, nil)
        var byte: UInt8 = 0
        while read(conn, &byte, 1) == 1, byte != 0x0A {}
        _ = answer.withCString { write(conn, $0, strlen($0)) }
        close(conn)
        close(fd)
        unlink(path)
    }
    thread.start()
    return thread
}

private func temporarySocket() -> String {
    // Short, because a socket's path is limited to about a hundred bytes.
    "/tmp/fsc-\(UInt32.random(in: 0...UInt32.max)).sock"
}

private struct Status: Decodable {
    let uptimeSeconds: UInt64
    let paused: Bool
}

@Test func anAnswerIsDecoded() throws {
    let path = temporarySocket()
    _ = serveOnce(at: path, answer: "{\"ok\":true,\"uptime_seconds\":42,\"paused\":false}\n")
    let status = try ControlClient(socketPath: path).call("status", as: Status.self)
    #expect(status.uptimeSeconds == 42)
    #expect(!status.paused)
}

@Test func aRefusalCarriesItsReason() {
    let path = temporarySocket()
    _ = serveOnce(at: path, answer: "{\"ok\":false,\"error\":\"unknown command\"}\n")
    #expect(throws: ControlError.refused("unknown command")) {
        try ControlClient(socketPath: path).call("dance")
    }
}

@Test func noDaemonIsReportedAsNotRunning() {
    #expect(throws: ControlError.notRunning) {
        try ControlClient(socketPath: temporarySocket()).call("status")
    }
}

@Test func anAnswerThatIsNotAnAnswerFails() {
    let path = temporarySocket()
    _ = serveOnce(at: path, answer: "hello\n")
    #expect(throws: ControlError.failed("The answer was not understood")) {
        try ControlClient(socketPath: path).call("status")
    }
}

@Test func sizesAndTimesReadWell() {
    #expect(megabytes(5_100_000) == "5.1 MB")
    #expect(megabytes(2_500_000_000) == "2.50 GB")
    #expect(duration(seconds: 59) == "59 s")
    #expect(duration(seconds: 3_700) == "1 h 1 min")
}
