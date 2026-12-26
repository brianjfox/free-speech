import Foundation
import FreeSpeechControl
import Testing

@testable import ClientCore

private func built(_ name: String) -> URL? {
    let root = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let program = root.appendingPathComponent("target/debug/\(name)")
    return FileManager.default.isExecutableFile(atPath: program.path) ? program : nil
}

private func temporaryDirectory() -> URL {
    // Short, because a socket's path is limited to about a hundred bytes.
    URL(fileURLWithPath: "/tmp/fsc-\(UInt32.random(in: 0...UInt32.max))")
}

@Test func contactRecordsAreRecognizedByTheirForm() {
    #expect(ClientModel.looksLikeContactRecord(String(repeating: "a1", count: 171) + "\n"))
    #expect(!ClientModel.looksLikeContactRecord(String(repeating: "a1", count: 170)))
    #expect(!ClientModel.looksLikeContactRecord(String(repeating: "zz", count: 171)))
    #expect(!ClientModel.looksLikeContactRecord("https://example.com"))
}

@Test(.enabled(if: built("speech") != nil && built("peddlerd") != nil, "run `cargo build` first"))
@MainActor func theModelDrivesARealClientToARealServer() async throws {
    let serverDirectory = temporaryDirectory()
    let clientDirectory = temporaryDirectory()
    defer {
        try? FileManager.default.removeItem(at: serverDirectory)
        try? FileManager.default.removeItem(at: clientDirectory)
    }

    // A server to connect to, and its contact record.
    let server = ControlClient(socketPath: serverDirectory.appendingPathComponent("control.sock").path)
    try Daemon.start(
        program: built("peddlerd")!,
        arguments: ["run", "--listen", "127.0.0.1:47621", "--open-proxy", "--state", serverDirectory.path],
        log: serverDirectory.appendingPathComponent("log"))
    struct Contact: Decodable { let contact: String }
    var record: String?
    for _ in 0..<40 where record == nil {
        try await Task.sleep(for: .milliseconds(100))
        record = try? server.call("contact", as: Contact.self).contact
    }
    let contact = try #require(record)

    let model = ClientModel(socks: "127.0.0.1:47622", directory: clientDirectory, program: built("speech"))
    await model.refresh()
    #expect(model.headline == "Free Speech is off")

    await model.start()
    #expect(model.problem == nil)
    #expect(model.headline == "No server chosen")
    #expect(model.proxyAddress == "socks5h://127.0.0.1:47622")

    // Something copied that is not a record changes nothing.
    await model.connect(contactRecord: "hello")
    #expect(model.problem != nil)
    #expect(!model.hasServer)

    // A record of the right form that no server signed is refused by
    // the daemon.
    await model.connect(contactRecord: String(contact.dropLast(2)) + (contact.hasSuffix("00") ? "01" : "00"))
    #expect(model.problem != nil)
    #expect(!model.hasServer)

    await model.connect(contactRecord: contact)
    #expect(model.problem == nil)
    for _ in 0..<50 where !model.isConnected {
        try await Task.sleep(for: .milliseconds(100))
        await model.refresh()
    }
    #expect(model.isConnected)
    #expect(model.headline == "Connected to 127.0.0.1:47621")
    #expect(model.status?.private == false)

    await model.disconnect()
    #expect(!model.hasServer)

    await model.stop()
    #expect(!model.isRunning)
    _ = try? server.call("quit")
}
