import Foundation
import FreeSpeechControl
import Testing

@testable import ServerCore

@Test func settingsBecomeArguments() {
    var settings = ServerSettings(address: "192.0.2.7", port: 4000, hosts: "example.com, *.example.org")
    #expect(settings.problem == nil)
    #expect(
        settings.arguments == [
            "run", "--listen", "192.0.2.7:4000", "--proxy", "--allow", "example.com", "--allow", "*.example.org",
            "--stay-awake",
        ])
    settings.openProxy = true
    settings.stayAwake = false
    #expect(settings.arguments == ["run", "--listen", "192.0.2.7:4000", "--open-proxy"])
    settings.address = "2001:db8::1"
    #expect(settings.arguments[2] == "[2001:db8::1]:4000")
}

@Test func settingsThatCannotWorkSayWhy() {
    #expect(ServerSettings(address: "192.0.2.7").problem != nil)  // nothing to proxy to
    #expect(ServerSettings(address: "", openProxy: true).problem != nil)
    #expect(ServerSettings(address: "0.0.0.0", openProxy: true).problem != nil)
    #expect(ServerSettings(address: "192.0.2.7", port: 0, openProxy: true).problem != nil)
    #expect(ServerSettings(address: "192.0.2.7", openProxy: true).problem == nil)
}

/// The daemon built by `cargo build`, if it has been.
private var builtDaemon: URL? {
    let root = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let program = root.appendingPathComponent("target/debug/peddlerd")
    return FileManager.default.isExecutableFile(atPath: program.path) ? program : nil
}

@Test(.enabled(if: builtDaemon != nil, "run `cargo build -p peddlerd` first"))
@MainActor func theModelDrivesARealDaemon() async throws {
    // Short, because a socket's path is limited to about a hundred bytes.
    let directory = URL(fileURLWithPath: "/tmp/fss-\(UInt32.random(in: 0...UInt32.max))")
    defer { try? FileManager.default.removeItem(at: directory) }
    let settings = ServerSettings(address: "127.0.0.1", port: 47611, hosts: "example.com", stayAwake: false)
    let model = ServerModel(settings: settings, directory: directory, program: builtDaemon)

    await model.refresh()
    #expect(!model.isRunning)
    #expect(model.headline == "Server stopped")

    await model.start()
    #expect(model.problem == nil)
    let status = try #require(model.status)
    #expect(status.listening == "127.0.0.1:47611")
    #expect(!status.paused && !status.charging && !status.stayingAwake)

    let record = try #require(await model.contactRecord())
    #expect(record.count == 342)

    await model.pause()
    #expect(model.status?.paused == true)
    #expect(model.headline.hasPrefix("Paused"))
    await model.resume()
    #expect(model.status?.paused == false)

    await model.stop()
    #expect(!model.isRunning)
    #expect(model.problem == nil)
}

@Test(.enabled(if: builtDaemon != nil, "run `cargo build -p peddlerd` first"))
@MainActor func aDaemonThatCannotStartSaysWhy() async {
    let directory = URL(fileURLWithPath: "/tmp/fss-\(UInt32.random(in: 0...UInt32.max))")
    defer { try? FileManager.default.removeItem(at: directory) }
    // An address this Mac does not have.
    let settings = ServerSettings(address: "192.0.2.7", port: 47612, openProxy: true, stayAwake: false)
    let model = ServerModel(settings: settings, directory: directory, program: builtDaemon)
    await model.start()
    #expect(!model.isRunning)
    #expect(model.problem != nil)
}
