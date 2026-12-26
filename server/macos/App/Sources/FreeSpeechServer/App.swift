import AppKit
import FreeSpeechControl
import ServerCore
import SwiftUI

@main
struct FreeSpeechServerApp: App {
    @State private var model = ServerModel(settings: .load())

    var body: some Scene {
        MenuBarExtra {
            ServerMenu(model: model)
        } label: {
            Image(systemName: icon)
                .task {
                    // Runs for as long as the application does.
                    while !Task.isCancelled {
                        await model.refresh()
                        try? await Task.sleep(for: .seconds(2))
                    }
                }
        }
        Window("Free Speech Server Settings", id: "settings") {
            SettingsView(model: model)
        }
        .windowResizability(.contentSize)
    }

    private var icon: String {
        guard let status = model.status else { return "antenna.radiowaves.left.and.right.slash" }
        return status.paused ? "pause.circle" : "antenna.radiowaves.left.and.right"
    }
}

struct ServerMenu: View {
    let model: ServerModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(model.headline)
        if let status = model.status {
            Text("\(status.links) customers, \(status.connections) connections")
            // A cell is 1,024 bytes on the wire.
            Text("Carried \(megabytes(status.cellsOut * 1024)) out, \(megabytes(status.cellsIn * 1024)) in")
            Text("Up \(duration(seconds: status.uptimeSeconds))" + (status.stayingAwake ? ", keeping this Mac awake" : ""))
            Text("Charges nothing. It cannot check or redeem tickets yet.")
        }
        if let problem = model.problem {
            Text("⚠ \(problem)")
        }
        Divider()
        if let status = model.status {
            Button("Stop Server") { Task { await model.stop() } }
            if status.paused {
                Button("Take New Customers") { Task { await model.resume() } }
            } else {
                Button("Pause: No New Customers") { Task { await model.pause() } }
            }
            Button("Copy Contact Record") {
                Task {
                    if let record = await model.contactRecord() {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(record, forType: .string)
                    }
                }
            }
        } else {
            Button("Start Server") { Task { await model.start() } }
        }
        Button("Settings…") {
            openWindow(id: "settings")
            NSApp.activate(ignoringOtherApps: true)
        }
        Divider()
        Button(model.isRunning ? "Quit Menu (Server Keeps Running)" : "Quit") {
            NSApp.terminate(nil)
        }
    }
}

struct SettingsView: View {
    @Bindable var model: ServerModel

    var body: some View {
        Form {
            Section {
                TextField("Address", text: $model.settings.address)
                TextField("Port", value: $model.settings.port, format: .number.grouping(.never))
            } footer: {
                Text("The address customers send to. Behind a home router, this is the router's public address, and the router must pass this UDP port to this Mac.")
            }
            Section {
                Picker("Proxy to", selection: $model.settings.openProxy) {
                    Text("Only the hosts listed").tag(false)
                    Text("Any host").tag(true)
                }
                if model.settings.openProxy {
                    Text("An open proxy sends customers' traffic to the whole Internet from your address. What they do will look as though you did it.")
                        .foregroundStyle(.red)
                } else {
                    TextField("Hosts", text: $model.settings.hosts, prompt: Text("example.com, *.example.org"))
                }
            }
            Section {
                Toggle("Keep this Mac awake while serving", isOn: $model.settings.stayAwake)
            } footer: {
                Text("This server charges nothing and accepts any ticket. Run it for yourself and for testing, not for the public.")
            }
            if let wrong = model.settings.problem {
                Text(wrong).foregroundStyle(.orange)
            } else if model.isRunning {
                Text("Changes take effect when the server is next started.").foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .frame(width: 460)
        .onChange(of: model.settings) { _, new in new.save() }
    }
}
