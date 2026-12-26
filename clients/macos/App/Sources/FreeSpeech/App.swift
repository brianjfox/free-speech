import AppKit
import ClientCore
import FreeSpeechControl
import SwiftUI

@main
struct FreeSpeechApp: App {
    @State private var model = ClientModel()

    var body: some Scene {
        MenuBarExtra {
            ClientMenu(model: model)
        } label: {
            Image(systemName: icon)
                .task {
                    // The proxy listens on this Mac alone and does
                    // nothing until a program uses it, so it starts with
                    // the application.
                    await model.start()
                    while !Task.isCancelled {
                        try? await Task.sleep(for: .seconds(2))
                        await model.refresh()
                    }
                }
        }
    }

    private var icon: String {
        switch model.status?.state {
        case "connected": "bubble.left.and.bubble.right.fill"
        case "waiting", "unusable": "exclamationmark.bubble"
        default: "bubble.left.and.bubble.right"
        }
    }
}

struct ClientMenu: View {
    let model: ClientModel

    var body: some View {
        Text(model.headline)
        if let status = model.status {
            if let detail = status.detail {
                Text(detail)
            }
            if status.state == "connected" {
                Text("\(status.connections) connections open")
                Text("\(megabytes(status.bytesDown)) down, \(megabytes(status.bytesUp)) up")
                if !status.private {
                    Text("Not private: this server sees who you are and where you connect.")
                }
                Text("Only programs set to use the proxy go through it.")
            }
        }
        if let problem = model.problem {
            Text("⚠ \(problem)")
        }
        Divider()
        if model.isRunning {
            Button("Use Server From Copied Contact Record") {
                let copied = NSPasteboard.general.string(forType: .string) ?? ""
                Task { await model.connect(contactRecord: copied) }
            }
            if model.hasServer {
                Button("Disconnect and Forget Server") { Task { await model.disconnect() } }
            }
            if let proxy = model.proxyAddress {
                Button("Copy Proxy Address (\(proxy))") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(proxy, forType: .string)
                }
            }
            Divider()
            Button("Turn Off and Quit") {
                Task {
                    await model.stop()
                    NSApp.terminate(nil)
                }
            }
            Button("Quit Menu (Proxy Keeps Running)") { NSApp.terminate(nil) }
        } else {
            Button("Turn On") { Task { await model.start() } }
            Divider()
            Button("Quit") { NSApp.terminate(nil) }
        }
    }
}
