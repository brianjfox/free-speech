// The application that owns the VPN configuration.
//
// The system lists the configuration under VPN in System Settings, where
// it can be turned on and off like any other, and from the command line
// with `scutil --nc start "Free Speech"`.
//
// Started with arguments, the application saves them as the
// configuration, for scripts and tests:
//
//   --contact <record>    the server to use
//   --domains a.com,b.org carry only names under these domains
//   --all-domains         carry every name
//   --everything          route everything into the tunnel
//   --block               with --everything, let nothing out while the
//                         tunnel is down (the kill switch)
//   --no-local-network    with --everything, do not let the local network
//                         bypass the tunnel
//   --names-only          undo --everything and --block
//   --wallet-rpc <url> --wallet-program <address> --wallet-mint <address>
//                         where the wallet's deposit is
//   --deposit <f> <e>     move f tokens into the deposit's ticket fund
//                         and e into its penalty escrow
//   --no-tls-check        carry connections that are not TLS (tests only)
//   --log-status          write the extension's figures to the system log

import NetworkExtension
import OSLog
import SwiftUI

/// What the extension is told.
struct TunnelSettings: Equatable {
    var contact = ""
    /// Domains whose names the tunnel resolves, separated by commas or
    /// spaces. Empty for every name.
    var domains = ""
    var requireTLS = true
    /// Route everything into the tunnel, not only connections by name.
    var everything = false
    /// The kill switch: the system lets nothing out while the tunnel is
    /// down. Only with `everything`.
    var block = false
    /// Printers, file servers and the like on the local network are
    /// reached directly. Only with `everything`.
    var localNetwork = true
    /// Where the wallet's deposit is. Its keys are in the Keychain.
    var wallet = WalletSettings()

    var domainList: [String] {
        domains.split(whereSeparator: { $0 == "," || $0.isWhitespace }).map(String.init)
    }

    var looksValid: Bool {
        // One record, or a chain of them separated by commas.
        let records = contact.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        return !records.isEmpty && records.allSatisfy { $0.count == 342 && $0.allSatisfy(\.isHexDigit) }
    }

    init() {}

    init(from configuration: [String: Any]) {
        contact = configuration["contact"] as? String ?? ""
        domains = (configuration["domains"] as? [String] ?? []).joined(separator: ", ")
        requireTLS = configuration["requireTLS"] as? Bool ?? true
        everything = configuration["everything"] as? Bool ?? false
        block = configuration["block"] as? Bool ?? false
        localNetwork = configuration["localNetwork"] as? Bool ?? true
        wallet = WalletSettings(from: configuration)
    }

    var configuration: [String: Any] {
        [
            "contact": contact.trimmingCharacters(in: .whitespacesAndNewlines),
            "domains": domainList,
            "requireTLS": requireTLS,
            "everything": everything,
            "block": everything && block,
            "localNetwork": localNetwork,
        ].merging(wallet.configuration) { first, _ in first }
    }

    /// Applies command-line arguments. Returns whether there were any.
    mutating func apply(arguments: [String]) -> Bool {
        var changed = false
        var rest = arguments.dropFirst()
        while let argument = rest.popFirst() {
            switch argument {
            case "--contact":
                contact = rest.popFirst() ?? ""
                changed = true
            case "--domains":
                domains = rest.popFirst() ?? ""
                changed = true
            case "--all-domains":
                domains = ""
                changed = true
            case "--no-tls-check":
                requireTLS = false
                changed = true
            case "--everything":
                everything = true
                changed = true
            case "--block":
                block = true
                changed = true
            case "--no-local-network":
                localNetwork = false
                changed = true
            case "--wallet-rpc":
                wallet.rpc = rest.popFirst() ?? ""
                changed = true
            case "--wallet-program":
                wallet.program = rest.popFirst() ?? ""
                changed = true
            case "--wallet-mint":
                wallet.mint = rest.popFirst() ?? ""
                changed = true
            case "--names-only":
                everything = false
                block = false
                changed = true
            default: break
            }
        }
        return changed
    }
}

/// How the wallet stands on the chain. Amounts are in whole tokens and
/// SOL, taking the token to have nine decimals as the test token does.
struct WalletStanding: Sendable, Equatable {
    var owner = ""
    var sol = 0.0
    var tokens = 0.0
    var hasDeposit = false
    var fund = 0.0
    var escrow = 0.0
    var owed = 0.0
    var error: String?

    /// Asks the client core, which asks the Solana node. Waits on the
    /// network.
    static func read(_ wallet: String, log: Bool) -> WalletStanding {
        var buffer = [CChar](repeating: 0, count: 2048)
        let length = min(fsp_wallet_standing(wallet, &buffer, buffer.count), buffer.count - 1)
        let json = Data(buffer.prefix(length).map(UInt8.init(bitPattern:)))
        guard let state = try? JSONSerialization.jsonObject(with: json) as? [String: Any] else {
            return WalletStanding(error: "The wallet could not be read.")
        }
        if log {
            // Addresses and balances, which are public on the chain.
            Logger(subsystem: "com.github.brianjfox.freespeech.mac", category: "status")
                .notice("fsp-wallet \(String(decoding: json, as: UTF8.self), privacy: .public)")
        }
        guard state["ok"] as? Bool == true else {
            return WalletStanding(error: state["error"] as? String ?? "The wallet could not be read.")
        }
        let amount = { (value: Any?) in Double((value as? NSNumber)?.uint64Value ?? 0) / 1e9 }
        var standing = WalletStanding(
            owner: state["owner"] as? String ?? "", sol: amount(state["lamports"]), tokens: amount(state["tokens"]))
        if let deposit = state["deposit"] as? [String: Any] {
            standing.hasDeposit = true
            standing.fund = amount(deposit["fund"])
            standing.escrow = amount(deposit["escrow"])
            standing.owed = amount(deposit["claims"])
        }
        return standing
    }
}

@MainActor
@Observable
final class TunnelModel {
    static let name = "Free Speech"
    static let provider = "com.github.brianjfox.freespeech.mac.tunnel"

    private(set) var status: NEVPNStatus = .invalid
    private(set) var problem: String?
    /// The extension's own account of itself, while it runs.
    private(set) var detail: String?
    var settings = TunnelSettings()
    private(set) var saved = TunnelSettings()
    private var manager: NETunnelProviderManager?
    /// The wallet as last read, if one is set up.
    private(set) var wallet: WalletStanding?
    private(set) var walletBusy = false

    var statusText: String {
        switch status {
        case .invalid: "Not set up"
        case .disconnected: "Off"
        case .connecting: "Turning on…"
        case .connected: "On"
        case .reasserting: "Reconnecting…"
        case .disconnecting: "Turning off…"
        @unknown default: "Unknown"
        }
    }

    var isOn: Bool { status == .connected || status == .connecting || status == .reasserting }

    /// Finds the configuration and reads the settings kept in it.
    func load() async {
        do {
            manager = try await NETunnelProviderManager.loadAllFromPreferences().first
            if let existing = (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration {
                settings = TunnelSettings(from: existing)
                saved = settings
            }
            if settings.apply(arguments: CommandLine.arguments) {
                await save()
            }
            refresh()
            let arguments = CommandLine.arguments
            if let at = arguments.firstIndex(of: "--deposit"), arguments.count > at + 2,
                let fund = Double(arguments[at + 1]), let escrow = Double(arguments[at + 2])
            {
                await deposit(fund: fund, escrow: escrow)
            } else {
                await refreshWallet()
            }
        } catch {
            problem = error.localizedDescription
        }
    }

    /// Saves the settings as the VPN configuration. The first time, the
    /// system asks the person to allow it.
    func save() async {
        do {
            let manager = self.manager ?? NETunnelProviderManager()
            let configuration = NETunnelProviderProtocol()
            configuration.providerBundleIdentifier = Self.provider
            configuration.serverAddress = "Free Speech"
            configuration.providerConfiguration = settings.configuration
            // The system's own block on traffic outside the tunnel. It
            // holds while the tunnel is starting, and after it fails,
            // until the VPN is turned off.
            configuration.includeAllNetworks = settings.everything && settings.block
            configuration.excludeLocalNetworks = settings.localNetwork
            manager.protocolConfiguration = configuration
            manager.localizedDescription = Self.name
            manager.isEnabled = true
            try await manager.saveToPreferences()
            // The system requires a fresh load before a new configuration
            // can be started.
            try await manager.loadFromPreferences()
            self.manager = manager
            saved = settings
            problem = nil
            refresh()
        } catch {
            problem = error.localizedDescription
        }
    }

    /// The saved wallet as the client core wants it described, making
    /// its keys on first use.
    private func describedWallet() -> String? {
        guard saved.wallet.isSet else { return nil }
        guard Keys.readOrMake(.owner) != nil, Keys.readOrMake(.ticket) != nil,
            let described = saved.wallet.described(owner: true)
        else {
            wallet = WalletStanding(error: "The Keychain would not keep the wallet's keys.")
            return nil
        }
        return described
    }

    /// Reads from the chain how the wallet stands.
    func refreshWallet() async {
        guard let described = describedWallet() else {
            if !saved.wallet.isSet { wallet = nil }
            return
        }
        walletBusy = true
        let log = CommandLine.arguments.contains("--log-status")
        wallet = await Task.detached { WalletStanding.read(described, log: log) }.value
        walletBusy = false
    }

    /// Moves tokens from the wallet into its deposit, opening it if
    /// there is none.
    func deposit(fund: Double, escrow: Double) async {
        guard let described = describedWallet(), fund >= 0, escrow >= 0 else { return }
        walletBusy = true
        let failure = await Task.detached { () -> String? in
            var why = [CChar](repeating: 0, count: 512)
            let done = fsp_wallet_deposit(described, UInt64(fund * 1e9), UInt64(escrow * 1e9), &why, why.count)
            return done == 1
                ? nil : String(decoding: why.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)
        }.value
        walletBusy = false
        await refreshWallet()
        if let failure { wallet?.error = failure }
    }

    /// Shows a problem that did not come from the system.
    func report(_ problem: String) {
        self.problem = problem
    }

    func refresh() {
        status = manager?.connection.status ?? .invalid
        guard status == .connected, let session = manager?.connection as? NETunnelProviderSession else {
            detail = nil
            return
        }
        try? session.sendProviderMessage(Data([0])) { answer in
            // For tests: the extension's figures in the system log. They
            // are counts and the server's address, never a destination.
            if CommandLine.arguments.contains("--log-status"), let answer {
                let figures = String(decoding: answer, as: UTF8.self)
                Logger(subsystem: "com.github.brianjfox.freespeech.mac", category: "status")
                    .notice("fsp-status \(figures, privacy: .public)")
            }
            let text = answer.flatMap { Self.describe($0) }
            Task { @MainActor in self.detail = text }
        }
    }

    /// The extension's state in a few words.
    nonisolated static func describe(_ json: Data) -> String? {
        guard let state = try? JSONSerialization.jsonObject(with: json) as? [String: Any] else { return nil }
        let tunnel = state["tunnel"] as? [String: Any] ?? [:]
        let number = { (value: Any?) in (value as? NSNumber)?.uint64Value ?? 0 }
        var lines = ["Server \(state["server"] as? String ?? "?"): \(state["state"] as? String ?? "?")"]
        if let why = state["detail"] as? String { lines.append(why) }
        lines.append("\(number(tunnel["flows_opened"])) connections carried, \(number(state["connections"])) open")
        lines.append(
            String(format: "%.1f MB down, %.1f MB up", Double(number(state["bytes_down"])) / 1e6, Double(number(state["bytes_up"])) / 1e6))
        let refused = ["not_tls", "tls_check", "udp", "quic", "no_host_name", "refused", "failed"]
            .reduce(UInt64(0)) { $0 + number(tunnel[$1]) }
        lines.append("\(refused) not carried")
        if number(state["tickets"]) > 0 {
            lines.append(
                String(format: "Paid %.4f tokens in %llu tickets", Double(number(state["paid"])) / 1e9, number(state["tickets"])))
        }
        return lines.joined(separator: "\n")
    }

    func toggle() {
        guard let manager else { return }
        if isOn {
            manager.connection.stopVPNTunnel()
        } else {
            do {
                try manager.connection.startVPNTunnel()
                problem = nil
            } catch {
                problem = error.localizedDescription
            }
        }
    }
}

@main
struct TunnelApp: App {
    @State private var model = TunnelModel()

    var body: some Scene {
        // The item in the menu bar is the application. The system also
        // lists the configuration under VPN in System Settings.
        MenuBarExtra {
            TunnelMenu(model: model)
        } label: {
            Image(systemName: model.isOn ? (model.status == .connected ? "lock.shield.fill" : "lock.shield") : "shield.slash")
                .task {
                    await model.load()
                    while !Task.isCancelled {
                        try? await Task.sleep(for: .seconds(1))
                        model.refresh()
                    }
                }
        }
        Window("Free Speech VPN Settings", id: "settings") {
            SettingsView(model: model)
        }
        .windowResizability(.contentSize)
    }
}

struct TunnelMenu: View {
    let model: TunnelModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text("Free Speech VPN: \(model.statusText)")
        if let detail = model.detail {
            ForEach(detail.split(separator: "\n").map(String.init), id: \.self) { Text($0) }
            Text(
                model.saved.contact.contains(",")
                    ? "A chain you chose: private only if different people run its servers."
                    : "Not private yet: one server, no chain.")
        }
        if let problem = model.problem {
            Text("⚠ \(problem)")
        }
        Divider()
        Button(model.isOn ? "Turn Off" : "Turn On") { model.toggle() }
            .disabled(model.status == .invalid)
        Button("Use Server From Copied Contact Record") {
            model.settings.contact = NSPasteboard.general.string(forType: .string) ?? ""
            if model.settings.looksValid {
                Task { await model.save() }
            } else {
                model.settings = model.saved
                model.report("That is not a contact record. Copy one from a server first.")
            }
        }
        Button("Settings…") {
            openWindow(id: "settings")
            NSApp.activate(ignoringOtherApps: true)
        }
        Divider()
        Button(model.isOn ? "Quit Menu (VPN Stays On)" : "Quit") { NSApp.terminate(nil) }
    }
}

struct SettingsView: View {
    @Bindable var model: TunnelModel
    @State private var fund = 0.0
    @State private var escrow = 0.0

    var body: some View {
        Form {
            Section("Server") {
                TextField("Contact record, or several separated by commas", text: $model.settings.contact, axis: .vertical)
                    .lineLimit(3...8)
                    .font(.system(.caption, design: .monospaced))
            }
            Section {
                Toggle("Send everything through the VPN", isOn: $model.settings.everything)
                Toggle("Block everything while the VPN is on but not connected", isOn: $model.settings.block)
                    .disabled(!model.settings.everything)
                Toggle("Reach the local network directly", isOn: $model.settings.localNetwork)
                    .disabled(!model.settings.everything)
            } footer: {
                Text("With this on, only TLS connections work: web sites and most applications do, but SSH, calls, and anything else that is not TLS stop until the VPN is turned off. With it off, the VPN carries connections made by name and leaves the rest alone.")
            }
            Section {
                TextField("Only these domains", text: $model.settings.domains, prompt: Text("every name"))
                    .disabled(model.settings.everything)
                Toggle("Refuse connections that are not TLS", isOn: $model.settings.requireTLS)
            } footer: {
                Text("The VPN carries TLS connections made by name. Another program that takes over name lookups, as some other VPNs do, can keep names from reaching it unless their domains are listed here.")
            }
            Section {
                TextField("Solana node", text: $model.settings.wallet.rpc, prompt: Text("https://…"))
                TextField("Payment program", text: $model.settings.wallet.program)
                TextField("Token", text: $model.settings.wallet.mint)
                if let wallet = model.wallet, model.settings.wallet == model.saved.wallet {
                    if !wallet.owner.isEmpty {
                        LabeledContent("Address") {
                            Text(wallet.owner).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        }
                        LabeledContent("Holds", value: String(format: "%.4f tokens, %.4f SOL", wallet.tokens, wallet.sol))
                        LabeledContent(
                            "Deposit",
                            value: wallet.hasDeposit
                                ? String(format: "%.4f for tickets, %.4f in escrow", wallet.fund, wallet.escrow) : "none")
                        if wallet.owed > 0 {
                            LabeledContent("Owed to sellers", value: String(format: "%.4f", wallet.owed))
                        }
                        HStack {
                            TextField("For tickets", value: $fund, format: .number)
                            TextField("Escrow", value: $escrow, format: .number)
                            Button("Deposit") { Task { await model.deposit(fund: fund, escrow: escrow) } }
                                .disabled(model.walletBusy || fund + escrow <= 0)
                        }
                    }
                    if let error = wallet.error {
                        Text(error).foregroundStyle(.red)
                    }
                    Button(model.walletBusy ? "Working…" : "Read Again") { Task { await model.refreshWallet() } }
                        .disabled(model.walletBusy)
                }
            } header: {
                Text("Wallet")
            } footer: {
                Text("Needed only for a server that charges. Save, then send SOL for fees and tokens to the address shown, and deposit some of the tokens. The escrow is what the wallet loses if it ever writes a ticket the deposit cannot pay. For test deployments only: the payment program has not been reviewed.")
            }
            Section {
                Button("Save") { Task { await model.save(); await model.refreshWallet() } }
                    .disabled(!model.settings.looksValid || model.settings == model.saved)
                if model.isOn && model.settings != model.saved {
                    Text("Changes take effect when the VPN is next turned on.").font(.callout)
                }
                if let problem = model.problem {
                    Text(problem).foregroundStyle(.red)
                }
            }
        }
        .formStyle(.grouped)
        .frame(width: 460)
    }
}
