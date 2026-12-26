// The wallet's keys, in the Keychain.
//
// Two keys, each 32 random bytes. The owner key holds the person's
// tokens and alone can withdraw a deposit. The ticket key signs tickets
// against the deposit and can do nothing else. The application makes
// both and uses both. The extension reads only the ticket key.
//
// They are kept in an access group that the application and its
// extension share, so that neither a prompt nor a copy in the VPN
// configuration is needed. The configuration is no place for a key: the
// system stores it where other programs can read it.

import Foundation
import Security

enum Keys {
    static let group = "UZHK52XR6P.com.github.brianjfox.freespeech.mac"
    private static let service = "com.github.brianjfox.freespeech.wallet"

    enum Name: String {
        case owner, ticket
    }

    private static func query(_ name: Name) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name.rawValue,
            kSecAttrAccessGroup as String: group,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    /// The key, as hexadecimal digits, or nil if there is none.
    static func read(_ name: Name) -> String? {
        var query = query(name)
        query[kSecReturnData as String] = true
        var found: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &found) == errSecSuccess,
            let data = found as? Data, data.count == 32
        else { return nil }
        return data.map { String(format: "%02x", $0) }.joined()
    }

    /// The key, made now if there was none. Nil if the Keychain refuses.
    static func readOrMake(_ name: Name) -> String? {
        if let key = read(name) { return key }
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return nil }
        var item = query(name)
        item[kSecValueData as String] = Data(bytes)
        // The extension must be able to read the ticket key whenever the
        // VPN starts, which can be before anyone has logged in again.
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { return nil }
        return read(name)
    }
}

/// Where a wallet's deposit is: not secret, and kept in the VPN
/// configuration.
struct WalletSettings: Equatable {
    var rpc = ""
    var program = ""
    var mint = ""

    var isSet: Bool {
        ![rpc, program, mint].contains { $0.trimmingCharacters(in: .whitespaces).isEmpty }
    }

    init() {}

    init(from configuration: [String: Any]) {
        rpc = configuration["walletRPC"] as? String ?? ""
        program = configuration["walletProgram"] as? String ?? ""
        mint = configuration["walletMint"] as? String ?? ""
    }

    var configuration: [String: Any] {
        ["walletRPC": rpc, "walletProgram": program, "walletMint": mint]
    }

    /// The wallet as the client core wants it described, or nil if it is
    /// not set up or a key is missing.
    func described(owner: Bool) -> String? {
        guard isSet, let ticket = Keys.read(.ticket) else { return nil }
        var wallet = ["rpc": rpc, "program": program, "mint": mint, "ticket_key": ticket]
        if owner {
            guard let key = Keys.read(.owner) else { return nil }
            wallet["owner_key"] = key
        }
        guard let json = try? JSONSerialization.data(withJSONObject: wallet) else { return nil }
        return String(decoding: json, as: UTF8.self)
    }
}
