#if os(macOS)
import Common
import SwiftUI

/// Raw OpenSSH text stays local. Proxy directives also govern the built-in terminal.
struct OpenSSHOptions: Codable, Equatable, Sendable {
    var alias = ""
    var proxyCommand = ""
    var proxyJump = ""
    var connectTimeout = ""
    var serverAliveInterval = ""
    var serverAliveCountMax = ""

    func encoded() throws -> Data? {
        self == OpenSSHOptions() ? nil : try JSONEncoder().encode(self)
    }

    static func token(_ value: String, allowing punctuation: String) -> Bool {
        !value.isEmpty && !value.hasPrefix("-") && value.utf8.allSatisfy {
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) ||
                punctuation.utf8.contains($0)
        }
    }

    static func validPort(_ value: String) -> Bool {
        value.utf8.allSatisfy { (48...57).contains($0) } && (UInt16(value) ?? 0) > 0
    }

    static func validJump(_ jump: Substring) -> Bool {
        let parts = jump.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count <= 2, let address = parts.last else { return false }
        if parts.count == 2, !token(String(parts[0]), allowing: "-._+") { return false }
        if address.first == "[", let end = address.firstIndex(of: "]") {
            let host = address[..<end].dropFirst()
            let suffix = address[end...].dropFirst()
            return host.contains(":") && OpenSSHConfiguration.validHost(String(host)) &&
                (suffix.isEmpty || (suffix.first == ":" && validPort(String(suffix.dropFirst()))))
        }
        let pair = address.split(separator: ":", omittingEmptySubsequences: false)
        return pair.count <= 2 && OpenSSHConfiguration.validHost(String(pair[0])) && (pair.count == 1 || validPort(String(pair[1])))
    }

    private var numericOptions: [(String, String)] {
        [("ConnectTimeout", connectTimeout), ("ServerAliveInterval", serverAliveInterval),
         ("ServerAliveCountMax", serverAliveCountMax)]
    }

    var invalidField: String? {
        if !alias.isEmpty && !OpenSSHConfiguration.validHost(alias) { return "Host" }
        if !proxyCommand.isEmpty && !proxyJump.isEmpty { return "ProxyCommand / ProxyJump" }
        if !proxyCommand.isEmpty {
            let forbidden = CharacterSet.controlCharacters.union(.newlines)
            if proxyCommand.rangeOfCharacter(from: forbidden) != nil ||
                proxyCommand.trimmingCharacters(in: .whitespaces).isEmpty { return "ProxyCommand" }
        }
        if !proxyJump.isEmpty, !proxyJump.split(separator: ",", omittingEmptySubsequences: false)
            .allSatisfy(Self.validJump) { return "ProxyJump" }
        for (name, value) in numericOptions where !value.isEmpty {
            if !value.utf8.allSatisfy({ (48...57).contains($0) }) || Int32(value) == nil { return name }
        }
        return nil
    }

    func configuration(for server: Server, localKey: String?, identities: [Identity],
                       socket: String, directory: URL) throws -> String {
        _ = try server.checked()
        guard !server.tailscaleOnly else { throw ClientError.tailscaleProxy }
        guard invalidField == nil, OpenSSHConfiguration.validHost(server.host),
              Self.token(server.user, allowing: "-._+@") else { throw ClientError.invalid }
        var lines = ["Host \(alias.isEmpty ? server.host : alias)", "    HostName \(server.host)",
                     "    User \(server.user)", "    Port \(server.port)"]
        let options = [("ProxyCommand", proxyCommand), ("ProxyJump", proxyJump)] + numericOptions
        for (name, value) in options where !value.isEmpty {
            lines.append("    \(name) \(value)")
        }
        switch server.authentication {
        case .key:
            guard let id = server.chosenKey(local: localKey),
                  let identity = identities.first(where: { $0.id == id }),
                  let config = OpenSSHConfiguration(socket: socket, publicKey: URL.publicKeyPath(
                    forOpenSSHBlob: identity.blob, in: directory)) else { throw ClientError.unavailable }
            lines.append(config.sshIdentity)
        case .password:
            lines.append("    PubkeyAuthentication no")
        }
        return lines.joined(separator: "\n")
    }
}
#endif
