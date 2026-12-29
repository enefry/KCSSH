import Foundation

// Password versions have both an endpoint and an unpredictable ID. A delayed
// Keychain update can never attach another endpoint's password to this entry.
struct SOCKSEndpoint: Codable, Equatable, Sendable {
    var host = ""
    var port = 1080
    var username = ""
    var version = UUID()

    // Both the SOCKS handshake and the password account use the exact bytes.
    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.version == rhs.version && lhs.port == rhs.port &&
            lhs.host.utf8.elementsEqual(rhs.host.utf8) &&
            lhs.username.utf8.elementsEqual(rhs.username.utf8)
    }

    var passwordID: String? {
        guard !username.isEmpty else { return nil }
        return fingerprint(Data("\(version)\0\(host)\0\(port)\0\(username)".utf8))
    }

    func checked() throws -> Self {
        _ = try Server(host: host, port: port, user: "proxy").checked()
        guard username.utf8.count <= 255, !username.utf8.contains(0) else { throw ClientError.invalid }
        return self
    }
}

struct ProxyDraft {
    let original: SOCKSEndpoint?
    var enabled: Bool
    var host: String
    var port: String
    var username: String
    var password = ""

    init(_ endpoint: SOCKSEndpoint? = nil) {
        original = endpoint
        enabled = endpoint != nil
        host = endpoint?.host ?? ""
        port = String(endpoint?.port ?? 1080)
        username = endpoint?.username ?? ""
    }

    func endpoint() throws -> SOCKSEndpoint? {
        guard enabled else { return nil }
        var result = try SOCKSEndpoint(host: Server.normalizeHost(host), port: Int(port) ?? 0,
                                       username: username.trimmingCharacters(in: .whitespacesAndNewlines)).checked()
        if let original, password.isEmpty {
            result.version = original.version
            if result == original { return original }
        }
        guard result.username.isEmpty ? password.isEmpty : (1...255).contains(password.utf8.count)
        else { throw ClientError.proxyUnavailable }
        result.version = UUID()
        return result
    }
}

struct ConnectionEdits {
    var tailMode = TailMode.direct
    let loadedLocalKey: String?
    let loadedForwardedKey: String?
    var forwardedKey: String?
    var local: ProxyDraft
    #if os(macOS)
    var shared: ProxyDraft
    var legacy: OpenSSHOptions
    var loadedLegacy: OpenSSHOptions
    var clearMissingJump = false
    #endif

    func tailscaleError(for server: Server) -> ClientError? {
        guard tailMode != .direct else { return nil }
        guard server.jumpID == nil, !local.enabled else { return .tailscaleProxy }
        #if os(macOS)
        guard !shared.enabled, !legacy.hasProxy,
              server.legacyDigest == nil || clearMissingJump || loadedLegacy.hasProxy else { return .tailscaleProxy }
        #else
        guard server.upstream == nil, server.legacyDigest == nil else { return .tailscaleProxy }
        #endif
        let host = Server.normalizeHost(server.host)
        if !host.isEmpty && (host.contains(":") || host.utf8.allSatisfy({ $0 == 46 || (48...57).contains($0) })),
           TailAddress.family(host) == nil { return .tailscaleAddress }
        return nil
    }
}

extension Server {
    // Older versions keep this field when editing basic server properties and
    // reject unknown digests on connect. Keep the endpoint and the jump guard
    // together so re-encoding an older Server cannot strip an unknown field.
    // The password itself is always a separate Keychain item.
    private struct ProxyMarker: Codable {
        let endpoint: SOCKSEndpoint
        let jump: String?
    }

    private var marker: ProxyMarker? {
        guard let raw = localProxyDigest, raw.hasPrefix("socks5:"),
              let bytes = Data(base64Encoded: String(raw.dropFirst(7))) else { return nil }
        return try? JSONDecoder().decode(ProxyMarker.self, from: bytes)
    }

    var upstream: SOCKSEndpoint? { marker?.endpoint }

    var legacyDigest: String? {
        if tailscaleOnly { return nil }
        if let marker { return marker.jump }
        // Unknown or incomplete markers must still block direct connection.
        return localProxyDigest
    }

    mutating func setProxy(_ endpoint: SOCKSEndpoint?, legacy: String?) throws {
        if tailscaleOnly {
            guard endpoint == nil, legacy == nil else { throw ClientError.tailscaleProxy }
            return
        }
        guard let endpoint else {
            localProxyDigest = legacy
            return
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes = try encoder.encode(ProxyMarker(endpoint: endpoint.checked(), jump: legacy))
        localProxyDigest = "socks5:" + bytes.base64EncodedString()
    }
}

extension ClientStore {
    func localProxy(_ server: Server) throws -> SOCKSEndpoint? {
        try records.read(.localProxy, server.id.uuidString).map {
            try JSONDecoder().decode(SOCKSEndpoint.self, from: $0).checked()
        }
    }

    func connectionEdits(_ server: Server, existing: Bool) throws -> ConnectionEdits {
        if existing { try requireCurrent(server) }
        let loadedKey = try local(server)
        let forwarded = try forwardedKey(server)
        let local = try ProxyDraft(localProxy(server))
        #if os(macOS)
        let options = try existing ? openSSHOptions(for: server) : OpenSSHOptions()
        return ConnectionEdits(tailMode: server.tailMode, loadedLocalKey: loadedKey,
                               loadedForwardedKey: forwarded, forwardedKey: forwarded, local: local, shared: ProxyDraft(server.upstream),
                               legacy: options, loadedLegacy: options)
        #else
        return ConnectionEdits(tailMode: server.tailMode, loadedLocalKey: loadedKey,
                               loadedForwardedKey: forwarded, forwardedKey: forwarded, local: local)
        #endif
    }

    func proxy(for server: Server) throws -> ProxyConnection? {
        let local = try localProxy(server)
        guard let endpoint = try (local ?? server.upstream)?.checked() else { return nil }
        let item: ClientItem = local == nil ? .proxyPassword : .localProxyPassword
        if let id = endpoint.passwordID, try records.read(item, id) == nil { throw ClientError.proxyUnavailable }
        return ProxyConnection(endpoint: endpoint, item: item, store: self)
    }
}

struct ProxyConnection: Equatable, Sendable {
    let endpoint: SOCKSEndpoint
    let item: ClientItem
    let store: ClientStore

    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.endpoint == rhs.endpoint && lhs.item == rhs.item
    }

    // Separate servers get independent password versions, even for the same
    // proxy. Compare the actual SOCKS settings without retaining credentials.
    func matchesSettings(of other: Self) throws -> Bool {
        guard endpoint.host.utf8.elementsEqual(other.endpoint.host.utf8),
              endpoint.port == other.endpoint.port,
              endpoint.username.utf8.elementsEqual(other.endpoint.username.utf8) else { return false }
        return try password() == other.password()
    }

    func password() throws -> Data? {
        guard let id = endpoint.passwordID else { return nil }
        guard let data = try store.records.read(item, id), (1...255).contains(data.count) else {
            throw ClientError.proxyUnavailable
        }
        return data
    }
}
