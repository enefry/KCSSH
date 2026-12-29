#if os(macOS)
import Common
#endif
import CryptoKit
import Foundation
import SecretKit
import SSHProtocolKit
import VaultKit

/// Separate from server credentials and authorization rules. The UUID belongs to the
/// association, so rotating its key need not change its endpoint or history.
struct AgentServerLink: Identifiable, Equatable, Codable, Sendable {
    let id: UUID
    let host: String
    let port: Int
    let user: String
    var hostFingerprints: Set<String>
    let key: PolicyKey
    var rotation: Rotation?

    /// Reserved metadata only. nil means rotation is off. No executable jobs in v1.
    struct Rotation: Codable, Equatable, Sendable {
        enum Status: String, Codable { case pending, verifying, completed, failed }
        var intervalDays: Int?
        var lastRotatedAt: Date?
        var status: Status?
        var operationID: UUID?
        var pendingKey: PolicyKey?
    }

    var item: ClientItem { key.isHardware ? .localAgentLink : .agentLink }
    var server: Server { Server(id: id, host: host, port: port, user: user) }

    #if os(macOS)
    func checked() throws -> Self {
        _ = try server.checked()
        guard OpenSSHConfiguration.validHost(host), SSHAgent.validUsername(user),
              key.validFingerprint, (1...32).contains(hostFingerprints.count),
              hostFingerprints.allSatisfy(PolicyKey.validFingerprint) else { throw ClientError.invalid }
        return self
    }
    #endif
}

extension ClientStore {
    // Vault links are synchronizable even when the deletion originates on iOS.
    // Only remove authenticated retirements. Never rebind by public fingerprint.
    func removeRetiredLinks(in snapshot: VaultSnapshot, rebuiltVault: String? = nil) throws {
        guard !snapshot.retiredKeyIDs.isEmpty || rebuiltVault != nil else { return }
        for (id, bytes) in try records.rows(.agentLink) {
            guard let link = try? JSONDecoder().decode(AgentServerLink.self, from: bytes),
                  link.id.uuidString == id, case .vault(let account) = link.key.id,
                  snapshot.retiredKeyIDs.contains(account) ||
                  rebuiltVault.map({ account.hasPrefix($0 + ".") }) == true else { continue }
            guard try records.read(.agentLink, id) == bytes else { throw ClientError.conflict }
            try records.put(.agentLink, id, nil)
        }
    }
}

#if os(macOS)
/// Host names in known_hosts are hints for finding fingerprints, never authorization targets.
struct KnownEndpoint: Hashable, Comparable, Sendable {
    let host: String
    let port: Int

    init(host: String, port: Int) {
        self.host = Server.normalizeHost(host).lowercased()
        self.port = port
    }

    init?(_ name: Substring) {
        if name.first == "[", let end = name.lastIndex(of: "]"),
           name[end...].hasPrefix("]:"), let port = UInt16(name[end...].dropFirst(2)), port > 0 {
            self.init(host: String(name[..<end].dropFirst()), port: Int(port))
        } else {
            self.init(host: String(name), port: 22)
        }
        guard OpenSSHConfiguration.validHost(host) else { return nil }
    }

    var label: String { port == 22 ? host : "[\(host)]:\(port)" }
    static func < (lhs: Self, rhs: Self) -> Bool { lhs.label < rhs.label }

    func matches(_ names: String?) -> Bool {
        guard let names else { return false }
        return names.split(separator: ",").contains { name in
            if !name.hasPrefix("|1|") { return KnownEndpoint(name) == self }
            // OpenSSH HashKnownHosts v1. Only compare an explicitly supplied endpoint.
            let parts = name.split(separator: "|", omittingEmptySubsequences: false)
            guard parts.count == 4, let salt = Data(base64Encoded: String(parts[2])), salt.count == 20,
                  let digest = Data(base64Encoded: String(parts[3])) else { return false }
            return HMAC<Insecure.SHA1>.isValidAuthenticationCode(digest, authenticating: Data(label.utf8),
                                                                 using: SymmetricKey(data: salt))
        }
    }
}

extension AgentServerLink {
    var endpoint: KnownEndpoint { KnownEndpoint(host: host, port: port) }

    func isCurrent(in snapshot: VaultSnapshot) -> Bool {
        guard case .vault(let account) = key.id else { return true }
        if let vault = snapshot.knownVaultID, !account.hasPrefix(vault + ".") { return false }
        return !snapshot.retiredKeyIDs.contains(account)
    }
}

/// Rebuild from each device's active records. Do not write inherited confirmations
/// back to iCloud or propagate trust transitively through aliases with shared keys.
struct LinkedServer: Identifiable {
    let id: KnownEndpoint
    let links: [AgentServerLink]
    let verified: Set<String>

    static func grouped(_ links: [AgentServerLink], trusted: [String: Data]) -> [Self] {
        Dictionary(grouping: links, by: \.endpoint).map { endpoint, members in
            var verified = Set(members.flatMap(\.hostFingerprints))
            if let blob = trusted[Server(host: endpoint.host, port: endpoint.port).trustID] {
                verified.insert(fingerprint(blob))
            }
            return Self(id: endpoint, links: members, verified: verified)
        }
    }
}

extension ClientStore {
    func links(for key: PolicyKey? = nil) throws -> [AgentServerLink] {
        let items: [ClientItem] = key.map { [$0.isHardware ? .localAgentLink : .agentLink] }
            ?? [.agentLink, .localAgentLink]
        var result = [AgentServerLink]()
        for item in items {
            for (id, bytes) in try records.rows(item) {
                // A single damaged or newer record must not break unrelated SSH logins.
                guard let value = try? JSONDecoder().decode(AgentServerLink.self, from: bytes).checked(),
                      value.id.uuidString == id, value.item == item else { continue }
                if key == nil || key == value.key { result.append(value) }
            }
        }
        return result
    }

    func addLink(_ value: AgentServerLink) throws {
        let link = try value.checked()
        guard try !links(for: link.key).contains(where: {
            $0.id == link.id || $0.endpoint == link.endpoint
        }), try records.read(link.item, link.id.uuidString) == nil else { throw ClientError.conflict }
        try records.put(link.item, link.id.uuidString, JSONEncoder().encode(link))
    }

    func removeLink(_ link: AgentServerLink) throws {
        let id = link.id.uuidString
        guard let data = try records.read(link.item, id),
              try JSONDecoder().decode(AgentServerLink.self, from: data) == link else { throw ClientError.conflict }
        try records.put(link.item, id, nil)
    }

    func updateFingerprints(_ fingerprints: Set<String>, for original: AgentServerLink) throws {
        var updated = original
        updated.hostFingerprints = fingerprints
        _ = try updated.checked()
        let id = original.id.uuidString
        guard let data = try records.read(original.item, id),
              try JSONDecoder().decode(AgentServerLink.self, from: data) == original else { throw ClientError.conflict }
        try records.updateLink(original.item, id, JSONEncoder().encode(updated))
    }

    func agentSelection(hostKey: Data, names: String?, snapshot: VaultSnapshot = .empty,
                        matchedKeysOnly: Bool = false, known: [Data: String] = [:]) throws -> AgentKeySelection {
        let hostID = fingerprint(hostKey)
        // Filter retired keys before merging. Disabled keys retain their associations.
        let active = try links().filter { $0.isCurrent(in: snapshot) }
        let trusted = try records.rows(.trust)
        let groups = LinkedServer.grouped(active, trusted: trusted)
        let matched = groups.filter { $0.verified.contains(hostID) }
        if !matched.isEmpty { return .linked(Set(matched.flatMap { $0.links.map(\.key) })) }

        // A new fingerprint at a linked endpoint cannot obtain keys through
        // saved-server defaults, device overrides, or the unrestricted fallback.
        if let names, !groups.isEmpty {
            if groups.contains(where: { $0.id.matches(names) }) { return .server([]) }
            let possible = groups.filter {
                $0.id.port != 22 && KnownEndpoint(host: $0.id.host, port: 22).matches(names)
            }
            if !possible.isEmpty {
                let sources = LinkSources(known: known)
                if possible.contains(where: {
                    sources.additionalFingerprints(for: $0.id, linked: $0.verified).contains(hostID)
                }) { return .server([]) }
            }
        }

        // OpenSSH can try agent keys before a local IdentityFile. An empty list lets
        // it proceed to that file without spending attempts on unrelated keys.
        let unmatched: AgentKeySelection = matchedKeysOnly ? .server([]) : .all
        let servers = try records.rows(.server).compactMap { try? decode($0.value, id: $0.key) }
            .filter { $0.authentication == .key }
        guard !servers.isEmpty else { return unmatched }
        let matches = servers.filter {
            trusted[$0.trustID] == hostKey || KnownEndpoint(host: $0.host, port: $0.port).matches(names)
        }
        guard !matches.isEmpty else { return unmatched }
        let overrides = try records.rows(.overrideKey)
        let local = Set(matches.compactMap { server in
            overrides[server.credentialID].map { String(decoding: $0, as: UTF8.self) }
        })
        if !local.isEmpty { return .server(local) }
        let defaults = Set(matches.compactMap(\.key))
        return defaults.isEmpty ? unmatched : .server(defaults)
    }
}

public enum AgentServerLinks {
    @concurrent public static func selection(hostKey: Data, names: String?,
                                             snapshot: VaultSnapshot, matchedKeysOnly: Bool,
                                             known: [Data: String] = [:]) async throws -> AgentKeySelection {
        try ClientStore().agentSelection(hostKey: hostKey, names: names, snapshot: snapshot,
                                         matchedKeysOnly: matchedKeysOnly, known: known)
    }

    public static func removeRetired(in snapshot: VaultSnapshot, rebuilt: VaultRebuildPlan? = nil) throws {
        try ClientStore().removeRetiredLinks(in: snapshot, rebuiltVault: rebuilt?.vault)
    }

    public static func removeAll(for key: PolicyKey) throws {
        let store = ClientStore()
        for link in try store.links(for: key) { try store.removeLink(link) }
    }
}
#endif
