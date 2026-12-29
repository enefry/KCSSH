#if os(macOS)
import Foundation
import SecretKit
import SSHProtocolKit

struct LinkSources {
    let saved: [Server]
    let groups: [KnownEndpoint: LinkedServer]
    private let trusted: [String: String]
    private var names = [KnownEndpoint: Set<String>]()
    private var bareNames = [String: Set<String>]()
    private var byFingerprint = [String: Set<KnownEndpoint>]()
    private var hashed = [(name: String, id: String)]()
    private(set) var algorithms = [String: String]()

    // Build the reverse lookup once per refresh, not for each recent login on every keystroke.
    init(saved: [Server] = [], trusted: [String: Data] = [:], known: [Data: String] = [:],
         links: [AgentServerLink] = []) {
        self.saved = saved
        self.trusted = trusted.mapValues(fingerprint)
        let servers = LinkedServer.grouped(links, trusted: trusted)
        groups = Dictionary(uniqueKeysWithValues: servers.map { ($0.id, $0) })
        for server in servers {
            for id in server.verified { byFingerprint[id, default: []].insert(server.id) }
        }
        for blob in Array(trusted.values) + Array(known.keys) {
            if let algorithm = try? OpenSSHReader(data: blob).readNextChunkAsString(),
               (1...64).contains(algorithm.utf8.count),
               algorithm.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "-_.@+".contains($0)) }) {
                algorithms[fingerprint(blob)] = algorithm
            }
        }
        for server in saved {
            if let id = self.trusted[server.trustID] {
                byFingerprint[id, default: []].insert(KnownEndpoint(host: server.host, port: server.port))
            }
        }
        for (blob, aliases) in known {
            let id = fingerprint(blob)
            for alias in aliases.split(separator: ",") {
                if alias.hasPrefix("|1|") {
                    hashed.append((String(alias), id))
                } else if let address = KnownEndpoint(alias) {
                    names[address, default: []].insert(id)
                    if !alias.hasPrefix("[") { bareNames[address.host, default: []].insert(id) }
                    byFingerprint[id, default: []].insert(address)
                }
            }
        }
    }

    var endpoints: [KnownEndpoint] { names.keys.sorted() }

    func verified(for endpoint: KnownEndpoint) -> Set<String> {
        if let group = groups[endpoint] { return group.verified }
        let server = Server(host: endpoint.host, port: endpoint.port)
        return trusted[server.trustID].map { [$0] } ?? []
    }

    struct Choices {
        let verified: Set<String>
        let pending: Set<String>
        let unqualified: Set<String>
        let initial: Set<String>
        let inherited: Set<String>

        func selected(toggling changes: Set<String>) -> Set<String> {
            initial.symmetricDifference(changes).intersection(verified.union(pending).union(unqualified))
                .subtracting(inherited)
        }
    }

    func choices(for endpoint: KnownEndpoint, recentID: String? = nil, original: AgentServerLink? = nil) -> Choices {
        let stored = original?.hostFingerprints ?? []
        let candidates = candidates(for: endpoint, recentID: recentID).union(stored)
        let confirmed = verified(for: endpoint).intersection(candidates).union(stored)
        let extra = recentID == nil ? additionalFingerprints(for: endpoint, linked: confirmed) : []
        // Existing records only persist direct confirmations. Inherited trust
        // disappears when its source is removed and must not be copied on edit.
        return Choices(verified: confirmed, pending: candidates.subtracting(confirmed), unqualified: extra,
                       initial: original?.hostFingerprints ?? confirmed,
                       inherited: original == nil ? [] : confirmed.subtracting(stored))
    }

    func fingerprints(for endpoint: KnownEndpoint) -> Set<String> {
        guard !endpoint.host.isEmpty, (1...65535).contains(endpoint.port) else { return [] }
        var result = names[endpoint, default: []]
        for entry in hashed where endpoint.matches(entry.name) { result.insert(entry.id) }
        return result.union(verified(for: endpoint))
    }

    // Session binding proves a key, not a network address. Shared keys and aliases
    // must not silently pick whichever saved record the Keychain returned first.
    func endpoint(for id: String) -> KnownEndpoint? {
        guard let addresses = byFingerprint[id], addresses.count == 1 else { return nil }
        return addresses.first
    }

    func candidates(for address: KnownEndpoint, recentID: String?) -> Set<String> {
        let matches = fingerprints(for: address)
        guard let recentID else { return matches }
        if matches.contains(recentID) { return [recentID] }
        // Only an unresolved login may have its missing address supplied manually.
        guard matches.isEmpty, byFingerprint[recentID] == nil, !trusted.values.contains(recentID),
              !hashed.contains(where: { $0.id == recentID }) else { return [] }
        return [recentID]
    }

    // Bare known_hosts names can describe a different service. Only suggest their
    // other keys when there is evidence of a shared key. Never select them implicitly.
    func additionalFingerprints(for address: KnownEndpoint, linked: Set<String>) -> Set<String> {
        guard address.port != 22, (1...65535).contains(address.port) else { return [] }
        let anchors = verified(for: address).union(linked)
        guard !anchors.isEmpty else { return [] }
        let name = KnownEndpoint(host: address.host, port: 22)
        var bare = bareNames[address.host, default: []]
        for entry in hashed where name.matches(entry.name) { bare.insert(entry.id) }
        return bare.isDisjoint(with: anchors) ? [] : bare.subtracting(anchors).subtracting(fingerprints(for: address))
    }

    func validate(_ link: AgentServerLink, recentID: String?, current: Self, original: AgentServerLink? = nil) throws {
        let address = link.endpoint
        let preselected = link.hostFingerprints.intersection(verified(for: address))
        guard preselected.isSubset(of: current.verified(for: address)) else { throw ClientError.conflict }
        if recentID == nil {
            let linked = original?.hostFingerprints ?? []
            let added = link.hostFingerprints.subtracting(linked)
            let exact = added.intersection(fingerprints(for: address))
            let extra = added.subtracting(exact)
            guard exact.isSubset(of: current.fingerprints(for: address)),
                  extra.isSubset(of: additionalFingerprints(for: address, linked: linked)),
                  extra.isSubset(of: current.additionalFingerprints(for: address, linked: linked)) else {
                throw ClientError.conflict
            }
            return
        }
        // A once-known endpoint disappearing must not turn into a manual association.
        let wasKnown = !fingerprints(for: address).isEmpty
        let latest = wasKnown ? current.fingerprints(for: address) : current.candidates(for: address, recentID: recentID)
        guard link.hostFingerprints.isSubset(of: candidates(for: address, recentID: recentID)),
              link.hostFingerprints.isSubset(of: latest) else { throw ClientError.conflict }
    }
}
#endif
