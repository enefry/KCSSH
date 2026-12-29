#if os(macOS)
import AppKit
import SwiftUI
import CryptoKit
import Foundation
import SecretKit
@testable import VaultKit
import SSHProtocolKit
import Testing
@testable import SSHClient

struct AgentServerLinkTests {
    let host = Data("first host key".utf8)
    let alternate = Data("second host key".utf8)
    let synced = PolicyKey(id: .vault("vault.first"), fingerprint: fingerprint(Data([1])))
    let hardware = PolicyKey(id: .secureEnclave("device"), fingerprint: fingerprint(Data([2])))

    private func link(_ key: PolicyKey) -> AgentServerLink {
        AgentServerLink(id: UUID(), host: "example.invalid", port: 9301, user: "root",
                        hostFingerprints: [fingerprint(host), fingerprint(alternate)], key: key)
    }

    @Test func legacyRowsMergeByServerWithoutRewritingOrCrossingPorts() throws {
        let records = TestRecords(), store = ClientStore(records: records)
        let a = AgentServerLink(id: UUID(), host: "Example.invalid", port: 8322, user: "root",
                                hostFingerprints: [fingerprint(host)], key: synced)
        let b = AgentServerLink(id: UUID(), host: "example.invalid", port: 8322, user: "dev",
                                hostFingerprints: [fingerprint(alternate)], key: hardware)
        let third = PolicyKey(id: .vault("vault.third"), fingerprint: fingerprint(Data([3])))
        let other = AgentServerLink(id: UUID(), host: b.host, port: 22, user: "dev",
                                    hostFingerprints: [fingerprint(alternate), fingerprint(Data([4]))], key: third)
        for link in [a, b, other] { try store.addLink(link) }
        let before = records.state.withLock { $0.rows }
        let sources = LinkSources(links: try store.links())
        #expect(sources.groups.count == 2)
        #expect(sources.verified(for: a.endpoint) == [fingerprint(host), fingerprint(alternate)])
        #expect(try store.agentSelection(hostKey: host, names: nil) == .linked([synced, hardware]))
        // A shared host key is ambiguous at session-bind, but must not bridge the other keys.
        #expect(try store.agentSelection(hostKey: alternate, names: nil) == .linked([synced, hardware, third]))
        #expect(try store.agentSelection(hostKey: Data([4]), names: nil) == .linked([third]))
        #expect(records.state.withLock { $0.rows } == before)
        let peer = TestRecords()
        peer.receive(.agentLink, from: records)
        #expect(try ClientStore(records: peer).agentSelection(hostKey: alternate, names: nil) == .linked([third]))
        let duplicate = AgentServerLink(id: UUID(), host: b.host, port: b.port, user: b.user,
                                        hostFingerprints: b.hostFingerprints, key: synced)
        #expect(throws: ClientError.conflict) { try store.addLink(duplicate) }
        // Previously allowed per-account records remain readable.
        try records.put(.agentLink, duplicate.id.uuidString, JSONEncoder().encode(duplicate))
        try store.removeLink(b)
        #expect(try store.agentSelection(hostKey: alternate, names: nil) == .linked([synced, third]))
    }

    @Test func trustIsLiveAndConfirmedChoicesCannotSilentlyDowngrade() throws {
        let records = TestRecords(), store = ClientStore(records: records)
        var a = link(synced)
        a.hostFingerprints = [fingerprint(host)]
        try store.addLink(a)
        let names = a.endpoint.label
        let pending = Data([7])
        let known = [alternate: names, pending: names]
        func read() throws -> LinkSources {
            try LinkSources(trusted: records.rows(.trust), known: known, links: store.links())
        }
        let initial = try read().choices(for: a.endpoint)
        #expect(initial.pending == [fingerprint(alternate), fingerprint(pending)])
        #expect(initial.selected(toggling: []) == a.hostFingerprints)
        try store.trust(a.server, key: alternate)
        #expect(try store.agentSelection(hostKey: alternate, names: nil) == .linked([synced]))
        let before = try read()
        let edit = before.choices(for: a.endpoint, original: a)
        #expect(edit.inherited == [fingerprint(alternate)])
        #expect(edit.selected(toggling: [fingerprint(pending)]) == [fingerprint(host), fingerprint(pending)])
        var new = link(hardware)
        new.hostFingerprints = before.choices(for: a.endpoint).selected(toggling: [])
        #expect(new.hostFingerprints == [fingerprint(host), fingerprint(alternate)])
        try store.trust(a.server, key: nil)
        #expect(try store.agentSelection(hostKey: alternate, names: names) == .server([]))
        #expect(throws: ClientError.conflict) { try before.validate(new, recentID: nil, current: read()) }
        #expect(try store.links() == [a])
    }

    @Test func onlyExplicitConfirmationEnablesNewFingerprintsForAllLinkedKeys() throws {
        let records = TestRecords(), store = ClientStore(records: records)
        var a = link(synced), b = link(hardware)
        a.hostFingerprints = [fingerprint(host)]
        b.hostFingerprints = a.hostFingerprints
        let endpoint = a.endpoint
        let bare = Data([7])
        let known = [alternate: endpoint.label, host: endpoint.host, bare: endpoint.host]
        let first = LinkSources(known: known).choices(for: endpoint)
        #expect(first.verified.isEmpty && first.selected(toggling: []).isEmpty)
        #expect(first.unqualified.isEmpty)
        let server = Server(host: a.host, port: a.port, user: a.user, key: "default")
        try store.save(server, original: nil, localKey: "device", password: nil, forget: false)
        try store.addLink(a)
        try store.addLink(b)
        for key in [alternate, bare] {
            #expect(try store.agentSelection(hostKey: key, names: known[key], known: known) == .server([]))
        }
        let sources = LinkSources(known: known, links: try store.links())
        let edit = sources.choices(for: endpoint, original: a)
        #expect(edit.pending == [fingerprint(alternate)])
        #expect(edit.unqualified == [fingerprint(bare)])
        #expect(edit.selected(toggling: []) == a.hostFingerprints)
        var updated = a
        updated.hostFingerprints = edit.selected(toggling: [fingerprint(alternate)])
        try sources.validate(updated, recentID: nil, current: sources, original: a)
        try store.updateFingerprints(updated.hostFingerprints, for: a)
        #expect(try store.agentSelection(hostKey: alternate, names: nil) == .linked([synced, hardware]))
        #expect(try store.agentSelection(hostKey: bare, names: endpoint.host, known: known) == .server([]))
        try store.removeLink(updated)
        #expect(try store.agentSelection(hostKey: alternate, names: endpoint.label) == .server([]))
    }

    @Test func retiredLinkCannotSupplyFingerprintsToRemainingKeys() throws {
        let records = TestRecords(), store = ClientStore(records: records)
        var a = link(synced), b = link(hardware)
        a.hostFingerprints = [fingerprint(host)]
        b.hostFingerprints = [fingerprint(alternate)]
        try store.addLink(a)
        try store.addLink(b)
        let snapshot = VaultSnapshot(entries: [], hasHeader: true, mode: .password, headerDigest: Data(),
                                     pendingDeletions: 0, knownVaultID: "vault", retiredKeyIDs: ["vault.first"])
        #expect(try store.agentSelection(hostKey: host, names: a.endpoint.label, snapshot: snapshot) == .server([]))
        #expect(try store.agentSelection(hostKey: alternate, names: nil, snapshot: snapshot) == .linked([hardware]))
    }

    @Test func matchedKeysOnlyChangesJustTheFallback() throws {
        let records = TestRecords(), store = ClientStore(records: records)
        func checkUnmatched(_ names: String?) throws {
            #expect(try store.agentSelection(hostKey: host, names: names) == .all)
            #expect(try store.agentSelection(hostKey: host, names: names, matchedKeysOnly: true) == .server([]))
        }
        try checkUnmatched(nil)
        let password = Server(host: "password.invalid", user: "me", authentication: .password)
        try store.save(password, original: nil, localKey: nil, password: nil, forget: false)
        try checkUnmatched(password.host)
        let server = Server(host: "example.invalid", port: 9301, user: "me")
        try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
        try checkUnmatched("[example.invalid]:9301")
        var keyed = server
        keyed.key = "default"
        try store.save(keyed, original: server, localKey: nil, password: nil, forget: false)
        try checkUnmatched("example.invalid")
        #expect(try store.agentSelection(hostKey: host, names: "[example.invalid]:9301",
                                         matchedKeysOnly: true) == .server(["default"]))
        try store.trust(keyed, key: host)
        try store.save(keyed, original: keyed, localKey: "local", password: nil, forget: false)
        #expect(try store.agentSelection(hostKey: host, names: nil, matchedKeysOnly: true) == .server(["local"]))
        try store.addLink(link(synced))
        #expect(try store.agentSelection(hostKey: host, names: nil, matchedKeysOnly: true) == .linked([synced]))
    }

    @Test func priorityAndSync() throws {
        let records = TestRecords(), peer = TestRecords()
        let store = ClientStore(records: records), other = ClientStore(records: peer)
        let one = Server(host: "example.invalid", port: 9301, user: "root", key: "default")
        let two = Server(host: one.host, port: one.port, user: "dev", key: "second")
        for server in [one, two] {
            try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
        }
        #expect(try store.agentSelection(hostKey: host, names: "example.invalid") == .all)
        #expect(try store.agentSelection(hostKey: host, names: "[EXAMPLE.invalid]:9301") == .server(["default", "second"]))
        try store.trust(one, key: host)
        #expect(try store.agentSelection(hostKey: host, names: nil) == .server(["default", "second"]))
        try store.save(one, original: one, localKey: "local", password: nil, forget: false)
        #expect(try store.agentSelection(hostKey: host, names: nil) == .server(["local"]))
        let first = link(synced), second = link(hardware)
        try store.addLink(first)
        try store.addLink(second)
        #expect(try store.links(for: synced) == [first])
        #expect(try store.agentSelection(hostKey: host, names: nil) == .linked([synced, hardware]))
        #expect(try store.agentSelection(hostKey: alternate, names: nil) == .linked([synced, hardware]))
        #expect(try store.agentSelection(hostKey: Data([9]), names: nil) == .all)
        #expect(throws: ClientError.conflict) { try store.addLink(link(synced)) }
        for item in [ClientItem.agentLink, .localAgentLink] { peer.receive(item, from: records) }
        #expect(try other.links() == [first])
        #expect(try other.agentSelection(hostKey: host, names: nil) == .linked([synced]))
        try store.removeLink(first)
        peer.receive(.agentLink, from: records)
        #expect(try other.links().isEmpty)
        #expect(try store.agentSelection(hostKey: host, names: nil) == .linked([hardware]))
        try store.removeLink(second)
        #expect(try store.agentSelection(hostKey: host, names: nil) == .server(["local"]))
        #expect(records.state.withLock { $0.passwordReads } == 0)
    }

    @Test func staleRemovalAndMalformedRecord() throws {
        let records = TestRecords(), original = link(synced)
        let store = ClientStore(records: records)
        try store.addLink(original)
        var newer = original
        newer.rotation = .init(intervalDays: 90, status: .pending, operationID: UUID())
        try records.put(.agentLink, original.id.uuidString, JSONEncoder().encode(newer))
        #expect(throws: ClientError.conflict) { try store.removeLink(original) }
        #expect(try store.links() == [newer])
        try records.put(.agentLink, UUID().uuidString, JSONEncoder().encode(newer))
        try records.put(.agentLink, UUID().uuidString, Data("malformed".utf8))
        #expect(try store.links() == [newer])
        #expect(try store.agentSelection(hostKey: host, names: nil) == .linked([synced]))
        #expect(try store.agentSelection(hostKey: Data([8]), names: nil) == .all)
        let invalid = AgentServerLink(id: UUID(), host: "invalid", port: 22, user: "root",
                                      hostFingerprints: ["SHA256:short"], key: synced)
        #expect(throws: ClientError.invalid) { try store.addLink(invalid) }
    }

    @Test func recentLoginDoesNotGuessBetweenEndpoints() {
        let server = Server(host: "one.invalid", port: 22, user: "me")
        var sources = LinkSources(saved: [server], trusted: [server.trustID: host],
                                  known: [host: "ONE.invalid,[two.invalid]:9301"])
        #expect(sources.endpoint(for: fingerprint(host)) == nil)
        sources = LinkSources(saved: [server], trusted: [server.trustID: host], known: [host: "ONE.invalid,one.invalid"])
        #expect(sources.endpoint(for: fingerprint(host)) == KnownEndpoint(host: "one.invalid", port: 22))
        let other = Server(host: "one.invalid", port: 2022, user: "me")
        sources = LinkSources(saved: [server, other], trusted: [server.trustID: host, other.trustID: host])
        #expect(sources.endpoint(for: fingerprint(host)) == nil)
    }

    @Test func recentFingerprintStaysPinnedAndRejectsMismatches() {
        let id = fingerprint(host)
        let one = KnownEndpoint(host: "one.invalid", port: 22)
        let other = KnownEndpoint(host: "other.invalid", port: 22)
        let unknown = KnownEndpoint(host: "unknown.invalid", port: 22)
        let sources = LinkSources(known: [host: one.label, alternate: "one.invalid,other.invalid"])
        #expect(sources.candidates(for: one, recentID: id) == [id])
        #expect(sources.candidates(for: one, recentID: nil) == [id, fingerprint(alternate)])
        #expect(sources.candidates(for: other, recentID: id).isEmpty)
        #expect(sources.candidates(for: unknown, recentID: id).isEmpty)
        #expect(LinkSources().candidates(for: unknown, recentID: id) == [id])
    }

    @Test func staleEditorNeverReinterpretsLostTrustAsManualInput() throws {
        let address = "[example.invalid]:9301"
        let before = LinkSources(known: [host: address, alternate: address])
        let changed = LinkSources(known: [alternate: address])
        let link = AgentServerLink(id: UUID(), host: "example.invalid", port: 9301, user: "root",
                                   hostFingerprints: [fingerprint(host)], key: synced)
        for id in [nil, fingerprint(host)] {
            try before.validate(link, recentID: id, current: before)
            #expect(throws: ClientError.conflict) { try before.validate(link, recentID: id, current: changed) }
            #expect(throws: ClientError.conflict) { try before.validate(link, recentID: id, current: LinkSources()) }
        }
        try LinkSources().validate(link, recentID: fingerprint(host), current: LinkSources())
    }

    @Test func verifiedRetirementsDoNotMaskFallbacks() throws {
        let records = TestRecords(), store = ClientStore(records: records)
        let server = Server(host: "example.invalid", port: 9301, user: "root", key: "default")
        try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
        try store.trust(server, key: host)
        let old = link(synced)
        try store.addLink(old)
        func snapshot(_ vault: String?, retired: Set<String> = []) -> VaultSnapshot {
            VaultSnapshot(entries: [], hasHeader: true, mode: .password, headerDigest: Data(),
                          pendingDeletions: 0, knownVaultID: vault, retiredKeyIDs: retired)
        }
        for active in [snapshot(nil), snapshot("vault")] {
            #expect(try store.agentSelection(hostKey: host, names: nil, snapshot: active) == .linked([synced]))
        }
        let deleted = snapshot("vault", retired: ["vault.first"])
        let rebuilt = snapshot("replacement")
        for retired in [deleted, rebuilt] {
            #expect(try store.agentSelection(hostKey: host, names: nil, snapshot: retired) == .server(["default"]))
        }
        let new = link(PolicyKey(id: .vault("replacement.first"), fingerprint: synced.fingerprint))
        let device = link(hardware)
        try store.addLink(new)
        try store.addLink(device)
        #expect(try store.agentSelection(hostKey: host, names: nil, snapshot: rebuilt) == .linked([new.key, hardware]))
        try store.removeRetiredLinks(in: deleted)
        #expect(try store.links(for: synced).isEmpty)
        try store.addLink(old)
        try store.removeRetiredLinks(in: rebuilt, rebuiltVault: "vault")
        #expect(Set(try store.links().map(\.id)) == [device.id, new.id])
    }

    @Test func nonstandardPortKeepsEachHopsIdentityDistinct() throws {
        let records = TestRecords(), store = ClientStore(records: records)
        for (name, key) in [("jump.invalid", synced), ("target.invalid", hardware)] {
            let ecdsa = "ecdsa-sha2-nistp256".lengthAndData + name.lengthAndData
            let ed = "ssh-ed25519".lengthAndData + name.lengthAndData
            let link = AgentServerLink(id: UUID(), host: name, port: 8322, user: "root",
                                       hostFingerprints: [fingerprint(ecdsa)], key: key,
                                       rotation: .init(intervalDays: 30))
            try store.addLink(link)
            let address = KnownEndpoint(host: name, port: link.port)
            let known = [ecdsa: name, ed: name, alternate: "[\(name)]:22", host: "[\(name)]:2222"]
            let sources = LinkSources(trusted: [link.server.trustID: ecdsa], known: known)
            #expect(sources.algorithms[fingerprint(ed)] == "ssh-ed25519")
            #expect(sources.candidates(for: address, recentID: nil) == link.hostFingerprints)
            #expect(sources.additionalFingerprints(for: address, linked: []) == [fingerprint(ed)])
            #expect(try store.agentSelection(hostKey: ed, names: name, matchedKeysOnly: true) == .server([]))
            var updated = link
            updated.hostFingerprints.insert(fingerprint(ed))
            try sources.validate(updated, recentID: nil, current: sources, original: link)
            #expect(throws: ClientError.conflict) {
                try sources.validate(updated, recentID: fingerprint(ecdsa), current: sources)
            }
            try store.updateFingerprints(updated.hostFingerprints, for: link)
            #expect(try store.links(for: key) == [updated])
            for blob in [ecdsa, ed] {
                #expect(try store.agentSelection(hostKey: blob, names: nil, matchedKeysOnly: true) == .linked([key]))
            }
            #expect(try store.agentSelection(hostKey: alternate, names: name, matchedKeysOnly: true) == .server([]))
            let peerRecords = TestRecords(), peer = ClientStore(records: peerRecords)
            peerRecords.receive(link.item, from: records)
            #expect(try peer.links(for: key) == (key.isHardware ? [] : [updated]))
        }
    }

    @Test func bareSuggestionsRequireSharedFingerprintAtSave() throws {
        let address = KnownEndpoint(host: "example.invalid", port: 9301)
        let original = AgentServerLink(id: UUID(), host: address.host, port: address.port, user: "me",
                                       hostFingerprints: [fingerprint(host)], key: synced)
        let sources = LinkSources(known: [host: address.host, alternate: address.host])
        #expect(sources.additionalFingerprints(for: address, linked: []).isEmpty)
        #expect(sources.additionalFingerprints(for: address, linked: original.hostFingerprints) == [fingerprint(alternate)])
        var updated = original
        updated.hostFingerprints.insert(fingerprint(alternate))
        for changed in [LinkSources(known: [alternate: address.host]), LinkSources(known: [host: address.host]),
                        LinkSources(known: [host: address.host, alternate: "other.invalid"])] {
            #expect(throws: ClientError.conflict) {
                try sources.validate(updated, recentID: nil, current: changed, original: original)
            }
        }
        let exact = LinkSources(known: [host: address.host, alternate: address.label])
        #expect(throws: ClientError.conflict) {
            try exact.validate(updated, recentID: nil, current: sources, original: original)
        }
        try sources.validate(updated, recentID: nil, current: sources, original: original)
    }

    @Test func failedOrStaleEditPreservesLink() throws {
        let records = TestRecords(), store = ClientStore(records: records)
        let initial = link(synced)
        try store.addLink(initial)
        #expect(throws: ClientError.invalid) { try store.updateFingerprints([], for: initial) }
        records.state.withLock { $0.failure = $0.writes + 1 }
        #expect(throws: ClientError.storage) { try store.updateFingerprints([fingerprint(host)], for: initial) }
        #expect(try store.links() == [initial])
        try store.updateFingerprints([fingerprint(host)], for: initial)
        #expect(throws: ClientError.conflict) { try store.updateFingerprints([fingerprint(alternate)], for: initial) }
        let latest = try #require(store.links().first)
        #expect(latest.hostFingerprints == [fingerprint(host)])
        try store.removeLink(latest)
        #expect(throws: ClientError.conflict) { try store.updateFingerprints(initial.hostFingerprints, for: latest) }
        #expect(try store.links().isEmpty)
    }

    // Drive the hosted SwiftUI controls without relying on window focus or
    // assuming a particular language, mouse position, or checkbox geometry.
    @MainActor private final class EditorControls {
        var pending: [Binding<Bool>] = []
        var checked = 0
        var save: (() -> Void)?
        var enabled: Bool?
    }

    private struct FingerprintStyle: ToggleStyle {
        let controls: EditorControls

        func makeBody(configuration: Configuration) -> some View {
            Toggle(configuration).toggleStyle(.checkbox).onAppear {
                if configuration.isOn { controls.checked += 1 }
                else { controls.pending.append(configuration.$isOn) }
            }
        }
    }

    private struct SaveStyle: PrimitiveButtonStyle {
        let controls: EditorControls
        @Environment(\.keyboardShortcut) private var shortcut
        @Environment(\.isEnabled) private var enabled

        func makeBody(configuration: Configuration) -> some View {
            Button(configuration).buttonStyle(.automatic)
                .onChange(of: enabled, initial: true) {
                    guard shortcut == .defaultAction else { return }
                    controls.enabled = enabled
                    controls.save = enabled ? { configuration.trigger() } : nil
                }
        }
    }

    @MainActor
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"), arguments: [false, true])
    func editLinkedFingerprints(addKey: Bool) async throws {
        _ = NSApplication.shared
        let ecdsa = "ecdsa-sha2-nistp256".lengthAndData + host.lengthAndData
        let ed = "ssh-ed25519".lengthAndData + alternate.lengthAndData
        let initial = AgentServerLink(id: UUID(), host: "jump.invalid", port: 8322, user: "me",
                                      hostFingerprints: [fingerprint(ecdsa)], key: synced)
        let sources = LinkSources(known: [ecdsa: initial.host, ed: initial.host], links: [initial])
        var saved: AgentServerLink?
        let editor = LinkEditor(inputs: sources, recent: [], key: addKey ? hardware : synced,
                                original: addKey ? nil : initial, preset: addKey ? initial.server : nil) { link, _ in
            saved = link
        }
        let controls = EditorControls()
        let content = editor.toggleStyle(FingerprintStyle(controls: controls))
            .buttonStyle(SaveStyle(controls: controls))
        let window = NSWindow(contentViewController: NSHostingController(rootView: content))
        window.isReleasedWhenClosed = false
        window.orderFront(nil)
        defer {
            controls.save = nil
            controls.pending.removeAll()
            window.close()
        }
        try await Task.sleep(for: .milliseconds(250))
        #expect(controls.checked == 1)
        #expect(controls.pending.count == 1)
        if !addKey {
            #expect(controls.enabled == false)
            let pending = try #require(controls.pending.first)
            pending.wrappedValue = true
            try await Task.sleep(for: .milliseconds(100))
        }
        #expect(controls.enabled == true)
        let save = try #require(controls.save)
        save()
        try await Task.sleep(for: .milliseconds(100))
        if addKey {
            #expect(saved?.key == hardware)
            #expect(saved?.endpoint == initial.endpoint)
            #expect(saved?.hostFingerprints == initial.hostFingerprints)
        } else {
            var expected = initial
            expected.hostFingerprints.insert(fingerprint(ed))
            #expect(saved == expected)
        }
    }

    @Test func knownHostsAndManualLookup() throws {
        let key = "ssh-ed25519".lengthAndData + Data(repeating: 7, count: 32).lengthAndData
        let line = "example.invalid,[::1]:9301\tssh-ed25519 " + key.base64EncodedString() + " comment"
        let entry = try #require(KnownHostEntry(line))
        for prefix in ["@cert-authority ", "@revoked ", "#", "!"] {
            #expect(KnownHostEntry(prefix + line) == nil)
        }
        let endpoint = KnownEndpoint(host: "::1", port: 9301)
        let salt = Data(repeating: 5, count: 20)
        let mac = HMAC<Insecure.SHA1>.authenticationCode(for: Data(endpoint.label.utf8), using: SymmetricKey(data: salt))
        let hashed = "|1|" + salt.base64EncodedString() + "|" + Data(mac).base64EncodedString()
        let server = Server(host: "::1", port: 9301, user: "me")
        let data = LinkSources(saved: [server], trusted: [server.trustID: alternate],
                               known: [entry.blob: entry.names, host: hashed])
        #expect(data.endpoints.count == 2)
        #expect(data.endpoint(for: fingerprint(alternate)) == endpoint)
        #expect(data.fingerprints(for: endpoint) == [fingerprint(host), fingerprint(key), fingerprint(alternate)])
        #expect(data.fingerprints(for: .init(host: "::1", port: 22)).isEmpty)
    }
}
#endif
