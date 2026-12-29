import CryptoKit
import Foundation
import SecretKit
import SSHProtocolKit
import Testing
@testable import SecretAgentKit
@testable import SSHClient
@testable import VaultKit

@MainActor struct AgentSelectionTests {
    @Test func lockDuringIdentityLookupDiscardsResult() async throws {
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [])
        let agent = Agent(storeList: SecretStoreList(), certificateStore: .init(), authenticationHandler: handler,
                          selectIdentities: { _, _ in
            handler.lock()
            return .all
        })
        let bind = SSHAgent.Request.protocolExtension(.openSSH(.sessionBind(.init(
            hostKey: Data([1]), sessionID: Data([2]), signature: Data([3]), forwarding: false))))
        #expect(await agent.handle(request: bind, provenance: .test, hosts: nil).last == 6)
        let reply = await agent.handle(request: .requestIdentities, provenance: .test, hosts: nil)
        #expect(reply == SSHAgent.Response.agentFailure.data.lengthAndData)
    }

    @Test func filtersOnlyVerifiedBoundSocket() async throws {
        let vault = VaultStore(storage: EphemeralStorage())
        let password = "local fixture only"
        try await vault.perform(.initialize(password))
        for n in 1...8 {
            try await vault.perform(.create("key-\(n)", "", "", .ed25519), password: password)
        }
        let keys = vault.secrets
        try #require(keys.count == 8)
        let selected = try #require(PolicyKey(secret: AnySecret(keys[6])))
        let list = SecretStoreList()
        list.add(store: vault)
        let host = Curve25519.Signing.PrivateKey()
        let blob = "ssh-ed25519".lengthAndData + host.publicKey.rawRepresentation.lengthAndData
        let session = Data(repeating: 3, count: 32)
        let signature = try "ssh-ed25519".lengthAndData + host.signature(for: session).lengthAndData
        var frame = Data([27]) + "session-bind@openssh.com".lengthAndData + blob.lengthAndData
        frame += session.lengthAndData + signature.lengthAndData + Data([0])
        let bind = try SSHAgentInputParser().parse(data: frame.lengthAndData)
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [])
        func make(_ selection: AgentKeySelection) -> Agent {
            Agent(storeList: list, certificateStore: .init(), authenticationHandler: handler,
                  selectIdentities: { key, names in
                #expect(key == blob && names == "test.invalid")
                return selection
            })
        }
        func identities(_ agent: Agent) async throws -> [String] {
            let response = await agent.handle(request: .requestIdentities, provenance: .test, hosts: [blob: "test.invalid"])
            try #require(response[4] == 12)
            return try MacAgent.decodeIdentities(Data(response.dropFirst(5))).map(\.id)
        }
        let agent = make(.linked([selected]))
        let unbound = make(.linked([]))
        #expect(try await identities(agent).count == 8)
        #expect(await agent.handle(request: bind, provenance: .test, hosts: nil).last == 6)
        #expect(try await identities(agent) == [selected.fingerprint])
        #expect(try await identities(unbound).count == 8)
        #expect(try await MacAgent.decodeIdentities(agent.terminalIdentities()).count == 8)
        let fallback = make(.server([keys[2].fingerprint, keys[4].fingerprint]))
        await fallback.handle(request: bind, provenance: .test, hosts: nil)
        #expect(try await identities(fallback) == [keys[2].fingerprint, keys[4].fingerprint])
        await unbound.handle(request: bind, provenance: .test, hosts: nil)
        #expect(try await identities(unbound).isEmpty)
        frame[frame.count - 1] = 1
        let forwarded = make(.linked([]))
        let invalid = try SSHAgentInputParser().parse(data: frame.lengthAndData)
        #expect(await forwarded.handle(request: invalid, provenance: .test, hosts: nil).last == 5)
        #expect(try await identities(forwarded).count == 8)
        #expect(handler.uses == 0 && handler.confirmations == 0)
    }
}

/// Exercise the production lookup with an isolated, read-only Keychain substitute.
private struct LinkedHostRecords: ClientRecords {
    let links: [AgentServerLink]

    func ids(_ item: ClientItem) -> [String] { links.filter { $0.item == item }.map { $0.id.uuidString } }

    func read(_ item: ClientItem, _ id: String) throws -> Data? {
        guard let link = links.first(where: { $0.item == item && $0.id.uuidString == id }) else { return nil }
        return try JSONEncoder().encode(link)
    }

    func put(_ item: ClientItem, _ id: String, _ data: Data?) throws { throw ClientError.invalid }
    func hasPassword(_ server: Server) -> Bool { false }
}

extension VaultSigningTests {
    /// The peer permits just one authentication attempt. All keys are temporary.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil))
    func openSSHSelectsSeventhKey() async throws {
        try await checkOpenSSH(linked: true)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil))
    func openSSHUsesLocalIdentityForUnmatchedHost() async throws {
        try await checkOpenSSH(linked: false)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil))
    func openSSHSelectsSeventhKeyUsingAnotherLinksConfirmation() async throws {
        try await checkOpenSSH(linked: true, inherited: true)
    }

    private func checkOpenSSH(linked: Bool, inherited: Bool = false) async throws {
        let fixture = try #require(ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"])
        let directory = try makeDirectory("links")
        defer { try? FileManager.default.removeItem(at: directory) }
        let client = Client(directory: directory, socket: directory.appending(path: "test.sock").path)
        let vault = VaultStore(storage: EphemeralStorage())
        let password = "isolated login fixture"
        try await vault.perform(.initialize(password))
        for n in 1...8 {
            try await vault.perform(.create("login-\(n)", "", "", .ed25519), password: password)
        }
        let list = SecretStoreList()
        list.add(store: vault)
        let secret = vault.secrets[6]
        let reference = try #require(PolicyKey(secret: AnySecret(secret)))
        let peer = Process()
        peer.executableURL = URL(fileURLWithPath: fixture)
        let allowed: String
        if linked {
            allowed = OpenSSHPublicKeyWriter().data(secret: secret).base64EncodedString()
        } else {
            _ = try await client.run("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", "local"])
            let line = try String(contentsOf: directory.appending(path: "local.pub"), encoding: .utf8)
            allowed = String(try #require(line.split(separator: " ").dropFirst().first))
        }
        peer.arguments = [allowed, "--exec-ok"]
        let pipe = Pipe()
        peer.standardOutput = pipe
        try peer.run()
        defer { if peer.isRunning { peer.terminate() } }
        let info = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self).split(whereSeparator: \.isWhitespace)
        try #require(info.count == 2)
        let port = try #require(UInt16(info[0]))
        let hostID = String(info[1])
        let link = AgentServerLink(id: UUID(), host: "127.0.0.1", port: Int(port), user: "fixture",
                                   hostFingerprints: [linked && !inherited ? hostID : fingerprint(Data([1]))], key: reference)
        var links = [link]
        if inherited {
            // The other account's hardware key is absent from this isolated vault.
            let local = PolicyKey(id: .secureEnclave("device"), fingerprint: fingerprint(Data([2])))
            links.append(AgentServerLink(id: UUID(), host: link.host, port: link.port, user: "other",
                                         hostFingerprints: [hostID], key: local))
        }
        let store = ClientStore(records: LinkedHostRecords(links: links))
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [])
        vault.requestPassword = { _ in password }
        handler.challenge = { _, context, reason in
            try await vault.preparePassword(for: secret, context: context, reason: reason)
        }
        let controller = try SocketController(path: client.socket)
        var listedKeys: [String]?
        let service = Task {
            for await connection in controller.sessions {
                let agent = Agent(storeList: list, certificateStore: .init(), authenticationHandler: handler,
                                  selectIdentities: { blob, names in
                    try store.agentSelection(hostKey: blob, names: names, snapshot: vault.snapshot, matchedKeysOnly: true)
                })
                for await message in connection.messages {
                    let request = try SSHAgentInputParser().parse(data: message)
                    let reply = await agent.handle(request: request, session: connection, hosts: nil)
                    if case .requestIdentities = request {
                        try #require(reply.count >= 9 && reply[4] == 12)
                        listedKeys = try MacAgent.decodeIdentities(Data(reply.dropFirst(5))).map(\.id)
                    }
                }
            }
        }
        defer { service.cancel() }
        let output = try await client.run("ssh", ["-F", "/dev/null", "-o", "BatchMode=yes",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=known_hosts",
            "-o", "StrictHostKeyChecking=accept-new", "-o", linked ? "IdentityFile=none" : "IdentityFile=local",
            "-o", "IdentitiesOnly=no",
            "-p", String(port), "fixture@127.0.0.1", "fixture-only"])
        #expect(output == "test-output")
        #expect(listedKeys == (linked ? [reference.fingerprint] : []))
        if !linked {
            #expect(handler.uses == 0 && handler.confirmations == 0)
            return
        }
        #expect(handler.uses == 1 && handler.confirmations == 1)
        #expect(handler.activity.first?.rule.verifiedLogin?.fingerprint == hostID)
        #expect(handler.activity.first?.rule.managementKey == reference)
    }
}
