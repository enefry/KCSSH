import Darwin
import Foundation
import Testing
@testable import SSHClient

struct TailscaleTests {
    @Test func addresses() throws {
        try TailAddress.checkDestination(["100.64.0.1", "100.127.255.254", "fd7a:115c:a1e0:ab12::1"])
        #expect(throws: ClientError.tailscaleAddress) { try TailAddress.checkDestination([]) }
        for bad in ["100.63.255.255", "100.128.0.1", "100.100.100.100", "100.100.0.8", "100.115.93.8",
                    "100.101.102.103", "fd7a:115c:a1e0::53", "fd7a:115c:a1e0:b1a::1", "fd7a:115c:a1e1::1",
                    "::ffff:100.88.1.2", "::1", "127.0.0.1", "192.168.1.1", "203.0.113.1", "server.ts.net",
                    "100.88.12.3%en0", "100.88.12.3\0x"] {
            #expect(throws: ClientError.tailscaleAddress) {
                try TailAddress.checkDestination(["100.88.12.3", bad])
            }
        }
    }

    @Test func oneTunnelRequired() throws {
        let correct = TailInterface(name: "utun7", index: 8, addresses: ["fd7a:115c:a1e0::1", "100.88.1.2"])
        let other = TailInterface(name: "utun8", index: 9, addresses: ["100.88.1.1"])
        let carrier = TailInterface(name: "pdp_ip0", index: 2, addresses: correct.addresses)
        #expect(try TailInterface.select([correct, other, carrier]) == correct)
        #expect(throws: ClientError.tailscaleOffline) { try TailInterface.select([other, carrier]) }
        #expect(throws: ClientError.tailscaleOffline) { try TailInterface.select([correct, correct]) }
        #expect(throws: ClientError.tailscaleOffline) { try TailInterface.select([]) }
    }

    @Test func interfaceBinding() throws {
        let index = unsafe if_nametoindex("lo0")
        try #require(index != 0)
        for family in [AF_INET, AF_INET6] {
            let fd = socket(family, SOCK_STREAM, 0)
            try #require(fd >= 0)
            defer { Darwin.close(fd) }
            try TailInterface.bindSocket(fd, family: family, index: index)
            #expect(throws: ClientError.tailscaleOffline) {
                try TailInterface.bindSocket(fd, family: family, index: 0)
            }
        }
    }

    @Test func rejectIncompatibleEdits() throws {
        let store = ClientStore(records: TestRecords())
        var server = Server(host: "203.0.113.1", user: "dev")
        var edit = try store.connectionEdits(server, existing: false)
        edit.tailMode = .system
        #expect(throws: ClientError.tailscaleAddress) {
            try store.save(server, original: nil, localKey: nil, password: nil, forget: false, connection: edit)
        }
        server.host = "build.tail.ts.net"
        #expect(edit.tailscaleError(for: server) == nil)
        server.jumpID = UUID()
        #expect(edit.tailscaleError(for: server) == .tailscaleProxy)
        server.jumpID = nil
        #if os(macOS)
        edit.shared.enabled = true
        #expect(edit.tailscaleError(for: server) == .tailscaleProxy)
        edit.shared.enabled = false
        edit.legacy.proxyCommand = "ssh jump -W %h:%p"
        #expect(edit.tailscaleError(for: server) == .tailscaleProxy)
        #endif
        #expect(try store.servers().isEmpty)
    }

    @Test func importPeersOnly() throws {
        let status = """
        {"Self":{"HostName":"me","TailscaleIPs":["100.88.1.2"]},"Peer":{
          "a":{"DNSName":"build.tail.ts.net.","TailscaleIPs":["fd7a:115c:a1e0::1","100.88.1.3"]},
          "b":{"HostName":"v6","TailscaleIPs":["fd7a:115c:a1e0::2"]},
          "c":{"HostName":"external","TailscaleIPs":["192.0.2.1"],"AllowedIPs":["100.88.1.6/32"]},
          "d":{"HostName":"missing","TailscaleIPs":null}
        }}
        """
        #expect(try TailDevice.decode(Data(status.utf8)) == [
            TailDevice(name: "build", address: "100.88.1.3"), TailDevice(name: "v6", address: "fd7a:115c:a1e0::2")
        ])
        for invalid in ["{}", "not JSON", "{\"Peer\":{}}"] {
            #expect(throws: ClientError.tailscaleImport) { try TailDevice.decode(Data(invalid.utf8)) }
        }
    }

    @Test func syncEditAndDisable() throws {
        let records = TestRecords()
        let store = ClientStore(records: records)
        let server = Server(host: "build", user: "dev")
        var edit = try store.connectionEdits(server, existing: false)
        #expect(edit.tailMode == .direct)
        edit.tailMode = .system
        try store.save(server, original: nil, localKey: "local", password: nil, forget: false, connection: edit)
        let peer = TestRecords()
        peer.receive(.server, from: records)
        let remote = ClientStore(records: peer)
        let synced = try #require(remote.servers().first)
        #expect(synced.tailscaleOnly)
        #expect(synced.localProxyDigest != nil)
        #expect(try remote.local(synced) == nil)
        #expect(try remote.route(to: synced).target == synced)
        let loaded = try store.connectionEdits(synced, existing: true)
        #expect(loaded.tailMode == .system)
        var renamed = synced
        renamed.name = "Build"
        try store.save(renamed, original: synced, localKey: "local", password: nil, forget: false, connection: loaded)
        #expect(try store.servers() == [renamed])
        var off = try store.connectionEdits(renamed, existing: true)
        off.tailMode = .direct
        try store.save(renamed, original: renamed, localKey: "local", password: nil, forget: false, connection: off)
        let plain = try #require(store.servers().first)
        #expect(!plain.tailscaleOnly)
        #expect(plain.localProxyDigest == nil)
        #expect(try store.local(plain) == "local")
        #expect(throws: ClientError.conflict) { try store.route(to: renamed) }
    }

    @Test func noProxyBypass() throws {
        let records = TestRecords()
        let store = ClientStore(records: records)
        var server = Server(host: "build", user: "dev")
        server.tailMode = .system
        try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
        let jump = Server(host: "other", user: "jump")
        #expect(throws: ClientError.tailscaleProxy) { try SSHRoute(target: server, jumps: [jump]).checkTailscale() }
        try SSHRoute(target: jump, jumps: [server]).checkTailscale()
        let proxy = SOCKSEndpoint(host: "proxy")
        try records.put(.localProxy, server.id.uuidString, JSONEncoder().encode(proxy))
        #expect(throws: ClientError.tailscaleProxy) { try store.route(to: server) }
        let edits = try store.connectionEdits(server, existing: true)
        #expect(throws: ClientError.tailscaleProxy) {
            try store.save(server, original: server, localKey: nil, password: nil, forget: false, connection: edits)
        }
        #if os(macOS)
        #expect(throws: ClientError.tailscaleProxy) {
            try store.saveOpenSSHOptions(OpenSSHOptions(proxyJump: "other"), for: server, jumpID: nil)
        }
        #expect(throws: ClientError.tailscaleProxy) {
            try store.saveOpenSSHOptions(OpenSSHOptions(), for: server, jumpID: jump.id)
        }
        #endif
    }

    @Test func blockedBeforeAuthentication() throws {
        var server = Server(host: "127.0.0.1", user: "dev")
        server.tailMode = .system
        let transport = Transport(route: SSHRoute(target: server), output: { _ in }) { _, _ in
            Issue.record("Unexpected authentication request")
            throw ClientError.login
        }
        defer { transport.stop() }
        do {
            try unsafe transport.connected { _, _ in Issue.record("Unexpected SSH connection") }
            Issue.record("Localhost accepted")
        } catch let error as ClientError {
            #expect(error == .tailscaleOffline || error == .tailscaleAddress)
        }
    }
}

extension TailscaleTests {
    @Test func embeddedPeersAndLogin() throws {
        let json = """
        {"BackendState":"Running","Self":{"UserID":1},"User":{"1":{"LoginName":"test"}},
          "Peer":{
          "a":{"DNSName":"build.tail.ts.net.","TailscaleIPs":["100.88.1.2","fd7a:115c:a1e0::4"],"Online":true,"InNetworkMap":true},
          "b":{"DNSName":"build.other.ts.net.","TailscaleIPs":["100.88.1.3"],"Online":false,"InNetworkMap":true},
          "c":{"HostName":"misleading","TailscaleIPs":["100.88.1.4"],"Expired":true,"InNetworkMap":true},
          "d":{"DNSName":"external.","TailscaleIPs":["192.0.2.1"],"InNetworkMap":true},
          "e":{"DNSName":"stale.","TailscaleIPs":["100.88.1.5"],"InNetworkMap":false},
          "f":{"DNSName":"unknown.","TailscaleIPs":["100.88.1.6"]}
        }}
        """
        let status = try JSONDecoder().decode(TailStatus.self, from: Data(json.utf8))
        #expect(status.account == "test")
        #expect(status.visible.count == 2)
        #expect(try status.destination("build.tail.ts.net.", port: 22) == "100.88.1.2:22")
        #expect(try status.destination("fd7a:115c:a1e0::4", port: 2200) == "[fd7a:115c:a1e0::4]:2200")
        for bad in ["build", "missing.ts.net", "203.0.113.1", "100.88.1.4", "100.88.1.5", "external"] {
            #expect(throws: ClientError.tailPeer) { try status.destination(bad, port: 22) }
        }
        for host in ["login.tailscale.com", "login.tailscale.com.example.com"] {
            let bytes = Data("{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://\(host)/a/example\"}".utf8)
            let pending = try JSONDecoder().decode(TailStatus.self, from: bytes)
            #expect((pending.loginURL != nil) == (host == "login.tailscale.com"))
            #expect(throws: ClientError.tailLogin) { try pending.destination("100.88.1.2", port: 22) }
        }
    }

    @Test func switchModesWithoutDowngrade() throws {
        let records = TestRecords()
        let store = ClientStore(records: records)
        var original: Server?
        for mode in [TailMode.system, .embedded, .system, .direct, .embedded] {
            let server = original ?? Server(host: "test", user: "user")
            var edits = try store.connectionEdits(server, existing: original != nil)
            edits.tailMode = mode
            try store.save(server, original: original, localKey: nil, password: nil, forget: false, connection: edits)
            let saved = try #require(store.servers().first)
            #expect(try store.route(to: saved).target.tailMode == mode)
            #expect(try store.connectionEdits(saved, existing: true).tailMode == mode)
            if mode == .system { #expect(saved.localProxyDigest == "tailscale:v1") }
            if mode == .embedded {
                #expect(saved.localProxyDigest == "tailscale:embedded:v1")
                let jump = Server(host: "jump", user: "user")
                #expect(throws: ClientError.tailscaleProxy) { try SSHRoute(target: saved, jumps: [jump]).checkTailscale() }
            }
            original = saved
        }
    }

    #if DEBUG
    #if os(macOS)
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TAIL_CONTROL"] != nil))
    func embeddedSSH() async throws {
        let program = try #require(ProcessInfo.processInfo.environment["KCSSH_TAIL_CONTROL"])
        let root = URL(fileURLWithPath: program).deletingLastPathComponent().deletingLastPathComponent()
        let folder = root.appendingPathComponent("tmp/ssh-tailnet-test")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: program)
        proc.arguments = ["-test.run", "TestTailnet", "-test.timeout", "60s"]
        proc.environment = ["TMPDIR": folder.path, "HOME": folder.path]
        let pipe = Pipe()
        proc.standardOutput = pipe
        try proc.run()
        defer { if proc.isRunning { proc.terminate(); proc.waitUntilExit() } }
        let fields = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self).split(whereSeparator: \.isWhitespace)
        try await exerciseTailnet(fields, folder: folder)
    }
    #elseif targetEnvironment(simulator)
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_TAILNET"]?.hasPrefix("http://127.0.0.1:") == true))
    func embeddedSSH() async throws {
        let fixture = try #require(ProcessInfo.processInfo.environment["KCSSH_TEST_TAILNET"])
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("ssh-tailnet-test")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        try await exerciseTailnet(fixture.split(whereSeparator: \.isWhitespace), folder: folder)
    }
    #endif

    private func exerciseTailnet(_ fields: [Substring], folder: URL) async throws {
        try #require(fields.count == 2 && fields[0].hasPrefix("http://127.0.0.1:"))
        let engine = EmbeddedTailnet(testDirectory: folder.appendingPathComponent("client"), controlURL: String(fields[0]))
        do {
            var snapshot = try await engine.status()
            for _ in 0..<100 {
                if snapshot.running && !snapshot.visible.isEmpty { break }
                try await Task.sleep(for: .milliseconds(150))
                snapshot = try await engine.status()
            }
            let peer = try #require(snapshot.visible.first)
            let original = try #require(snapshot.local?.address)
            try await engine.stop(logout: false)
            try await engine.enable()
            for _ in 0..<100 {
                snapshot = try await engine.status()
                if snapshot.running && !snapshot.visible.isEmpty { break }
                try await Task.sleep(for: .milliseconds(150))
            }
            try #require(snapshot.local?.address == original)
            try #require(snapshot.running)
            var invalid = Server(host: "127.0.0.1", user: "fixture")
            invalid.tailMode = .embedded
            let outside = invalid
            await #expect(throws: ClientError.tailPeer) { try await engine.connect(outside) }
            var server = Server(host: try #require(peer.address), port: 2222, user: "fixture", authentication: .password)
            server.tailMode = .embedded
            let transport = Transport(route: SSHRoute(target: server), tailnet: engine, output: { _ in }) { _, host in
                guard fingerprint(host) == fields[1] else { throw ClientError.hostChanged }
                return .password(Data("test-only".utf8))
            }
            defer { transport.stop() }
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                transport.worker.async {
                    do {
                        try unsafe transport.connected { _, _ in }
                        continuation.resume()
                    } catch { continuation.resume(throwing: error) }
                }
            }
            try await engine.stop(logout: true)
            await #expect(throws: ClientError.tailLogin) { try await engine.connect(server) }
        } catch {
            try? await engine.stop(logout: false)
            throw error
        }
    }
    #endif
}
