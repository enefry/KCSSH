#if os(macOS)
import Foundation
import LocalAuthentication
import Synchronization
import Testing
@testable import SSHClient

struct CatalogTests {
    @Test func iconEditPreservesExplicitAndImplicitServerOrder() throws {
        let store = ClientStore(records: TestRecords())
        let servers = (0..<4).map { Server(host: "s\($0).invalid", user: "user") }
        for server in servers {
            try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
        }
        var original = ServerLayout()
        original.move(servers[2].id, to: nil)
        try store.saveLayout(original, replacing: ServerLayout())
        let target = servers[3]
        let icon = ItemIcon(symbol: "externaldrive")
        let edit = OrganizationEdit(original: original, server: target,
                                    folder: ServerFolder(name: target.title, icon: icon))
        try edit.save(to: store, servers: servers)
        let saved = try store.layout()
        #expect(saved.ordered(servers) == original.ordered(servers))
        #expect(saved.placement(target.id).icon == icon)
        try store.delete(target)
        #expect(throws: ClientError.conflict) { try edit.save(to: store, servers: servers) }
    }

    @Test func staleFolderEditorCannotRestoreDeletedFolder() throws {
        let store = ClientStore(records: TestRecords())
        let folder = ServerFolder(name: "Group")
        let original = ServerLayout(folders: [folder])
        try store.saveLayout(original, replacing: ServerLayout())
        var edit = OrganizationEdit(original: original, folder: folder)
        edit.folder.name = "Renamed"
        try store.saveLayout(ServerLayout(), replacing: original)
        #expect(throws: ClientError.conflict) { try edit.save(to: store, servers: []) }
        #expect(try store.layout().folders.isEmpty)
    }

    @Test(arguments: [false, true])
    func sameProxyOnTargetAndJump(authenticated: Bool) throws {
        let store = ClientStore(records: TestRecords())
        let jump = Server(host: "jump.invalid", user: "user")
        let target = Server(host: "target.invalid", user: "user", jumpID: jump.id)
        for server in [jump, target] {
            var edits = try store.connectionEdits(server, existing: false)
            var draft = ProxyDraft()
            draft.enabled = true
            draft.host = "gateway.invalid"
            if authenticated {
                draft.username = "test"
                draft.password = "same"
            }
            if server.id == jump.id { edits.local = draft } else { edits.shared = draft }
            try store.save(server, original: nil, localKey: nil, password: nil, forget: false, connection: edits)
        }
        let saved = try #require(store.servers().first { $0.id == target.id })
        let route = try store.route(to: saved)
        #expect(route.proxy?.endpoint.host == "gateway.invalid")
        #expect(try route.proxy?.password() == (authenticated ? Data("same".utf8) : nil))
        var changed = try store.connectionEdits(jump, existing: true)
        if authenticated {
            // Re-saving even the same password rotates the jump's local version.
            // It must still invalidate a queued route whose first proxy is unchanged.
            changed.local.password = "same"
            try store.save(jump, original: jump, localKey: nil, password: nil, forget: false, connection: changed)
            #expect(try store.route(to: saved) != route)
            changed = try store.connectionEdits(jump, existing: true)
            changed.local.password = "different"
        } else { changed.local.port = "1081" }
        try store.save(jump, original: jump, localKey: nil, password: nil, forget: false, connection: changed)
        #expect(throws: ClientError.proxyUnavailable) { try store.route(to: saved) }
    }

    @Test func aliasEditDoesNotChangeRequiredJump() throws {
        let source = TestRecords()
        let mac = ClientStore(records: source)
        let target = Server(host: "internal.invalid", user: "fixture")
        try mac.save(target, original: nil, localKey: nil, password: nil, forget: false)
        let guarded = try mac.saveOpenSSHOptions(.init(proxyJump: "required.invalid"), for: target, jumpID: nil)
        for stale in [false, true] {
            let records = TestRecords()
            records.receive(.server, from: source)
            let other = ClientStore(records: records)
            if stale {
                let old = OpenSSHOptions(proxyJump: "previous.invalid")
                try records.put(.openSSH, target.id.uuidString, old.encoded())
            }
            var form = try other.connectionEdits(guarded, existing: true)
            form.legacy.alias = "alias"
            try other.save(guarded, original: guarded, localKey: nil, password: nil, forget: false, connection: form)
            let saved = try #require(other.servers().first)
            #expect(saved.legacyDigest == guarded.legacyDigest)
            #expect(try other.openSSHOptions(for: saved).alias == "alias")
            #expect(throws: ClientError.proxyUnavailable) { try other.route(to: saved) }
            var clear = try other.connectionEdits(saved, existing: true)
            clear.clearMissingJump = true
            clear.legacy.proxyJump = ""
            try other.save(saved, original: saved, localKey: nil, password: nil, forget: false, connection: clear)
            let direct = try #require(other.servers().first)
            #expect(try other.route(to: direct).jumps.isEmpty)
        }
    }

    @Test func proxyChangePreservesReferencesAtEveryWrite() throws {
        let records = TestRecords()
        let store = ClientStore(records: records)
        let server = Server(host: "internal.invalid", user: "fixture")
        var create = try store.connectionEdits(server, existing: false)
        create.shared.enabled = true
        create.shared.host = "gateway.invalid"
        create.shared.username = "test"
        create.shared.password = "shared"
        create.local = create.shared
        create.local.password = "local"
        try store.save(server, original: nil, localKey: nil, password: nil, forget: false, connection: create)
        let original = try #require(store.servers().first)
        var edits = try store.connectionEdits(original, existing: true)
        edits.shared.password = "updated-shared"
        edits.local.password = "updated-local"
        let baseline = records.snapshot
        for step in 1...7 {
            records.state.withLock { $0.writes = 0; $0.failure = step; $0.history = [] }
            do {
                try store.save(original, original: original, localKey: nil, password: nil, forget: false, connection: edits)
                try #require(step == 7)
            } catch ClientError.storage {
                try #require(records.snapshot == baseline)
            }
            for snapshot in records.state.withLock({ $0.history ?? [] }) {
                let current = try #require(snapshot[.server]?[server.id.uuidString])
                let shared = try #require(JSONDecoder().decode(Server.self, from: current).upstream?.passwordID)
                let data = try #require(snapshot[.localProxy]?[server.id.uuidString])
                let local = try #require(JSONDecoder().decode(SOCKSEndpoint.self, from: data).passwordID)
                #expect(snapshot[.proxyPassword]?[shared] != nil)
                #expect(snapshot[.localProxyPassword]?[local] != nil)
            }
        }
        #expect(records.snapshot[.proxyPassword]?.count == 1)
        #expect(records.snapshot[.localProxyPassword]?.count == 1)
    }

    @Test func independentLayoutSurvivesPhoneEdits() throws {
        let a = TestRecords(), b = TestRecords()
        let mac = ClientStore(records: a), phone = ClientStore(records: b)
        let old = Server(host: "example.invalid", user: "alice")
        try mac.save(old, original: nil, localKey: "mac", password: "test", forget: false)
        let before = a.snapshot
        let folder = ServerFolder(name: "Test")
        var layout = try mac.layout()
        layout.folders = [folder]
        layout.move(old.id, to: folder.id)
        layout.placements[0].icon = ItemIcon(symbol: "desktopcomputer")
        try mac.saveLayout(layout, replacing: ServerLayout())
        let command = SavedCommand(name: "Disk", body: "df -h")
        try mac.saveCommand(command, replacing: nil)
        for item in [ClientItem.server, .password, .layout, .command] { b.receive(item, from: a) }
        #expect(a.snapshot[.server] == before[.server])
        #expect(a.snapshot[.password] == before[.password])
        #expect(try phone.local(old) == nil)
        var edited = old
        edited.name = "Edited"
        try phone.save(edited, original: old, localKey: "phone", password: nil, forget: false)
        a.receive(.server, from: b)
        #expect(try mac.servers() == [edited])
        #expect(try phone.layout() == layout)
        #expect(try mac.layout().targets(folder.id, in: mac.servers()) == [edited])
        #expect(try phone.commands() == [command])
        #expect(throws: ClientError.conflict) { try mac.saveLayout(layout, replacing: ServerLayout()) }
        #expect(throws: ClientError.conflict) { try mac.saveCommand(command, replacing: nil) }
        try mac.saveCommand(nil, replacing: command)
        #expect(try mac.commands().isEmpty)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil),
          arguments: ["exec", "exec-drop", "exec-no-status", "exec-signal", "exec-volume", "socks", "socks-auth", "socks-reject"])
    func independentExecution(_ mode: String) async throws {
        let peer = Process()
        peer.executableURL = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"]))
        peer.arguments = ["password", "--" + mode]
        let pipe = Pipe()
        peer.standardOutput = pipe
        try peer.run()
        defer { if peer.isRunning { peer.terminate() } }
        let line = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self).split(whereSeparator: \.isWhitespace)
        try #require(line.count == 2)
        let port = try #require(Int(line[0]))
        let proxy = mode.hasPrefix("socks")
        let server = Server(host: proxy ? "example.invalid" : "127.0.0.1", port: proxy ? 22 : port, user: "fixture")
        let store = ClientStore(records: TestRecords())
        var form = try store.connectionEdits(server, existing: false)
        if proxy {
            form.shared.enabled = true
            form.shared.host = "127.0.0.1"
            form.shared.port = String(port)
            if mode == "socks-auth" {
                form.shared.username = "a"
                form.shared.password = "b"
            }
        }
        try store.save(server, original: nil, localKey: nil, password: nil, forget: false, connection: form)
        let saved = try #require(store.servers().first)
        let transport = Transport(route: try store.route(to: saved), output: { _ in }) { _, host in
            guard fingerprint(host) == line[1] else { throw ClientError.hostChanged }
            return .password(Data("fixture-only".utf8))
        }
        let result = await withCheckedContinuation { continuation in
            transport.execute("fixture-only", finished: { result in continuation.resume(returning: result) })
        }
        switch mode {
        case "exec-drop", "exec-no-status", "exec-signal":
            if case .unknown = result.outcome {} else { Issue.record("Missing exit status: \(result.outcome)") }
            #expect(!result.canRetry)
        case "exec-volume":
            #expect(result.outcome == .exited(0))
            #expect(result.truncated)
            #expect(result.stdout.count + result.stderr.count == 1024 * 1024)
        case "socks-reject":
            #expect(result.outcome == .failed(ClientError.proxyUnavailable.localizedDescription))
        default:
            #expect(result.outcome == .exited(mode == "exec" ? 12 : 0))
            #expect(result.canRetry == (mode == "exec"))
            #expect(result.stdout == Data("test-output".utf8))
            #expect(result.stderr == Data("test-diagnostic".utf8))
        }
    }

    @MainActor
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil))
    func batchSelectionAndRetry() async throws {
        let fixture = try #require(ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"])
        let store = ClientStore(records: TestRecords())
        let command = SavedCommand(name: "Test", body: "fixture-only")
        try store.saveCommand(command, replacing: nil)
        let root = ServerFolder(name: "Root")
        let child = ServerFolder(name: "Child", parent: root.id)
        var layout = ServerLayout(folders: [root, child])
        var peers = [Process]()
        var servers = [Server]()
        defer { for peer in peers where peer.isRunning { peer.terminate() } }
        for mode in ["--exec-ok", "--exec-retry", "--exec-ok", "--exec-ok"] {
            let peer = Process()
            peer.executableURL = URL(fileURLWithPath: fixture)
            peer.arguments = ["password", mode]
            let output = Pipe()
            peer.standardOutput = output
            try peer.run()
            peers.append(peer)
            let fields = String(decoding: output.fileHandleForReading.availableData, as: UTF8.self)
                .split(whereSeparator: \.isWhitespace)
            try #require(fields.count == 2)
            let server = Server(host: "127.0.0.1", port: try #require(Int(fields[0])), user: "fixture",
                                authentication: .password)
            try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
            layout.move(server.id, to: servers.isEmpty ? root.id : child.id)
            servers.append(server)
        }
        let rows = ServerRow.visible(layout, servers, [child.id.uuidString])
        #expect(rows.compactMap(\.server) == [servers[0]])
        let all = layout.targets(root.id, in: servers)
        #expect(all == servers)
        let request = CommandPlan(command, targets: Array(all.dropLast()) + [servers[0]])
        #expect(request.targets.count == 3)
        let runner = CommandRunner()
        let prompts = Prompts()
        let keys = KeyProvider(identities: { Data() })
        func finish() async throws -> [String] {
            var accounts = [String]()
            let deadline = ContinuousClock.now + .seconds(8)
            while runner.busy && ContinuousClock.now < deadline {
                if let request = prompts.requests.first {
                    #expect(prompts.requests.count == 1)
                    if request.kind == .password { accounts.append(request.text) }
                    prompts.finish(request.id, "fixture-only")
                }
                try await Task.sleep(for: .milliseconds(10))
            }
            try #require(!runner.busy)
            return accounts
        }
        // Keep an existing PTY alive while the first job waits for approval.
        // The fixture only echoes the expected UTF-8 input after a resize.
        let shell = Process()
        shell.executableURL = URL(fileURLWithPath: fixture)
        shell.arguments = ["password"]
        let pipe = Pipe()
        shell.standardOutput = pipe
        try shell.run()
        peers.append(shell)
        let fields = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self)
            .split(whereSeparator: \.isWhitespace)
        try #require(fields.count == 2)
        let existing = Server(host: "127.0.0.1", port: try #require(Int(fields[0])), user: "fixture",
                              authentication: .password)
        let echoed = Mutex(Data())
        let terminal = Transport(route: SSHRoute(target: existing), output: { bytes in
            echoed.withLock { $0.append(bytes) }
        }) { _, host in
            guard fingerprint(host) == fields[1] else { throw ClientError.hostChanged }
            return .password(Data("fixture-only".utf8))
        }
        defer { terminal.stop() }
        var ready = false
        var ended: Transport.ShellEnd?
        terminal.start { ready = true } ended: { ended = $0 }
        let deadline = ContinuousClock.now + .seconds(8)
        while !ready && ended == nil && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(ready)
        try runner.start(request, keys: keys, store: store, prompts: prompts)
        while prompts.requests.isEmpty && runner.busy && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(!prompts.requests.isEmpty)
        terminal.resize(columns: 98, rows: 32)
        terminal.send(Data("测试\r".utf8))
        while ended == nil && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(echoed.withLock { $0 } == Data("ready:测试\r".utf8))
        #expect(runner.busy)
        #expect(try await finish() == request.targets.map(\.address))
        #expect(runner.results.count == 3)
        #expect(runner.results[servers[0].id]?.outcome == .exited(0))
        #expect(runner.results[servers[1].id]?.outcome == .exited(12))
        #expect(runner.results[servers[2].id]?.outcome == .exited(0))
        #expect(runner.retryTargets == [servers[1]])
        let retry = try #require(runner.plan).retrying(runner.retryTargets)
        try runner.start(retry.excluding([]), keys: keys, store: store, prompts: prompts)
        #expect(try await finish() == [servers[1].address])
        #expect(runner.results.count == 3)
        #expect(runner.results.values.allSatisfy { $0.outcome == .exited(0) })
        #expect(runner.retryTargets.isEmpty)
        #expect(peers[3].isRunning)
        var changed = command
        changed.body = "edited"
        try store.saveCommand(changed, replacing: command)
        #expect(throws: ClientError.conflict) { try runner.start(request, keys: keys, store: store, prompts: prompts) }
    }

    @Test func passwordDeliveryAndRollback() throws {
        let a = TestRecords(), b = TestRecords()
        let mac = ClientStore(records: a), phone = ClientStore(records: b)
        let server = Server(host: "host.invalid", user: "tester")
        var form = try mac.connectionEdits(server, existing: false)
        form.shared.enabled = true
        form.shared.host = "one.invalid"
        form.shared.username = "test"
        form.shared.password = "first"
        try mac.save(server, original: nil, localKey: nil, password: nil, forget: false, connection: form)
        let old = try #require(mac.servers().first)
        let baseline = a.snapshot
        b.receive(.server, from: a)
        b.receive(.proxyPassword, from: a)
        var next = try mac.connectionEdits(old, existing: true)
        next.shared.host = "two.invalid"
        next.shared.password = "second"
        for step in 1...3 {
            a.state.withLock { $0.writes = 0; $0.failure = step }
            #expect(throws: ClientError.storage) {
                try mac.save(old, original: old, localKey: nil, password: nil, forget: false, connection: next)
            }
            #expect(a.snapshot == baseline)
        }
        a.state.withLock { $0.failure = nil }
        try mac.save(old, original: old, localKey: nil, password: nil, forget: false, connection: next)
        b.receive(.proxyPassword, from: a)
        #expect(throws: ClientError.proxyUnavailable) { try phone.route(to: old) }
        b.receive(.server, from: a)
        let saved = try #require(phone.servers().first)
        #expect(try phone.route(to: saved).proxy?.password() == Data("second".utf8))
        #expect(try phone.servers() == [saved])
        // Re-encode just the fields present in the original client schema.
        struct Previous: Codable {
            let id: UUID
            var name: String
            let host: String
            let port: Int
            let user: String
            let authentication: Server.Authentication
            let localProxyDigest: String?
        }
        let raw = try #require(b.read(.server, saved.id.uuidString))
        var legacy = try JSONDecoder().decode(Previous.self, from: raw)
        #expect(legacy.localProxyDigest != nil)
        #expect(legacy.localProxyDigest != OpenSSHOptions(proxyJump: "test").proxyDigest)
        legacy.name = "Edited"
        try b.put(.server, saved.id.uuidString, JSONEncoder().encode(legacy))
        let edited = try #require(phone.servers().first)
        #expect(edited.upstream == saved.upstream)
        #expect(try phone.route(to: edited).proxy?.password() == Data("second".utf8))
        var broken = edited
        broken.localProxyDigest = "socks5:incomplete"
        try b.put(.server, saved.id.uuidString, JSONEncoder().encode(broken))
        #expect(throws: ClientError.proxyUnavailable) { try phone.route(to: broken) }
    }

    @Test func proxyVersionsAndOverrides() throws {
        let a = TestRecords(), b = TestRecords()
        let mac = ClientStore(records: a), phone = ClientStore(records: b)
        let server = Server(host: "target.invalid", user: "alice")
        var form = try mac.connectionEdits(server, existing: false)
        form.shared.enabled = true
        form.shared.host = "gateway.invalid"
        form.shared.username = "one"
        form.shared.password = "shared"
        try mac.save(server, original: nil, localKey: nil, password: nil, forget: false, connection: form)
        b.receive(.server, from: a)
        let synced = try #require(phone.servers().first)
        #expect(synced.localProxyDigest?.hasPrefix("socks5:") == true)
        #expect(throws: ClientError.proxyUnavailable) { try phone.route(to: synced) }
        b.receive(.proxyPassword, from: a)
        #expect(try phone.route(to: synced).proxy?.password() == Data("shared".utf8))
        var local = try phone.connectionEdits(synced, existing: true)
        local.local.enabled = true
        local.local.host = "127.0.0.1"
        local.local.username = "two"
        local.local.password = "local"
        try phone.save(synced, original: synced, localKey: nil, password: nil, forget: false, connection: local)
        #expect(try phone.route(to: synced).proxy?.password() == Data("local".utf8))
        #expect(try mac.route(to: synced).proxy?.password() == Data("shared".utf8))
        var modified = try phone.connectionEdits(synced, existing: true)
        modified.local.host = "other.invalid"
        #expect(throws: ClientError.proxyUnavailable) { try modified.local.endpoint() }
        modified.local.enabled = false
        try phone.save(synced, original: synced, localKey: nil, password: nil, forget: false, connection: modified)
        #expect(try phone.route(to: synced).proxy?.password() == Data("shared".utf8))
        #expect(b.snapshot[.localProxyPassword] == nil)
        try phone.delete(synced)
        #expect(b.snapshot[.proxyPassword] == nil)
    }

    @MainActor
    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil))
    func queuedRouteChangeRequiresReconfirmation() async throws {
        let store = ClientStore(records: TestRecords())
        let command = SavedCommand(name: "Test", body: "fixture-only")
        try store.saveCommand(command, replacing: nil)
        let fixture = try #require(ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"])
        var peers = [Process]()
        defer { for peer in peers where peer.isRunning { peer.terminate() } }
        var servers = [Server]()
        for index in 0..<3 {
            let peer = Process()
            peer.executableURL = URL(fileURLWithPath: fixture)
            peer.arguments = ["password", "--exec-ok"]
            let pipe = Pipe()
            peer.standardOutput = pipe
            try peer.run()
            peers.append(peer)
            let fields = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self)
                .split(whereSeparator: \.isWhitespace)
            let value = try #require(fields.first)
            let port = try #require(Int(value))
            let server = Server(host: "127.0.0.1", port: port, user: "fixture", authentication: .password)
            var edits = try store.connectionEdits(server, existing: false)
            if index == 1 {
                edits.local.enabled = true
                edits.local.host = "127.0.0.1"
                edits.local.port = String(servers[0].port)
            }
            try store.save(server, original: nil, localKey: nil, password: nil, forget: false, connection: edits)
            servers.append(server)
        }
        let runner = CommandRunner()
        let prompts = Prompts()
        let keys = KeyProvider(identities: { Data() })
        try runner.start(CommandPlan(command, targets: servers), keys: keys, store: store, prompts: prompts)
        defer { runner.stop() }
        // Another window clears only the second target's local proxy while
        // the first is authorizing. No shared Server fields have changed.
        let second = servers[1]
        var edits = try store.connectionEdits(second, existing: true)
        edits.local.enabled = false
        try store.save(second, original: second, localKey: nil, password: nil, forget: false, connection: edits)
        let deadline = ContinuousClock.now + .seconds(6)
        var logins = [String]()
        while runner.busy && ContinuousClock.now < deadline {
            if let request = prompts.requests.first {
                if request.kind == .password { logins.append(request.text) }
                prompts.finish(request.id, "fixture-only")
            }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(!runner.busy)
        #expect(logins == [servers[0].address, servers[2].address])
        #expect(peers[1].isRunning)
        #expect(runner.results[second.id]?.outcome == .failed(ClientError.conflict.localizedDescription))
        #expect(runner.results[servers[2].id]?.outcome == .exited(0))
    }

    @MainActor
    @Test func authRejectsChangedKeyBeforeListingIdentities() async throws {
        let store = ClientStore(records: TestRecords())
        let server = Server(host: "target.invalid", user: "user", key: "default")
        let hostKey = Data([1])
        try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
        try store.trust(server, key: hostKey)
        let keys = KeyProvider(identities: {
            Issue.record("A changed local key must be rejected before identity lookup")
            return Data()
        })
        let authenticate = try sshAuthentication(keys, Prompts(), store, route: store.route(to: server))
        try store.save(server, original: server, localKey: "other", password: nil, forget: false)
        await #expect(throws: ClientError.conflict) { _ = try await authenticate(server, hostKey) }
    }

    @MainActor
    @Test func staleTargetDoesNotAbortOtherTargets() throws {
        let store = ClientStore(records: TestRecords())
        let removed = Server(host: "removed.invalid", user: "tester")
        let missingJump = Server(host: "remaining.invalid", user: "tester", jumpID: UUID())
        try store.save(missingJump, original: nil, localKey: nil, password: nil, forget: false)
        let command = SavedCommand(name: "Test", body: "fixture-only")
        try store.saveCommand(command, replacing: nil)
        let runner = CommandRunner()
        try runner.start(CommandPlan(command, targets: [removed, missingJump]),
                         keys: KeyProvider(identities: { Data() }), store: store, prompts: Prompts())
        #expect(!runner.busy)
        #expect(runner.results[removed.id]?.outcome == .failed(ClientError.conflict.localizedDescription))
        #expect(runner.results[missingJump.id]?.outcome == .failed(ClientError.jumpMissing.localizedDescription))
    }

    @MainActor
    @Test func retryIsBoundToTheFailedAttempt() throws {
        let store = ClientStore(records: TestRecords())
        let server = Server(host: "test.invalid", user: "test", jumpID: UUID())
        try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
        let command = SavedCommand(name: "Test", body: "fixture-only")
        try store.saveCommand(command, replacing: nil)
        let runner = CommandRunner()
        let prompts = Prompts()
        let keys = KeyProvider(identities: { Data() })
        let plan = CommandPlan(command, targets: [server])
        try runner.start(plan, keys: keys, store: store, prompts: prompts)
        try #require(runner.retryTargets == [server])
        let source = try #require(runner.plan)
        let firstWindow = source.retrying(runner.retryTargets)
        let otherWindow = source.retrying(runner.retryTargets).excluding([])
        try runner.start(firstWindow, keys: keys, store: store, prompts: prompts)
        try #require(runner.retryTargets == [server])
        #expect(throws: ClientError.conflict) {
            try runner.start(otherWindow, keys: keys, store: store, prompts: prompts)
        }
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil),
          arguments: ["prompt", "biometric", "jump", "jump-biometric"])
    func cancelledAuthenticationNeverRetries(_ mode: String) async throws {
        let peer = Process()
        peer.executableURL = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"]))
        peer.arguments = ["password", "--exec-ok"]
        let pipe = Pipe()
        peer.standardOutput = pipe
        peer.standardError = FileHandle.nullDevice
        try peer.run()
        defer { if peer.isRunning { peer.terminate() } }
        let fields = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self)
            .split(whereSeparator: \.isWhitespace)
        try #require(fields.count == 2)
        let server = Server(host: "127.0.0.1", port: try #require(Int(fields[0])), user: "fixture")
        let target = Server(host: "target.invalid", user: "fixture", jumpID: server.id)
        let route = mode.hasPrefix("jump") ? SSHRoute(target: target, jumps: [server]) : SSHRoute(target: server)
        let transport = Transport(route: route, output: { _ in }) { _, key in
            guard fingerprint(key) == fields[1] else { throw ClientError.hostChanged }
            if mode.hasSuffix("biometric") { throw LAError(.userCancel) }
            throw CancellationError()
        }
        let result = await withCheckedContinuation { continuation in
            transport.execute("fixture-only", finished: { continuation.resume(returning: $0) })
        }
        #expect(result.outcome == .cancelled)
        #expect(!result.canRetry)
    }

    @Test func commandChangeIsComparedAsUTF8() throws {
        let store = ClientStore(records: TestRecords())
        let prior = SavedCommand(name: "Test", body: "fixture-\u{00e9}")
        var next = prior
        next.body = "fixture-e\u{0301}"
        #expect(prior.body == next.body)
        try store.saveCommand(prior, replacing: nil)
        try store.saveCommand(next, replacing: prior)
        #expect(throws: ClientError.conflict) { try store.requireCurrent(prior) }
        #expect(throws: ClientError.conflict) { try store.saveCommand(nil, replacing: prior) }
        try store.requireCurrent(next)
    }

    @Test func nestedSelectionAndDeletion() throws {
        let root = ServerFolder(name: "A")
        let child = ServerFolder(name: "B", parent: root.id)
        let leaf = ServerFolder(name: "C", parent: child.id)
        let servers = (0..<4).map { Server(host: "test\($0).invalid", user: "alice") }
        var layout = ServerLayout(folders: [root, child, leaf])
        layout.move(servers[0].id, to: child.id)
        layout.move(servers[1].id, to: leaf.id)
        layout.move(servers[2].id, to: root.id)
        #expect(layout.targets(root.id, in: servers) == Array(servers.prefix(3)))
        layout.removeFolder(child.id)
        #expect(layout.placement(servers[0].id).folder == root.id)
        #expect(layout.folders.last?.parent == root.id)
        layout.folders[0].parent = leaf.id
        #expect(throws: ClientError.conflict) { try layout.checked() }
        layout.folders[0].parent = nil
        layout.move(servers[3].id, to: UUID())
        #expect(layout.targets(nil, in: servers) == [servers[3]])
        layout.removeFolder(root.id)
        #expect(layout.targets(nil, in: servers).count == 3)
    }
}
#endif
