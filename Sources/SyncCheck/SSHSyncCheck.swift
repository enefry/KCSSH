@testable import SSHClient
@testable import SecretKit
import Foundation

extension SyncRound {
    var ssh: ClientStore {
        #if os(macOS)
        let simulatedPhone = storage is LocalPeer
        #else
        let simulatedPhone = false
        #endif
        return ClientStore(verificationID: id, simulatedPhone: simulatedPhone)
    }

    private var testIcon: ItemIcon { ItemIcon(symbol: "terminal", tint: "green") }
    private var command: SavedCommand { SavedCommand(id: id, name: "Test", body: "fixture-only", icon: testIcon) }

    #if os(macOS)
    func publishSSH() throws {
        let store = ssh
        for kind in ClientItem.allCases where try !store.records.ids(kind).isEmpty {
            throw Failure("SSH 测试编号已使用")
        }
        let server = Server(id: id, name: "Mac", host: "test.invalid", user: "fixture")
        var edits = try store.connectionEdits(server, existing: false)
        edits.shared.enabled = true
        edits.shared.host = "shared.invalid"
        edits.shared.username = "fixture"
        edits.shared.password = "shared-test"
        edits.local.enabled = true
        edits.local.host = "mac.invalid"
        edits.local.username = "fixture"
        edits.local.password = "mac-test"
        try store.save(server, original: nil, localKey: "mac", password: nil, forget: false, connection: edits)
        let parent = ServerFolder(name: "Parent", icon: testIcon)
        let child = ServerFolder(name: "Child", parent: parent.id)
        var layout = ServerLayout(folders: [parent, child])
        layout.move(id, to: child.id)
        layout.placements[0].icon = testIcon
        try store.saveLayout(layout, replacing: ServerLayout())
        try store.saveCommand(command, replacing: nil)
    }

    func publishAgentLink(_ reference: PolicyKey) throws {
        let store = ssh
        let hostKey = Data(id.uuidString.utf8)
        let link = AgentServerLink(id: id, host: "test.invalid", port: 22, user: "fixture",
                                   hostFingerprints: [fingerprint(hostKey)], key: reference)
        guard try store.agentSelection(hostKey: Data(), names: "test.invalid") == .server(["mac"])
        else { throw Failure("Agent 未使用本机覆盖") }
        try store.addLink(link)
        guard try store.agentSelection(hostKey: hostKey, names: nil) == .linked([reference]),
              try store.agentSelection(hostKey: Data(), names: "test.invalid") == .server([])
        else { throw Failure("Agent 关联或本机覆盖优先级不正确") }
        let local = PolicyKey(id: .secureEnclave(id.uuidString), fingerprint: fingerprint(Data("local-only".utf8)))
        try store.addLink(AgentServerLink(id: UUID(), host: link.host, port: link.port, user: link.user,
                                          hostFingerprints: link.hostFingerprints, key: local))
        guard try store.agentSelection(hostKey: hostKey, names: nil) == .linked([reference, local])
        else { throw Failure("Agent 未合并本机与同步密钥") }
    }

    func verifySSHReply() async throws {
        let store = ssh
        let server: Server = try await waitFor("等待 SSH 测试服务器改名") {
            try store.servers().first { $0.id == id && $0.name == "Phone" }
        }
        guard try store.local(server) == "mac",
              try store.route(to: server).proxy?.password() == Data("mac-test".utf8),
              try store.commands() == [command], try store.layout().placement(id).icon == testIcon
        else { throw Failure("Mac 本机覆盖或同步配置被改写") }
        var edits = try store.connectionEdits(server, existing: true)
        edits.local.enabled = false
        try store.save(server, original: server, localKey: "mac", password: nil, forget: false, connection: edits)
        guard try store.route(to: server).proxy?.password() == Data("shared-test".utf8) else {
            throw Failure("清除覆盖后未恢复默认代理")
        }
        await report("SSH 服务器、文件夹、图标、命令和代理验证通过")
    }
    #endif

    func receiveSSH() async throws {
        let store = ssh
        let server: Server = try await waitFor("等待 SSH 分组、命令和代理密码") {
            guard let server = try store.servers().first(where: { $0.id == id }),
                  let passwordID = server.upstream?.passwordID,
                  try store.records.read(.proxyPassword, passwordID) != nil,
                  try store.records.rows(.agentLink)[id.uuidString] != nil,
                  try store.commands() == [command] else { return nil }
            let layout = try store.layout()
            guard let root = layout.folders.first, root.icon == testIcon, layout.folders.count == 2,
                  layout.folders.last?.parent == root.id, layout.placement(id).icon == testIcon,
                  layout.targets(root.id, in: [server]) == [server] else { return nil }
            return server
        }
        guard try store.localProxy(server) == nil, try store.local(server) == nil,
              try store.records.ids(.localProxyPassword).isEmpty,
              try store.records.rows(.localAgentLink).isEmpty,
              try store.route(to: server).proxy?.password() == Data("shared-test".utf8)
        else { throw Failure("不符合 SSH 本机覆盖隔离规则") }
        #if os(macOS)
        let links = try store.links()
        guard links.count == 1, let link = links.first, link.id == id, !link.key.isHardware,
              try store.agentSelection(hostKey: Data(id.uuidString.utf8), names: nil) == .linked([link.key])
        else { throw Failure("Agent 关联记录未同步或本机关联泄漏") }
        #endif
        await report("Agent 关联同步及本机隔离检查通过")
        var edits = try store.connectionEdits(server, existing: true)
        edits.local.enabled = true
        edits.local.host = "phone.invalid"
        edits.local.username = "fixture"
        edits.local.password = "phone-test"
        var renamed = server
        renamed.name = "Phone"
        try store.save(renamed, original: server, localKey: "phone", password: nil, forget: false, connection: edits)
        guard try store.route(to: renamed).proxy?.password() == Data("phone-test".utf8),
              try store.local(renamed) == "phone" else { throw Failure("iPhone 本机覆盖失败") }
        await report("已验证 SSH 同步数据和本机覆盖，已回传服务器名称")
    }

    func cleanSSH(includeSynced: Bool) throws {
        let records = ssh.records
        for kind in ClientItem.allCases where includeSynced || !kind.sync {
            for account in try records.ids(kind) { try records.put(kind, account, nil) }
            guard try records.ids(kind).isEmpty else { throw Failure("SSH 测试记录清理未完成") }
        }
    }
}

import SwiftUI
import LocalAuthentication

// Only used by the explicit --ssh-ui launch. Exercise ClientStore's real
// authentication policy with a fixed in-memory record and no network client.
private struct CheckRecords: ClientRecords {
    let server = Server(host: "check.invalid", user: "fixture", authentication: .password)
    let key = Data("fixture-host".utf8)
    let expected = Data("fixture-only".utf8)
    func read(_ item: ClientItem, _ id: String) throws -> Data? {
        switch item {
        case .server where id == server.id.uuidString: return try JSONEncoder().encode(server)
        case .trust where id == server.trustID: return key
        case .password where id == server.passwordID: return expected
        default: throw ClientError.invalid
        }
    }
    func ids(_ item: ClientItem) throws -> [String] { [] }
    func put(_ item: ClientItem, _ id: String, _ bytes: Data?) throws { throw ClientError.invalid }
    func hasPassword(_ server: Server) throws -> Bool { self.server == server }
}

struct SSHInteractionCheck: View {
    @Environment(\.scenePhase) private var phase
    @State private var history = [String]()
    @State private var busy = false
    @State private var accepted = 0
    @State private var cancelled = 0
    #if os(iOS)
    @State private var selection = Set<UUID>()
    @State private var editing = false
    @State private var connections = 0
    @State private var collapsed = Set<String>()
    @State private var backgroundSelection: Set<UUID>?
    @State private var servers = (1...4).map { Server(name: "Test \($0)", host: "node\($0).invalid", user: "fixture") }
    @State private var parent = ServerFolder(name: "Group A")
    @State private var child = ServerFolder(name: "Group B")
    private var rows: [ServerRow] {
        var nested = child
        nested.parent = parent.id
        var layout = ServerLayout(folders: [parent, nested])
        for server in servers { layout.move(server.id, to: server == servers.first ? parent.id : child.id) }
        layout.placements[0].icon = ItemIcon(symbol: "terminal", tint: "green")
        return ServerRow.visible(layout, servers, collapsed)
    }
    private var counts: String {
        let names = servers.filter { selection.contains($0.id) }.map(\.name).joined(separator: ",")
        return "selected=\(selection.count) [\(names)] connect=\(connections)"
    }
    #endif

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("KCSSH · 交互验证").font(.title2.bold())
            #if os(iOS)
            Text("双指从 Test 1 向下拖到 Test 3，松开后切到桌面再返回。仅记录测试列表画面。").font(.callout)
            HStack {
                Text("已选 \(selection.count) 台 · 连接请求 \(connections)").monospacedDigit()
                Spacer()
                Button("重置") {
                    editing = false
                    selection.removeAll()
                    connections = 0
                    collapsed.removeAll()
                    record("reset")
                }
            }
            TouchServerList(rows: rows, revision: 0, collapsed: collapsed, selection: $selection, selecting: $editing,
                            connect: { _ in connections += 1; record("tap " + counts) },
                            toggle: { id in
                                if !collapsed.insert(id).inserted { collapsed.remove(id) }
                            }) { _ in EmptyView() }
                .onChange(of: selection) { record(counts) }
                .task(id: editing) { if editing { await recordList() } }
                .onChange(of: phase) {
                    if phase == .background {
                        backgroundSelection = selection
                        record("background " + counts)
                    } else if phase == .active, let snapshot = backgroundSelection {
                        record("returned preserved=\(selection == snapshot) " + counts)
                        backgroundSelection = nil
                    }
                }
            #endif
            Divider()
            Text("连续测试两次，分别完成认证和取消认证。只使用内存中的测试数据，不连接服务器。")
                .font(.callout)
            Button("测试生物认证") { Task { await evaluate() } }
                .buttonStyle(.borderedProminent).disabled(busy)
            Text("成功 \(accepted) 次 · 已取消 \(cancelled) 次")
            Text(history.last ?? "等待操作").font(.caption.monospaced()).lineLimit(3)
        }
        .padding(20)
        .onAppear { record("start") }
    }

    private func evaluate() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        let fixture = CheckRecords()
        do {
            let data = try await ClientStore(records: fixture).password(fixture.server, hostKey: fixture.key)
            guard data == fixture.expected else { record("mismatch"); return }
            accepted += 1
            record("biometric success")
        } catch let error as LAError where error.code == .userCancel {
            cancelled += 1
            record("biometric userCancel")
        } catch {
            record("authentication failed \((error as NSError).domain) \((error as NSError).code)")
        }
    }

    private func record(_ message: String) {
        history.append(message)
        #if os(iOS)
        try? Data(history.joined(separator: "\n").utf8).write(
            to: URL.documentsDirectory.appending(path: "SSHCheck.status"), options: .atomic)
        #else
        FileHandle.standardOutput.write(Data((message + "\n").utf8))
        #endif
    }

    #if os(iOS)
    // Render only the fixture's own table, never system prompts or the screen.
    private func recordList() async {
        func findList(_ view: UIView) -> UITableView? {
            if let table = view as? UITableView, table.delegate is TouchServerList<EmptyView>.Coordinator {
                return table
            }
            for subview in view.subviews {
                if let match = findList(subview) { return match }
            }
            return nil
        }
        guard let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
              let window = scene.keyWindow, let table = findList(window),
              let delegate = table.delegate as? TouchServerList<EmptyView>.Coordinator else { return }
        var frames = Data()
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1.5
        let renderer = UIGraphicsImageRenderer(size: table.bounds.size, format: format)
        var settled = 0
        for _ in 0..<80 {
            guard !Task.isCancelled, scene.activationState == .foregroundActive, table.window != nil else { return }
            frames.append(renderer.jpegData(withCompressionQuality: 0.85) { context in
                UIColor.systemBackground.setFill()
                context.fill(CGRect(origin: .zero, size: table.bounds.size))
                table.layer.render(in: context.cgContext)
            })
            if !delegate.panning { settled += 1 }
            if settled >= 5 { break }
            try? await Task.sleep(for: .milliseconds(85))
        }
        guard !Task.isCancelled else { return }
        do {
            try frames.write(to: URL.documentsDirectory.appending(path: "SSHCheck.mjpeg"), options: .atomic)
            record("pan ended=\(!delegate.panning) " + counts)
        } catch { record("recording failed") }
    }
    #endif
}
