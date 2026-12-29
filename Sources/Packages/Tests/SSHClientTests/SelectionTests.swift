import SwiftUI
import Testing
@testable import SSHClient

#if os(iOS)
import UIKit

@MainActor
@Test func nativeSelectionCallbacks() throws {
    let servers = (0..<3).map { Server(host: "test\($0).invalid", user: "user") }
    let folder = ServerFolder(name: "Child")
    var layout = ServerLayout(folders: [folder])
    layout.move(servers[0].id, to: folder.id)
    let rows = ServerRow.visible(layout, servers, [])
    var selection = Set<UUID>()
    var editing = false
    var connections = 0
    let list = TouchServerList(rows: rows, revision: 0, collapsed: [],
                               selection: Binding(get: { selection }, set: { selection = $0 }),
                               selecting: Binding(get: { editing }, set: { editing = $0 }),
                               connect: { _ in connections += 1 }, toggle: { _ in }) { _ in EmptyView() }
    let table = UITableView()
    table.allowsMultipleSelectionDuringEditing = true
    let delegate = list.makeCoordinator()
    table.delegate = delegate
    table.dataSource = delegate
    table.reloadData()
    let first = IndexPath(row: 1, section: 0)
    #expect(delegate.tableView(table, shouldBeginMultipleSelectionInteractionAt: first))
    delegate.tableView(table, didBeginMultipleSelectionInteractionAt: first)
    for i in rows.indices {
        let path = IndexPath(row: i, section: 0)
        if delegate.tableView(table, willSelectRowAt: path) != nil {
            delegate.tableView(table, didSelectRowAt: path)
        }
    }
    delegate.tableViewDidEndMultipleSelectionInteraction(table)
    #expect(editing)
    #expect(selection == Set(servers.map(\.id)))
    #expect(connections == 0)
    editing = false
    selection.removeAll()
    table.setEditing(false, animated: false)
    delegate.tableView(table, didSelectRowAt: first)
    #expect(connections == 1)
}


@MainActor @Observable
private final class TouchSelection {
    var ids = Set<UUID>()
    var editing = false
    var connections = 0
    var revision = 0
    var servers = (0..<4).map { Server(host: "mobile\($0).invalid", user: "fixture") }
}

private struct TouchFixture: View {
    @Bindable var state: TouchSelection
    var body: some View {
        TouchServerList(rows: ServerRow.visible(ServerLayout(), state.servers, []),
                        revision: state.revision, collapsed: [], selection: $state.ids, selecting: $state.editing,
                        connect: { _ in state.connections += 1 }, toggle: { _ in }) { _ in EmptyView() }
    }
}

@MainActor
@Test func hostedPanPreservesIdentitiesAcrossRefresh() async throws {
    let state = TouchSelection()
    let host = UIHostingController(rootView: TouchFixture(state: state))
    let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
    let window = UIWindow(windowScene: scene)
    window.rootViewController = host
    window.isHidden = false
    defer { window.isHidden = true; window.rootViewController = nil }
    let view = try #require(host.view)
    func settle() async throws {
        view.setNeedsLayout()
        view.layoutIfNeeded()
        try await Task.sleep(for: .milliseconds(70))
        view.layoutIfNeeded()
    }
    func findTable(in view: UIView) -> UITableView? {
        if let table = view as? UITableView { return table }
        for child in view.subviews {
            if let table = findTable(in: child) { return table }
        }
        return nil
    }
    try await settle()
    let table = try #require(findTable(in: view))
    let delegate = try #require(table.delegate)
    let first = IndexPath(row: 0, section: 0)
    let original = state.servers
    #expect(table.allowsMultipleSelectionDuringEditing)
    #expect(table.numberOfRows(inSection: 0) == 4)
    #expect(delegate.tableView?(table, shouldBeginMultipleSelectionInteractionAt: first) == true)
    delegate.tableView?(table, didBeginMultipleSelectionInteractionAt: first)
    for index in 0..<3 {
        let path = IndexPath(row: index, section: 0)
        table.selectRow(at: path, animated: false, scrollPosition: .none)
        delegate.tableView?(table, didSelectRowAt: path)
        if index == 1 {
            state.servers.reverse()
            state.revision += 1
            try await settle()
        }
    }
    delegate.tableViewDidEndMultipleSelectionInteraction?(table)
    try await settle()
    #expect(state.editing && table.isEditing)
    #expect(state.connections == 0)
    #expect(state.ids == Set(original.prefix(3).map(\.id)))
    #expect(table.indexPathsForSelectedRows?.map(\.row).sorted() == [1, 2, 3])
    let last = IndexPath(row: 3, section: 0)
    table.deselectRow(at: last, animated: false)
    delegate.tableView?(table, didDeselectRowAt: last)
    #expect(state.ids == Set(original[1...2].map(\.id)))
    state.ids.removeAll()
    state.editing = false
    try await settle()
    #expect(!table.isEditing)
    #expect(table.indexPathsForSelectedRows == nil)
    delegate.tableView?(table, didSelectRowAt: first)
    #expect(state.connections == 1)
}

@Test func phoneKeepsSharedSettings() throws {
    let records = TestRecords()
    let store = ClientStore(records: records)
    var server = Server(host: "test.invalid", user: "user")
    try server.setProxy(SOCKSEndpoint(host: "default.invalid"), legacy: nil)
    let original = server
    let id = server.id.uuidString
    try records.put(.server, id, JSONEncoder().encode(original))
    var form = try store.connectionEdits(server, existing: true)
    form.local.enabled = true
    form.local.host = "local.invalid"
    server.name = "Renamed"
    try store.save(server, original: original, localKey: nil, password: nil, forget: false, connection: form)
    #expect(try store.servers() == [server])
    #expect(try store.route(to: server).proxy?.endpoint.host == "local.invalid")
    var clear = try store.connectionEdits(server, existing: true)
    clear.local.enabled = false
    try store.save(server, original: server, localKey: nil, password: nil, forget: false, connection: clear)
    #expect(try store.route(to: server).proxy?.endpoint == original.upstream)
}
#endif

#if os(macOS)
import AppKit

@MainActor @Observable
private final class DesktopSelection {
    var ids = Set<UUID>()
    var connections = 0
}

private struct MarqueeFixture: View {
    let rows: [ServerRow]
    @Bindable var selection: DesktopSelection
    var body: some View {
        DesktopServerList(rows: rows, collapsed: [], selection: $selection.ids,
                          connect: { _ in selection.connections += 1 }, toggle: { _ in }, move: { _, _ in }) {
            _ in EmptyView()
        }.frame(width: 310, height: 340).background(Color(nsColor: .windowBackgroundColor))
    }
}

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"))
func desktopMarquee() async throws {
    _ = NSApplication.shared
    let servers = (0..<9).map { Server(host: "s\($0).invalid", user: "user") }
    let folder = ServerFolder(name: "Group")
    var layout = ServerLayout(folders: [folder])
    layout.move(servers[0].id, to: folder.id)
    let rows = ServerRow.visible(layout, servers, [])
    let selection = DesktopSelection()
    let list = MarqueeFixture(rows: rows, selection: selection)
    let window = NSWindow(contentViewController: NSHostingController(rootView: list))
    window.isReleasedWhenClosed = false
    window.makeKeyAndOrderFront(nil)
    defer { window.close() }
    try await Task.sleep(for: .milliseconds(250))
    let content = try #require(window.contentView)
    let height = content.bounds.height
    if let file = ProcessInfo.processInfo.environment["KCSSH_SNAPSHOT"],
       let bitmap = content.bitmapImageRepForCachingDisplay(in: content.bounds) {
        content.cacheDisplay(in: content.bounds, to: bitmap)
        try bitmap.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: file))
    }
    func event(_ type: NSEvent.EventType, _ x: CGFloat, _ y: CGFloat) throws -> NSEvent {
        try #require(NSEvent.mouseEvent(with: type, location: NSPoint(x: x, y: height - y),
                                        modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                                        windowNumber: window.windowNumber, context: nil,
                                        eventNumber: 1, clickCount: 1, pressure: 1))
    }
    // Opt-in capture reads just this test view, never the desktop or user data.
    let capture = ProcessInfo.processInfo.environment["KCSSH_MARQUEE_DIRECTORY"]
    var frame = 0
    func record() throws {
        guard let capture else { return }
        let url = URL(fileURLWithPath: capture).appendingPathComponent("drag-\(frame).png")
        let bitmap = try #require(content.bitmapImageRepForCachingDisplay(in: content.bounds))
        content.cacheDisplay(in: content.bounds, to: bitmap)
        try #require(bitmap.representation(using: .png, properties: [:])).write(to: url)
        frame += 1
    }
    try record()
    window.sendEvent(try event(.leftMouseDown, 232, 52))
    for y in stride(from: 66, through: 196, by: 10) {
        window.sendEvent(try event(.leftMouseDragged, 215, CGFloat(y)))
        try await Task.sleep(for: .milliseconds(capture == nil ? 8 : 100))
        try record()
    }
    window.sendEvent(try event(.leftMouseUp, 215, 196))
    try await Task.sleep(for: .milliseconds(100))
    try record()
    #expect(selection.ids == Set(servers.prefix(3).map(\.id)))
    #expect(selection.connections == 0)
}

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"))
func desktopCatalogPanels() async throws {
    _ = NSApplication.shared
    let store = ClientStore(records: TestRecords())
    let folder = ServerFolder(name: "Development", icon: ItemIcon(symbol: "folder", tint: "green"))
    let child = ServerFolder(name: "Build", parent: folder.id)
    var layout = ServerLayout(folders: [folder, child])
    for (i, name) in ["Storage", "Compiler", "Test", "Archive"].enumerated() {
        let server = Server(name: name, host: "s\(i).invalid", user: "tester")
        try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
        layout.move(server.id, to: i == 0 ? folder.id : i == 3 ? nil : child.id)
    }
    layout.placements[0].icon = ItemIcon(symbol: "externaldrive", tint: "orange")
    try store.saveLayout(layout, replacing: ServerLayout())
    try store.saveCommand(SavedCommand(name: "Test", body: "fixture-only"), replacing: nil)
    let manager = SSHWindows(keys: KeyProvider(identities: { Data() }), store: store) {}
    let session = manager.newTab()
    defer { for window in manager.windows { window.close() } }
    let window = try #require(session.window)
    let key = "KCSSH.showSSHFooter"
    let defaults = UserDefaults.standard
    let previous = defaults.object(forKey: key)
    defer { defaults.set(previous, forKey: key) }
    let view = try #require(window.contentView)
    for visible in [true, false] {
        defaults.set(visible, forKey: key)
        try await Task.sleep(for: .milliseconds(350))
        if let file = ProcessInfo.processInfo.environment["KCSSH_SNAPSHOT"],
           let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) {
            view.cacheDisplay(in: view.bounds, to: bitmap)
            let url = URL(fileURLWithPath: file).deletingLastPathComponent().appendingPathComponent("sidebar-\(visible).png")
            try bitmap.representation(using: .png, properties: [:])?.write(to: url)
        }
    }
    for action in SSHMenuAction.allCases {
        manager.showPanel(action)
        try await Task.sleep(for: .milliseconds(450))
        let sheet = try #require(window.attachedSheet)
        #expect(session.tab == nil)
        window.endSheet(sheet)
        try await Task.sleep(for: .milliseconds(400))
    }
}

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1" &&
                   ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil))
func backgroundCommandSurvivesTabClosure() async throws {
    _ = NSApplication.shared
    let peer = Process()
    let path = try #require(ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"])
    peer.executableURL = URL(fileURLWithPath: path)
    peer.arguments = ["password", "--exec-ok"]
    let pipe = Pipe()
    peer.standardOutput = pipe
    try peer.run()
    defer { if peer.isRunning { peer.terminate() } }
    let fields = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self)
        .split(whereSeparator: \.isWhitespace)
    try #require(fields.count == 2)
    let port = try #require(Int(fields[0]))
    let store = ClientStore(records: TestRecords())
    let keys = KeyProvider(identities: { Data() })
    let server = Server(host: "127.0.0.1", port: port, user: "fixture", authentication: .password)
    try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
    let command = SavedCommand(name: "Test", body: "fixture-only")
    try store.saveCommand(command, replacing: nil)
    let manager = SSHWindows(keys: keys, store: store) {}
    defer {
        manager.stopBackgroundWork()
        for window in manager.windows { window.close() }
    }
    let first = manager.newTab()
    try first.runner.start(CommandPlan(command, targets: [server]), keys: keys, store: store,
                           prompts: first.jobPrompts)
    first.window?.close()
    #expect(manager.windows.isEmpty)
    let reopened = manager.newTab()
    #expect(reopened.runner === first.runner)
    #expect(reopened.jobPrompts === first.jobPrompts)
    var answered = 0
    let deadline = ContinuousClock.now + .seconds(6)
    while reopened.runner.busy && ContinuousClock.now < deadline {
        if let request = reopened.visiblePrompts.requests.first {
            #expect(first.visiblePrompts.requests.isEmpty)
            #expect(reopened.prompts.requests.isEmpty)
            if request.kind == .trust {
                try #require(request.text.contains(String(fields[1])))
            } else {
                try #require(request.kind == .password && request.text == server.address)
            }
            reopened.visiblePrompts.finish(request.id, "fixture-only")
            answered += 1
        }
        try await Task.sleep(for: .milliseconds(15))
    }
    #expect(answered == 2)
    #expect(reopened.runner.results[server.id]?.outcome == .exited(0))
    #expect(reopened.tab == nil)
}
#endif
