#if os(macOS)
import AppKit
import SwiftUI
import Synchronization
import Testing
import GhosttyTerminal
@testable import SSHClient

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"))
func interactiveVerificationSheet() async throws {
    _ = NSApplication.shared
    let server = Server(host: "example.invalid", port: 32200, user: "fixture")
    let session = SSHWindows(keys: KeyProvider(identities: { Data() }), store: ClientStore(records: TestRecords())) {}
    defer { for window in session.windows { window.close() } }
    let tab = session.newTab()
    let window = try #require(tab.window)
    func secureField(_ view: NSView) -> NSSecureTextField? {
        if let field = view as? NSSecureTextField { return field }
        for child in view.subviews {
            if let field = secureField(child) { return field }
        }
        return nil
    }
    weak var previous: NSSecureTextField?
    for question in ["Code:", String(repeating: "Long prompt\n", count: 100)] {
        let pending = Task { try await tab.prompts.askInteractive(question, server: server) }
        defer { pending.cancel() }
        let deadline = ContinuousClock.now + .seconds(3)
        while ContinuousClock.now < deadline {
            if let field = window.attachedSheet?.contentView.flatMap(secureField), field !== previous { break }
            try await Task.sleep(for: .milliseconds(25))
        }
        let content = try #require(window.attachedSheet?.contentView)
        content.layoutSubtreeIfNeeded()
        let field = try #require(secureField(content))
        #expect(field !== previous)
        previous = field
        #expect(field.stringValue.isEmpty && field.bounds.width > 0)
        #expect(content.bounds.contains(field.convert(field.bounds, to: content)))
        #expect(content.bounds.height < 600)
        let request = try #require(tab.prompts.requests.first)
        #expect(request.kind == .interactive && request.question == question)
        tab.prompts.finish(request.id, "fixture-response")
        #expect(try await pending.value == "fixture-response")
    }
}

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"))
func sameServerTabStatus() async throws {
    _ = NSApplication.shared
    let store = ClientStore(records: TestRecords())
    let server = Server(name: "Same", host: "example.invalid", user: "user", key: "fixture")
    try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
    let manager = SSHWindows(keys: KeyProvider(identities: { Data() }), store: store) {}
    defer { for window in manager.windows { window.close() } }
    func makeTab() -> TerminalTab {
        let tab = TerminalTab(server, manual: false)
        tab.view.configuration = TerminalSurfaceOptions(backend: .inMemory(
            InMemoryTerminalSession(write: { _ in }, resize: { _ in })))
        return tab
    }
    let first = manager.newTab()
    let a = makeTab(), b = makeTab()
    first.open(a)
    let one = try #require(first.window)
    let second = try #require(first.open(b))
    let two = try #require(second.window)
    try await Task.sleep(for: .milliseconds(150))
    #expect(one.tab.title.contains(tr("Connecting…")))
    #expect(two.tab.title.contains(tr("Connecting…")))
    // Tab labels can update even when a multiline error pushes the entire
    // split view offscreen. Check the actual content of both native tabs.
    func checkLayout(_ window: NSWindow) throws {
        func splitView(in view: NSView) -> NSSplitView? {
            if let split = view as? NSSplitView { return split }
            for child in view.subviews {
                if let split = splitView(in: child) { return split }
            }
            return nil
        }
        let content = try #require(window.contentView)
        content.layoutSubtreeIfNeeded()
        let split = try #require(splitView(in: content))
        let frame = split.convert(split.bounds, to: content)
        #expect(frame.height > 0 && frame.height <= content.bounds.height + 1)
        #expect(content.bounds.insetBy(dx: -1, dy: -1).contains(frame))
    }
    let failure = SSHAuthenticationFailure(server, stage: .offer, blob: Data([0, 1, 2]), code: -18).localizedDescription
    a.finish(.disconnected(failure))
    b.status = .connected
    try await Task.sleep(for: .milliseconds(100))
    #expect(one.tab.title.contains(tr("Connection failed")))
    #expect(one.tab.toolTip?.contains(failure) == true)
    #expect(two.tab.title == server.title)
    #expect(two.tab.toolTip?.contains(tr("Connected")) == true)
    b.finish(.disconnected(failure))
    try await Task.sleep(for: .milliseconds(100))
    try checkLayout(two)
    one.makeKeyAndOrderFront(nil)
    try await Task.sleep(for: .milliseconds(100))
    #expect(one.tabGroup?.selectedWindow === one)
    #expect(one.tab.title.contains(tr("Connection failed")))
    #expect(two.tab.title.contains(tr("Disconnected")))
    try checkLayout(one)
    one.setContentSize(NSSize(width: 695, height: 430))
    a.status = .failed(Array(repeating: failure, count: 5).joined(separator: "\n"))
    try await Task.sleep(for: .milliseconds(100))
    try checkLayout(one)
    first.open(makeTab(), replacing: true)
    a.finish(.exited(0))
    #expect(manager.windows == [one, two])
    #expect(one.tab.title.contains(tr("Connecting…")))
    #expect(one.tab.toolTip?.contains(failure) == false)
}

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1" &&
               ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil))
func reconnectAndLogout() async throws {
    _ = NSApplication.shared
    let peer = Process()
    peer.executableURL = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"]))
    peer.arguments = ["password", "--shell-logout"]
    let pipe = Pipe()
    peer.standardOutput = pipe
    try peer.run()
    defer { if peer.isRunning { peer.terminate() } }
    let fields = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self).split(whereSeparator: \.isWhitespace)
    try #require(fields.count == 2)
    let store = ClientStore(records: TestRecords())
    let server = Server(host: "127.0.0.1", port: try #require(Int(fields[0])), user: "fixture", authentication: .password)
    try store.save(server, original: nil, localKey: nil, password: nil, forget: false)
    let manager = SSHWindows(keys: KeyProvider(identities: { Data() }), store: store) {}
    defer { for window in manager.windows { window.close() } }
    let session = manager.newTab()
    let window = try #require(session.window)
    let tab = TerminalTab(server, manual: true)
    tab.view.configuration = TerminalSurfaceOptions(backend: .inMemory(
        InMemoryTerminalSession(write: { _ in }, resize: { _ in })))
    session.open(tab)
    tab.status = .connected
    tab.finish(.disconnected(tr("Disconnected")))
    try await Task.sleep(for: .milliseconds(300))

    // Hit the bottom center of the terminal, excluding the server sidebar.
    let surface = try #require(tab.view.makePlatformView?())
    let frame = surface.convert(surface.bounds, to: nil)
    let point = NSPoint(x: frame.midX, y: frame.minY + 36)
    for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
        let event = try #require(NSEvent.mouseEvent(with: type, location: point, modifierFlags: [],
            timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber, context: nil,
            eventNumber: 1, clickCount: 1, pressure: 1))
        window.sendEvent(event)
    }
    let deadline = ContinuousClock.now + .seconds(5)
    while session.tab === tab && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(25)) }
    try #require(session.tab !== tab && session.tab?.manual == true)
    #expect(manager.windows == [window])
    for kind in [Prompts.Request.Kind.trust, .password] {
        while session.prompts.requests.isEmpty && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(25))
        }
        let request = try #require(session.prompts.requests.first)
        try #require(request.kind == kind)
        if kind == .trust { try #require(request.text.contains(fields[1])) }
        session.prompts.finish(request.id, kind == .trust ? "" : "fixture-only")
    }
    while !manager.windows.isEmpty && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(25)) }
    #expect(manager.windows.isEmpty)
}

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"))
func nativeWindowTabs() async throws {
    _ = NSApplication.shared
    var lastCloseCount = 0
    let manager = SSHWindows(keys: KeyProvider(identities: { Data() }),
                             store: ClientStore(records: TestRecords())) { lastCloseCount += 1 }
    defer { for window in manager.windows { window.close() } }
    func terminal(_ name: String) -> (TerminalTab, InMemoryTerminalSession) {
        let tab = TerminalTab(Server(name: name, host: "example.invalid", user: "user"), manual: true)
        let backend = InMemoryTerminalSession(write: { _ in }, resize: { _ in })
        tab.view.configuration = TerminalSurfaceOptions(backend: .inMemory(backend))
        tab.status = .connected
        return (tab, backend)
    }
    let first = manager.newTab()
    let (a, left) = terminal("One")
    let (b, right) = terminal("Two")
    #expect(first.open(a) === first)
    let one = try #require(first.window)
    left.receive("before")
    for _ in 0..<50 {
        if left.readViewportText()?.contains("before") == true { break }
        try await Task.sleep(for: .milliseconds(50))
    }
    try #require(left.readViewportText()?.contains("before") == true)
    let second = try #require(first.open(b))
    let two = try #require(second.window)
    let group = try #require(one.tabGroup)
    #expect(group.windows == [one, two])
    #expect(group.selectedWindow === two)
    #expect(first.prompts !== second.prompts)
    right.receive("other")
    for _ in 0..<50 {
        if right.readViewportText()?.contains("other") == true { break }
        try await Task.sleep(for: .milliseconds(50))
    }
    try #require(right.readViewportText()?.contains("other") == true)
    // Only insert detached windows. Re-inserting a member into its own NSWindowTabGroup
    // can leave duplicate tab items in AppKit's tab bar.
    two.moveTabToNewWindow(nil)
    try #require(one.tabGroup?.windows.contains(two) != true)
    #expect(manager.windows.count == 2)
    one.addTabbedWindow(two, ordered: .below)
    #expect(one.tabGroup?.windows == [two, one])
    two.makeKeyAndOrderFront(nil)
    two.moveTabToNewWindow(nil)
    try #require(one.tabGroup?.windows.contains(two) != true)
    one.mergeAllWindows(nil)
    #expect(one.tabGroup === two.tabGroup)
    #expect(one.tabGroup?.windows.count == 2)
    #expect(first.tab === a && second.tab === b)
    #expect(lastCloseCount == 0)
    one.makeKeyAndOrderFront(nil)
    left.receive("after")
    for _ in 0..<50 {
        if left.readViewportText()?.contains("beforeafter") == true,
           right.readViewportText()?.contains("other") == true { break }
        try await Task.sleep(for: .milliseconds(50))
    }
    #expect(left.readViewportText()?.contains("beforeafter") == true)
    #expect(right.readViewportText()?.contains("other") == true)
    b.finish(.exited(12))
    #expect(b.error == tr("Exit code") + " 12")
    #expect(manager.windows.count == 2)
    two.makeKeyAndOrderFront(nil)
    a.finish(.exited(0))
    #expect(manager.windows == [two])
    #expect(lastCloseCount == 0)
    #expect(second.tab === b)
    let (replacement, _) = terminal("Reconnect")
    #expect(second.open(replacement, replacing: true) === second)
    #expect(two.tab.title == "Reconnect")
    #expect(manager.windows == [two])
    replacement.finish(.exited(0))
    #expect(manager.windows.isEmpty)
    #expect(lastCloseCount == 1)
}

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"))
func twoTerminalSurfaces() async throws {
    _ = NSApplication.shared
    let first = InMemoryTerminalSession(write: { _ in }, resize: { _ in })
    let second = InMemoryTerminalSession(write: { _ in }, resize: { _ in })
    let a = TerminalViewState()
    let b = TerminalViewState()
    a.configuration = TerminalSurfaceOptions(backend: .inMemory(first))
    b.configuration = TerminalSurfaceOptions(backend: .inMemory(second))
    let window = NSWindow(contentViewController: NSHostingController(rootView: VStack {
        TerminalSurfaceView(context: a)
        TerminalSurfaceView(context: b)
    }.frame(width: 660, height: 420)))
    window.isReleasedWhenClosed = false
    window.orderFront(nil)
    defer { window.close() }
    first.receive("\u{1B}[32mKCSSH 中文 A\u{1B}[0m")
    second.receive("KCSSH B")
    for _ in 0..<60 {
        if first.readViewportText()?.contains("中文 A") == true,
           second.readViewportText()?.contains("KCSSH B") == true { break }
        try await Task.sleep(for: .milliseconds(100))
    }
    let text = try #require(first.readViewportText())
    #expect(text.contains("中文 A"))
    #expect(!text.contains("KCSSH B"))
    #expect(second.readViewportText()?.contains("KCSSH B") == true)
}

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"))
func tabSurvivesDetailRemount() async throws {
    _ = NSApplication.shared
    let tab = TerminalTab(Server(host: "example.invalid", user: "user"), manual: true)
    let backend = InMemoryTerminalSession(write: { _ in }, resize: { _ in })
    tab.view.configuration = TerminalSurfaceOptions(backend: .inMemory(backend))
    let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 580, height: 360),
                          styleMask: [.titled], backing: .buffered, defer: false)
    window.isReleasedWhenClosed = false
    defer { window.close() }
    func attach() {
        window.contentView = NSHostingView(rootView: TerminalSurfaceView(context: tab.view))
        window.orderFront(nil)
    }
    attach()
    backend.receive("before")
    for _ in 0..<50 {
        if backend.readViewportText()?.contains("before") == true { break }
        try await Task.sleep(for: .milliseconds(50))
    }
    try #require(backend.readViewportText()?.contains("before") == true)
    window.contentView = nil
    try await Task.sleep(for: .milliseconds(100))
    backend.receive("during")
    attach()
    backend.receive("after")
    for _ in 0..<50 {
        if backend.readViewportText()?.contains("after") == true { break }
        try await Task.sleep(for: .milliseconds(50))
    }
    let text = try #require(backend.readViewportText())
    #expect(text.contains("beforeduringafter"))
}

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"))
func multilinePasteAllowedAndCloseCallbackFires() async throws {
    _ = NSApplication.shared
    let tab = TerminalTab(Server(host: "example.invalid", user: "user"), manual: true)
    let written = Mutex(Data())
    var closeRequested = false
    tab.onRequestClose = { closeRequested = true }
    let backend = InMemoryTerminalSession(write: { chunk in written.withLock { $0.append(chunk) } }, resize: { _ in })
    tab.view.configuration = TerminalSurfaceOptions(backend: .inMemory(backend))
    tab.view.onClipboardConfirmationRequest = { $0.respond(allow: $0.kind == .paste) }
    tab.view.onClose = { [weak tab] _ in tab?.onRequestClose?() }
    let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 580, height: 360),
                          styleMask: [.titled], backing: .buffered, defer: false)
    window.isReleasedWhenClosed = false
    defer { window.close() }
    window.contentView = NSHostingView(rootView: TerminalSurfaceView(context: tab.view))
    window.orderFront(nil)
    for _ in 0..<50 {
        if tab.view.surface != nil { break }
        try await Task.sleep(for: .milliseconds(50))
    }
    try #require(tab.view.surface != nil)
    #expect(tab.view.pasteWithProtection(text: "echo first\necho second"))
    for _ in 0..<50 {
        if written.withLock({ String(decoding: $0, as: UTF8.self).contains("echo second") }) { break }
        try await Task.sleep(for: .milliseconds(50))
    }
    let pasted = written.withLock { String(decoding: $0, as: UTF8.self) }
    #expect(pasted.contains("echo first") && pasted.contains("echo second"))
    tab.view.terminalDidClose(processAlive: true)
    #expect(closeRequested)
}
#endif
