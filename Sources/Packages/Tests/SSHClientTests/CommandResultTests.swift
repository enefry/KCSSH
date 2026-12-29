#if os(macOS)
import AppKit
import SwiftUI
import Testing
@testable import SSHClient

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"))
func remoteOutputDisclosure() async throws {
    _ = NSApplication.shared
    let servers = ["web-01", "web-02", "web-03", "web-04"].map { Server(name: $0, host: $0 + ".example", user: "admin") }
    let results = [
        CommandResult(outcome: .exited(0), stdout: Data("first line\nsecond line".utf8)),
        CommandResult(outcome: .exited(1), stderr: Data("nginx: configuration test failed".utf8)),
        CommandResult(outcome: .exited(0)),
        CommandResult(outcome: .exited(0), stdout: Data(String(repeating: "log line\n", count: 300).utf8),
                      truncated: true)
    ]
    var retries = 0
    var frames = [Int: CGRect]()
    let list = ScrollView {
        LazyVStack(spacing: 0) {
            ForEach(servers.indices, id: \.self) { i in
                CommandResultRow(server: servers[i], result: results[i], running: false, busy: false) { retries += 1 }
                    .onGeometryChange(for: CGRect.self) { $0.frame(in: .named("results")) }
                        action: { frames[i] = $0 }
                Divider()
            }
        }.padding(.horizontal, 16)
    }
    .coordinateSpace(name: "results")
    .frame(width: 530, height: 445)
    .background(Color(nsColor: .windowBackgroundColor))
    let window = NSWindow(contentViewController: NSHostingController(rootView: list))
    window.isReleasedWhenClosed = false
    window.makeKeyAndOrderFront(nil)
    defer { window.close() }
    try await Task.sleep(for: .milliseconds(400))
    let view = try #require(window.contentView)

    func click(_ x: CGFloat, _ y: CGFloat) async throws {
        let point = view.convert(NSPoint(x: x, y: view.isFlipped ? y : view.bounds.height - y), to: nil)
        for type in [NSEvent.EventType.mouseMoved, .leftMouseDown, .leftMouseUp] {
            let event = try #require(NSEvent.mouseEvent(with: type, location: point, modifierFlags: [],
                    timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                    context: nil, eventNumber: Int(ProcessInfo.processInfo.systemUptime * 1000), clickCount: 1, pressure: 1))
            window.sendEvent(event)
        }
        try await Task.sleep(for: .milliseconds(250))
    }

    let first = try #require(frames[0])
    let second = try #require(frames[1])
    try await click(second.minX + 40, second.maxY - 18)
    #expect(frames[0]?.height == first.height)
    #expect(try #require(frames[1]).height > second.height)
    try await click(first.minX + 40, first.maxY - 18)
    #expect(try #require(frames[0]).height > first.height)
    #expect(try #require(frames[1]).height > second.height)

    try await click(first.minX + 40, first.maxY - 18)
    #expect(frames[0]?.height == first.height)
    #expect(try #require(frames[1]).height > second.height)
    #expect(retries == 0)
    try await click(second.maxX - 20, second.maxY - 18)
    #expect(retries == 1)

    let last = try #require(frames[3])
    try await click(last.minX + 40, last.maxY - 18)
    let addedHeight = try #require(frames[3]).height - last.height
    #expect(addedHeight > 100 && addedHeight < 250)
}
#endif
