import GhosttyTerminal
import SwiftUI
import Testing
@testable import SSHClient

@MainActor
@Test func terminalColorPresets() throws {
    let suite = "KCSSH.TerminalColors.\(UUID())"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let controller = TerminalController()
    defaults.set("Unknown", forKey: "KCSSH.terminalColorScheme")
    let colors = TerminalColors(defaults: defaults, controller: controller)
    #expect(colors.selection == nil)
    #expect(controller.theme == .default)
    #expect(Set(TerminalColors.presets.map(\.id)).count == TerminalColors.presets.count)
    for preset in TerminalColors.presets {
        colors.select(preset)
        #expect(colors.selection == preset)
        #expect(controller.lastConfigurationIssue == nil)
        #expect(controller.theme.light == controller.theme.dark)
        #expect(controller.renderedConfig.contains("background = " + preset.background))
        #expect(controller.renderedConfig.contains("foreground = " + preset.foreground))
        #expect(preset.palette.count == 16)
    }
    let restored = TerminalColors(defaults: defaults, controller: TerminalController())
    #expect(restored.selection == colors.selection)
    #expect(restored.controller.theme == controller.theme)
    restored.select(nil)
    #expect(restored.controller.theme == .default)
    #expect(defaults.string(forKey: "KCSSH.terminalColorScheme") == nil)
}

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"))
func liveTerminalColors() async throws {
    #if os(macOS)
    _ = NSApplication.shared
    #endif
    let suite = "KCSSH.LiveColors.\(UUID())"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defer { defaults.removePersistentDomain(forName: suite) }
    let controller = TerminalController()
    let colors = TerminalColors(defaults: defaults, controller: controller)
    let a = TerminalViewState(controller: controller)
    let b = TerminalViewState(controller: controller)
    let first = InMemoryTerminalSession(write: { _ in }, resize: { _ in })
    let second = InMemoryTerminalSession(write: { _ in }, resize: { _ in })
    a.configuration = TerminalSurfaceOptions(backend: .inMemory(first))
    b.configuration = TerminalSurfaceOptions(backend: .inMemory(second))
    let terminals = VStack {
        TerminalSurfaceView(context: a)
        TerminalSurfaceView(context: b)
    }
    #if os(macOS)
    let window = NSWindow(contentViewController: NSHostingController(rootView: terminals.frame(width: 600, height: 400)))
    window.isReleasedWhenClosed = false
    window.orderFront(nil)
    defer { window.close() }
    #else
    let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
    let window = UIWindow(windowScene: scene)
    window.rootViewController = UIHostingController(rootView: terminals)
    window.isHidden = false
    defer { window.isHidden = true; window.rootViewController = nil }
    #endif
    first.receive("before")
    second.receive("other")
    for _ in 0..<60 {
        if first.readViewportText()?.contains("before") == true,
           second.readViewportText()?.contains("other") == true { break }
        try await Task.sleep(for: .milliseconds(50))
    }
    let surfaceA = try #require(a.surface)
    let surfaceB = try #require(b.surface)
    colors.select(.tokyoNight_Storm)
    let storm = TerminalColor(red: 0x24, green: 0x28, blue: 0x3b)
    for _ in 0..<60 {
        if a.backgroundColor == storm && b.backgroundColor == storm { break }
        try await Task.sleep(for: .milliseconds(50))
    }
    #expect(a.backgroundColor == storm && b.backgroundColor == storm)
    colors.select(.gitHub_Light_Default)
    controller.setColorScheme(.dark)
    #expect(controller.backgroundColor == TerminalColor(red: 255, green: 255, blue: 255))
    colors.select(nil)
    #expect(controller.backgroundColor == TerminalColor(red: 33, green: 33, blue: 33))
    controller.setColorScheme(.light)
    #expect(controller.backgroundColor == TerminalColor(red: 247, green: 247, blue: 247))
    first.receive("-after")
    for _ in 0..<60 {
        if first.readViewportText()?.contains("before-after") == true { break }
        try await Task.sleep(for: .milliseconds(50))
    }
    #expect(a.surface === surfaceA && b.surface === surfaceB)
    #expect(first.readViewportText()?.contains("before-after") == true)
    #expect(second.readViewportText()?.contains("other") == true)
}
