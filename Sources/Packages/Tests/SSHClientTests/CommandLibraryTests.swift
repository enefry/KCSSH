#if os(macOS)
import AppKit
import SwiftUI
import Testing
@testable import SSHClient

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"))
func commandLibraryCreation() async throws {
    _ = NSApplication.shared
    let store = ClientStore(records: TestRecords())
    let library = CommandLibrary(store: store, commands: [])
    let window = NSWindow(contentViewController: NSHostingController(rootView: library))
    window.isReleasedWhenClosed = false
    window.makeKeyAndOrderFront(nil)
    defer { window.close() }
    try await Task.sleep(for: .milliseconds(300))

    func fill(_ name: String, _ body: String) async throws {
        let field = try #require(window.firstResponder as? NSTextView)
        try #require(field.isFieldEditor)
        field.insertText(name, replacementRange: field.selectedRange())
        field.insertNewline(nil)
        try await Task.sleep(for: .milliseconds(150))
        let editor = try #require(window.firstResponder as? NSTextView)
        try #require(!editor.isFieldEditor)
        #expect(!editor.isAutomaticQuoteSubstitutionEnabled)
        #expect(!editor.isAutomaticDashSubstitutionEnabled)
        #expect(!editor.isAutomaticTextReplacementEnabled)
        #expect(!editor.isAutomaticSpellingCorrectionEnabled)
        #expect(!editor.smartInsertDeleteEnabled)
        for character in body {
            editor.insertText(String(character), replacementRange: editor.selectedRange())
        }
        try await Task.sleep(for: .milliseconds(100))
        #expect(editor.string.utf8.elementsEqual(body.utf8))
    }

    func shortcut(_ key: String, _ code: UInt16) async throws {
        let event = try #require(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: .command,
            timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber, context: nil,
            characters: key, charactersIgnoringModifiers: key, isARepeat: false, keyCode: code))
        try #require(window.performKeyEquivalent(with: event))
        try await Task.sleep(for: .milliseconds(150))
    }

    let command = """
        [ -f /var/run/reboot-required ] && echo 'yes' || echo ""
        printf -- '%s'  "$HOME"
        """
    try await fill("Check", command)
    try await shortcut("s", 1)
    let first = try #require(store.commands().first)
    #expect(first.name == "Check" && first.body.utf8.elementsEqual(command.utf8))

    try await shortcut("n", 45)
    try await fill("Load", "uptime")
    try await shortcut("s", 1)
    let saved = try store.commands()
    #expect(saved.count == 2)
    #expect(saved.contains(first))
    #expect(saved.contains { $0.id != first.id && $0.name == "Load" && $0.body == "uptime" })
}

@Test @MainActor func commandIconsExist() {
    for action in IconChooser.actions {
        #expect(NSImage(systemSymbolName: action.symbol, accessibilityDescription: nil) != nil)
    }
}

@Test @MainActor func symbolCatalogSearch() {
    let catalog = SymbolCatalog.shared
    #expect(catalog.names.count > 5_000)
    #expect(Set(catalog.names).count == catalog.names.count)
    #expect(catalog.matches("   ") == catalog.names)
    #expect(catalog.matches("  HEART.Fill ").first == "heart.fill")
    #expect(catalog.matches("terminal").first == "terminal")
    #expect(catalog.matches("terminal").filter { catalog.canonical($0) == "apple.terminal" }.count == 1)
    #expect(catalog.matches("fill heart").contains("heart.fill"))
    #expect(catalog.matches("no.such.kcssh.symbol").isEmpty)
    #expect(SymbolCatalog("").matches("heart.fill") == ["heart.fill"])
    #expect(CatalogIcon.supportedSymbol("no.such.kcssh.symbol", fallback: "folder") == "folder")
    #expect(CatalogIcon.supportedSymbol("heart.fill", fallback: "folder") == "heart.fill")
}

@Test func symbolCatalogAvailability() {
    let catalog = SymbolCatalog("new@26.0 old@14.0\nfuture@27.0\nother@15.1\n", version:
        OperatingSystemVersion(majorVersion: 15, minorVersion: 1, patchVersion: 0))
    #expect(catalog.names == ["old", "other"])
}
#endif
