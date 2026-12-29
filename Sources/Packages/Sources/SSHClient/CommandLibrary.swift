#if os(macOS)
import AppKit
import SwiftUI

// SwiftUI's autocorrectionDisabled() leaves smart quotes and dashes enabled.
private struct CommandEditor: NSViewRepresentable {
    @Binding var text: String

    func makeCoordinator() -> Coordinator { Coordinator(text: $text) }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSTextView.scrollableTextView()
        scroll.drawsBackground = false
        let editor = scroll.documentView as! NSTextView
        editor.drawsBackground = false
        editor.isRichText = false
        editor.allowsUndo = true
        let size = NSFont.preferredFont(forTextStyle: .body).pointSize
        editor.font = .monospacedSystemFont(ofSize: size, weight: .regular)
        editor.isAutomaticQuoteSubstitutionEnabled = false
        editor.isAutomaticDashSubstitutionEnabled = false
        editor.isAutomaticTextReplacementEnabled = false
        editor.isAutomaticSpellingCorrectionEnabled = false
        editor.smartInsertDeleteEnabled = false
        editor.inlinePredictionType = .no
        editor.mathExpressionCompletionType = .no
        editor.delegate = context.coordinator
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let editor = scroll.documentView as? NSTextView, !editor.hasMarkedText(),
              !editor.string.utf8.elementsEqual(text.utf8) else { return }
        editor.string = text
    }

    final class Coordinator: NSObject, NSTextViewDelegate {
        let text: Binding<String>

        init(text: Binding<String>) { self.text = text }

        func textDidChange(_ notification: Notification) {
            guard let editor = notification.object as? NSTextView else { return }
            text.wrappedValue = editor.string
        }
    }
}

struct CommandLibrary: View {
    private enum Field { case name, body }
    private enum Destination { case edit(SavedCommand?), close }

    @Environment(\.dismiss) private var dismiss
    let store: ClientStore
    @State private var commands: [SavedCommand]
    @State private var current: SavedCommand?
    @State private var draft: SavedCommand
    @State private var deleting = false
    @State private var pending: Destination?
    @State private var error = ""
    @FocusState private var focus: Field?

    init(store: ClientStore, commands: [SavedCommand]) {
        self.store = store
        _commands = State(initialValue: commands)
        _current = State(initialValue: commands.first)
        _draft = State(initialValue: commands.first ?? SavedCommand())
    }

    private var hasChanges: Bool {
        draft != (current ?? SavedCommand(id: draft.id))
    }

    private func select(_ command: SavedCommand?) {
        current = command
        draft = command ?? SavedCommand()
        error = ""
        focus = command == nil ? .name : nil
    }

    private func navigate(_ destination: Destination) {
        if hasChanges {
            pending = destination
        } else {
            open(destination)
        }
    }

    private func open(_ destination: Destination) {
        switch destination {
        case .edit(let command): select(command)
        case .close: dismiss()
        }
    }

    private func persist(_ command: SavedCommand?) {
        do {
            try store.saveCommand(command, replacing: current)
            commands = try store.commands()
            select(command ?? commands.first)
        } catch { self.error = error.localizedDescription }
    }

    private var sidebar: some View {
        VStack(spacing: 0) {
            List(selection: Binding<UUID?>(get: { draft.id }, set: { id in
                guard let id, id != draft.id, let command = commands.first(where: { $0.id == id }) else { return }
                navigate(.edit(command))
            })) {
                if current == nil {
                    Label(tr("New command"), systemImage: "square.and.pencil").tag(draft.id)
                }
                ForEach(commands) { command in
                    HStack {
                        CatalogIcon(icon: command.icon, fallback: "terminal")
                        Text(verbatim: command.name).lineLimit(1)
                    }.tag(command.id)
                }
            }.listStyle(.sidebar)
            Divider()
            Button { navigate(.edit(nil)) } label: {
                Label(tr("New command"), systemImage: "plus")
            }.keyboardShortcut("n").padding(14)
        }.frame(width: 196)
    }

    private var editor: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(tr("Short name")).font(.headline)
            HStack(spacing: 8) {
                IconPickerButton(icon: $draft.icon, fallback: "terminal", commandIcons: true)
                TextField(tr("Short name"), text: $draft.name, prompt: Text(tr("Restart Nginx")))
                    .textFieldStyle(.roundedBorder)
                    .focused($focus, equals: .name)
                    .onSubmit { focus = .body }
            }.controlSize(.large)
            Text(tr("Command")).font(.headline).padding(.top, 8)
            CommandEditor(text: $draft.body)
                .id(draft.id)
                .focused($focus, equals: .body)
                .accessibilityLabel(tr("Command"))
                .padding(8)
                .background(.background, in: RoundedRectangle(cornerRadius: 8))
                .overlay {
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(focus == .body ? Color.accentColor : Color.secondary.opacity(0.3))
                }
            if !error.isEmpty { Text(error).foregroundStyle(.red) }
            HStack {
                if current != nil {
                    Button(tr("Delete"), role: .destructive) { deleting = true }
                        .confirmationDialog(tr("Delete command?"), isPresented: $deleting) {
                            Button(tr("Delete"), role: .destructive) { persist(nil) }
                        }
                }
                Spacer()
                Button(tr("Done")) { navigate(.close) }.keyboardShortcut(.cancelAction)
                Button(tr("Save")) { persist(draft) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut("s")
                    .disabled(!hasChanges || (try? draft.checked()) == nil)
            }.padding(.top, 8)
        }.padding(20)
    }

    var body: some View {
        NavigationStack {
            HStack(spacing: 0) {
                sidebar
                Divider()
                editor
            }.navigationTitle(tr("Manage commands"))
        }
        .frame(width: 620, height: 510)
        .onAppear { if current == nil { focus = .name } }
        .interactiveDismissDisabled(hasChanges)
        .alert(tr("Discard changes?"), isPresented: Binding(
            get: { pending != nil }, set: { if !$0 { pending = nil } }
        ), presenting: pending) { destination in
            Button(tr("Discard"), role: .destructive) { open(destination) }
            Button(tr("Cancel"), role: .cancel) {}
        }
    }
}
#endif
