import SwiftUI

struct CatalogIcon: View {
    let icon: ItemIcon?
    let fallback: String
    static let colors: [String: Color] = ["blue": .blue, "purple": .purple, "pink": .pink,
        "red": .red, "orange": .orange, "green": .green, "teal": .teal, "gray": .gray]

    // Keep the original name in the synced record even when this device predates it.
    static func supportedSymbol(_ name: String?, fallback: String) -> String {
        guard let name else { return fallback }
        #if os(macOS)
        return NSImage(systemSymbolName: name, accessibilityDescription: nil) == nil ? fallback : name
        #else
        return UIImage(systemName: name) == nil ? fallback : name
        #endif
    }

    var body: some View {
        Group {
            if let emoji = icon?.emoji, !emoji.isEmpty { Text(verbatim: emoji) }
            else {
                Image(systemName: Self.supportedSymbol(icon?.symbol, fallback: fallback))
                    .foregroundStyle(Self.colors[icon?.tint ?? ""] ?? Color.accentColor)
            }
        }.frame(width: 22)
    }
}

#if os(macOS)
struct OrganizationEditor: View {
    @Environment(\.dismiss) private var dismiss
    let store: ClientStore
    let servers: [Server]
    @State var edit: OrganizationEdit
    @State private var error = ""

    private func save() {
        do { try edit.save(to: store, servers: servers); dismiss() }
        catch { self.error = error.localizedDescription }
    }

    var body: some View {
        let server = edit.server
        NavigationStack {
            Form {
                if server == nil { TextField(tr("Name"), text: $edit.folder.name) }
                Picker(tr("Folder"), selection: $edit.folder.parent) {
                    Text(tr(server == nil ? "Top level" : "Ungrouped")).tag(nil as UUID?)
                    ForEach(edit.original.folders.filter { $0.id != edit.folder.id }) { parent in
                        Text(verbatim: parent.name).tag(Optional(parent.id))
                    }
                }
                LabeledContent(tr("Choose icon")) {
                    IconPickerButton(icon: $edit.folder.icon, fallback: server == nil ? "folder" : "server.rack")
                }
                if !error.isEmpty { Text(error).foregroundStyle(.red) }
            }.formStyle(.grouped)
                .navigationTitle(server?.title ?? tr("Folder"))
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button(tr("Cancel")) { dismiss() } }
                    ToolbarItem(placement: .confirmationAction) {
                        Button(tr("Save")) { save() }.disabled(server == nil && edit.folder.name.isEmpty)
                    }
                }
        }.frame(width: 425, height: 360)
    }
}
#endif

struct CommandConfirmation: View {
    @Environment(\.dismiss) private var dismiss
    let plan: CommandPlan
    let run: (CommandPlan) -> Void
    @State private var excluded: Set<UUID>

    init(plan: CommandPlan, preselect: Bool, run: @escaping (CommandPlan) -> Void) {
        self.plan = plan
        self.run = run
        _excluded = State(initialValue: preselect ? [] : Set(plan.targets.map(\.id)))
    }

    var body: some View {
        NavigationStack {
            List {
                Section(plan.command.name) {
                    Text(verbatim: plan.command.body).font(.body.monospaced()).textSelection(.enabled)
                }
                ForEach(plan.targets) { server in
                    Toggle(isOn: Binding(get: { !excluded.contains(server.id) }, set: { on in
                        if on { excluded.remove(server.id) } else { excluded.insert(server.id) }
                    })) {
                        VStack(alignment: .leading) {
                            Text(verbatim: server.title)
                            Text(verbatim: server.address).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }.navigationTitle(tr("Run command"))
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button(tr("Cancel")) { dismiss() } }
                    ToolbarItem(placement: .confirmationAction) {
                        Button(tr("Run") + " (\(plan.targets.count - excluded.count))") {
                            run(plan.excluding(excluded))
                        }.disabled(plan.targets.count == excluded.count)
                    }
                }
        }
        #if os(macOS)
        .frame(width: 490, height: 410)
        #endif
    }
}

struct CommandResults: View {
    @Environment(\.dismiss) private var dismiss
    let runner: CommandRunner
    let retry: (CommandPlan) -> Void

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if let plan = runner.plan {
                    HStack {
                        Text(verbatim: plan.command.name).font(.headline).lineLimit(1)
                        Text("\(runner.results.count)/\(plan.targets.count)")
                            .monospacedDigit().foregroundStyle(.secondary)
                        Spacer()
                        if runner.busy {
                            Button(tr("Stop"), role: .destructive) { runner.stop() }
                        } else if !runner.retryTargets.isEmpty {
                            Button(tr("Retry failed")) { retry(plan.retrying(runner.retryTargets)) }
                        }
                    }.padding(.horizontal, 16).padding(.vertical, 12)
                    Divider()
                    ScrollView {
                        LazyVStack(spacing: 0) {
                            ForEach(plan.targets) { server in
                                CommandResultRow(server: server, result: runner.results[server.id],
                                                 running: runner.active[server.id] != nil, busy: runner.busy) {
                                    retry(plan.retrying([server]))
                                }
                                Divider()
                            }
                        }.padding(.horizontal, 16)
                    }.id(plan.id)
                } else {
                    Text(tr("No results yet")).foregroundStyle(.secondary)
                }
            }.navigationTitle(tr("Results"))
                .toolbar { Button(tr("Done")) { dismiss() } }
        }
        #if os(macOS)
        .frame(width: 530, height: 445)
        #endif
    }
}
