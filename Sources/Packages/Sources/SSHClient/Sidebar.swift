import SwiftUI

#if os(macOS)
private let footerKey = "KCSSH.showSSHFooter"
public enum SSHMenuAction: String, CaseIterable {
    case library = "Manage commands"
    case results = "Results"
    case tunnels = "Tunnels"
}

public struct SSHMenuCommands: Commands {
    @AppStorage(footerKey) private var visible = true
    let open: (SSHMenuAction) -> Void
    public init(open: @escaping (SSHMenuAction) -> Void) { self.open = open }
    public var body: some Commands {
        CommandGroup(after: .sidebar) {
            Toggle(tr("SSH sidebar toolbar"), isOn: $visible)
        }
        CommandMenu("SSH") {
            ForEach(SSHMenuAction.allCases, id: \.self) { action in
                Button(tr(action.rawValue)) { open(action) }
            }
        }
    }
}
#endif

struct SSHSidebar: View {
    let servers: [Server]
    let keys: KeyProvider
    let store: ClientStore
    let prompts: Prompts
    let connect: (Server, Bool) -> Void
    let edit: (Server?) -> Void
    let delete: (Server) -> Void
    @Binding var presenting: Bool
    @Binding var message: String?
    let revision: Int
    @State private var layout = ServerLayout()
    @State private var commands = [SavedCommand]()
    @State private var selected = Set<UUID>()
    @State private var selecting = false
    #if os(macOS)
    private var runner: CommandRunner { session.runner }
    private var jobPrompts: Prompts { session.jobPrompts }
    #else
    private var jobPrompts: Prompts { prompts }
    let runner: CommandRunner
    #endif
    @AppStorage("KCSSH.folded") private var folded = ""
    @State private var panel: Panel?
    @State private var pendingRun: CommandPlan?
    @State private var showResults = false
    @State private var retryPlan: CommandPlan?
    #if os(macOS)
    @AppStorage(footerKey) private var showFooter = true
    @State private var removing: OrganizationEdit?
    let session: SSHWindowSession
    #endif

    enum Panel: Identifiable {
        #if os(macOS)
        case organization(OrganizationEdit)
        #endif
        case library, confirm(CommandPlan, Bool), results, tunnels
        var id: String {
            switch self {
            #if os(macOS)
            case .organization(let edit): edit.folder.id.uuidString
            #endif
            case .library: "library"
            case .confirm(let plan, _): plan.id.uuidString
            case .results: "results"
            case .tunnels: "tunnels"
            }
        }
    }

    private var collapsed: Set<String> { Set(folded.split(separator: ",").map(String.init)) }
    private var selection: [Server] { layout.ordered(servers).filter { selected.contains($0.id) } }

    private func reload() {
        do {
            layout = try store.layout()
            commands = try store.commands()
            selected.formIntersection(servers.map(\.id))
        } catch { message = error.localizedDescription }
    }

    private func toggle(_ id: String) {
        var value = collapsed
        if !value.insert(id).inserted { value.remove(id) }
        folded = value.sorted().joined(separator: ",")
    }

    private func present(_ next: Panel) {
        guard panel == nil else { return }
        presenting = true
        panel = next
    }

    private func dismissed() {
        presenting = false
        reload()
        if let retryPlan {
            self.retryPlan = nil
            present(.confirm(retryPlan, true))
            return
        }
        if let job = pendingRun {
            pendingRun = nil
            do {
                try runner.start(job, keys: keys, store: store, prompts: jobPrompts)
                selected.removeAll()
                selecting = false
                showResults = true
                if !runner.busy { showResults = false; present(.results) }
            } catch { message = error.localizedDescription }
        }
    }

    @ViewBuilder private func sheet(_ page: Panel) -> some View {
        switch page {
        case .confirm(let job, let preselect):
            CommandConfirmation(plan: job, preselect: preselect) { confirmed in
                pendingRun = confirmed
                panel = nil
            }
        case .results:
            CommandResults(runner: runner) { job in retryPlan = job; panel = nil }
        #if os(macOS)
        case .library:
            CommandLibrary(store: store, commands: commands)
        case .organization(let edit):
            OrganizationEditor(store: store, servers: servers, edit: edit)
        case .tunnels:
            if let manager = session.tunnels {
                TunnelPanel(manager: manager, servers: servers) { server, port in
                    try manager.start(server: server, port: port, store: store, keys: keys, prompts: jobPrompts)
                }
            }
        #else
        default: EmptyView()
        #endif
        }
    }

    private func finishSelection() {
        selected.removeAll()
        selecting = false
    }

    @ViewBuilder private func commandMenu(_ targets: [Server], preselect: Bool = true) -> some View {
        Menu {
            ForEach(commands) { command in
                Button { present(.confirm(CommandPlan(command, targets: targets), preselect)) } label: {
                    Label { Text(verbatim: command.name) } icon: {
                        CatalogIcon(icon: command.icon, fallback: "terminal")
                    }
                }.disabled(targets.isEmpty || runner.busy)
            }
            if !commands.isEmpty { Divider() }
            Button(tr("Results")) { present(.results) }.disabled(runner.plan == nil)
            #if os(macOS)
            Button(tr("Manage commands")) { present(.library) }
            #endif
        } label: { Label(tr("Commands"), systemImage: "terminal") }
    }

    @ViewBuilder private func actions(_ row: ServerRow) -> some View {
        switch row.item {
        case .server(let server, _):
            if selected.contains(server.id) && selected.count > 1 {
                commandMenu(selection)
                Button(tr("Done")) { finishSelection() }
            } else {
                Button(tr("Connect")) { connect(server, false) }
                Button(tr("Enter password manually")) { connect(server, true) }
                commandMenu([server])
                Divider()
                Button(tr("Edit")) { edit(server) }
                #if os(macOS)
                Button(tr("Folder and icon")) {
                    let p = layout.placement(server.id)
                    organize(ServerFolder(name: server.title, parent: p.folder, icon: p.icon), server: server)
                }
                #endif
                Button(tr("Delete"), role: .destructive) { delete(server) }
            }
        case .folder(let folder):
            commandMenu(layout.targets(folder?.id, in: servers))
            #if os(macOS)
            Button(tr("New folder")) { organize(ServerFolder(name: "", parent: folder?.id)) }
            if let folder {
                Button(tr("Edit")) { organize(folder) }
                Button(tr("Delete"), role: .destructive) { removing = OrganizationEdit(original: layout, folder: folder) }
            }
            #endif
        }
    }

    #if os(macOS)
    private func organize(_ folder: ServerFolder, server: Server? = nil) {
        present(.organization(OrganizationEdit(original: layout, server: server, folder: folder)))
    }

    private func save(_ next: ServerLayout, replacing original: ServerLayout) {
        do { try store.saveLayout(next, replacing: original); layout = next }
        catch { message = error.localizedDescription; reload() }
    }

    private func move(_ id: UUID, row: ServerRow) {
        var next = layout
        if let source = next.folders.firstIndex(where: { $0.id == id }) {
            guard case .folder(let target) = row.item, target?.id != id else { return }
            var folder = next.folders.remove(at: source)
            folder.parent = target?.parent
            let position = next.folders.firstIndex(where: { $0.id == target?.id }) ?? next.folders.endIndex
            next.folders.insert(folder, at: position)
            save(next, replacing: layout)
            return
        }
        guard servers.contains(where: { $0.id == id }) else { return }
        next.recordOrder(of: servers)
        switch row.item {
        case .folder(let folder): next.move(id, to: folder?.id)
        case .server(let other, _): next.move(id, to: layout.placement(other.id).folder, before: other.id)
        }
        save(next, replacing: layout)
    }

    private func desktop(_ rows: [ServerRow]) -> some View {
        DesktopServerList(rows: rows, collapsed: collapsed, selection: $selected, connect: { connect($0, false) },
                          toggle: toggle, move: move, actions: actions)
            .contextMenu {
                Button(tr("New folder")) { organize(ServerFolder(name: "")) }
                Button(tr("Add server")) { edit(nil) }
            }
            .confirmationDialog(tr("Delete folder and keep servers?"), isPresented: Binding(
                get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { edit in
                    Button(tr("Delete"), role: .destructive) {
                        var next = edit.original
                        next.removeFolder(edit.folder.id)
                        save(next, replacing: edit.original)
                    }
            } message: { _ in
                Text(tr("Contents move to the parent folder. Servers at the top level become ungrouped."))
            }
            .onChange(of: session.action, initial: true) { _, action in
                guard let action else { return }
                session.action = nil
                switch action {
                case .library: present(.library)
                case .tunnels: present(.tunnels)
                case .results: present(.results)
                }
            }
            .onChange(of: session.newFolder) { _, requested in
                guard requested else { return }
                session.newFolder = false
                organize(ServerFolder(name: ""))
            }
    }
    #endif

    var body: some View {
        let rows = ServerRow.visible(layout, servers, collapsed)
        VStack(spacing: 0) {
            #if os(macOS)
            desktop(rows)
            #else
            TouchServerList(rows: rows, revision: revision, collapsed: collapsed, selection: $selected, selecting: $selecting,
                            connect: { connect($0, false) }, toggle: toggle, actions: actions)
                .toolbar {
                    if !selecting && !servers.isEmpty {
                        Button(tr("Select")) { selecting = true }
                    }
                }
            #endif
            if runner.busy {
                Button { present(.results) } label: {
                    HStack {
                        ProgressView().controlSize(.small)
                        Text(tr("Results") + " · \(runner.results.count)/\(runner.plan?.targets.count ?? 0)")
                    }
                }.buttonStyle(.plain).padding(6)
            }
            if selecting || !selected.isEmpty {
                Divider()
                HStack {
                    Text("\(selected.count)").monospacedDigit()
                    commandMenu(selection)
                    Spacer()
                    Button(tr("Done")) { finishSelection() }.keyboardShortcut(.cancelAction)
                }.padding(9)
            } else {
                #if os(macOS)
                if showFooter {
                    Divider()
                    HStack {
                        commandMenu(layout.ordered(servers), preselect: false)
                        Spacer()
                        Button { present(.tunnels) } label: { Label(tr("Tunnels"), systemImage: "arrow.left.arrow.right") }
                    }.buttonStyle(.borderless).padding(10)
                }
                #endif
            }
        }
        .overlay {
            if rows.isEmpty {
                ContentUnavailableView {
                    Label(tr("Servers"), systemImage: "server.rack")
                } actions: { Button(tr("Add server")) { edit(nil) } }
            }
        }
        .onChange(of: revision, initial: true) { reload() }
        .onChange(of: runner.busy) { _, busy in
            if !busy && showResults {
                showResults = false
                if panel == nil && prompts.requests.isEmpty && !presenting { present(.results) }
            }
        }
        .sheet(item: $panel, onDismiss: dismissed) { item in
            sheet(item)
                .sheet(isPresented: Binding(get: { !prompts.requests.isEmpty }, set: { _ in })) {
                    if let request = prompts.requests.first {
                        PromptView(request: request, prompts: prompts).id(request.id)
                    }
                }
        }
    }
}
