#if os(macOS)
import SwiftUI
import SecretKit
import VaultKit

public struct AgentServerLinkButton: View {
    let key: PolicyKey?
    let name: String
    let recent: [(user: String, fingerprint: String)]
    let availableKeys: @MainActor () -> [PolicyKey: String]
    let snapshot: @MainActor () -> VaultSnapshot
    let knownHosts: @MainActor () async throws -> [Data: String]
    @State private var showing = false
    @State private var count = 0

    public init(key: PolicyKey?, name: String, recent: [(user: String, fingerprint: String)],
                availableKeys: @escaping @MainActor () -> [PolicyKey: String],
                snapshot: @escaping @MainActor () -> VaultSnapshot,
                knownHosts: @escaping @MainActor () async throws -> [Data: String]) {
        self.key = key
        self.name = name
        var seen = Set<String>()
        self.recent = recent.filter { seen.insert($0.user + "/" + $0.fingerprint).inserted }
        self.availableKeys = availableKeys
        self.snapshot = snapshot
        self.knownHosts = knownHosts
    }

    public var body: some View {
        Button {
            showing = true
        } label: {
            Label(tr("Linked servers") + (count > 0 ? " (\(count))" : ""), systemImage: "server.rack")
        }
        .task(id: key) {
            let vault = snapshot()
            let links = (try? ClientStore().links(for: key)) ?? []
            count = Set(links.filter { $0.isCurrent(in: vault) }.map(\.endpoint)).count
        }
        .sheet(isPresented: $showing) {
            LinkManager(source: self, count: $count)
        }
    }
}

private struct LinkManager: View {
    private struct Editor: Identifiable {
        let id = UUID()
        let original: AgentServerLink?
        let inputs: LinkSources
        var preset: Server?
    }

    let source: AgentServerLinkButton
    @Binding var count: Int
    @Environment(\.dismiss) private var dismiss
    @State private var groups = [LinkedServer]()
    @State private var removal: AgentServerLink?
    @State private var inputs = LinkSources()
    @State private var editor: Editor?
    @State private var error: String?
    @State private var loading = true
    private let store = ClientStore()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(tr("Linked servers"), systemImage: "server.rack").font(.title2.bold())
            if let key = source.key {
                HStack {
                    Text(verbatim: source.name).fontWeight(.medium).lineLimit(1)
                    Spacer()
                    Text(key.isHardware ? tr("This device only") : tr("iCloud Keychain"))
                        .foregroundStyle(.secondary)
                }
            }
            Text(tr("The agent selects keys by host fingerprint for all accounts. Signing still requires authorization."))
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            let titles = source.availableKeys()
            List(groups) { group in
                serverRow(group, titles: titles)
            }
            .listStyle(.bordered)
            .overlay {
                if loading { ProgressView() }
                else if groups.isEmpty { Text(tr("No linked servers")).foregroundStyle(.secondary) }
            }
            if let error { Text(error).foregroundStyle(.red) }
            HStack {
                Button(tr("Add server"), systemImage: "plus") {
                    editor = Editor(original: nil, inputs: inputs)
                }.disabled(loading)
                Button(tr("Refresh"), systemImage: "arrow.clockwise") { Task { await reload() } }
                    .labelStyle(.iconOnly).disabled(loading)
                Spacer()
                Button(tr("Close")) { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(22).frame(width: 650, height: 490)
        .task { await reload() }
        .sheet(item: $editor) { draft in
            LinkEditor(inputs: draft.inputs, recent: source.recent, key: draft.original?.key ?? source.key,
                       original: draft.original, keys: source.availableKeys(), preset: draft.preset) { link, recentID in
                let current = try await readSources()
                try Task.checkCancellation()
                guard source.availableKeys()[link.key] != nil else { throw ClientError.unavailable }
                try draft.inputs.validate(link, recentID: recentID, current: current, original: draft.original)
                if let editing = draft.original {
                    try store.updateFingerprints(link.hostFingerprints, for: editing)
                } else {
                    try store.addLink(link)
                }
                await reload()
                editor = nil
            }
        }
        .confirmationDialog(tr("Unlink server?"), isPresented: Binding(
            get: { removal != nil }, set: { if !$0 { removal = nil } }
        ), titleVisibility: .visible, presenting: removal) { link in
            Button(tr("Unlink"), role: .destructive) {
                do {
                    try store.removeLink(link)
                    Task { await reload() }
                } catch { self.error = error.localizedDescription }
            }
            Button(tr("Cancel"), role: .cancel) {}
        } message: { link in
            Text(verbatim: link.server.address + "\n" + (source.availableKeys()[link.key] ?? link.key.fingerprint))
        }
    }

    private func serverRow(_ group: LinkedServer, titles: [PolicyKey: String]) -> some View {
        let choices = inputs.choices(for: group.id)
        let members = group.links.filter { source.key == nil || source.key == $0.key }
            .sorted { ($0.user, $0.key.storageKey) < ($1.user, $1.key.storageKey) }
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(verbatim: group.id.label).fontWeight(.semibold).lineLimit(1).truncationMode(.middle)
                Spacer()
                if source.key == nil {
                    Button(tr("Add key"), systemImage: "plus") {
                        var preset = members.first?.server
                        if Set(members.map(\.user)).count > 1 { preset?.user = "" }
                        editor = Editor(original: nil, inputs: inputs, preset: preset)
                    }.disabled(!titles.keys.contains { key in !members.contains { $0.key == key } })
                }
            }
            Text(verbatim: group.verified.sorted().map {
                inputs.algorithms[$0] ?? "…" + $0.suffix(10)
            }.joined(separator: " · ")).font(.caption.monospaced()).foregroundStyle(.secondary)
            if !choices.pending.isEmpty || !choices.unqualified.isEmpty {
                let editable = members.filter { titles[$0.key] != nil }
                if editable.count > 1 {
                    Menu(tr("Confirm new fingerprints")) {
                        ForEach(editable) { link in
                            Button(link.user + " · " + (titles[link.key] ?? link.key.fingerprint)) {
                                editor = Editor(original: link, inputs: inputs)
                            }
                        }
                    }.fixedSize()
                } else {
                    Button(tr("Confirm new fingerprints"), systemImage: "exclamationmark.triangle") {
                        if let link = editable.first { editor = Editor(original: link, inputs: inputs) }
                    }.disabled(editable.isEmpty)
                }
            }
            ForEach(members) { link in
                HStack {
                    Text(verbatim: link.user + " · " + (titles[link.key] ?? link.key.fingerprint))
                        .lineLimit(1).truncationMode(.middle)
                    if link.key.isHardware { Text(tr("This device only")).font(.caption).foregroundStyle(.secondary) }
                    Spacer()
                    Button(tr("Edit")) { editor = Editor(original: link, inputs: inputs) }
                        .disabled(titles[link.key] == nil)
                    Button(tr("Unlink"), role: .destructive) { removal = link }
                }
            }
        }
        .buttonStyle(.borderless).padding(.vertical, 6).disabled(loading)
    }

    private func readSources() async throws -> LinkSources {
        let known = (try? await source.knownHosts()) ?? [:]
        let vault = source.snapshot()
        return try LinkSources(saved: store.servers(), trusted: store.records.rows(.trust), known: known,
                               links: store.links().filter { $0.isCurrent(in: vault) })
    }

    private func reload() async {
        loading = true
        defer { loading = false }
        do {
            inputs = try await readSources()
            groups = inputs.groups.values.filter { group in
                source.key == nil || group.links.contains { $0.key == source.key }
            }.sorted { $0.id < $1.id }
            count = groups.count
            error = nil
        } catch { self.error = error.localizedDescription }
    }
}

struct LinkEditor: View {
    let inputs: LinkSources
    let recent: [(user: String, fingerprint: String)]
    let key: PolicyKey?
    let original: AgentServerLink?
    var keys: [PolicyKey: String] = [:]
    var preset: Server?
    let save: @MainActor (AgentServerLink, String?) async throws -> Void
    @State private var saving: Task<Void, Never>?
    @Environment(\.dismiss) private var dismiss
    @State private var chosen: PolicyKey?
    @State private var host = ""
    @State private var port = "22"
    @State private var user = ""
    @State private var recentID: String?
    @State private var linkID = UUID()
    @State private var toggled = Set<String>()
    @State private var error: String?

    private var endpoint: KnownEndpoint {
        KnownEndpoint(host: original?.host ?? host, port: original?.port ?? Int(port) ?? 0)
    }

    var body: some View {
        let choices = inputs.choices(for: endpoint, recentID: recentID, original: original)
        let selected = choices.selected(toggling: toggled)
        let link = draft(selected)
        VStack(alignment: .leading, spacing: 12) {
            if let original {
                Text(tr("Verify server fingerprint")).font(.title2.bold())
                Text(verbatim: original.server.address).textSelection(.enabled)
                if let name = keys[original.key] {
                    Text(verbatim: name + " · " + (original.key.isHardware ? tr("This device only") : tr("iCloud Keychain")))
                        .foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
            } else {
                HStack {
                    Text(tr("Add server")).font(.title2.bold())
                    Spacer()
                    sources.fixedSize()
                }
                Form {
                    if key == nil {
                        Picker(tr("Key"), selection: $chosen) {
                            Text(tr("Select key")).tag(nil as PolicyKey?)
                            ForEach(keys.keys.sorted { keys[$0, default: ""] < keys[$1, default: ""] }, id: \.self) { id in
                                Text(verbatim: (keys[id] ?? id.fingerprint) + " · " +
                                     (id.isHardware ? tr("This device only") : tr("iCloud Keychain")))
                                    .tag(Optional(id)).disabled(alreadyLinked(id))
                            }
                        }
                    }
                    TextField(tr("Host"), text: $host)
                    TextField(tr("Port"), text: $port)
                    TextField(tr("Username"), text: $user)
                }
                Divider()
                HStack {
                    Text(tr("Verify server fingerprint")).font(.headline)
                    if recentID != nil {
                        Spacer()
                        Button(tr("Recent logins") + " ×") { recentID = nil }
                    }
                }
            }
            Text(tr("Verified fingerprints apply to all linked keys on this host and port."))
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if choices.verified.isEmpty && choices.pending.isEmpty {
                Text(tr("Enter a known host and port, or choose a verified login."))
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            ScrollView {
                VStack(alignment: .leading) {
                    if !choices.verified.isEmpty {
                        Text(tr("Verified fingerprints")).font(.headline)
                        fingerprintRows(choices.verified, selected: selected, inherited: choices.inherited)
                    }
                    if !choices.pending.isEmpty || !choices.unqualified.isEmpty {
                        Divider()
                        Text(tr("Confirm new fingerprints")).font(.headline)
                        fingerprintRows(choices.pending, selected: selected)
                    }
                    if !choices.unqualified.isEmpty {
                        Text(tr("These known_hosts keys have no port listed. Verify each fingerprint for this port before selecting it."))
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        fingerprintRows(choices.unqualified, selected: selected)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            if let error { Text(error).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button(tr("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Save")) {
                    guard saving == nil, let link else { return }
                    saving = Task { @MainActor in
                        defer { saving = nil }
                        do { try await save(link, recentID) } catch { self.error = error.localizedDescription }
                    }
                }
                .accessibilityIdentifier("server-link-save")
                .keyboardShortcut(.defaultAction).disabled(link == nil || original?.hostFingerprints == selected)
            }
        }
        .disabled(saving != nil)
        .interactiveDismissDisabled(saving != nil)
        .onAppear {
            if let preset { choose(KnownEndpoint(host: preset.host, port: preset.port), user: preset.user) }
        }
        .onDisappear { saving?.cancel() }
        .onChange(of: endpoint) { toggled = []; error = nil }
        .onChange(of: recentID) { toggled = []; error = nil }
        .padding(22).frame(width: 590, height: 520)
    }

    private func alreadyLinked(_ id: PolicyKey) -> Bool {
        inputs.groups[endpoint]?.links.contains { $0.key == id } == true
    }

    private func draft(_ selected: Set<String>) -> AgentServerLink? {
        guard let key = key ?? chosen, original != nil || !alreadyLinked(key) else { return nil }
        var link = original ?? AgentServerLink(id: linkID, host: endpoint.host, port: endpoint.port, user: user,
                                               hostFingerprints: [], key: key)
        link.hostFingerprints = selected
        return try? link.checked()
    }

    private func fingerprintRows(_ ids: Set<String>, selected: Set<String>, inherited: Set<String> = []) -> some View {
        ForEach(ids.sorted(), id: \.self) { id in
            Toggle(isOn: Binding(get: { selected.contains(id) || inherited.contains(id) }, set: { enabled in
                if enabled != selected.contains(id) { toggled.formSymmetricDifference([id]) }
            })) {
                VStack(alignment: .leading, spacing: 2) {
                    if let algorithm = inputs.algorithms[id] {
                        Text(verbatim: algorithm).font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                    Text(verbatim: id).font(.callout.monospaced()).textSelection(.enabled)
                }
            }
            .accessibilityIdentifier("server-link-fingerprint-" + id)
            .disabled(inherited.contains(id))
        }
    }

    private var sources: some View {
        Menu(tr("Choose server")) {
            if !inputs.groups.isEmpty {
                Menu(tr("Linked servers")) {
                    ForEach(inputs.groups.keys.sorted(), id: \.self) { address in
                        Button(address.label) {
                            let users = Set(inputs.groups[address]?.links.map(\.user) ?? [])
                            choose(address, user: users.count == 1 ? users.first ?? "" : "")
                        }
                    }
                }
            }
            Menu(tr("Servers")) {
                ForEach(inputs.saved) { server in
                    Button(server.title + " · " + server.address) {
                        choose(KnownEndpoint(host: server.host, port: server.port), user: server.user)
                    }
                }
            }.disabled(inputs.saved.isEmpty)
            Menu("known_hosts") {
                ForEach(inputs.endpoints, id: \.self) { address in
                    Button(address.label) { choose(address, user: "") }
                }
            }.disabled(inputs.endpoints.isEmpty)
            Menu(tr("Recent logins")) {
                ForEach(recent.indices, id: \.self) { index in
                    let login = recent[index]
                    let address = inputs.endpoint(for: login.fingerprint)
                    let label = address.map { $0.label + " · …" + login.fingerprint.suffix(10) } ?? login.fingerprint
                    Button(login.user + " @ " + label) {
                        choose(address, user: login.user)
                        recentID = login.fingerprint
                    }
                }
            }.disabled(recent.isEmpty)
        }
    }

    private func choose(_ address: KnownEndpoint?, user: String) {
        recentID = nil
        host = address?.host ?? ""
        port = String(address?.port ?? 22)
        self.user = user
        toggled.removeAll()
        error = nil
    }
}
#endif
