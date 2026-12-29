import SwiftUI
import UniformTypeIdentifiers

struct TailDevice: Identifiable, Equatable, Sendable {
    let name: String
    let address: String
    var id: String { address }
    private static let limit = 8 * 1024 * 1024

    private struct Status: Decodable {
        struct Node: Decodable {
            let HostName: String?
            let DNSName: String?
            let TailscaleIPs: [String]?
        }
        let Peer: [String: Node]
    }

    static func decode(_ data: Data) throws -> [Self] {
        guard data.count <= limit, let status = try? JSONDecoder().decode(Status.self, from: data) else {
            throw ClientError.tailscaleImport
        }
        var devices = [Self]()
        var seen = Set<String>()
        for peer in status.Peer.values {
            let valid = peer.TailscaleIPs?.filter { TailAddress.family($0) != nil } ?? []
            guard let address = valid.first(where: { TailAddress.family($0) == AF_INET }) ?? valid.first,
                  seen.insert(address).inserted else { continue }
            let label = peer.DNSName?.split(separator: ".").first.map(String.init) ?? peer.HostName ?? ""
            let safe = !label.isEmpty && label.utf8.count <= 255 &&
                label.unicodeScalars.allSatisfy { !CharacterSet.controlCharacters.contains($0) }
            devices.append(Self(name: safe ? label : address, address: address))
        }
        guard !devices.isEmpty else { throw ClientError.tailscaleImport }
        return devices.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    @concurrent static func read(_ url: URL) async throws -> [Self] {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        return try decode(file.read(upToCount: limit + 1) ?? Data())
    }
}

struct TailscaleSection: View {
    @Binding var mode: TailMode
    @Binding var server: Server
    let issue: ClientError?
    @Environment(\.scenePhase) private var phase
    @State private var tunnel: TailInterface?
    @State private var managing = false
    @State private var importing = false
    @State private var loading = false
    @State private var devices = [TailDevice]()
    @State private var choosing = false
    @State private var errorMessage: String?
    @State private var search = ""

    var body: some View {
        Section("Tailscale") {
            Picker(tr("Connection mode"), selection: $mode) {
                ForEach(TailMode.allCases, id: \.self) { choice in Text(tr(choice.rawValue)).tag(choice) }
            }
            if mode == .embedded {
                Button { managing = true } label: {
                    Label(tr("Tailscale devices"), systemImage: "network")
                }
            }
            if mode == .system {
                HStack {
                    if let tunnel {
                        Label(tunnel.name + " · " + tunnel.addresses.sorted().joined(separator: " · "),
                              systemImage: "network").textSelection(.enabled)
                    } else {
                        Text(ClientError.tailscaleOffline.localizedDescription).foregroundStyle(.orange)
                    }
                    Spacer()
                    Button { update() } label: { Label(tr("Refresh"), systemImage: "arrow.clockwise") }
                        .labelStyle(.iconOnly).buttonStyle(.borderless)
                }.font(.caption)
            }
            if mode != .direct {
                if let issue {
                    Text(issue.localizedDescription).font(.caption).foregroundStyle(.red)
                } else if mode == .system {
                    Text(ClientError.tailscaleAddress.localizedDescription).font(.caption).foregroundStyle(.secondary)
                }
            }
            if mode == .system {
                Button { importing = true } label: {
                    Label(tr("Import Tailscale devices"), systemImage: "square.and.arrow.down")
                }.disabled(loading)
                if loading { ProgressView() }
                if let errorMessage { Text(errorMessage).foregroundStyle(.red) }
                Text(verbatim: "tailscale status --json > tailscale.json")
                    .font(.caption.monospaced()).textSelection(.enabled).foregroundStyle(.secondary)
            }
        }
        .sheet(isPresented: $managing) {
            EmbeddedTailnetPanel { device in
                server.host = device.address
                if server.name.isEmpty { server.name = device.name }
                managing = false
            }
        }
        .onChange(of: mode, initial: true) { _, _ in update() }
        .onChange(of: phase) { _, value in if value == .active { update() } }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.json]) { result in
            errorMessage = nil
            loading = true
            Task {
                defer { loading = false }
                do {
                    devices = try await TailDevice.read(result.get())
                    search = ""
                    choosing = true
                } catch { errorMessage = error.localizedDescription }
            }
        }
        .sheet(isPresented: $choosing, onDismiss: { devices = [] }) {
            NavigationStack {
                List(devices.filter { search.isEmpty || $0.name.localizedCaseInsensitiveContains(search)
                    || $0.address.contains(search) }) { device in
                    Button {
                        server.host = device.address
                        if server.name.isEmpty { server.name = device.name }
                        mode = .system
                        choosing = false
                    } label: {
                        VStack(alignment: .leading) {
                            Text(verbatim: device.name).font(.headline)
                            Text(verbatim: device.address).font(.caption.monospaced()).foregroundStyle(.secondary)
                        }.frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }
                .searchable(text: $search)
                .navigationTitle(tr("Import Tailscale devices"))
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button(tr("Cancel")) { choosing = false } }
                }
            }
            #if os(macOS)
            .frame(width: 430, height: 390)
            #endif
        }
    }

    private func update() {
        tunnel = mode == .system ? try? TailInterface.current() : nil
    }
}

struct EmbeddedTailnetPanel: View {
    var select: ((TailDevice) -> Void)? = nil
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var status: TailStatus?
    @State private var enabled = false
    @State private var busy = false
    @State private var confirmLogout = false
    @State private var failure: String?
    @State private var refreshFailed = false
    @State private var search = ""
    @State private var revision = 0
    private let engine = EmbeddedTailnet.shared

    private var state: String {
        if !enabled { return tr("Disconnected") }
        if status?.running == true { return tr("Connected") }
        if status?.BackendState == "NeedsMachineAuth" { return tr("Waiting for device approval") }
        if status?.loginURL != nil { return tr("Sign in to Tailscale") }
        return tr("Connecting…")
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LabeledContent("Tailscale", value: state)
                    if let local = status?.local {
                        if let account = status?.account { Text(verbatim: account) }
                        Text(verbatim: ([local.name] + local.addresses).joined(separator: " · "))
                            .font(.caption).textSelection(.enabled)
                    }
                    if let url = status?.loginURL {
                        Link(tr("Sign in to Tailscale"), destination: url)
                    }
                    if busy { ProgressView() }
                    if let failure { Text(failure).foregroundStyle(.red) }
                    else if refreshFailed { Text(ClientError.tailUnavailable.localizedDescription).foregroundStyle(.red) }
                    Button(tr(enabled ? "Disconnect" : "Enable Tailscale")) {
                        perform(stop: enabled, logout: false)
                    }
                    if enabled && status?.running == true {
                        Button(tr("Sign out"), role: .destructive) { confirmLogout = true }
                            .confirmationDialog(tr("Sign out"), isPresented: $confirmLogout) {
                                Button(tr("Sign out"), role: .destructive) { perform(stop: true, logout: true) }
                            }
                    }
                } footer: {
                    Text(tr("KCSSH joins as a separate device. Sign in on each device."))
                }
                .disabled(busy)
                if let status, status.running {
                    Section(tr("Tailscale devices")) {
                        let rows = status.visible.filter {
                            search.isEmpty || $0.name.localizedCaseInsensitiveContains(search)
                                || $0.addresses.contains { $0.contains(search) }
                        }
                        if rows.isEmpty { Text(tr("No devices")).foregroundStyle(.secondary) }
                        ForEach(rows, id: \.address) { peer in
                            if let ip = peer.address {
                                HStack {
                                    VStack(alignment: .leading) {
                                        Text(verbatim: peer.name).font(.headline)
                                        Text(verbatim: ip).font(.caption.monospaced()).foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Text(tr(peer.Online == true ? "Online" : "Offline")).font(.caption)
                                        .foregroundStyle(peer.Online == true ? Color.green : Color.secondary)
                                    if let select {
                                        Button(tr("Select")) { select(TailDevice(name: peer.name, address: ip)) }
                                    }
                                }.textSelection(.enabled)
                            }
                        }
                    }
                }
            }
            .privacySensitive()
            .searchable(text: $search)
            .navigationTitle(tr("Built-in Tailscale"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button(tr("Close")) { dismiss() } }
                ToolbarItem(placement: .primaryAction) {
                    Button { revision += 1 } label: { Label(tr("Refresh"), systemImage: "arrow.clockwise") }
                }
            }
            .task(id: revision) {
                // AppKit-hosted SSH sheets can report .background even while visible.
                // On macOS the sheet's task lifetime controls polling.
                while !Task.isCancelled {
                    #if os(iOS)
                    guard phase == .active else { return }
                    #endif
                    if !busy { await refresh() }
                    do { try await Task.sleep(for: .seconds(3)) } catch { return }
                }
            }
            .onChange(of: phase) { _, next in if next == .active { revision += 1 } }
        }
        #if os(macOS)
        .frame(width: 480, height: 490)
        #endif
    }

    private func refresh() async {
        let active = await engine.enabled
        guard !Task.isCancelled, !busy else { return }
        enabled = active
        guard enabled else { status = nil; refreshFailed = false; return }
        do {
            let next = try await engine.status()
            guard !Task.isCancelled, !busy else { return }
            status = next
            refreshFailed = false
        } catch {
            guard !Task.isCancelled, !busy else { return }
            status = nil
            refreshFailed = true
        }
    }

    private func perform(stop: Bool, logout: Bool) {
        busy = true
        failure = nil
        refreshFailed = false
        Task {
            do {
                if stop { try await engine.stop(logout: logout) }
                else { try await engine.enable() }
            } catch { failure = ClientError.tailUnavailable.localizedDescription }
            busy = false
            revision += 1
        }
    }
}
