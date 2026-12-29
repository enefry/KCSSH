import Foundation
import VaultKit
#if os(iOS)
import CryptoKit
import LocalAuthentication
#endif
import SwiftUI
import GhosttyTerminal
import Synchronization

@MainActor @Observable
final class Prompts {
    struct Request: Identifiable {
        enum Kind { case trust, password, vault, interactive, forward }
        let id: UUID
        let kind: Kind
        let text: String
        let question: String?
        let answer: CheckedContinuation<VaultStore.TerminalPassword, Error>
    }
    private var closed = false

    func close() {
        closed = true
        cancelAll()
    }

    private(set) var requests: [Request] = []

    func ask(_ kind: Request.Kind, _ text: String) async throws -> String {
        try await enqueue(kind, text).value
    }

    func askVault(_ text: String) async throws -> VaultStore.TerminalPassword {
        try await enqueue(.vault, text)
    }

    func askInteractive(_ question: String, server: Server) async throws -> String {
        try await enqueue(.interactive, server.address, question: question).value
    }

    private func enqueue(_ kind: Request.Kind, _ text: String, question: String? = nil) async throws -> VaultStore.TerminalPassword {
        guard !closed else { throw CancellationError() }
        try Task.checkCancellation()
        let id = UUID()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                requests.append(Request(id: id, kind: kind, text: text, question: question, answer: continuation))
            }
        } onCancel: {
            Task { @MainActor [weak self] in self?.finish(id, nil) }
        }
    }

    func finish(_ id: UUID, _ value: String?, enroll: Bool = false) {
        guard let index = requests.firstIndex(where: { $0.id == id }) else { return }
        let request = requests.remove(at: index)
        if let value { request.answer.resume(returning: .init(value, enroll: request.kind == .vault && enroll)) }
        else { request.answer.resume(throwing: CancellationError()) }
    }

    func cancelSecrets() {
        let secretIDs = requests.filter { $0.kind != .trust }.map(\.id)
        for id in secretIDs { finish(id, nil) }
    }

    func cancelAll() {
        let allIDs = requests.map(\.id)
        for id in allIDs { finish(id, nil) }
    }
}

@MainActor @Observable
final class TerminalTab: Identifiable {
    let id = UUID()
    let server: Server
    let manual: Bool
    let view = TerminalViewState(controller: TerminalColors.shared.controller)
    enum Status: Equatable {
        case connecting, connected, failed(String), disconnected(String)
    }
    var status = Status.connecting {
        didSet { onStatusChange?() }
    }
    @ObservationIgnored var onStatusChange: (() -> Void)?
    var connected: Bool { status == .connected }
    var error: String? {
        switch status {
        case .failed(let reason), .disconnected(let reason): reason
        case .connecting, .connected: nil
        }
    }
    var onRequestClose: (() -> Void)?
    private var transport: Transport?
    private var io: InMemoryTerminalSession?

    func refreshConnection() { transport?.requestProbe() }

    init(_ server: Server, manual: Bool) {
        self.server = server
        self.manual = manual
        // A compact split view can dismantle and later recreate the detail.
        // Ghostty owns scrollback on its platform view, not TerminalViewState.
        #if os(macOS)
        let surface = SSHMacTerminalView(frame: .zero)
        #else
        let surface = TerminalView(frame: .zero)
        #endif
        view.makePlatformView = { surface }
    }

    func start(_ keys: KeyProvider, prompts: Prompts, store: ClientStore, route: SSHRoute) {
        let manualTarget = manual ? server.id : nil
        // Ghostty callbacks already have an order. Forward directly without
        // scheduling an independent main-actor task for every input fragment.
        let input = Mutex<Transport?>(nil)
        let backend = InMemoryTerminalSession(write: { data in
            input.withLock { $0 }?.send(data)
        }, resize: { size in
            input.withLock { $0 }?.resize(columns: size.columns, rows: size.rows)
        }, suppressesPixelOnlyResizes: true)
        let channel = Transport(route: route, output: { [weak backend] data in
            backend?.receive(data)
        }, outputPaused: { [weak backend] in
            (backend?.pendingOutputByteCount ?? 0) >= 512 * 1024
        }, forwarding: manual ? nil : sshForwarding(keys, prompts, store, server: server),
           authenticate: sshAuthentication(keys, prompts, store, route: route, manualTarget: manualTarget))
        input.withLock { $0 = channel }
        transport = channel
        io = backend
        view.configuration = TerminalSurfaceOptions(backend: .inMemory(backend))
        // Allow user-initiated pastes (including multi-line), deny remote OSC 52 clipboard reads/writes.
        view.onClipboardConfirmationRequest = { $0.respond(allow: $0.kind == .paste) }
        view.onOpenURL = { _, _ in true }
        view.onClose = { [weak self] _ in self?.onRequestClose?() }
        channel.start { [weak self] in
            self?.status = .connected
            if self?.view.isSurfaceVisible == true { self?.view.requestFocus() }
        } ended: { [weak self] result in
            self?.finish(result)
        }
    }

    func finish(_ result: Transport.ShellEnd) {
        switch result {
        case .exited(0):
            onRequestClose?()
        case .exited(let code):
            status = .disconnected(tr("Exit code") + " " + String(code))
        case .disconnected(let message):
            status = connected ? .disconnected(message) : .failed(message)
        }
    }

    func close() { transport?.stop() }
    isolated deinit { transport?.stop() }
}

struct PromptView: View {
    @Environment(\.scenePhase) private var phase
    let request: Prompts.Request
    let prompts: Prompts
    @State private var value = ""
    @State private var enroll = false
    #if os(iOS)
    @State private var canEnroll = false
    #endif
    @FocusState private var focused: Bool

    var body: some View {
        #if os(iOS)
        if request.kind == .vault || request.kind == .interactive {
            ScrollView { form }
                .scrollBounceBehavior(.basedOnSize)
                .scrollDismissesKeyboard(.interactively)
                .presentationDetents([.large])
                .interactiveDismissDisabled()
                .onAppear {
                    if request.kind == .vault, SecureEnclave.isAvailable {
                        canEnroll = unsafe LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
                    }
                }
        } else {
            form.presentationDetents([.medium, .large])
        }
        #else
        form.frame(width: 440)
        #endif
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(tr(request.kind == .trust ? "Verify server fingerprint" :
                        request.kind == .vault ? "Vault password" :
                        request.kind == .forward ? "SSH agent forwarding" :
                        request.kind == .interactive ? "SSH interactive verification" : "SSH password"),
                  systemImage: request.kind == .trust ? "checkmark.shield" : "lock")
                .font(.headline)
            Text(verbatim: request.text).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            if let question = request.question {
                if !question.isEmpty {
                    ScrollView {
                        Text(verbatim: question).frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
                    }.frame(maxHeight: 150)
                }
                Text(tr("Your response goes to this server. Never enter your vault password."))
                    .font(.callout).foregroundStyle(.secondary)
            }
            if request.kind == .vault {
                MasterPasswordField(tr("Vault password"), text: $value, autofocus: true)
                    .textFieldStyle(.roundedBorder)
                #if os(iOS)
                if canEnroll {
                    Toggle(tr("Unlock the vault with Face ID or Touch ID on this device"), isOn: $enroll)
                        .font(.callout)
                }
                #endif
            } else if request.kind == .password || request.kind == .interactive {
                SecureField(tr(request.kind == .interactive ? "Response" : "Password"), text: $value)
                    .textFieldStyle(.roundedBorder).focused($focused)
                    .onAppear { focused = true }
            }
            HStack {
                Spacer()
                Button(tr("Cancel"), role: .cancel) {
                    value = ""
                    prompts.finish(request.id, nil)
                }.keyboardShortcut(.cancelAction)
                Button(tr(request.kind == .trust ? "Trust" : request.kind == .forward ? "Allow once" : "Continue")) {
                    let submitted = value
                    value = ""
                    prompts.finish(request.id, submitted, enroll: enroll)
                }.buttonStyle(.borderedProminent).disabled(request.kind != .trust && request.kind != .forward && value.isEmpty)
                    .keyboardShortcut(request.kind == .forward ? nil : .defaultAction)
            }
        }
        .padding(24)
        .privacySensitive()
        .onDisappear { value = "" }
        #if os(iOS)
        .onChange(of: phase) { _, next in if next == .background { value = "" } }
        #endif
        .interactiveDismissDisabled()
    }
}

@MainActor
func sshAuthentication(_ keys: KeyProvider, _ prompts: Prompts, _ store: ClientStore,
                       route: SSHRoute, manualTarget: UUID? = nil) -> @Sendable (Server, Data) async throws -> Transport.Credential {
    return { server, hostKey in
        let manual = server.id == manualTarget
        try store.requireCurrent(server)
        if try !store.trusted(server, key: hostKey) {
            _ = try await prompts.ask(.trust, server.address + "\n\n" + fingerprint(hostKey))
            try Task.checkCancellation()
            try store.requireCurrent(server)
            try store.trust(server, key: hostKey)
        }
        try Task.checkCancellation()
        if manual || server.authentication == .password {
            if !manual, try store.hasPassword(server) {
                return .password(try await store.password(server, hostKey: hostKey))
            }
            let password = try await prompts.ask(.password, server.address)
            try Task.checkCancellation()
            try store.requireCurrent(server)
            guard try store.trusted(server, key: hostKey) else { throw ClientError.conflict }
            return .password(Data(password.utf8))
        }
        let local = route.localKeys[server.id]
        guard try store.local(server) == local else { throw ClientError.conflict }
        guard let chosen = server.chosenKey(local: local) else { throw ClientError.unavailable }
        let matching = try await keys.list().filter { $0.id == chosen }
        guard matching.count == 1, let identity = matching.first else { throw ClientError.unavailable }
        let credential = try await keys.credential(identity, server: server) { reason in
            #if os(iOS)
            if let digest = keys.vault.snapshot.headerDigest {
                return try await prompts.askVault(reason + "\n" + VaultPasswordCheck.versionLabel(digest))
            }
            #endif
            return try await prompts.askVault(reason)
        }
        try Task.checkCancellation()
        try store.requireCurrent(server)
        guard try store.trusted(server, key: hostKey),
              server.chosenKey(local: try store.local(server)) == chosen else { throw ClientError.conflict }
        if case .key(let blob, _, let sign) = credential {
            @Sendable func validate() throws {
                try Task.checkCancellation()
                try store.requireCurrent(server)
                guard try store.trusted(server, key: hostKey),
                      server.chosenKey(local: try store.local(server)) == chosen else { throw ClientError.conflict }
            }
            let challenge = Transport.Challenge { question in
                try validate()
                let response = try await prompts.askInteractive(question, server: server)
                try validate()
                return response
            }
            return .key(blob, challenge: challenge) { message, proof in
                let signature = try await sign(message, proof)
                try validate()
                return signature
            }
        }
        return credential
    }
}

@MainActor
private func sshForwarding(_ keys: KeyProvider, _ prompts: Prompts, _ store: ClientStore,
                           server: Server) -> Transport.Forwarding {
    Transport.Forwarding { hostKey in
        guard server.authentication == .key, let selected = try store.forwardedKey(server) else { return nil }
        @Sendable func validate() throws {
            try Task.checkCancellation()
            try store.requireCurrent(server)
            guard try store.trusted(server, key: hostKey), try store.forwardedKey(server) == selected else {
                throw ClientError.conflict
            }
        }
        try validate()
        let matches = try await keys.list().filter { $0.id == selected }
        guard matches.count == 1, let identity = matches.first else { throw ClientError.unavailable }
        let credential = try await keys.credential(identity, server: server) { reason in
            try await prompts.askVault(reason)
        }
        guard case .key(let blob, _, let sign) = credential else { throw ClientError.unavailable }
        try validate()
        return ForwardedIdentity(blob: blob, validate: validate) { message, user in
            #if os(iOS)
            // iOS has no desktop authorization window. Require a separate
            // one-shot decision even when local vault access is still active.
            let text = [server.address, selected, tr("Unverified SSH destination") + " · " + user].joined(separator: "\n")
            _ = try await prompts.ask(.forward, text)
            #endif
            try validate()
            // The Mac agent treats an unbound SSH login as a one-time request.
            return try await sign(message, nil)
        }
    }
}
