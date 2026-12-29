import SwiftUI
import CryptoKit
import UniformTypeIdentifiers
import CertificateKit
import SSHProtocolKit
import VaultKit

public extension View {
    func rsaCompatibilityAlert(isPresented: Binding<Bool>, cancel: @escaping () -> Void = {}, proceed: @escaping () -> Void) -> some View {
        alert(VaultKeysView.title, isPresented: isPresented) {
            Button(tr("Cancel"), role: .cancel, action: cancel)
            Button(tr("Continue"), action: proceed)
        } message: {
            Text(tr("Update KCSSH on all devices sharing this vault before adding RSA keys. Older versions cannot load any keys after sync."))
        }
    }
}

public struct VaultKeysView: View {
    static func certificateDetails(_ certificate: Certificate) -> String {
        var details = ["#\(certificate.serial)", String(fingerprint(certificate.data).suffix(8))]
        if let range = certificate.validityRange {
            func date(_ value: Date) -> String {
                value > .distantFuture ? "∞" : value.formatted(date: .numeric, time: .shortened)
            }
            details.append(date(range.lowerBound) + " – " + date(range.upperBound))
        }
        return details.joined(separator: " · ")
    }

    public static var conflictTitle: String { tr("Duplicate SSH keys") }
    public static var title: String { tr("SSH keys") }
    private let vault: VaultStore
    private let certificates: CertificateStore
    private let parse: (Data) async throws -> OpenSSHCertificate
    private let close: () -> Void

    public enum Mode: CaseIterable {
        case generate, privateKey, certificate

        public var title: String {
            switch self {
            case .generate: tr("New Key")
            case .privateKey: tr("Import private key")
            case .certificate: tr("Certificates")
            }
        }
    }

    private let created: ((String) -> Void)?
    @State private var mode: Mode
    @State private var algorithm = VaultAlgorithm.p384
    @State private var note = ""
    @State private var secretNote = ""
    @State private var usePassword = false
    @State private var pendingDigest: SHA256.Digest?
    @State private var loading = true
    @State private var password = ""
    @State private var confirmation = ""
    @State private var passphrase = ""
    @State private var name = ""
    @State private var file: URL?
    @State private var choosing = false
    @State private var failure: String?
    @State private var task: Task<Void, Never>?
    @State private var result: VaultEntry?
    @State private var removing: Certificate?
    @State private var confirmRSA = false
    @State private var resolving: VaultKeyConflict?
    @State private var confirmRemoval = false
    @Environment(\.scenePhase) private var phase
    @State private var revealed: (id: String, note: String)?
    @State private var tooLarge = false
    @State private var savedNotes = false

    public init(vault: VaultStore, certificates: CertificateStore, mode: Mode = .generate,
                created: ((String) -> Void)? = nil,
                parse: @escaping (Data) async throws -> OpenSSHCertificate, close: @escaping () -> Void) {
        _mode = State(initialValue: mode)
        self.created = created
        self.vault = vault
        self.certificates = certificates
        self.parse = parse
        self.close = close
    }

    private var entries: [VaultEntry] { vault.snapshot.entries }
    private var needsPassword: Bool { vault.snapshot.mode == .password || usePassword }

    private var canSave: Bool {
        guard !loading, task == nil, vault.lastError == nil else { return false }
        if !vault.snapshot.hasHeader { return password.count >= 12 && password.utf8.elementsEqual(confirmation.utf8) }
        if mode == .certificate { return file != nil && !entries.isEmpty }
        return !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && (!needsPassword || !password.isEmpty) &&
            (mode == .generate || file != nil)
    }

    public var body: some View {
        VStack(spacing: 0) {
            Label(Self.title, systemImage: "key").font(.headline).padding()
            Form {
                if loading {
                    ProgressView()
                } else if let error = vault.lastError {
                    Text(error).foregroundStyle(.red)
                } else if !vault.snapshot.hasHeader {
                    Section(tr("Create iCloud Vault")) {
                        Text(tr("If you created a vault on another device, cancel and wait for iCloud to sync."))
                        Text(tr("Use at least 12 characters."))
                        MasterPasswordField(tr("Vault password"), text: $password)
                        MasterPasswordField(tr("Repeat New Master Password"), text: $confirmation)
                    }
                } else if let resolving {
                    resolution(resolving)
                } else if let result {
                    Section {
                        Label(result.secret.name + " · " + result.algorithm.name, systemImage: "checkmark.circle")
                        publicKey(result.secret)
                    }
                } else {
                    ForEach(vault.snapshot.keyConflicts) { conflict in
                        Section(Self.conflictTitle) {
                            Text(conflict.duplicate.secret.fingerprint).font(.caption.monospaced())
                            Button(tr("Review duplicates")) {
                                clear()
                                resolving = conflict
                            }
                        }
                    }
                    controls
                    ForEach(entries) { entry in
                        Section(entry.secret.name + " · " + entry.algorithm.name) {
                            publicKey(entry.secret)
                            ForEach(certificates.certificates(for: entry.secret)) { certificate in
                                HStack {
                                    VStack(alignment: .leading, spacing: 4) {
                                        Label(certificate.keyID, systemImage: "checkmark.seal")
                                        Text(verbatim: Self.certificateDetails(certificate))
                                            .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                    Spacer()
                                    Button(tr("Delete"), role: .destructive) { removing = certificate }
                                        .buttonStyle(.borderless)
                                }
                            }
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .disabled(task != nil)
            if let failure { Text(failure).font(.callout).foregroundStyle(.red).padding(.horizontal) }
            HStack {
                Button(tr("Close"), action: close).keyboardShortcut(.cancelAction)
                Spacer()
                if task != nil { ProgressView().controlSize(.small) }
                if resolving != nil {
                    Button(tr("Cancel")) { clear(); resolving = nil }.disabled(task != nil)
                } else if result == nil && !loading {
                    Button(vault.snapshot.hasHeader ? tr("Save") : tr("Create iCloud Vault")) {
                        if vault.snapshot.needsRSAUpgradeWarning(addingRSA: mode == .generate && algorithm.isRSA) {
                            confirmRSA = true
                        } else { submit() }
                    }
                        .buttonStyle(.borderedProminent).disabled(!canSave)
                }
            }.padding()
        }
        .privacySensitive()
        .rsaCompatibilityAlert(isPresented: $confirmRSA, cancel: { pendingDigest = nil }) {
            submit(confirmedDigest: pendingDigest)
            pendingDigest = nil
        }
        .confirmationDialog(Self.conflictTitle, isPresented: $confirmRemoval, titleVisibility: .visible,
                            presenting: resolving) { conflict in
            Button(tr("Delete") + " · " + conflict.duplicate.secret.name + " · " + String(conflict.id.suffix(8)),
                   role: .destructive) { removeDuplicate(conflict) }
        } message: { _ in Text(removalWarning) }
        .task {
            await vault.reloadSecrets()
            certificates.reloadCertificates()
            // Retry cleanup if the previous Keychain write was interrupted.
            if vault.lastError == nil {
                do { try ClientStore().removeRetiredLinks(in: vault.snapshot) }
                catch { failure = error.localizedDescription }
            }
            loading = false
        }
        .onChange(of: phase) { _, phase in
            if phase != .active { revealed = nil; savedNotes = false }
        }
        .onChange(of: vault.snapshot.keyConflicts) { _, conflicts in
            if let resolving, !conflicts.contains(resolving) {
                self.resolving = nil
                clear()
            }
        }
        .task(id: revealed?.id) {
            guard revealed != nil else { return }
            do { try await Task.sleep(for: .seconds(30)) } catch { return }
            revealed = nil
        }
        .onDisappear { task?.cancel(); clear() }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.data]) { selection in
            guard case .success(let url) = selection else {
                if case .failure(let error) = selection { failure = error.localizedDescription }
                return
            }
            if name.isEmpty || name == file?.deletingPathExtension().lastPathComponent {
                name = url.deletingPathExtension().lastPathComponent
            }
            file = url
            passphrase = ""
            failure = nil
        }
        .confirmationDialog(tr("Delete") + " " + (removing?.keyID ?? "") + "?",
                            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            titleVisibility: .visible, presenting: removing) { certificate in
            Button(tr("Delete"), role: .destructive) {
                do { try certificates.delete(certificate: certificate) }
                catch { failure = error.localizedDescription }
            }
        } message: { certificate in
            Text(verbatim: Self.certificateDetails(certificate))
        }
    }

    private var removalWarning: String {
        if savedNotes {
            return tr("Signing is paused. Deleting the duplicate also removes its notes on all devices. Enable the remaining key again after resolving all duplicates.")
        }
        return tr("Notes will be merged before the duplicate is deleted on all devices. Enable the remaining key again after resolving all duplicates.")
    }

    @ViewBuilder private func resolution(_ conflict: VaultKeyConflict) -> some View {
        Section(Self.conflictTitle) {
            Text(removalWarning)
            Text(conflict.retained.secret.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
        }
        ForEach([conflict.retained, conflict.duplicate]) { entry in
            Section(entry.id == conflict.id ? tr("Delete") : tr("Keep")) {
                Text(verbatim: entry.secret.name).font(.headline)
                Text(verbatim: String(entry.id.suffix(32))).font(.caption.monospaced())
                if !entry.note.isEmpty { Text(verbatim: entry.note) }
                if entry.hasSecretNote {
                    if let revealed, revealed.id == entry.id {
                        Text(verbatim: revealed.note).privacySensitive().textSelection(.enabled)
                    } else {
                        Label(tr("Contains a private note"), systemImage: "lock")
                    }
                }
            }
        }
        Section {
            if vault.snapshot.mode == .password {
                MasterPasswordField(tr("Vault password"), text: $password)
            }
            ForEach([conflict.retained, conflict.duplicate].filter(\.hasSecretNote)) { entry in
                let label = entry.id == conflict.id ? tr("Delete") : tr("Keep")
                Button(tr("Show private note") + " · " + label + " · " + String(entry.id.suffix(8))) {
                    revealNote(conflict, entry: entry)
                }.disabled(vault.snapshot.mode == .password && password.isEmpty)
            }
            if tooLarge {
                Toggle(tr("I saved the duplicate’s notes separately. Delete without merging."), isOn: $savedNotes)
                    .disabled(conflict.duplicate.hasSecretNote && revealed?.id != conflict.id && !savedNotes)
            }
            Button(tr("Delete"), role: .destructive) { confirmRemoval = true }
                .disabled((vault.snapshot.mode == .password && password.isEmpty) ||
                          (tooLarge && !savedNotes) || !vault.snapshot.keyConflicts.contains(conflict))
        }
    }

    private func revealNote(_ conflict: VaultKeyConflict, entry: VaultEntry) {
        guard task == nil else { return }
        revealed = nil
        failure = nil
        task = Task {
            defer { password = ""; task = nil }
            do {
                let output = try await vault.perform(.revealConflictNote(conflict, id: entry.id),
                                                     password: password.isEmpty ? nil : password)
                try Task.checkCancellation()
                guard case .note(let note) = output, resolving == conflict, phase != .background else { return }
                revealed = (entry.id, note)
            } catch { failure = error.localizedDescription }
        }
    }

    private func removeDuplicate(_ conflict: VaultKeyConflict) {
        guard task == nil else { return }
        failure = nil
        task = Task {
            defer { password = ""; task = nil }
            do {
                try await vault.perform(.removeDuplicate(conflict, mergeNotes: !savedNotes),
                                        password: password.isEmpty ? nil : password)
                resolving = nil
                clear()
                try ClientStore().removeRetiredLinks(in: vault.snapshot)
            } catch {
                tooLarge = error as? VaultError == .tooLarge
                failure = error.localizedDescription
            }
        }
    }

    private func publicKey(_ key: VaultSecret) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(key.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
            Text(key.openSSH).font(.caption.monospaced()).lineLimit(3).textSelection(.enabled)
            Button(tr("Copy Public Key"), systemImage: "doc.on.doc") {
                #if os(macOS)
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(key.openSSH, forType: .string)
                #else
                UIPasteboard.general.string = key.openSSH
                #endif
            }.buttonStyle(.borderless)
        }
    }

    @ViewBuilder private var controls: some View {
        Section {
            Picker(Self.title, selection: $mode) {
                ForEach(Mode.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .labelsHidden().pickerStyle(.segmented)
            .onChange(of: mode) { clear() }
            if mode != .generate {
                Button { choosing = true } label: {
                    Label(file?.lastPathComponent ?? tr("Choose file"), systemImage: "doc")
                }
            }
            if mode == .certificate {
                Text(tr("Select a matching SSH user certificate (*-cert.pub) for this device."))
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                if mode == .generate {
                    Picker(tr("Algorithm"), selection: $algorithm) {
                        ForEach(VaultAlgorithm.allCases, id: \.self) { Text($0.name).tag($0) }
                    }
                } else {
                    Text(verbatim: "Ed25519 · ECDSA P-384 · RSA 2048 / 3072 / 4096")
                        .font(.caption).foregroundStyle(.secondary)
                    Text(verbatim: "OpenSSH · PEM (PKCS#1 / SEC1 / PKCS#8)").font(.caption)
                    MasterPasswordField(tr("Key passphrase (optional)"), text: $passphrase)
                }
                TextField(tr("Name"), text: $name)
                TextField(tr("Plaintext Note (Optional)"), text: $note, axis: .vertical).lineLimit(2...5)
                Text(tr("Visible while the vault is locked. Put sensitive information in the secret note. Each note is limited to 1024 bytes."))
                    .font(.caption).foregroundStyle(.secondary)
                TextField(tr("Secret Note (Optional)"), text: $secretNote, axis: .vertical)
                    .lineLimit(2...5).privacySensitive().autocorrectionDisabled().writingToolsBehavior(.disabled)
                if needsPassword {
                    MasterPasswordField(tr("Vault password"), text: $password)
                } else {
                    Button(tr("Use Master Password Instead")) { usePassword = true }
                }
                Text(tr("iCloud Keychain · Encrypted Sync")).font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func clear() {
        revealed = nil
        savedNotes = false
        tooLarge = false
        file = nil
        pendingDigest = nil
        note = ""
        secretNote = ""
        usePassword = false
        passphrase = ""
        password = ""
        confirmation = ""
        name = ""
        failure = nil
    }

    @concurrent private static func read(_ url: URL) async throws -> Data {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var error: NSError?
        var result: Result<Data, any Error>?
        unsafe NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &error) { local in
            result = Result {
                let values = try local.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
                guard values.isRegularFile == true, let size = values.fileSize, (1...32768).contains(size)
                else { throw VaultError.invalid }
                let handle = try FileHandle(forReadingFrom: local)
                defer { try? handle.close() }
                guard let data = try handle.read(upToCount: size + 1), data.count == size else { throw VaultError.invalid }
                return data
            }
        }
        if let error { throw error }
        guard let result else { throw VaultError.invalid }
        return try result.get()
    }

    private func submit(confirmedDigest: SHA256.Digest? = nil) {
        guard canSave else { return }
        failure = nil
        task = Task {
            defer { task = nil }
            do {
                if !vault.snapshot.hasHeader {
                    try await vault.perform(.initialize(password))
                    clear()
                    return
                }
                let before = Set(entries.map(\.id))
                let unlock = needsPassword ? password : nil
                switch mode {
                case .generate:
                    try await vault.perform(.create(name, note, secretNote, algorithm), password: unlock)
                case .privateKey:
                    guard let file else { throw VaultError.invalid }
                    var bytes = try await Self.read(file)
                    defer { bytes.resetBytes(in: bytes.indices) }
                    try Task.checkCancellation()
                    if let confirmedDigest, SHA256.hash(data: bytes) != confirmedDigest { throw VaultError.conflict }
                    let allowRSA = confirmedDigest != nil || !vault.snapshot.needsRSAUpgradeWarning(addingRSA: true)
                    do {
                        try await vault.perform(.importPrivateKey(name: name, file: bytes, passphrase: passphrase,
                            note: note, secretNote: secretNote, allowRSA: allowRSA), password: unlock)
                    } catch is RSAConfirmationRequired {
                        try Task.checkCancellation()
                        // Bind confirmation to this file without retaining private key bytes in view state.
                        pendingDigest = SHA256.hash(data: bytes)
                        confirmRSA = true
                        return
                    }
                case .certificate:
                    guard let file else { throw VaultError.invalid }
                    let bytes = try await Self.read(file)
                    let cert = try await parse(bytes)
                    try Task.checkCancellation()
                    guard cert.validityRange?.contains(Date()) == true,
                          let entry = entries.first(where: { cert.matches($0.secret) })
                    else { throw VaultError.invalid }
                    try certificates.save(certificate: Certificate(openSSHCertificate: cert, rawData: bytes))
                    result = entry
                }
                try Task.checkCancellation()
                if mode != .certificate {
                    let added = entries.filter { !before.contains($0.id) && $0.secret.name == name }
                    guard added.count == 1, let entry = added.first else { throw VaultError.conflict }
                    result = entry
                    created?(entry.id)
                }
                clear()
            } catch {
                if mode == .certificate {
                    failure = tr("Certificate import failed. Check the selected .pub file.")
                } else if mode == .privateKey, error as? VaultError == .invalid {
                    failure = tr("Check the SSH private key and its passphrase.")
                } else { failure = error.localizedDescription }
            }
        }
    }
}
