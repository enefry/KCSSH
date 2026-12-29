import Foundation
import CryptoKit
import Observation
import SecretKit
import LocalAuthentication

/// Import detected the first RSA key in a shared vault. No record has been written.
public struct RSAConfirmationRequired: Error {}

// LAContext has reference semantics. Only one biometric evaluation may own it at a time.
struct AuthenticationReference: @unchecked Sendable { let value: LAContext }

struct AgentDeviceAuthentication {
    var evaluate: @MainActor (LAContext, LAPolicy, String) async throws -> Bool = { context, policy, reason in
        try await context.evaluatePolicy(policy, localizedReason: reason)
    }
    var biometryState: @MainActor () -> Data? = {
        let probe = LAContext()
        defer { probe.invalidate() }
        guard unsafe probe.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return nil }
        if #available(macOS 15, iOS 18, *) { return probe.domainState.biometry.stateHash }
        return nil
    }
}

struct TerminalBiometrics: Sendable {
    var evaluate: @MainActor @Sendable (LAContext, String) async throws -> Bool = { context, reason in
        try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
    }
    var makeKey: DeviceWrap.KeyFactory = DeviceWrap.makeKey
}

/// The management window and signing service share one instance in the login item.
/// No API returns a private key, password or vault root to another process.
@Observable @MainActor public final class VaultStore: SecretStore {
    public let id = UUID()
    public var name: String { String(appLocalized: .workspaceIcloud) }
    public var isAvailable: Bool { lastError == nil }
    public private(set) var snapshot = VaultSnapshot.empty
    public private(set) var lastError: String?
    public private(set) var secrets: [VaultSecret] = []
    // Names are cached by the verified revision, never by display text or UUID alone.
    public private(set) var groupNames: [GroupRevision: String] = [:]
    public var onGroupSync: ((GroupSync) -> Bool)?
    public private(set) var groupSyncError: String?
    public var onKeysRevoked: (([VaultSecret]) -> Void)?
    public var onInvalidated: (() -> Void)?
    #if os(macOS)
    public var prepareVaultRetirement: ((String) throws -> @MainActor () throws -> Void)?

    public func rebuildPlan() async throws -> VaultRebuildPlan {
        guard operation == nil else { throw VaultError.busy }
        return try await repository.rebuildPlan(expected: requireHeader())
    }
    #endif
    public var requestPassword: ((String) async throws -> String)?
    public var agentSigningAllowed: @MainActor () -> Bool = { true }
    private let repository: VaultRepository
    private var version = UUID()
    private var pendingManagement: LAContext?
    private var operation: Task<ManagementOutput?, any Error>?
    public private(set) var enrollmentWarning: String?
    private var refreshID = UUID()

    private final class SigningAccess {
        let id: String
        let digest: Data
        let field: SymmetricKey
        let deviceDigest: Data?
        let biometryState: Data?
        init(secret: VaultSecret, field: SymmetricKey, deviceDigest: Data?, biometryState: Data?) {
            id = secret.id
            digest = secret.revisionDigest
            self.field = field
            self.deviceDigest = deviceDigest
            self.biometryState = biometryState
        }
    }
    private let signingAccess = NSMapTable<LAContext, SigningAccess>(keyOptions: [.weakMemory, .objectPointerPersonality],
                                                                    valueOptions: .strongMemory)
    private let terminalBiometrics: TerminalBiometrics
    private let agentAuthentication: AgentDeviceAuthentication

    public convenience init() { self.init(storage: SystemVaultStorage()) }

    init(storage: any VaultStorage, terminalBiometrics: TerminalBiometrics = .init(),
         agentAuthentication: AgentDeviceAuthentication = .init()) {
        repository = VaultRepository(storage: storage)
        self.terminalBiometrics = terminalBiometrics
        self.agentAuthentication = agentAuthentication
    }

    package func passwordCheckDigest() async throws -> Data {
        try await repository.passwordCheckDigest()
    }

    package func verifyPassword(_ password: String, expected: Data) async throws {
        guard operation == nil else { throw VaultError.busy }
        let generation = version
        try await repository.verifyPassword(password, expected: expected)
        try Task.checkCancellation()
        guard generation == version else { throw VaultError.revoked }
    }

    public func lock() {
        lock(preservingSigningAccessFor: [])
    }

    public func lock(preservingSigningAccessFor retained: Set<ObjectIdentifier>) {
        version = UUID()
        operation?.cancel()
        pendingManagement?.invalidate()
        pendingManagement = nil
        groupNames.removeAll()
        // Management, single-use approvals and undelivered requests never survive a pause.
        if retained.isEmpty {
            signingAccess.removeAllObjects()
        } else {
            for case let context as LAContext in signingAccess.keyEnumerator().allObjects
                where !retained.contains(ObjectIdentifier(context)) {
                invalidate(context)
            }
        }
    }

    public func invalidate(_ context: LAContext) {
        signingAccess.removeObject(forKey: context)
    }

    private func revoke(_ removed: [VaultSecret]) {
        guard !removed.isEmpty else { return }
        let ids = Set(removed.map(\.id))
        for case let context as LAContext in signingAccess.keyEnumerator().allObjects {
            if let access = signingAccess.object(forKey: context), ids.contains(access.id) {
                signingAccess.removeObject(forKey: context)
                context.invalidate()
            }
        }
        if let onKeysRevoked { onKeysRevoked(removed) }
        else { onInvalidated?() }
    }

    private func withdraw(_ secret: VaultSecret) {
        secrets.removeAll { $0.id == secret.id }
        revoke([secret])
        NotificationCenter.default.post(name: .secretStoreReloaded, object: self)
    }

    private func requireHeader() throws -> Data {
        guard lastError == nil, let digest = snapshot.headerDigest else { throw VaultError.missing }
        return digest
    }

    private var completedRefresh: UUID?

    public func refreshForResume() async -> Bool {
        guard operation == nil else { return false }
        let previous = completedRefresh
        await reloadSecrets()
        return lastError == nil && completedRefresh != previous && completedRefresh == refreshID
    }

    public func reloadSecrets() async {
        await reloadSecrets(afterTerminalEnrollment: false)
    }

    private func reloadSecrets(afterTerminalEnrollment: Bool) async {
        // A snapshot taken between enabling keys and optional enrollment would
        // interpret our own change as a remote revocation and cancel the prompt.
        // Each signing operation still checks current storage independently.
        guard operation == nil else { return }
        let request = UUID()
        refreshID = request
        let original = snapshot
        let recovering = lastError != nil
        let old = secrets
        do {
            let next = try await repository.snapshot()
            guard refreshID == request else { return }
            if let digest = next.headerDigest, onGroupSync != nil {
                let generation = version
                do {
                    let changes = try await repository.groups(expected: digest)
                    guard request == refreshID, version == generation else { return }
                    if onGroupSync?(changes) == true {
                        try await repository.acknowledgeGroups(changes)
                        guard request == refreshID, version == generation else { return }
                    }
                    groupSyncError = nil
                } catch {
                    guard request == refreshID, version == generation else { return }
                    groupSyncError = error.localizedDescription
                }
            }
            completedRefresh = request
            snapshot = next
            lastError = nil
            secrets = next.entries.filter(\.enabled).map(\.secret)
        } catch {
            guard refreshID == request else { return }
            lastError = error.localizedDescription
            secrets = []
        }
        // Only the terminal's own successful enrollment may finish its in-flight signature.
        let enrolled = afterTerminalEnrollment && original.mode == .password && snapshot.mode == .currentBiometrics
        if original.headerDigest != snapshot.headerDigest ||
            (!enrolled && (original.mode != snapshot.mode || original.deviceDigest != snapshot.deviceDigest)) || lastError != nil {
            lock()
            onInvalidated?()
        } else {
            revoke(old.filter { !secrets.contains($0) })
        }
        // During a failed read the Agent exposes no identities, but leaves files
        // intact. Reconcile files on recovery even when the result is still empty.
        if lastError == nil, old != secrets || recovering {
            NotificationCenter.default.post(name: .secretStoreReloaded, object: self)
        }
    }

    public enum ManagementOutput: Sendable {
        case note(String)
        case backup(KeyBackup)
        case batchBackup(KeyBatchBackup)
        case restoredCount(Int)
    }

    public enum Command: Sendable {
        case backup(VaultSecret, password: String)
        case backupBatch([VaultSecret])
        case restoreBatch(KeyBatchBackup, sourcePassword: String, confirmedFingerprints: [String])
        case restore(KeyBackup, password: String, confirmedFingerprint: String)
        case initialize(String)
        #if os(macOS)
        case rebuild(VaultRebuildPlan, newPassword: String)
        #endif
        case changePassword(String, String)
        case remember(DeviceMode, String)
        case forget
        case create(String, String, String, VaultAlgorithm)
        case importPrivateKey(name: String, file: Data, passphrase: String, note: String = "",
                              secretNote: String = "", allowRSA: Bool = true)
        case enable([VaultSecret])
        case disable(VaultSecret)
        case edit(VaultSecret, String, String, String?)
        case reveal(VaultSecret)
        case delete(VaultSecret)
        case revealConflictNote(VaultKeyConflict, id: String)
        case removeDuplicate(VaultKeyConflict, mergeNotes: Bool = true)
        case retryDeletions
        case revealGroups([GroupRevision])
        case resolveGroup(GroupRevision, GroupRevision, name: String?, members: [VaultSecret], preserving: Set<PolicyKey> = [])
        case saveGroup(name: String?, members: [VaultSecret], replacing: GroupRevision?, preserving: Set<PolicyKey> = [])
        case mergeGroup(base: GroupRevision, local: GroupRevision, remote: GroupRevision)
    }

    private func authenticate(_ context: LAContext, reason: String, biometric: Bool = false) async throws {
        let policy: LAPolicy = biometric ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
        guard try await context.evaluatePolicy(policy, localizedReason: reason) else { throw VaultError.revoked }
    }

    @discardableResult
    public func perform(_ command: Command, password: String? = nil,
                        rememberOnSuccess: DeviceMode? = nil) async throws -> ManagementOutput? {
        guard operation == nil else { throw VaultError.busy }
        try Task.checkCancellation()
        enrollmentWarning = nil
        let revoking: Bool
        switch command {
        case .disable(let secret):
            guard rememberOnSuccess == nil else { throw VaultError.invalid }
            revoking = true
            withdraw(secret)
        case .forget:
            guard rememberOnSuccess == nil else { throw VaultError.invalid }
            revoking = true
            lock()
            onInvalidated?()
        case .initialize, .enable:
            guard rememberOnSuccess != .password else { throw VaultError.invalid }
            revoking = false
        default:
            guard rememberOnSuccess == nil else { throw VaultError.invalid }
            revoking = false
        }
        refreshID = UUID()
        let before = version
        let work = Task { try await apply(command, password: password, rememberOnSuccess: rememberOnSuccess) }
        operation = work
        // Revocation immediately closes the editor via onInvalidated. Its
        // disappearance must not cancel the requested device-only removal.
        let result = await withTaskCancellationHandler {
            await work.result
        } onCancel: { if !revoking { work.cancel() } }
        operation = nil
        switch command {
        case .reveal, .revealConflictNote, .backup, .backupBatch:
            try Task.checkCancellation()
            guard before == version else { throw VaultError.revoked }
            return try result.get()
        default: break
        }
        // A partially completed change must be reflected even if a later device-only write failed.
        await reloadSecrets()
        return try result.get()
    }

    private func apply(_ command: Command, password: String?, rememberOnSuccess: DeviceMode?) async throws -> ManagementOutput? {
        if case .forget = command {
            try await repository.forget()
            return nil
        }
        if case .disable(let secret) = command {
            try await repository.disable(secret)
            return nil
        }
        try Task.checkCancellation()
        let context = LAContext()
        let generation = version
        pendingManagement = context
        defer {
            if pendingManagement === context {
                pendingManagement = nil
                context.invalidate()
            }
        }
        func check() throws {
            try Task.checkCancellation()
            guard version == generation else { throw VaultError.revoked }
        }
        func enroll(_ mode: DeviceMode, expected: Data, password: String) async throws {
            try check()
            try await authenticate(context, reason: String(appLocalized: .vaultReasonQuick), biometric: mode == .currentBiometrics)
            try check()
            try await repository.enroll(mode, expected: expected, password: password, context: AuthenticationReference(value: context))
        }
        func offerEnrollment(_ password: String, expected: Data) async {
            guard let mode = rememberOnSuccess else { return }
            do { try await enroll(mode, expected: expected, password: password) }
            catch { enrollmentWarning = String(appLocalized: .vaultEnrollmentWarning) }
        }
        switch command {
        case .initialize(let password):
            let expected = try await repository.initialize(password: password)
            await offerEnrollment(password, expected: expected)
        #if os(macOS)
        case .rebuild(let plan, let newPassword):
            guard try requireHeader() == plan.header else { throw VaultError.conflict }
            let fresh = try await repository.prepareRebuild(password: newPassword)
            try check()
            try await authenticate(context, reason: String(appLocalized: .vaultRebuild),
                                   biometric: password == nil && snapshot.mode == .currentBiometrics)
            try check()
            let master = try await repository.unlock(expected: plan.header, password: password,
                                                       context: AuthenticationReference(value: context))
            try check()
            let retirePolicy = try prepareVaultRetirement?(plan.vault)
            try await repository.clearForRebuild(plan, master: master)
            do {
                try retirePolicy?()
                _ = try await repository.install(fresh)
            } catch { throw VaultError.rebuildIncomplete }
        #endif
        case .remember(let mode, let password):
            try await enroll(mode, expected: requireHeader(), password: password)
        case .changePassword(let old, let new):
            let expected = try requireHeader()
            try await authenticate(context, reason: String(appLocalized: .vaultReasonPassword))
            try check()
            try await repository.changePassword(expected: expected, old: old, new: new)
        default:
            let expected = try requireHeader()
            let reason: String
            switch command {
            case .backup(let key, let passphrase):
                guard let password, password != passphrase, passphrase.count >= 12, passphrase.utf8.count <= 1024
                else { throw VaultError.backupPassword }
                reason = String(appLocalized: .vaultReasonBackup(fingerprint: key.fingerprint))
            case .backupBatch(let selected):
                guard let password, !password.isEmpty else { throw VaultError.locked }
                reason = String(appLocalized: .vaultReasonBackup(fingerprint: "iCloud × \(selected.count)"))
            case .restore, .restoreBatch:
                guard let password, !password.isEmpty else { throw VaultError.locked }
                reason = String(appLocalized: .vaultReasonRestore)
            case .reveal, .revealConflictNote: reason = String(appLocalized: .vaultReveal)
            case .retryDeletions: reason = String(appLocalized: .vaultReasonCleanup)
            case .delete, .removeDuplicate: reason = String(appLocalized: .vaultReasonDelete)
            case .enable: reason = String(appLocalized: .vaultReasonEnable)
            case .edit, .saveGroup, .mergeGroup, .resolveGroup, .revealGroups: reason = String(appLocalized: .vaultReasonEdit)
            default: reason = String(appLocalized: .vaultReasonCreate)
            }
            let passwordConfirms: Bool = switch command {
            case .create, .importPrivateKey, .enable: password != nil
            default: false
            }
            if !passwordConfirms {
                try await authenticate(context, reason: reason, biometric: password == nil && snapshot.mode == .currentBiometrics)
            }
            try check()
            if case .backupBatch(let selected) = command {
                guard let password else { throw VaultError.locked }
                let archive = try await repository.backupBatch(selected, expected: expected, password: password)
                try check()
                return .batchBackup(archive)
            }
            let master = try await repository.unlock(expected: expected, password: password, context: AuthenticationReference(value: context))
            try check()
            switch command {
            case .importPrivateKey(let name, let file, let passphrase, let note, let secretNote, let allowRSA):
                try await repository.importPrivateKey(master, expected: expected, name: name, file: file,
                    passphrase: passphrase, note: note, secretNote: secretNote, allowRSA: allowRSA)
            case .create(let name, let note, let privateNote, let algorithm):
                try await repository.create(master, expected: expected, name: name, note: note,
                                            secretNote: privateNote, algorithm: algorithm)
            case .enable(let selected):
                try await repository.enable(selected, master: master, expected: expected)
                if let password { await offerEnrollment(password, expected: expected) }
            case .edit(let secret, let name, let note, let privateNote):
                try await repository.edit(secret, master: master, expected: expected, name: name, note: note, secretNote: privateNote)
            case .reveal(let secret):
                let result = try await repository.readNote(secret, master: master, expected: expected)
                try check()
                return .note(result)
            case .backup(let secret, let passphrase):
                let backup = try await repository.backup(secret, master: master, expected: expected, password: passphrase)
                try check()
                return .backup(backup)
            case .restore(let backup, let passphrase, let fingerprint):
                try await repository.restore(backup, master: master, expected: expected,
                                             password: passphrase, confirmedFingerprint: fingerprint)
            case .restoreBatch(let archive, let sourcePassword, let fingerprints):
                let count = try await repository.restoreBatch(archive, master: master, expected: expected,
                                                              password: sourcePassword, confirmedFingerprints: fingerprints)
                return .restoredCount(count)
            case .revealConflictNote(let conflict, let id):
                let value = try await repository.readConflictNote(conflict, id: id, master: master, expected: expected)
                try check()
                return .note(value)
            case .removeDuplicate(let conflict, let mergeNotes):
                try await repository.removeDuplicate(conflict, master: master, expected: expected, mergeNotes: mergeNotes)
            case .delete(let secret):
                withdraw(secret)
                try await repository.delete(secret, master: master, expected: expected,
                                            reviewedDeletions: snapshot.deletionIDs)
            case .saveGroup(let name, let members, let prior, let preserving):
                let saved = try await repository.saveGroup(name: name, members: members, replacing: prior,
                                                           preserving: preserving, expected: expected, master: master)
                try check()
                groupNames = groupNames.filter { $0.key.id != saved.id }
                groupNames[saved] = name
            case .resolveGroup(let first, let second, let name, let members, let preserving):
                let saved = try await repository.resolveGroup(first, second, name: name, members: members,
                                                               preserving: preserving, expected: expected, master: master)
                try check()
                groupNames = groupNames.filter { $0.key.id != saved.id }
                groupNames[saved] = name
            case .revealGroups(let groups):
                var names: [GroupRevision: String] = [:]
                for group in groups where !group.deleted {
                    names[group] = try await repository.groupName(group, expected: expected, master: master)
                    try check()
                }
                groupNames = names
            case .mergeGroup(let base, let local, let remote):
                _ = try await repository.mergeGroup(base: base, local: local, remote: remote,
                                                    expected: expected, master: master)
            case .retryDeletions:
                try await repository.retryDeletions(master: master, expected: expected)
            default: throw VaultError.invalid
            }
        }
        return nil
    }

    public func preparePassword(for secret: VaultSecret, context: LAContext, reason: String,
                                additional: () -> [(VaultSecret, LAContext)] = { [] }) async throws -> Bool {
        guard snapshot.mode == .password else { throw VaultError.locked }
        return try await prepareAgentSigning(for: secret, context: context, reason: reason, additional: additional)
    }

    /// Unlock once during approval. Never ask the provider for UI from the signing path.
    public func prepareAgentSigning(for secret: VaultSecret, context: LAContext, reason: String,
                                    additional: () -> [(VaultSecret, LAContext)] = { [] }) async throws -> Bool {
        let generation = version
        let expected = try requireHeader()
        let mode = snapshot.mode
        let device = snapshot.deviceDigest
        let password: String?
        var state: Data?
        switch mode {
        case .password:
            guard let requestPassword else { throw VaultError.locked }
            password = try await requestPassword(reason)
        case .currentBiometrics, .userPresence:
            guard device != nil, agentSigningAllowed(), secrets.contains(secret) else { throw VaultError.revoked }
            let policy: LAPolicy = mode == .currentBiometrics ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
            guard try await agentAuthentication.evaluate(context, policy, reason) else { throw CancellationError() }
            if mode == .currentBiometrics {
                guard let current = agentAuthentication.biometryState() else { throw VaultError.locked }
                state = current
            }
            password = nil
        }
        try Task.checkCancellation()
        guard generation == version, snapshot.mode == mode, secrets.contains(secret) else { throw VaultError.revoked }
        let master = try await repository.unlock(expected: expected, password: password,
                                                 context: AuthenticationReference(value: context), deviceDigest: device)
        // Isolated access per existing grant. Never retain the master.
        let targets = [(secret, context)] + additional()
        var fields = [String: SigningAccess]()
        for (target, _) in targets where fields[target.id] == nil {
            try Task.checkCancellation()
            guard generation == version, secrets.contains(target) else { throw VaultError.revoked }
            let field = try await repository.signingField(target, master: master, expected: expected)
            fields[target.id] = SigningAccess(secret: target, field: field, deviceDigest: device, biometryState: state)
        }
        try Task.checkCancellation()
        guard generation == version, snapshot.mode == mode, targets.allSatisfy({ secrets.contains($0.0) }) else { throw VaultError.revoked }
        for (target, session) in targets { signingAccess.setObject(fields[target.id], forKey: session) }
        return true
    }

    package struct TerminalPassword: Sendable {
        package let value: String
        package let enroll: Bool

        package init(_ value: String, enroll: Bool = false) {
            self.value = value
            self.enroll = enroll
        }
    }

    // Each terminal signature gets a fresh context. Neither the password nor the
    // decrypted keys are retained for the next connection.
    package func signForTerminal(_ data: Data, fingerprint: String, enableReason: String, signReason: String,
                                 enrollmentReason: String, rsa: RSASignatureAlgorithm = .sha512,
                                 prompt: @MainActor @Sendable (String) async throws -> TerminalPassword) async throws -> (VaultSecret, Data) {
        guard operation == nil else { throw VaultError.busy }
        await reloadSecrets()
        guard operation == nil else { throw VaultError.busy }
        let expected = try requireHeader()
        let generation = version
        let matches = snapshot.entries.filter { $0.secret.fingerprint == fingerprint }
        guard matches.count == 1, let entry = matches.first else { throw VaultError.revoked }
        let reason = entry.enabled ? signReason : enableReason
        let context = LAContext()
        context.localizedFallbackTitle = ""
        context.touchIDAuthenticationAllowableReuseDuration = 0
        let reference = AuthenticationReference(value: context)
        defer { context.invalidate() }

        func check() throws {
            try Task.checkCancellation()
            guard generation == version else { throw VaultError.revoked }
        }
        try check()
        let password: TerminalPassword?
        if snapshot.mode == .password {
            password = try await prompt(reason)
        } else {
            do {
                let accepted = try await withTaskCancellationHandler {
                    try await terminalBiometrics.evaluate(context, reason)
                } onCancel: { reference.value.invalidate() }
                guard accepted else { throw VaultError.revoked }
                password = nil
            } catch let error as LAError where [.biometryNotAvailable, .biometryNotEnrolled, .biometryLockout].contains(error.code) {
                // A locked sensor can use the vault password, never the device passcode.
                try check()
                password = try await prompt(reason)
            }
        }
        try check()
        guard operation == nil else { throw VaultError.busy }
        let key = entry.secret
        let enrolling = password?.enroll == true
        if entry.enabled && !secrets.contains(key) { throw VaultError.revoked }

        func signOnce() async throws -> (signature: Data, enrolled: Bool) {
            let master = try await repository.unlock(expected: expected, password: password?.value, context: reference)
            try check()
            if !entry.enabled {
                try await repository.enable(key, master: master, expected: expected)
            }
            let field = try await repository.signingField(key, master: master, expected: expected)
            try check()
            var enrolled = false
            if enrolling {
                do {
                    guard try await terminalBiometrics.evaluate(context, enrollmentReason) else { throw VaultError.revoked }
                    try check()
                    try await repository.enroll(.currentBiometrics, expected: expected, master: master,
                                                context: reference, makeKey: terminalBiometrics.makeKey)
                    enrolled = true
                } catch {
                    try check()
                    // The entered password still authorizes this one signature.
                    enrollmentWarning = String(appLocalized: .vaultEnrollmentWarning)
                }
            }
            try check()
            let signature = try await repository.sign(data, secret: key, field: field, expected: expected, rsa: rsa)
            try check()
            return (signature, enrolled)
        }

        if entry.enabled && !enrolling {
            let result = try await signOnce()
            guard secrets.contains(key) else { throw VaultError.revoked }
            return (key, result.signature)
        }

        // Serialize publication and device enrollment with other vault changes.
        refreshID = UUID()
        pendingManagement = context
        enrollmentWarning = nil
        let work = Task { try await signOnce() }
        let placeholder = Task<ManagementOutput?, any Error> { _ = try await work.value; return nil }
        operation = placeholder
        let outcome = await withTaskCancellationHandler {
            await work.result
        } onCancel: {
            work.cancel()
            reference.value.invalidate()
        }
        _ = await placeholder.result
        pendingManagement = nil
        operation = nil
        await reloadSecrets(afterTerminalEnrollment: (try? outcome.get().enrolled) == true)
        try check()
        let (signature, _) = try outcome.get()
        guard secrets.contains(key) else { throw VaultError.revoked }
        return (key, signature)
    }

    nonisolated public func sign(data: Data, with secret: VaultSecret, for provenance: SigningRequestProvenance,
                     target: SigningRequestTarget?, context: LAContext?) async throws -> Data {
        try await sign(data: data, with: secret, for: provenance, target: target, context: context, rsa: nil)
    }

    nonisolated public func sign(data: Data, with secret: VaultSecret, for provenance: SigningRequestProvenance,
                     target: SigningRequestTarget?, context: LAContext?, rsa: RSASignatureAlgorithm?) async throws -> Data {
        guard let context else { throw VaultError.locked }
        return try await sign(data, using: secret, reference: AuthenticationReference(value: context), rsa: rsa ?? .sha512)
    }

    private func sign(_ data: Data, using secret: VaultSecret, reference: AuthenticationReference, rsa: RSASignatureAlgorithm) async throws -> Data {
        guard agentSigningAllowed() else { throw VaultError.locked }
        let context = reference.value
        let generation = version
        guard secrets.contains(secret) else { throw VaultError.revoked }
        let expected = try requireHeader()
        guard let access = signingAccess.object(forKey: context), access.id == secret.id,
              access.digest == secret.revisionDigest, access.deviceDigest == snapshot.deviceDigest else {
            throw SigningAccessExpired()
        }
        if let state = access.biometryState, agentAuthentication.biometryState() != state {
            invalidate(context)
            throw SigningAccessExpired()
        }
        try Task.checkCancellation()
        let result = try await repository.sign(data, secret: secret, field: access.field, expected: expected,
                                               rsa: rsa, deviceDigest: access.deviceDigest)
        guard agentSigningAllowed(), version == generation, secrets.contains(secret),
              signingAccess.object(forKey: context) === access else { throw VaultError.revoked }
        return result
    }
}
