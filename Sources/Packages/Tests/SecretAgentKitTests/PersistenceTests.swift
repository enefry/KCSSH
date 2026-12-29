import CryptoKit
import Foundation
import LocalAuthentication
import SecretKit
import Testing
@testable import SecretAgentKit
@testable import VaultKit

@MainActor @Suite(.serialized) struct PersistenceTests: ApprovalFixture {
    private func restart(_ policy: PolicyMemory, _ storage: PolicyMemory, keys: Set<PolicyKey>,
                         clock: ClockFixture = ClockFixture(), date: Date = Date()) -> AuthenticationHandler {
        let next = AuthenticationHandler(settingsStore: .init(), policyStorage: policy, now: { clock.instant })
        next.interactive = true
        next.challenge = { _, _, _ in true }
        next.restoreGrants(GrantStore(storage: storage, date: { date }), keys: keys)
        return next
    }

    @Test(arguments: [PolicyDecision.fifteenMinutes, .oneDay, .oneWeek, .oneMonth, .forever])
    func restartRetainsDeadlineAndExactScope(_ duration: PolicyDecision) async throws {
        let policy = PolicyMemory(), storage = PolicyMemory(), clock = ClockFixture()
        let start = Date()
        let key = try #require(PolicyRequest(request()).key)
        let first = try handler(.init(), memory: policy, clock: clock)
        first.approvalChoice = { _, _ in .init(minutes: duration.rawValue, remember: nil) }
        first.restoreGrants(GrantStore(storage: storage, date: { start }), keys: [key])
        try await deliver(first, request())
        let original = try #require(first.activeGrants.first)
        #expect(!first.grantWarning && !storage.files.isEmpty)
        #expect(first.snapshot.rules.isEmpty)
        first.shutdown()
        clock.instant += .seconds(300)
        let next = restart(policy, storage, keys: [key], clock: clock, date: start.addingTimeInterval(300))
        let restored = try #require(next.activeGrants.first)
        #expect(restored.needsUnlock && restored.id != original.id && restored.uses == 1)
        #expect(next.grants[AuthorizationScope(request(host: 2))] == nil)
        if let end = original.expiry {
            let difference = try #require(restored.expiry).duration(to: end).timeInterval
            #expect(abs(difference) < 0.1)
        } else { #expect(restored.expiry == nil && duration == .forever) }
        try await deliver(next, request())
        try await deliver(next, request())
        #expect(next.confirmations == 1 && next.reuses == 2 && next.activeGrants.first?.uses == 3)
        #expect(next.activeGrants.first?.expiry == restored.expiry)
        next.revoke(restored.rule.scope)
        #expect(restart(policy, storage, keys: [key], date: start.addingTimeInterval(301)).activeGrants.isEmpty)
    }

    @Test func pendingAndOnceAreNotRestored() async throws {
        let policy = PolicyMemory(), storage = PolicyMemory()
        let key = try #require(PolicyRequest(request()).key)
        let first = try handler(.init(), memory: policy)
        first.restoreGrants(GrantStore(storage: storage), keys: [key])
        first.approvalChoice = { _, _ in .init(minutes: 15, remember: nil) }
        try await deliver(first, request(), success: false)
        first.approvalChoice = { _, _ in .init(minutes: 0, remember: nil) }
        try await deliver(first, request())
        #expect(storage.anchor == nil && restart(policy, storage, keys: [key]).activeGrants.isEmpty)
    }

    enum Invalidation: CaseIterable { case locked, expired, removed, changed, damaged, clockRollback, failedCommit, missingKey }

    @Test(arguments: Invalidation.allCases)
    func invalidationSurvivesRelaunch(_ reason: Invalidation) async throws {
        let policy = PolicyMemory(), storage = PolicyMemory()
        let key = try #require(PolicyRequest(request()).key)
        let first = try handler(.init(rules: [timed]), memory: policy)
        let start = Date()
        first.restoreGrants(GrantStore(storage: storage, date: { start }), keys: [key])
        try await deliver(first, request())
        #expect(storage.files.count == 1)
        var date = start.addingTimeInterval(1)
        switch reason {
        case .locked: first.lock()
        case .expired: date = start.addingTimeInterval(901)
        case .removed: first.revokeKey(request().secret)
        case .changed:
            let deny = ApplicationRule(application: app, scope: timed.scope, decision: .deny)
            first.managementAuthentication = { _ in true }
            try await first.editRule(deny, in: first.catalog, remove: false)
        case .damaged:
            let file = try #require(storage.files.keys.first)
            storage.files[file]?.append(1)
        case .clockRollback: date = start.addingTimeInterval(-120)
        case .failedCommit:
            storage.failCommit = true
            first.revoke(AuthorizationScope(request()))
            #expect(first.grantWarning)
            storage.failCommit = false
        case .missingKey: break
        }
        let restored = restart(policy, storage, keys: reason == .missingKey ? [] : [key], date: date)
        #expect(restored.activeGrants.isEmpty)
        #expect(restart(policy, storage, keys: [key], date: start.addingTimeInterval(902)).activeGrants.isEmpty)
    }

    @Test func logSurvivesLockAndRestart() async throws {
        let folder = try VaultSigningTests().makeDirectory("history")
        defer { try? FileManager.default.removeItem(at: folder) }
        let url = folder.appending(path: "test.sqlite")
        let key = SymmetricKey(size: .bits256)
        let first = try handler(.init(rules: [timed]))
        try first.attachHistory(ActivityStore(url: url, key: key))
        try await deliver(first, request())
        try await deliver(first, request())
        first.pause(.screen)
        first.resume(.screen)
        first.lock()
        first.shutdown()
        let reopened = try ActivityStore(url: url, key: key)
        let next = try handler(.init())
        try next.attachHistory(reopened)
        #expect(next.activity.count == 2)
        let page = try await next.historyPage(since: .distantPast, kind: nil, search: "", limit: 3)
        #expect(page.items.count == 3 && page.hasMore && page.signatures == 2 && page.reused == 1)
        let matching = try await next.historyPage(since: .distantPast, kind: .reused, search: "work", limit: 10)
        #expect(matching.items.count == 1 && matching.items.first?.rule?.canSave == true)
        #expect(try reopened.query(since: .now.addingTimeInterval(60)).items.isEmpty)
        #expect(try reopened.query(since: .distantPast, kind: .locked).items.count == 2)
        for file in try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil) {
            let data = try Data(contentsOf: file)
            #expect(data.range(of: Data("/Applications/App.app".utf8)) == nil)
            #expect(data.range(of: Data("TEAM:app".utf8)) == nil)
        }
        let wrong = try ActivityStore(url: url, key: .init(size: .bits256), readOnly: true)
        let rejected = try wrong.query(since: .distantPast)
        #expect(rejected.items.isEmpty && rejected.damaged)
        try reopened.trim(at: Date(), capacity: 2)
        #expect(try reopened.query(since: .distantPast).items.count == 2)
        try reopened.trim(at: Date().addingTimeInterval(91 * 86400))
        #expect(try reopened.query(since: .distantPast).items.isEmpty)
        try reopened.append(.started)
        next.clearHistory()
        #expect(next.activity.isEmpty)
        #expect(try reopened.query(since: .distantPast).items.isEmpty)
    }
}

extension PersistenceTests {
    @Test func pendingSaveIsNotAGrantUntilCommitted() async throws {
        let policy = PolicyMemory(), storage = PolicyMemory(), gate = Gate()
        let key = try #require(PolicyRequest(request()).key)
        let first = try handler(.init(), memory: policy)
        first.restoreGrants(GrantStore(storage: storage), keys: [key])
        first.approvalChoice = { _, _ in .init(minutes: 15, remember: .all(.login)) }
        first.saveAuthentication = { _, _ in await gate.wait() }
        try await deliver(first, request())
        try await wait { gate.continuation != nil }
        #expect(storage.anchor == nil)
        gate.finish()
        try await wait { first.pendingSaves.isEmpty }
        #expect(!first.grantWarning)
        let next = restart(policy, storage, keys: [key])
        #expect(next.activeGrants.count == 1 && next.snapshot.rules.count == 1)
        next.lock()
        let locked = restart(policy, storage, keys: [key])
        #expect(locked.activeGrants.isEmpty && locked.snapshot.rules.count == 1)
    }

    @Test func passwordBatchRestoresSeparateContextsAndRevokesIndependently() async throws {
        let vault = VaultStore(storage: EphemeralStorage())
        let password = UUID().uuidString
        try await vault.perform(.initialize(password))
        for name in ["One", "Two"] {
            try await vault.perform(.create(name, "", "", .ed25519), password: password)
        }
        let keys = vault.secrets
        try #require(keys.count == 2)
        let references = Set(keys.compactMap { PolicyKey(secret: AnySecret($0)) })
        let policy = PolicyMemory(), storage = PolicyMemory()
        let initial = try handler(.init(rules: [timed]), memory: policy)
        initial.restoreGrants(GrantStore(storage: storage), keys: references)
        for key in keys { try await deliver(initial, request(secret: AnySecret(key))) }
        initial.shutdown()
        let next = restart(policy, storage, keys: references)
        try #require(next.activeGrants.count == 2)
        var prompts = 0
        vault.requestPassword = { _ in prompts += 1; return password }
        next.onInvalidate = { vault.invalidate($0) }
        next.vaultRecovery = { secret, context, reason, candidates in
            let primary = try #require(secret.base as? VaultSecret)
            let other = try #require(keys.first { $0 != primary })
            let id = try #require(candidates.first?.key)
            #expect(candidates.count == 1 && candidates[id] == PolicyKey(secret: AnySecret(other)))
            let recovered = AuthenticationHandler.recoveryContext(for: AnySecret(other))
            let session = try #require(recovered.laContext)
            _ = try await vault.preparePassword(for: primary, context: context, reason: reason) { [(other, session)] }
            return [id: recovered]
        }
        for key in keys {
            let r = request(secret: AnySecret(key))
            try await deliver(next, r)
            let session = try #require(next.grants[AuthorizationScope(r)]?.context)
            let message = Data([1, 2, 3])
            let signature = try await vault.sign(data: message, with: key, for: r.provenance, target: r.target, context: session.laContext)
            #expect(try Curve25519.Signing.PublicKey(rawRepresentation: key.publicKey).isValidSignature(signature, for: message))
        }
        #expect(prompts == 1 && next.reuses == 2)
        let first = request(secret: AnySecret(keys[0]))
        let session = try #require(next.grants[AuthorizationScope(first)]?.context)
        next.revoke(AuthorizationScope(first))
        await #expect(throws: SigningAccessExpired.self) {
            try await vault.sign(data: Data([1]), with: keys[0], for: first.provenance, target: first.target, context: session.laContext)
        }
        try await deliver(next, request(secret: AnySecret(keys[1])))
        #expect(next.activeGrants.count == 1 && prompts == 1)
    }
}

extension PersistenceTests {
    @Test func temporarilyLockedStoreCanRetryWithoutDiscardingApprovals() async throws {
        let policy = PolicyMemory(), storage = PolicyMemory()
        let key = try #require(PolicyRequest(request()).key)
        let first = try handler(.init(rules: [timed]), memory: policy)
        first.restoreGrants(GrantStore(storage: storage), keys: [key])
        try await deliver(first, request())
        let original = storage.anchor
        let next = AuthenticationHandler(settingsStore: .init(), policyStorage: policy)
        let store = GrantStore(storage: storage)
        storage.locked = true
        #expect(!next.restoreGrants(store, keys: [key]))
        #expect(next.activeGrants.isEmpty && storage.anchor == original && storage.files.count == 1)
        storage.locked = false
        #expect(next.restoreGrants(store, keys: [key]))
        #expect(next.activeGrants.first?.needsUnlock == true && !next.grantWarning)
    }

    @Test func unrelatedRuleChangesAndRevisionMismatchAreIsolated() async throws {
        let policy = PolicyMemory(), storage = PolicyMemory()
        let key = try #require(PolicyRequest(request()).key)
        let other = try #require(PolicyRequest(request("other")).key)
        let first = try handler(.init(rules: [timed]), memory: policy)
        first.restoreGrants(GrantStore(storage: storage, revision: { _ in Data([1]) }), keys: [key, other])
        try await deliver(first, request())
        try await deliver(first, request("other"))
        first.managementAuthentication = { _ in true }
        let unrelated = ApplicationRule(application: app, scope: .all(.signature), decision: .deny)
        try await first.editRule(unrelated, in: first.catalog, remove: false)
        let next = AuthenticationHandler(settingsStore: .init(), policyStorage: policy)
        next.restoreGrants(GrantStore(storage: storage, revision: { Data([$0 == key ? 2 : 1]) }), keys: [key, other])
        #expect(next.activeGrants.count == 1 && next.activeGrants.first?.rule.managementKey == other)
    }
}

extension PersistenceTests {
    @Test(arguments: [true, false])
    func newApprovalsPersistAfterSnapshotFailure(damaged: Bool) async throws {
        let policy = PolicyMemory(), storage = PolicyMemory()
        let key = try #require(PolicyRequest(request()).key)
        let first = try handler(.init(rules: [timed]), memory: policy)
        first.restoreGrants(GrantStore(storage: storage), keys: [key])
        try await deliver(first, request())
        let current: AuthenticationHandler
        if damaged {
            let file = try #require(storage.files.keys.first)
            storage.files[file]?.append(1)
            current = restart(policy, storage, keys: [key])
        } else {
            storage.failCommit = true
            first.revoke(AuthorizationScope(request()))
            storage.failCommit = false
            current = first
        }
        #expect(current.grantWarning && current.activeGrants.isEmpty)
        try await deliver(current, request(host: 2))
        #expect(!current.grantWarning)
        current.shutdown()
        let next = restart(policy, storage, keys: [key])
        #expect(next.activeGrants.map(\.rule.scope) == [AuthorizationScope(request(host: 2))])
    }

    @Test func lockedExpiryKeepsOtherGrantsOnDisk() async throws {
        let policy = PolicyMemory(), storage = PolicyMemory(), clock = ClockFixture()
        let key = try #require(PolicyRequest(request()).key)
        let first = try handler(.init(), memory: policy, clock: clock)
        let start = Date()
        first.restoreGrants(GrantStore(storage: storage, date: { start }), keys: [key])
        first.approvalChoice = { _, _ in .init(minutes: 15, remember: nil) }
        try await deliver(first, request())
        first.approvalChoice = { _, _ in .init(minutes: 30, remember: nil) }
        try await deliver(first, request(host: 2))
        first.pause(.screen)
        storage.locked = true
        clock.instant += .seconds(901)
        #expect(storage.files.count == 1)
        first.expire()
        #expect(first.activeGrants.count == 1 && storage.files.count == 1)
        first.shutdown()
        storage.locked = false
        let next = restart(policy, storage, keys: [key], clock: clock, date: start.addingTimeInterval(901))
        #expect(next.activeGrants.map(\.rule.scope) == [AuthorizationScope(request(host: 2))])
    }

    @Test func passwordRecoveryAtExpiryReassessesRequest() async throws {
        let clock = ClockFixture()
        let first = try handler(.init(rules: [timed]), clock: clock)
        first.interactive = true
        let vault = VaultStore(storage: EphemeralStorage())
        let password = UUID().uuidString
        try await vault.perform(.initialize(password))
        try await vault.perform(.create("One", "", "", .ed25519), password: password)
        let secret = AnySecret(try #require(vault.secrets.first))
        try await deliver(first, request(secret: secret))
        let expiry = try #require(first.activeGrants.first?.expiry)
        first.pause(.unverified)
        first.resume(.unverified)
        first.vaultRecovery = { _, _, _, _ in
            clock.instant = expiry
            return [:]
        }
        try await deliver(first, request(secret: secret))
        #expect(first.confirmations == 2 && first.activeGrants.first?.uses == 1)
        #expect(first.activeGrants.first?.expiry == expiry + .seconds(900))
    }
}

extension PersistenceTests {
    @Test func lateRestoreDoesNotDiscardUnrelatedGrants() async throws {
        let policy = PolicyMemory(), storage = PolicyMemory()
        let key = try #require(PolicyRequest(request()).key)
        let first = try handler(.init(rules: [timed]), memory: policy)
        first.restoreGrants(GrantStore(storage: storage), keys: [key])
        try await deliver(first, request())
        first.shutdown()
        let next = AuthenticationHandler(settingsStore: .init(), policyStorage: policy)
        next.challenge = { _, _, _ in true }
        let store = GrantStore(storage: storage)
        storage.locked = true
        #expect(!next.restoreGrants(store, keys: [key]))
        try await deliver(next, request(host: 2))
        storage.locked = false
        #expect(next.restoreGrants(store, keys: [key]))
        #expect(next.grants[AuthorizationScope(request())]?.needsUnlock == true)
        #expect(next.grants[AuthorizationScope(request(host: 2))]?.needsUnlock == false)
        next.shutdown()
        #expect(restart(policy, storage, keys: [key]).activeGrants.count == 2)
    }
}

extension PersistenceTests {
    @Test func activityDuringKeychainLockIsFlushedOnce() async throws {
        let folder = try VaultSigningTests().makeDirectory("delayed-history")
        defer { try? FileManager.default.removeItem(at: folder) }
        let db = try ActivityStore(url: folder.appending(path: "history.sqlite"), key: .init(size: .bits256))
        let first = try handler(.init(rules: [timed]))
        let storage = PolicyMemory()
        let key = try #require(PolicyRequest(request()).key)
        storage.locked = true
        first.startPersistence(history: {
            guard !storage.locked else { throw PolicyFailure.locked }
            return db
        }, grants: GrantStore(storage: storage), keys: { [key] })
        try await deliver(first, request())
        first.pause(.screen)
        first.resume(.screen)
        let buffered = try await first.historyPage(since: .distantPast, kind: .signed, search: "work", limit: 10)
        #expect(first.historyWarning && buffered.items.count == 1 && buffered.signatures == 1)
        #expect(try db.query(since: .distantPast).items.isEmpty)
        storage.locked = false
        first.retryPersistence()
        first.retryPersistence()
        #expect(!first.historyWarning && first.activity.count == 1)
        let flushed = try db.query(since: .distantPast)
        #expect(flushed.items.map(\.kind) == [.resumed, .locked, .signed, .granted, .started])
        #expect(flushed.signatures == 1 && first.activeGrants.count == 1)
        first.clearHistory()
        first.retryPersistence()
        #expect(try db.query(since: .distantPast).items.isEmpty)
    }
}

extension PersistenceTests {
    @Test(arguments: [true, false])
    func transientWriteFailureRetriesWithoutAnotherSignature(revoking: Bool) async throws {
        let policy = PolicyMemory(), storage = PolicyMemory()
        let key = try #require(PolicyRequest(request()).key)
        let first = try handler(.init(rules: [timed]), memory: policy)
        first.restoreGrants(GrantStore(storage: storage), keys: [key])
        try await deliver(first, request())
        storage.locked = true
        if revoking { first.revoke(AuthorizationScope(request())) }
        else { try await deliver(first, request(host: 2)) }
        #expect(first.grantWarning)
        #expect(storage.files.isEmpty == revoking)
        storage.locked = false
        first.retryPersistence()
        #expect(!first.grantWarning)
        first.shutdown()
        #expect(restart(policy, storage, keys: [key]).activeGrants.count == (revoking ? 0 : 2))
    }

    @Test(arguments: [true, false])
    func revokeBeforeRestoreCannotBeUndoneByRetry(all: Bool) async throws {
        let policy = PolicyMemory(), storage = PolicyMemory()
        let key = try #require(PolicyRequest(request()).key)
        let first = try handler(.init(rules: [timed]), memory: policy)
        first.restoreGrants(GrantStore(storage: storage), keys: [key])
        try await deliver(first, request())
        try await deliver(first, request(host: 2))
        first.shutdown()
        let next = AuthenticationHandler(settingsStore: .init(), policyStorage: policy)
        storage.locked = true
        next.startPersistence(history: { throw PolicyFailure.locked }, grants: GrantStore(storage: storage), keys: { [key] })
        if all { next.revokeAll() } else { next.revoke(AuthorizationScope(request())) }
        storage.locked = false
        next.retryPersistence()
        #expect(next.grants[AuthorizationScope(request())] == nil)
        #expect(next.activeGrants.count == (all ? 0 : 1))
        next.shutdown()
        #expect(restart(policy, storage, keys: [key]).activeGrants.count == (all ? 0 : 1))
    }
}

extension PersistenceTests {
    @Test func failedStartupRefreshKeepsVerifiedSnapshot() async throws {
        let policy = PolicyMemory(), storage = PolicyMemory()
        let key = try #require(PolicyRequest(request()).key)
        let first = try handler(.init(rules: [timed]), memory: policy)
        first.restoreGrants(GrantStore(storage: storage), keys: [key])
        try await deliver(first, request())
        first.shutdown()
        storage.failCommit = true
        let next = restart(policy, storage, keys: [key])
        #expect(next.grantWarning && next.activeGrants.count == 1)
        next.shutdown()
        storage.failCommit = false
        #expect(restart(policy, storage, keys: [key]).activeGrants.count == 1)
    }

    @Test func firstRequestAfterUnlockRestoresBeforeMatching() async throws {
        let policy = PolicyMemory(), storage = PolicyMemory()
        let key = try #require(PolicyRequest(request()).key)
        let first = try handler(.init(rules: [timed]), memory: policy)
        first.restoreGrants(GrantStore(storage: storage), keys: [key])
        try await deliver(first, request())
        first.shutdown()
        let next = AuthenticationHandler(settingsStore: .init(), policyStorage: policy)
        next.challenge = { _, _, _ in true }
        storage.locked = true
        next.startPersistence(history: { throw PolicyFailure.locked }, grants: GrantStore(storage: storage), keys: { [key] })
        storage.locked = false
        try await deliver(next, request())
        #expect(next.reuses == 1 && next.activeGrants.first?.uses == 2)
    }
}

extension PersistenceTests {
    enum StartupEvent: CaseIterable { case cancel, expire, revoke, lock, password, noGrant }

    @Test(arguments: StartupEvent.allCases)
    func startupDoesNotCreateOrRenewTrust(_ event: StartupEvent) async throws {
        let policy = PolicyMemory(), grants = PolicyMemory(), clock = ClockFixture()
        let secret = AnySecret(VaultSecret(account: "vault.key", name: "Key", publicKey: Data(repeating: 1, count: 32),
                                           algorithm: .ed25519, digest: Data([1])))
        let key = try #require(PolicyKey(secret: secret))
        let item = request(secret: secret), scope = AuthorizationScope(item)
        let initial = try handler(.init(rules: [timed]), memory: policy)
        initial.restoreGrants(GrantStore(storage: grants), keys: [key])
        if event != .noGrant { try await deliver(initial, item) }
        initial.shutdown()

        let next = AuthenticationHandler(settingsStore: .init(), policyStorage: policy, now: { clock.instant })
        next.interactive = true
        next.startupSecret = { _ in secret }
        next.requiresSaveAuthentication = { _ in event == .password }
        let gate = Gate()
        defer { gate.finish(false); next.shutdown() }
        var invalidated = 0
        next.onInvalidate = { _ in invalidated += 1 }
        next.vaultRecovery = { _, _, _, _ in
            guard await gate.wait() else { throw CancellationError() }
            return [:]
        }
        grants.locked = true
        next.startPersistence(history: { throw PolicyFailure.locked }, grants: GrantStore(storage: grants), keys: { [key] })
        #expect(next.activeGrants.isEmpty && next.confirmations == 0)
        grants.locked = false
        next.retryPersistence()
        if event == .password || event == .noGrant {
            await Task.yield()
            #expect(next.confirmations == 0 && next.activeGrants.allSatisfy(\.needsUnlock))
            return
        }
        try await wait { gate.continuation != nil }
        let expiry = next.grants[scope]?.expiry
        switch event {
        case .cancel: break
        case .revoke: next.revoke(scope)
        case .expire: clock.instant += .seconds(901)
        case .lock: next.lock()
        default: return
        }
        gate.finish(event != .cancel)
        try await wait { invalidated > 0 }
        next.expire()
        next.retryPersistence()
        if event == .cancel {
            #expect(next.grants[scope]?.needsUnlock == true && next.grants[scope]?.expiry == expiry)
            #expect(next.confirmations == 1)
        } else {
            #expect(next.activeGrants.isEmpty)
        }
    }

    /// Only the system dialog and enrollment state are simulated. The device wrap,
    /// per-key fields and signatures use an isolated vault and an ephemeral hardware key.
    @Test(.enabled(if: SecureEnclave.isAvailable), arguments: [DeviceMode.currentBiometrics, .userPresence], [true, false])
    func deviceRecoverySharesOnePromptAcrossRestoredScopes(_ mode: DeviceMode, startup: Bool) async throws {
        let storage = EphemeralStorage(), gate = Gate()
        defer { gate.finish(false) }
        var prompts = 0
        @MainActor final class Enrollment { var state = Data([1]) }
        let enrollment = Enrollment()
        let vault = VaultStore(storage: storage, agentAuthentication: .init(evaluate: { context, policy, _ in
            #expect(policy == (mode == .currentBiometrics ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication))
            context.interactionNotAllowed = true
            prompts += 1
            return prompts == 1 ? await gate.wait() : true
        }, biometryState: { enrollment.state }))
        let password = UUID().uuidString
        try await vault.perform(.initialize(password))
        for name in ["One", "Two"] {
            try await vault.perform(.create(name, "", "", .ed25519), password: password)
        }
        let repo = VaultRepository(storage: storage)
        let digest = try #require(vault.snapshot.headerDigest)
        let reference = AuthenticationReference(value: LAContext())
        reference.value.interactionNotAllowed = true
        let master = try await repo.unlock(expected: digest, password: password, context: reference)
        try await repo.enroll(mode, expected: digest, master: master, context: reference,
                              makeKey: { _, _ in try SecureEnclave.P256.KeyAgreement.PrivateKey() })
        await vault.reloadSecrets()
        let keys = vault.secrets
        try #require(keys.count == 2 && vault.snapshot.mode == mode)
        let policy = PolicyMemory(), grants = PolicyMemory()
        let initial = try handler(.init(rules: [timed]), memory: policy)
        let hardware = request()
        let available = Set(keys.compactMap { PolicyKey(secret: AnySecret($0)) } + [try #require(PolicyRequest(hardware).key)])
        initial.restoreGrants(GrantStore(storage: grants), keys: available)
        let a = request(secret: AnySecret(keys[0]))
        let b = request(host: 2, secret: AnySecret(keys[0]))
        let c = request(secret: AnySecret(keys[1]))
        let extra = (3...10).map { request(host: UInt8($0), secret: AnySecret(keys[0])) }
        for item in [a, b, c, hardware] + extra { try await deliver(initial, item) }
        initial.shutdown()
        let next = AuthenticationHandler(settingsStore: .init(), policyStorage: policy)
        next.interactive = true
        next.challenge = { _, _, _ in Issue.record("unexpected new approval"); return false }
        if startup {
            next.startupSecret = { key in keys.map(AnySecret.init).first { PolicyKey(secret: $0) == key } }
        }
        next.requiresSaveAuthentication = { _ in false }
        next.onInvalidate = { vault.invalidate($0) }
        next.onLock = { vault.lock(preservingSigningAccessFor: $0) }
        vault.agentSigningAllowed = { [weak next] in next?.isPaused == false }
        next.vaultRecovery = { secret, context, reason, candidates in
            #expect(candidates.count == 10 && candidates.values.allSatisfy { !$0.isHardware })
            let primary = try #require(secret.base as? VaultSecret)
            var prepared = [UUID: AuthenticationContext]()
            _ = try await vault.prepareAgentSigning(for: primary, context: context, reason: reason) {
                candidates.compactMap { id, key in
                    guard let match = keys.first(where: { PolicyKey(secret: AnySecret($0)) == key }) else { return nil }
                    let recovery = AuthenticationHandler.recoveryContext(for: AnySecret(match))
                    guard let la = recovery.laContext else { return nil }
                    prepared[id] = recovery
                    return (match, la)
                }
            }
            return prepared
        }
        next.startPersistence(history: { throw PolicyFailure.locked }, grants: GrantStore(storage: grants), keys: { available })
        let deadlines = next.grants.mapValues(\.expiry)
        try #require(next.activeGrants.count == 12 && next.activeGrants.allSatisfy(\.needsUnlock))
        if startup { try await wait { gate.continuation != nil } }
        let first = Task { try await deliver(next, a) }
        try await wait { gate.continuation != nil }
        let parallel = Task { try await deliver(next, b) }
        if startup {
            await Task.yield()
            next.retryPersistence()
            #expect(next.approvals.panels.isEmpty)
        } else {
            try await wait { next.approvals.panels.count == 2 }
        }
        gate.finish()
        try await first.value
        try await parallel.value
        try await deliver(next, c)
        for item in extra { try await deliver(next, item) }
        #expect(next.grants[AuthorizationScope(hardware)]?.needsUnlock == true)
        #expect(next.grants.mapValues(\.expiry) == deadlines)
        #expect(prompts == 1 && next.confirmations == 1 && next.reuses == 11)

        func session(_ r: SignatureRequest) throws -> AuthenticationReference {
            AuthenticationReference(value: try #require(next.grants[AuthorizationScope(r)]?.context?.laContext))
        }
        func sign(_ r: SignatureRequest, _ la: AuthenticationReference) async throws {
            let key = try #require(r.secret.base as? VaultSecret)
            let message = Data([1, 2, 3])
            let signature = try await vault.sign(data: message, with: key, for: r.provenance, target: r.target, context: la.value)
            #expect(try Curve25519.Signing.PublicKey(rawRepresentation: key.publicKey).isValidSignature(signature, for: message))
        }
        let one = try session(a), two = try session(b), three = try session(c)
        #expect(one.value !== two.value && two.value !== three.value)
        try await sign(a, one)
        try await sign(b, two)
        try await sign(c, three)
        await #expect(throws: SigningAccessExpired.self) { try await sign(c, one) }
        next.pause(.screen)
        await #expect(throws: VaultError.locked) { try await sign(b, two) }
        next.resume(.screen)
        next.revoke(AuthorizationScope(a))
        await #expect(throws: SigningAccessExpired.self) { try await sign(a, one) }
        try await sign(b, two)
        try await sign(c, three)
        #expect(prompts == 1)
        if mode == .currentBiometrics {
            enrollment.state = Data([2])
            await #expect(throws: SigningAccessExpired.self) { try await sign(b, two) }
        } else {
            try await repo.forget()
            await #expect(throws: VaultError.revoked) { try await sign(b, two) }
        }
        next.lock()
        await #expect(throws: SigningAccessExpired.self) { try await sign(c, three) }
    }
}
