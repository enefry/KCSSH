@unsafe @preconcurrency import LocalAuthentication
import SecretKit
import Foundation
import SettingsKit

/// In-memory authorization bound to one request or an explicit set of requests.
public final class AuthenticationContext: AuthenticationContextProtocol {

    /// The key being authorized.
    public let secret: AnySecret
    /// The system authentication session, never encoded or restored from disk.
    public let laContext: LAContext?

    private let ids: Set<UUID>
    @MainActor private var completed = Set<UUID>()
    @MainActor func finish(_ request: SignatureRequest) -> Bool {
        completed.insert(request.id)
        return ids.isSubset(of: completed)
    }

    init<SecretType: Secret>(secret: SecretType, requests: Set<SignatureRequest>, force: Bool = false) {
        self.secret = AnySecret(secret)
        ids = Set(requests.map(\.id))
        if secret.authenticationRequirement.required || force {
            let newContext = LAContext()
            newContext.localizedCancelTitle = String(appLocalized: .authContextRequestDenyButton)
            let appName = requests.first!.provenance.origin.displayName
            if requests.count > 1 {
                newContext.localizedReason = String(appLocalized: .authContextRequestMultiple(appName: appName, secretName: secret.name))
            } else {
                newContext.localizedReason = String(appLocalized: .authContextRequestSignatureDescription(appName: appName, secretName: secret.name))
            }
            laContext = newContext
        } else {
            laContext = nil
        }
    }

    // Not valid for any one-shot request. Reuse requires a live exact grant.
    fileprivate init(restoring secret: AnySecret) {
        self.secret = secret
        ids = []
        laContext = LAContext()
    }

    /// A boolean describing whether or not the context is still valid.
    public func valid(for request: SignatureRequest) -> Bool {
        ids.contains(request.id)
    }

    public func evaluate(requireBiometrics: Bool) async throws -> Bool {
        guard let laContext else { return false }
        let policy: LAPolicy = requireBiometrics ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
        var error: NSError?
        guard unsafe laContext.canEvaluatePolicy(policy, error: &error) else {
            guard let error else { return false }
            if error.domain == LAErrorDomain && error.code == Int(kLAErrorAppCancel) {
                // Context was invalidated explicitly by the app, probably in response to batching.
                return false
            } else {
                throw error
            }
        }
        return try await laContext.evaluatePolicy(policy, localizedReason: laContext.localizedReason)
    }

    public func cancel() async {
        laContext?.invalidate()
    }

}

@MainActor public protocol AuthenticationHandlerProtocol: Observable {
    var batchableRequests: [[SignatureRequest]] { get }
    func setPendingRequestHandler(_ handler: @escaping () async throws -> Void)
    func authenticatedContext(for request: SignatureRequest, context: any AuthenticationContextProtocol) async throws -> (any AuthenticationContextProtocol)?
    func cancelPending()
    func requestAuthentication(for requests: Set<SignatureRequest>) async throws
}

@Observable @MainActor public class AuthenticationHandler: AuthenticationHandlerProtocol {

    public struct Grant: Identifiable {
        public let id: UUID
        public let rule: AuthorizationRule
        public var uses: Int
        // Keep an unused approval only while at least one delivery is pending.
        var pending: Set<UUID> = []
        public var lastUse: Date?
        // Pending deliveries always have a deadline. Only a delivered forever grant has none.
        var expiry: ContinuousClock.Instant?
        let baseline: ResolvedPolicy
        let approvedMinutes: Int
        var context: (any AuthenticationContextProtocol)?
        // Only an immediate recovery may accept a late pre-sign expiry from
        // the previous context. A fresh approval starts a separate grant.
        var restoredFrom: UUID?
        var wallExpiry: Date?
        public var needsUnlock: Bool { context == nil }
        func isExpired(at instant: ContinuousClock.Instant) -> Bool {
            expiry.map { $0 <= instant } ?? false
        }

        public var remaining: Int? {
            expiry.map { max(0, Int(ContinuousClock.now.duration(to: $0).components.seconds)) }
        }
    }

    public struct Event: Identifiable, Sendable {
        public let id = UUID()
        public let date: Date
        public let rule: AuthorizationRule
        let kind: ActivityKind
        public var result: String { kind.title }
    }

    @ObservationIgnored private var history: ActivityStore?
    @ObservationIgnored private var grantStore: GrantStore?
    @ObservationIgnored private var grantWritePending = false
    public private(set) var historyRevision = 0
    public private(set) var historyWarning = false
    public private(set) var grantWarning = false

    @ObservationIgnored private var pendingRestore: (GrantStore, () -> Set<PolicyKey>?)?
    @ObservationIgnored private var openHistory: (() throws -> ActivityStore)?
    @ObservationIgnored private var bufferedActivity = [ActivityItem]()
    @ObservationIgnored private var historyDamaged = false
    @ObservationIgnored private var supersededScopes = Set<AuthorizationScope>()
    @ObservationIgnored private var supersededKeys = Set<String>()
    @ObservationIgnored private var policyLocked = false
    @ObservationIgnored private var discardOnLoad = false

    public func startPersistence(keys: @escaping () -> Set<PolicyKey>?, revision: @escaping (PolicyKey) -> Data?) {
        startPersistence(history: ActivityStore.open, grants: GrantStore(storage: PolicyFiles(.grants), revision: revision), keys: keys)
    }

    func startPersistence(history: @escaping () throws -> ActivityStore, grants: GrantStore,
                          keys: @escaping () -> Set<PolicyKey>?) {
        openHistory = history
        pendingRestore = (grants, keys)
        log(.started)
        retryPersistence()
    }

    /// Login items can start before the data-protection Keychain or vault is available.
    /// Do not interpret a temporarily empty key list as permanent removal.
    public func retryPersistence() {
        guard openHistory != nil || !bufferedActivity.isEmpty || pendingRestore != nil || grantWritePending,
              !isPaused, sessionActive() else { return }
        if let openHistory {
            do { try attachHistory(openHistory()) }
            catch { historyWarning = true }
        } else if let history, !bufferedActivity.isEmpty {
            do {
                try flushActivity(to: history)
                historyWarning = historyDamaged
            } catch { historyWarning = true }
        }
        if policyLocked { retryPolicy() }
        if grantWritePending && !policyUnavailable { persistGrants(revoking: false) }
        guard let (store, available) = pendingRestore, !policyUnavailable, let keys = available() else { return }
        if restoreGrants(store, keys: keys) {
            pendingRestore = nil
            supersededScopes.removeAll()
            supersededKeys.removeAll()
            unlockAtStartup()
        }
    }

    private func markPendingRevocation() {
        guard let (store, _) = pendingRestore else { return }
        do { try store.markRevoked() }
        catch { grantWarning = true }
    }

    public func revokeAll() {
        discardOnLoad = true
        markPendingRevocation()
        lock()
        if pendingRestore != nil { retryPersistence() }
    }

    func attachHistory(_ store: ActivityStore) throws {
        try flushActivity(to: store)
        let recent = try store.query(since: .distantPast, requestsOnly: true)
        history = store
        activity = recent.items.compactMap(\.event)
        historyDamaged = historyDamaged || recent.damaged
        historyWarning = historyDamaged
        if openHistory == nil { log(.started) }
        openHistory = nil
        historyRevision += 1
    }

    public func historyPage(since: Date, kind: ActivityKind?, search: String, limit: Int) async throws -> ActivityPage {
        guard history != nil || openHistory != nil else { throw PolicyFailure.unavailable }
        var page = try await history?.reader.page(since: since, kind: kind, search: search, limit: limit) ?? ActivityPage()
        for item in bufferedActivity where item.date >= since {
            page.count(item.kind)
            guard kind == nil || item.kind == kind, item.matches(search) else { continue }
            page.items.insert(item, at: 0)
            if page.items.count > limit { page.items.removeLast(); page.hasMore = true }
        }
        return page
    }

    public func clearHistory() {
        do {
            guard let history else { throw PolicyFailure.unavailable }
            try history.clear()
            bufferedActivity.removeAll()
            historyDamaged = false
            activity.removeAll()
            historyWarning = false
            historyRevision += 1
        } catch { historyWarning = true }
    }

    private func log(_ kind: ActivityKind, rule: AuthorizationRule? = nil, label: String? = nil) {
        guard history != nil || openHistory != nil else { return }
        historyRevision += 1
        // Never spill plaintext to disk if the login Keychain is still locked.
        if bufferedActivity.count == 100 {
            bufferedActivity.removeFirst()
            historyDamaged = true
        }
        bufferedActivity.append(.init(id: -Int64(historyRevision), date: .now, kind: kind, rule: rule, label: label))
        guard let history else { return }
        do {
            try flushActivity(to: history)
            historyWarning = historyDamaged
        } catch { historyWarning = true }
    }

    private func flushActivity(to store: ActivityStore) throws {
        while let item = bufferedActivity.first {
            try store.append(item.kind, rule: item.rule, label: item.label, at: item.date)
            bufferedActivity.removeFirst()
        }
    }

    @discardableResult func restoreGrants(_ store: GrantStore, keys: Set<PolicyKey>) -> Bool {
        guard !policyUnavailable, let policyData else { return false }
        do {
            let restored = try store.load(policy: policyData, resolver: snapshot.resolver, keys: keys, now: now())
            grantStore = store
            grantWarning = false
            // A late Keychain unlock must not replace a newer decision or
            // discard independent approvals because one request has started.
            var pruning = discardOnLoad || store.needsPruning
            if !discardOnLoad {
                let busy = Set(executing.values.map(AuthorizationScope.init)).union(pendingSaves.values.map(\.scope))
                for rule in store.expired { log(.expired, rule: rule) }
                for (scope, grant) in restored {
                    guard grants[scope] == nil, !busy.contains(scope), !supersededScopes.contains(scope),
                          !supersededKeys.contains(scope.keyID) else { pruning = true; continue }
                    grants[scope] = grant
                    log(.restored, rule: grant.rule)
                }
            }
            persistGrants(revoking: pruning)
        } catch PolicyFailure.locked, PolicyFailure.unavailable, PolicyFailure.keychain {
            grantWarning = true
            return false
        } catch PolicyFailure.version {
            grantWarning = true
        } catch PolicyFailure.stale {
            grantWarning = true
        } catch {
            store.invalidate()
            grantStore = store
            grantWarning = true
        }
        return true
    }

    @ObservationIgnored private var groupingRevocations = false

    private func persistGrants(revoking: Bool = true) {
        guard !groupingRevocations, let grantStore, let policyData else { return }
        do {
            try grantStore.save(activeGrants, policy: policyData, now: now())
            grantWritePending = false
            grantWarning = false
        } catch {
            // Expiry is already enforced on read. A failed usage update or
            // expiry sweep must not destroy unrelated approvals while locked.
            if revoking { grantStore.invalidate() }
            grantWritePending = true
            grantWarning = true
        }
    }

    public private(set) var rules: [AuthorizationRule] = []
    public private(set) var activity: [Event] = []
    public private(set) var grants: [AuthorizationScope: Grant] = [:]
    public var activeGrants: [Grant] {
        grants.values.filter { $0.uses > 0 }
    }
    public private(set) var policyError: String?
    public var policyUnavailable: Bool { policyError != nil }

    private func failPolicy(_ error: any Error) {
        if case PolicyFailure.locked = error { policyLocked = true } else { policyLocked = false }
        policyError = (error as? PolicyFailure ?? .invalid).localizedDescription
    }
    public private(set) var generation = UUID()
    public var challenge: (@MainActor (AnySecret, LAContext, String) async throws -> Bool?)?
    public var vaultRecovery: (@MainActor (AnySecret, LAContext, String, [UUID: PolicyKey]) async throws -> [UUID: AuthenticationContext])?
    /// Only enabled device-unlock keys may initiate recovery without an SSH request.
    public var startupSecret: (@MainActor (PolicyKey) -> AnySecret?)?
    @ObservationIgnored private var startupUnlock: (context: LAContext, task: Task<Void, Never>)?
    public static func recoveryContext(for secret: AnySecret) -> AuthenticationContext {
        AuthenticationContext(restoring: secret)
    }

    public var onSuccess: (@MainActor (AuthorizationRule, Bool) -> Void)?
    public var onInvalidate: (@MainActor (LAContext) -> Void)?
    public var sessionActive: @MainActor () -> Bool = { true }
    public var onLock: (@MainActor (_ retainedContexts: Set<ObjectIdentifier>) -> Void)?
    public private(set) var confirmations = 0
    public private(set) var uses = 0
    public private(set) var reuses = 0
    public let approvals = ApprovalQueue()
    var interactive = false
    var matchedMode: () -> MatchedApprovalMode = { .direct }
    var preferredMinutes: () -> Int = { 0 }
    var rememberMinutes: (Int) -> Void = { _ in }
    private var preferenceSequence: UInt64 = 0
    private var pendingPreferences = [UUID: UInt64]()
    private var deadlines = [UUID: ContinuousClock.Instant]()
    var approvalChoice: (@MainActor (PolicyRequest, ResolvedPolicy) throws -> ApprovalChoice?)?
    public var requiresSaveAuthentication: @MainActor (AnySecret) -> Bool = { _ in true }
    var saveAuthentication: (@MainActor (LAContext, String) async throws -> Bool)?
    var saveTimeout = Duration.seconds(20)
    public private(set) var ruleSaveFailed = false
    private var choices = [UUID: ApprovalChoice]()
    private var proposals = [UUID: PendingSave]()
    private(set) var saveWaiters = [UUID: AsyncStream<Void>.Continuation]()
    private(set) var pendingSaves = [UUID: PendingSave]()
    private var policy: AuthorizationStore?
    private var policyData: Data?
    private(set) var snapshot = PolicySnapshot()
    private var deferredGroups: [GroupSync] = []
    public var pendingGroupReviews: Int { snapshot.pending.count }

    private func adopt(_ next: PolicySnapshot) {
        for proposal in proposals.values where !proposal.valid(in: next) { proposal.failed = true }
        let previous = snapshot
        let old = previous.resolver
        let updated = next.resolver
        for save in pendingSaves.values where !save.failed && !save.valid(in: next) {
            if updated.resolve(save.origin).policy != save.original {
                cancelSave(save.id)
            } else {
                // A wider edit has gone stale. The frozen signatures still
                // have their own unchanged approval and delivery checks.
                failPersistence(save)
            }
        }
        groupingRevocations = true
        for scope in Set(grants.keys).union(flights.keys) {
            guard let rule = (grants[scope]?.rule ?? flights[scope]?.rule)?.applicationRule,
                  case .exact(let key, let target) = rule.scope else { continue }
            let baseline = grants[scope]?.baseline ?? flights[scope]?.baseline
                ?? old.preview(application: rule.application, key: key, target: target).policy
            if baseline !=
                updated.preview(application: rule.application, key: key, target: target).policy {
                invalidateApproval(scope)
            }
        }
        groupingRevocations = false
        // Save waiters have no approval yet. They must resolve the new policy
        // themselves, including a newly committed grant or an immediate denial.
        var changed = Set(activeRequests.compactMap { id, item in
            saveWaiters[id] == nil && !approvals.reassessing.contains(id) &&
                old.resolve(item).policy != updated.resolve(item).policy ? id : nil
        })
        snapshot = next
        if interactive {
            let waiting = approvals.refreshWaiting(changed: changed) { request, offer, policyChanged in
                guard let item = activeRequests[request.id], let key = item.key else { return nil }
                let before = old.resolve(item)
                let after = updated.resolve(item)
                if policyChanged {
                    // A restricted request has no exact scope. It can still be
                    // denied, and must go through the normal denial path.
                    guard item.authenticationScope != nil, !waitsForSave(request) else { return nil }
                    return approvalPlan(request, item: item, original: after.policy, restoring: nil)
                }
                // Only a panel offering group saves depends on the other members.
                let groupChanged = offer.canSave && previous.saveGroups(for: key, in: old) != next.saveGroups(for: key, in: updated)
                let choicesChanged = offer.canSave && item.authenticationScope.map {
                    next.savedDecisions(for: $0, groups: offer.groups) != offer.existingDecisions
                } == true
                guard groupChanged || choicesChanged || before.sources != after.sources ||
                        before.retained.isEmpty != after.retained.isEmpty else { return nil }
                return approvalPlan(request, item: item, original: after.policy, restoring: nil, mode: offer.mode)
            }
            changed.subtract(waiting)
        }
        // Started challenges and signatures remain bound to their original decision.
        for id in changed { reject(id) }
        wakeSaveWaiters()
        rules = next.rules.compactMap(AuthorizationRule.init(displaying:))
        persistGrants()
        if history != nil || openHistory != nil, previous.rules != next.rules {
            for rule in next.rules where !previous.rules.contains(rule) {
                let changed = previous.rules.contains { $0.application == rule.application && $0.scope == rule.scope }
                logRule(changed ? .changed : .added, rule)
            }
            for rule in previous.rules where !next.rules.contains(where: { $0.application == rule.application && $0.scope == rule.scope }) {
                logRule(.removed, rule)
            }
        }
    }

    private func logRule(_ kind: ActivityKind, _ source: ApplicationRule) {
        let label = [source.labels?.app ?? source.application.identifier, source.labels?.key ?? source.scope.key?.storageKey]
            .compactMap { $0 }.joined(separator: " · ")
        log(kind, rule: AuthorizationRule(displaying: source), label: label)
    }

    private func reload(_ store: AuthorizationStore) throws {
        let (anchor, state) = try store.load()
        policyData = anchor
        adopt(state)
        policyError = nil
        policyLocked = false
        if !deferredGroups.isEmpty { _ = commitGroups() }
    }

    /// Check the local policy before destructive work and commit against that exact version.
    public func prepareVaultRetirement(_ id: String) throws -> @MainActor () throws -> Void {
        try checkPolicy()
        guard let policy, deferredGroups.isEmpty, changing == nil else { throw PolicyFailure.unavailable }
        let original = policyData
        var next = snapshot
        try next.retireVault(id)
        try next.validate()
        return { [self] in
            guard original == policyData else { throw PolicyFailure.stale }
            guard next != snapshot else { return }
            policyData = try policy.save(next, replacing: original)
            adopt(next)
        }
    }

    @discardableResult public func receiveGroups(_ batch: GroupSync) -> Bool {
        guard policy != nil, sessionActive() else { return false }
        // A newer snapshot must not erase an observed tightening while a previous
        // commit is blocked. Replay distinct batches in order under one anchor.
        if deferredGroups.last != batch { deferredGroups.append(batch) }
        return commitGroups()
    }

    private func commitGroups() -> Bool {
        guard let policy, !policyUnavailable, sessionActive() else { return false }
        do {
            // Resume refreshes group state while signing is still suspended.
            try verifyAnchor()
            var next = snapshot
            for batch in deferredGroups { try next.receive(batch) }
            if next != snapshot {
                policyData = try policy.save(next, replacing: policyData)
                adopt(next)
            }
            deferredGroups.removeAll()
            return true
        } catch {
            failPolicy(error)
            lock()
            return false
        }
    }

    private let batchThreshold: @MainActor () -> Int?
    private var presentPendingAuth: (() async throws -> Void)?
    private var activeContext: (any AuthenticationContextProtocol)?
    private var activeTask: Task<Bool, any Error>?
    private var batchActive = false
    private var reviewing = false
    private var reviewTask: Task<Bool, any Error>?
    private var reviewContext: LAContext?
    private var changing: LAContext?
    private var waitingRequests: Set<SignatureRequest> = []
    private var approved: [UUID: AuthenticationContext] = [:]
    public enum Suspension: Hashable, Sendable { case screen, sleep, unverified }
    public private(set) var suspensions: Set<Suspension> = []
    public var isPaused: Bool { !suspensions.isEmpty }
    private enum Recovery: Error { case expired }
    private struct Flight {
        let providerRecovery: Bool
        let id: UUID
        let rule: AuthorizationRule
        let context: any AuthenticationContextProtocol
        let task: Task<Bool, any Error>
        let choice: ApprovalChoice?
        let restoring: UUID?
        let baseline: ResolvedPolicy
        let generation: UUID
        var waiters: [UUID: CheckedContinuation<Void, any Error>] = [:]
    }
    private var flights: [AuthorizationScope: Flight] = [:]
    @ObservationIgnored private var providerRecoveries = [UUID: UUID]()

    private var executing = [UUID: SignatureRequest]()
    private var rejected = Set<UUID>()
    private var evaluating: UUID?
    private var reviewingIDs = Set<UUID>()
    private var approvalTimeout = Duration.seconds(120)
    private var now: @MainActor () -> ContinuousClock.Instant = { .now }

    public convenience init(settingsStore: SettingsStore) {
        self.init(settingsStore: settingsStore, policyStorage: PolicyFiles())
        interactive = true
        matchedMode = { settingsStore.matchedApprovalMode }
        preferredMinutes = { settingsStore.lastApprovalMinutes }
        rememberMinutes = { settingsStore.lastApprovalMinutes = $0 }
    }

    init(settingsStore: SettingsStore, policyStorage: any PolicyStorage,
         now: @escaping @MainActor () -> ContinuousClock.Instant = { .now }) {
        self.now = now
        batchThreshold = {
            settingsStore.multipleRequestScreenEnabled ? max(2, settingsStore.multipleRequestScreenCountThreshold) : nil
        }
        let store = AuthorizationStore(storage: policyStorage)
        policy = store
        approvals.onRejectAll = { [weak self] in
            guard let self, self.interactive else { return }
            for id in self.approvals.reassessing.union(self.saveWaiters.keys) { self.reject(id) }
            // A delivered signature can already own a pending authentication
            // even though its task has not yet entered the interaction queue.
            for save in self.pendingSaves.values where save.authentication != nil {
                self.failSaveAuthentication(save)
            }
        }
        do { try reload(store) }
        catch { failPolicy(error) }
    }

    init(settingsStore _: SettingsStore, testing rules: [AuthorizationRule], testBatchThreshold: Int? = 2,
         approvalTimeout: Duration = .seconds(120), now: @escaping @MainActor () -> ContinuousClock.Instant = { .now }) {
        self.approvalTimeout = approvalTimeout
        self.now = now
        batchThreshold = { testBatchThreshold }
        self.rules = rules
    }

    public func setPendingRequestHandler(_ handler: @escaping () async throws -> Void) {
        presentPendingAuth = handler
    }

    public func retryPolicy() {
        guard let policy, policyUnavailable, changing == nil else { return }
        lock()
        do {
            try reload(policy)
        } catch { failPolicy(error) }
    }

    public func update(_ rule: AuthorizationRule?, remove: Bool = false) async throws {
        if let rule {
            guard rule.canSave, let saved = rule.applicationRule else { throw PolicyFailure.invalid }
            try await editRule(saved, in: catalog, remove: remove)
        } else {
            try await manage(String(appLocalized: .policyResetReason), reset: true) { $0 = PolicySnapshot() }
        }
    }

    var managementAuthentication: (@MainActor (String) async throws -> Bool)?

    /// Authentication covers the displayed change only. Reapply the checked
    /// mutation to the latest state so an unrelated sync cannot be rolled back.
    func manage(_ reason: String, reset: Bool = false, verify: () async throws -> Void = {},
                mutate: (inout PolicySnapshot) throws -> Void) async throws {
        guard let policy, !isPaused, sessionActive(), changing == nil else { throw PolicyFailure.unavailable }
        if reset {
            guard policyUnavailable else { throw PolicyFailure.invalid }
            lock()
        } else { try checkPolicy() }
        let oldAnchor = try policy.storage.read()
        guard reset || oldAnchor == policyData else { throw PolicyFailure.stale }
        let before = generation
        var preview = snapshot
        try mutate(&preview)
        try preview.validate()
        let context = LAContext()
        changing = context
        defer {
            if changing === context {
                changing = nil
                context.invalidate()
                if !deferredGroups.isEmpty { _ = commitGroups() }
            }
        }
        try await verify()
        guard generation == before, changing === context, !isPaused, sessionActive(), !Task.isCancelled
        else { throw PolicyFailure.stale }
        let accepted: Bool
        if let managementAuthentication { accepted = try await managementAuthentication(reason) }
        else { accepted = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) }
        if accepted { try await verify() }
        guard accepted, generation == before, changing === context, !isPaused, sessionActive(),
              !Task.isCancelled else { throw PolicyFailure.stale }
        if !reset { try checkPolicy() }
        var updated = snapshot
        try mutate(&updated)
        do {
            policyData = try policy.save(updated, replacing: reset ? oldAnchor : policyData, reset: reset)
            adopt(updated)
            policyError = nil
            policyLocked = false
            if reset { retryPersistence() }
        } catch {
            do { try reload(policy) } catch { failPolicy(error); lock() }
            throw error
        }
    }

    private func invalidate(_ context: LAContext?) {
        guard let context else { return }
        context.invalidate()
        onInvalidate?(context)
    }

    func release(_ context: (any AuthenticationContextProtocol)?, for request: SignatureRequest) {
        let scope = AuthorizationScope(request)
        if pendingSave(for: request)?.approval != nil { return }
        if let grant = grants[scope], grant.context?.laContext === context?.laContext {
            abandonDelivery(request.id, scope: scope)
            return
        }
        guard let context = context as? AuthenticationContext, context.finish(request) else { return }
        invalidate(context.laContext)
    }

    private func reject(_ id: UUID) {
        if executing[id] != nil { rejected.insert(id) }
        saveWaiters[id]?.finish()
        if interactive { approvals.remove(id) }
        waitingRequests = waitingRequests.filter { $0.id != id }
        if evaluating == id {
            activeTask?.cancel()
            invalidate(activeContext?.laContext)
        }
        if reviewingIDs.contains(id) {
            reviewTask?.cancel()
            invalidate(reviewContext)
        }
        if let approval = approved.removeValue(forKey: id) { invalidate(approval.laContext) }
    }

    private func cancelFlight(_ scope: AuthorizationScope, error: any Error = CancellationError()) {
        guard let flight = flights.removeValue(forKey: scope) else { return }
        flight.task.cancel()
        invalidate(flight.context.laContext)
        for waiter in flight.waiters.values { waiter.resume(throwing: error) }
    }

    private func invalidateApproval(_ scope: AuthorizationScope) {
        if let grant = grants.removeValue(forKey: scope) {
            invalidate(grant.context?.laContext)
            if grant.uses > 0 {
                persistGrants()
                log(.revoked, rule: grant.rule)
            }
        }
        cancelFlight(scope)
        cancelSaves(for: scope)
        wakeSaveWaiters()
    }

    public func revoke(_ scope: AuthorizationScope) {
        if pendingRestore != nil {
            supersededScopes.insert(scope)
            markPendingRevocation()
        }
        invalidateApproval(scope)
        for (id, request) in executing where AuthorizationScope(request) == scope { reject(id) }
        for request in waitingRequests where AuthorizationScope(request) == scope { reject(request.id) }
    }

    public func revokeKey(_ secret: AnySecret, removedHardware: Bool = false) {
        guard let provider = secret.base as? any AuthorizationKeyProviding else { return }
        let id = provider.authorizationKeyID
        if pendingRestore != nil {
            supersededKeys.insert(id.storageKey)
            markPendingRevocation()
        }
        var scopes = Set(grants.keys).union(flights.keys)
        scopes.formUnion(executing.values.map(AuthorizationScope.init))
        scopes.formUnion(waitingRequests.map(AuthorizationScope.init))
        scopes.formUnion(pendingSaves.values.map(\.scope))
        let count = grants.count
        groupingRevocations = true
        for scope in scopes where scope.keyID == id.storageKey { revoke(scope) }
        groupingRevocations = false
        if count != grants.count { persistGrants() }
        if removedHardware, case .secureEnclave = id { forgetHardware(id) }
    }

    public func expire() {
        var expired = Set<UUID>()
        var removed = false
        for (scope, grant) in grants where grant.isExpired(at: now()) {
            if grant.uses > 0 {
                removed = true
                log(.expired, rule: grant.rule)
            }
            if flights[scope]?.restoring == grant.id {
                grants.removeValue(forKey: scope)
                cancelFlight(scope, error: Recovery.expired)
            } else {
                grants.removeValue(forKey: scope)
                invalidate(grant.context?.laContext)
                if interactive && grant.needsUnlock { expired.insert(grant.id) }
            }
        }
        if removed { persistGrants(revoking: false) }
        guard !expired.isEmpty else { return }
        approvals.expireRestorations(expired) { request in
            guard let item = activeRequests[request.id], !waitsForSave(request) else { return nil }
            let original = baseline(request, rule: rule(for: request))
            return approvalPlan(request, item: item, original: original, restoring: nil)
        }
    }

    public func pause(_ reason: Suspension) {
        guard suspensions.insert(reason).inserted else { return }
        // Losing console verification also invalidates a previously suspended context.
        if suspensions.count == 1 || reason == .unverified { interrupt(for: reason) }
    }

    /// The runtime refreshes provider state before releasing the last suspension.
    public func resume(_ reason: Suspension) {
        guard suspensions.contains(reason) else { return }
        if suspensions.count > 1 { suspensions.remove(reason); return }
        guard sessionActive() else { return }
        if policyUnavailable { retryPolicy() }
        suspensions.remove(reason)
        do { try checkPolicy() } catch { lock(); return }
        expire()
        retryPersistence()
        log(.resumed)
    }

    /// Release process-only state without revoking delivered authorizations.
    public func shutdown() {
        log(.stopped)
        pendingRestore = nil
        grantWritePending = false
        openHistory = nil
        bufferedActivity.removeAll()
        grantStore = nil
        history = nil
        interrupt(for: nil)
    }

    public func lock() { interrupt(for: nil) }

    private func interrupt(for suspension: Suspension?) {
        generation = UUID()
        startupUnlock?.task.cancel()
        startupUnlock?.context.invalidate()
        startupUnlock = nil
        approvals.rejectAll()
        approvals.dismissFailure()
        pendingPreferences.removeAll()
        changing?.invalidate()
        changing = nil
        confirmations = 0
        uses = 0
        reuses = 0
        proposals.removeAll()
        choices.removeAll()
        for id in Array(pendingSaves.keys) { cancelSave(id) }
        for scope in Array(flights.keys) { cancelFlight(scope) }
        var retainedContexts = Set<ObjectIdentifier>()
        for (scope, var grant) in grants {
            guard let suspension, grant.uses > 0, !grant.isExpired(at: now()) else {
                invalidate(grant.context?.laContext)
                grants.removeValue(forKey: scope)
                continue
            }
            if suspension == .unverified {
                invalidate(grant.context?.laContext)
                grant.context = nil
            } else if let context = grant.context?.laContext {
                retainedContexts.insert(ObjectIdentifier(context))
            }
            grant.pending.removeAll()
            grants[scope] = grant
        }
        cancelPending()
        if suspension == nil { persistGrants() }
        log(.locked)
        if history == nil && openHistory == nil { activity.removeAll() }
        onLock?(retainedContexts)
    }

    public func cancelPending() {
        activeTask?.cancel()
        invalidate(activeContext?.laContext)
        reviewTask?.cancel()
        invalidate(reviewContext)
        var invalidated = Set<ObjectIdentifier>()
        for context in approved.values where invalidated.insert(ObjectIdentifier(context)).inserted {
            invalidate(context.laContext)
        }
        approved.removeAll()
        waitingRequests.removeAll()
        batchActive = false
    }

    private func checkPolicy() throws {
        guard !isPaused, sessionActive() else {
            if !isPaused { lock() }
            throw PolicyFailure.locked
        }
        try verifyAnchor()
    }

    private func verifyAnchor() throws {
        guard let policy else { return }
        guard !policyUnavailable else { throw PolicyFailure.unavailable }
        do {
            let (data, _) = try policy.load()
            guard data == policyData else { throw PolicyFailure.stale }
        } catch {
            failPolicy(error)
            lock()
            throw error
        }
    }

    // The immutable request's bundle verification can be expensive (nested code).
    // Only reuse it inside this delivery, never across requests. The live socket
    // still verifies its process chain at every boundary and rules are re-resolved.
    @ObservationIgnored private var activeRequests = [UUID: PolicyRequest]()

    func begin(_ request: SignatureRequest, received: ContinuousClock.Instant = .now) {
        if pendingRestore != nil { retryPersistence() }
        if pendingRestore != nil { supersededScopes.insert(AuthorizationScope(request)) }
        deadlines[request.id] = received.advanced(by: approvalTimeout)
        executing[request.id] = request
        activeRequests[request.id] = PolicyRequest(request)
    }

    func end(_ request: SignatureRequest) {
        deadlines[request.id] = nil
        pendingPreferences[request.id] = nil
        activeRequests.removeValue(forKey: request.id)
        executing.removeValue(forKey: request.id)
        rejected.remove(request.id)
        endDelivery(request.id)
    }

    private func rule(for request: SignatureRequest) -> AuthorizationRule {
        let item = activeRequests[request.id] ?? PolicyRequest(request)
        var candidate = AuthorizationRule(request, item: item)
        if policy != nil {
            let resolution = snapshot.resolver.resolve(item)
            candidate.notices = resolution.notices ?? .summary
            switch resolution.policy {
            case .matched(let decision):
                candidate.denied = decision == .deny
                candidate.minutes = max(0, decision.rawValue)
            case .unavailable: candidate.denied = true
            case .singleRequest, .chooseUpTo, .unmatched: break
            }
        } else if let saved = rules.first(where: { $0.scope == candidate.scope }) {
            candidate.denied = saved.denied
            candidate.minutes = saved.minutes
            candidate.notices = saved.notices
        }
        return candidate
    }

    private func record(_ rule: AuthorizationRule, _ kind: ActivityKind) {
        log(kind, rule: rule)
        activity.insert(Event(date: .now, rule: rule, kind: kind), at: 0)
        if activity.count > 100 { activity.removeLast() }
    }

    private func evaluation(_ context: any AuthenticationContextProtocol, request: SignatureRequest,
                            rule: AuthorizationRule, deadline: ContinuousClock.Instant? = nil) -> Task<Bool, any Error> {
        let end = deadline ?? ContinuousClock.now.advanced(by: approvalTimeout)
        let operation = Task {
            let accepted = try await self.evaluate(context, request: request, rule: rule)
            try Task.checkCancellation()
            return accepted && .now < end
        }
        let timer = Task {
            do { try await Task.sleep(until: end, clock: .continuous) } catch { return }
            operation.cancel()
            self.invalidate(context.laContext)
        }
        return Task {
            defer { timer.cancel() }
            return try await withTaskCancellationHandler {
                try await operation.value
            } onCancel: {
                operation.cancel()
            }
        }
    }

    private func evaluate(_ context: any AuthenticationContextProtocol, request: SignatureRequest,
                          rule: AuthorizationRule, count: Int = 1,
                          collectRecovery: (([UUID: AuthenticationContext]) -> Void)? = nil) async throws -> Bool {
        try Task.checkCancellation()
        confirmations += 1
        if let la = context.laContext {
            let suffix: String
            guard let decision = PolicyDecision(rawValue: rule.minutes), decision != .deny else {
                throw PolicyFailure.invalid
            }
            if decision == .ask {
                suffix = String(appLocalized: .policyOnce)
            } else if decision == .forever {
                suffix = decision.title
            } else {
                let date = Date.now
                let seconds: Int
                if let grant = grants[rule.scope], grant.needsUnlock, let expiry = grant.expiry {
                    seconds = max(0, Int(now().duration(to: expiry).components.seconds))
                } else {
                    guard let duration = decision.duration(from: date) else { throw PolicyFailure.invalid }
                    seconds = Int(duration.components.seconds)
                }
                let end = date.addingTimeInterval(Double(seconds))
                if decision.rawValue >= PolicyDecision.oneDay.rawValue {
                    suffix = decision.title + " · " + String(appLocalized: .policyUntil(time: end.formatted(date: .abbreviated, time: .shortened)))
                } else {
                    let expiry = end.formatted(date: .omitted, time: .shortened)
                    suffix = String(appLocalized: .policyExpiry(minutes: (seconds + 59) / 60, time: expiry))
                }
            }
            let scope = rule.scope
            let source = scope.restrictionReason.map { "\(rule.app) (\($0))" } ?? rule.app
            var reason = "\(source) · \(rule.key) …\(scope.fingerprint.suffix(10)) · \(scope.operationTitle) · \(suffix)"
            if count > 1 { reason += " · ×\(count)" }
            if let selection = choices[request.id]?.remember, !requiresSaveAuthentication(request.secret) {
                let summary = ApprovalRange(selection).ruleTitle(minutes: rule.minutes)
                reason += " · \(String(appLocalized: .approvalSave)) · \(summary)"
            }
            la.localizedReason = reason
            if let vaultRecovery, let collectRecovery, rule.managementKey?.isHardware == false,
               let original = grants[scope], original.needsUnlock, original.uses > 0,
               original.baseline == baseline(request, rule: rule), rule.scope.reusable {
                var candidates = [UUID: PolicyKey]()
                for grant in activeGrants where grant.needsUnlock && grant.id != original.id &&
                    !grant.isExpired(at: now()) && grant.rule.managementKey?.isHardware == false {
                    candidates[grant.id] = grant.rule.managementKey
                }
                if !requiresSaveAuthentication(request.secret), !candidates.isEmpty {
                    reason = "\(String(appLocalized: .grantUnlockAll)) (\(candidates.count))\n" + reason
                }
                let prepared = try await vaultRecovery(request.secret, la, reason, candidates)
                collectRecovery(prepared)
                return true
            }
            if let answer = try await challenge?(request.secret, la, reason) { return answer }
        }
        return try await context.evaluate(requireBiometrics: request.secret.authenticationRequirement == .biometryCurrent)
    }

    private func baseline(_ request: SignatureRequest, rule: AuthorizationRule) -> ResolvedPolicy {
        if policy != nil {
            return snapshot.resolver.resolve(activeRequests[request.id] ?? PolicyRequest(request)).policy
        }
        guard rules.contains(where: { $0.scope == rule.scope }),
              let decision = PolicyDecision(rawValue: rule.denied ? -1 : rule.minutes) else { return .unmatched }
        return .matched(decision)
    }

    public func authenticatedContext(for request: SignatureRequest, context: any AuthenticationContextProtocol) async throws -> (any AuthenticationContextProtocol)? {
        let start = generation
        let deadline = deadlines[request.id] ?? ContinuousClock.now.advanced(by: approvalTimeout)
        var candidate = context
        defer { saveWaiters[request.id] = nil }
        while true {
            try checkPolicy()
            try Task.checkCancellation()
            guard start == generation, !rejected.contains(request.id), ContinuousClock.now < deadline else {
                throw CancellationError()
            }
            expire()
            var rule = rule(for: request)
            let scope = rule.scope
            if rule.denied || (policy == nil && !scope.reusable && rules.contains(where: { $0.denied && $0.scope.keyID == scope.keyID })) {
                record(rule, .denied)
                throw PolicyFailure.denied
            }
            if waitsForSave(request) {
                await waitForSaveChange(request.id, until: deadline)
                continue
            }
            saveWaiters[request.id] = nil
            if !request.secret.authenticationRequirement.required && rule.minutes == 0 && policy == nil { return candidate }
            let original = baseline(request, rule: rule)
            do {
                if interactive {
                    if original != .singleRequest, let grant = grants[scope],
                       grant.baseline == original, let context = grant.context {
                        if grant.uses == 0 {
                            // Any pending delivery can be the first one to succeed.
                            pendingPreferences[request.id] = grant.pending.first.flatMap { pendingPreferences[$0] }
                            grants[scope]?.pending.insert(request.id)
                        }
                        return context
                    }
                    if let startupUnlock {
                        // Serialize interactive prompts. Cancellation must not immediately
                        // reopen the same challenge for a request already waiting on it.
                        let waiting = grants[scope]?.id
                        await startupUnlock.task.value
                        if let waiting, grants[scope]?.id == waiting, grants[scope]?.needsUnlock == true,
                           rule.managementKey?.isHardware == false { throw CancellationError() }
                        continue
                    }
                    return try await enqueueApproval(request, rule: rule, original: original, deadline: deadline)
                }
                // A damaged process chain can have the same labels and paths
                // as a previous valid one. Require current verification too.
                if original == .singleRequest {
                    return try await waitForAuthentication(for: request, context: candidate, deadline: deadline)
                }
                if let grant = grants[scope] {
                    rule.minutes = grant.approvedMinutes
                    if grant.uses == 0, let choice = grant.pending.compactMap({ choices[$0] }).first {
                        choices[request.id] = choice
                    }
                } else if let flight = flights[scope] { rule.minutes = flight.rule.minutes }
                else if let choice = try selection(for: request, baseline: original) {
                    rule.minutes = choice.minutes
                    choices[request.id] = choice
                }
                if scope.reusable, rule.minutes > 0 {
                    return try await sharedAuthentication(request, rule: rule, context: candidate,
                                                          baseline: original, deadline: deadline)
                }
                return try await waitForAuthentication(for: request, context: candidate, deadline: deadline)
            } catch is ReassessApproval {
                continue
            } catch Recovery.expired {
                try Task.checkCancellation()
                guard generation == start, !rejected.contains(request.id) else { throw CancellationError() }
                candidate = self.context(for: request)
            } catch {
                if start == generation { record(rule, .unapproved) }
                throw error
            }
        }
    }

    private func sharedAuthentication(_ request: SignatureRequest, rule: AuthorizationRule,
                                      context: any AuthenticationContextProtocol, baseline: ResolvedPolicy,
                                      deadline: ContinuousClock.Instant) async throws -> any AuthenticationContextProtocol {
        let scope = rule.scope
        if let grant = grants[scope], let current = grant.context {
            if grant.uses == 0 { grants[scope]?.pending.insert(request.id) }
            return current
        }
        guard flights[scope]?.waiters[request.id] == nil else { throw PolicyFailure.invalid }
        let id = flights[scope]?.id ?? UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (waiter: CheckedContinuation<Void, any Error>) in
                if flights[scope] == nil {
                    let previous = grants[scope]
                    let task = evaluation(context, request: request, rule: rule, deadline: deadline)
                    flights[scope] = Flight(providerRecovery: previous != nil && providerRecoveries[request.id] == previous?.id,
                                           id: id, rule: rule, context: context, task: task,
                                           choice: choices[request.id], restoring: previous?.id, baseline: baseline, generation: generation)
                    Task {
                        let result = await task.result
                        self.completeFlight(id, rule: rule, result: result)
                    }
                }
                flights[scope]?.waiters[request.id] = waiter
            }
        } onCancel: {
            Task { @MainActor in
                guard self.flights[scope]?.id == id,
                      let waiter = self.flights[scope]?.waiters.removeValue(forKey: request.id) else { return }
                waiter.resume(throwing: CancellationError())
                if self.flights[scope]?.waiters.isEmpty == true { self.cancelFlight(scope) }
            }
        }
        guard let grant = pendingSave(for: request)?.approval ?? grants[scope],
              grant.id == id, let current = grant.context else { throw CancellationError() }
        if Task.isCancelled {
            abandonDelivery(request.id, scope: scope)
            throw CancellationError()
        }
        return current
    }

    func participantCount(for scope: AuthorizationScope) -> Int {
        flights[scope]?.waiters.count ?? 0
    }

    private func completeFlight(_ id: UUID, rule: AuthorizationRule, result: Result<Bool, any Error>) {
        let scope = rule.scope
        guard flights[scope]?.id == id, let flight = flights.removeValue(forKey: scope) else { return }
        do {
            try checkPolicy()
            guard flight.generation == generation else { throw CancellationError() }
            let prior = grants[scope]
            if let restoring = flight.restoring {
                guard let prior, prior.id == restoring else { throw CancellationError() }
                guard !prior.isExpired(at: now()) else {
                    grants.removeValue(forKey: scope)
                    persistGrants()
                    throw Recovery.expired
                }
            }
            guard try result.get() else { throw CancellationError() }
            let ids = Set(flight.waiters.keys)
            grants[scope] = Grant(id: id, rule: rule, uses: prior?.uses ?? 0,
                                  pending: prior == nil ? ids : [], lastUse: prior?.lastUse,
                                  expiry: prior == nil ? now().advanced(by: .seconds(30)) : prior?.expiry,
                                  baseline: flight.baseline, approvedMinutes: rule.minutes, context: flight.context,
                                  restoredFrom: flight.providerRecovery ? flight.restoring : nil, wallExpiry: prior?.wallExpiry)
            if let choice = flight.choice {
                for requestID in ids { choices[requestID] = choice }
            }
            for waiter in flight.waiters.values { waiter.resume() }
        } catch {
            invalidate(flight.context.laContext)
            let cancelled = error is CancellationError || Self.userCancelled(error)
            if !cancelled, let restoring = flight.restoring, grants[scope]?.id == restoring {
                grants.removeValue(forKey: scope)
                persistGrants()
            }
            for waiter in flight.waiters.values { waiter.resume(throwing: error) }
        }
    }

    /// Called only when a provider explicitly reports that no signature was made.
    func recoverAccess(for request: SignatureRequest, signingGrant: UUID?,
                       generation: UUID) async throws -> any AuthenticationContextProtocol {
        let current = try checkedRule(for: request, generation: generation)
        let scope = current.scope
        guard let signingGrant, var grant = grants[scope], grant.uses > 0, !grant.isExpired(at: now()),
              grant.baseline == baseline(request, rule: current) else { throw PolicyFailure.unavailable }
        if grant.id != signingGrant {
            guard grant.restoredFrom == signingGrant, grant.context != nil else { throw CancellationError() }
        } else if let previous = grant.context {
            invalidate(previous.laContext)
            grant.context = nil
            grants[scope] = grant
        } else if !approvals.isRecoveringAccess(signingGrant) &&
                    !(flights[scope]?.restoring == signingGrant && flights[scope]?.providerRecovery == true) {
            // The user already dismissed this round. A late provider response
            // must not bring back its prompt.
            throw CancellationError()
        }
        // Only the round started by this provider failure can also serve
        // outstanding calls. A later manual unlock is a separate round.
        providerRecoveries[request.id] = signingGrant
        defer { providerRecoveries[request.id] = nil }
        guard let restored = try await authenticatedContext(for: request, context: context(for: request))
        else { throw CancellationError() }
        return restored
    }

    private func abandonDelivery(_ request: UUID, scope: AuthorizationScope) {
        guard grants[scope]?.uses == 0 else { return }
        grants[scope]?.pending.remove(request)
        if grants[scope]?.pending.isEmpty == true { invalidateApproval(scope) }
    }

    func context(for request: SignatureRequest) -> AuthenticationContext {
        AuthenticationContext(secret: request.secret, requests: [request], force: policy != nil || rule(for: request).minutes > 0)
    }

    private func checkedRule(for request: SignatureRequest, generation: UUID) throws -> AuthorizationRule {
        try Task.checkCancellation()
        try checkPolicy()
        guard generation == self.generation, !rejected.contains(request.id),
              deadlines[request.id].map({ ContinuousClock.now < $0 }) ?? true else { throw CancellationError() }
        let current = rule(for: request)
        guard !current.denied else { throw PolicyFailure.denied }
        return current
    }

    @discardableResult
    func validate(_ request: SignatureRequest, context: (any AuthenticationContextProtocol)?, generation: UUID) throws -> UUID? {
        let current = try checkedRule(for: request, generation: generation)
        guard let context else { throw CancellationError() }
        let scope = current.scope
        if let grant = pendingSave(for: request)?.approval ?? grants[scope],
           let stored = grant.context, stored.laContext === context.laContext {
            guard !grant.isExpired(at: now()), grant.baseline == baseline(request, rule: current) else { throw CancellationError() }
            return grant.id
        }
        guard context.valid(for: request), (choices[request.id]?.minutes ?? current.minutes) == 0 else { throw CancellationError() }
        return nil
    }

    func signed(_ request: SignatureRequest) {
        var rule = rule(for: request)
        if let choice = choices[request.id] { rule.minutes = choice.minutes }
        var reused = false
        let save = pendingSave(for: request)
        if var grant = save?.approval ?? grants[rule.scope], grant.baseline == baseline(request, rule: rule),
           (choices[request.id]?.minutes ?? grant.approvedMinutes) > 0 {
            rule.minutes = grant.approvedMinutes
            reused = grant.uses > 0
            if !reused {
                grant.pending.removeAll()
                let decision = PolicyDecision(rawValue: rule.minutes) ?? .ask
                let start = Date()
                let duration = decision.duration(from: start)
                grant.expiry = duration.map { now().advanced(by: $0) }
                grant.wallExpiry = duration.map { start.addingTimeInterval($0.timeInterval) }
            }
            grant.uses += 1
            grant.lastUse = Date()
            if let save { save.approval = grant }
            else {
                grants[rule.scope] = grant
                persistGrants(revoking: false)
                if !reused { log(.granted, rule: rule) }
            }
        }
        if let sequence = pendingPreferences[request.id] {
            // Commit a choice once, on its first successful delivery. Older
            // batches may still be signing when a newer choice succeeds.
            pendingPreferences = pendingPreferences.filter { $0.value > sequence }
            rememberMinutes(rule.minutes)
        }
        uses += 1
        if reused { reuses += 1 }
        record(rule, reused ? .reused : (rule.scope.reusable ? .signed : .single))
        delivered(request, rule: rule)
        onSuccess?(rule, reused)
    }

    func deliveryFailed(_ request: SignatureRequest) {
        log(.failed, rule: rule(for: request))
    }

    func signingFailed(_ request: SignatureRequest, context: (any AuthenticationContextProtocol)?) {
        let scope = AuthorizationScope(request)
        record(rule(for: request), .failed)
        if let save = pendingSave(for: request) { cancelSave(save.id) }
        else if let grant = grants[scope], grant.context?.laContext === context?.laContext { revoke(scope) }
    }

    func waitForAuthentication(for request: SignatureRequest, context: any AuthenticationContextProtocol, deadline requested: ContinuousClock.Instant? = nil) async throws -> any AuthenticationContextProtocol {
        waitingRequests.insert(request)
        defer {
            waitingRequests.remove(request)
            if let abandoned = approved.removeValue(forKey: request.id) { release(abandoned, for: request) }
            if waitingRequests.isEmpty { batchActive = false }
        }
        let deadline = requested ?? ContinuousClock.now.advanced(by: approvalTimeout)
        let threshold = batchThreshold()
        while waitingRequests.contains(request), ContinuousClock.now < deadline {
            try Task.checkCancellation()
            if let approval = approved.removeValue(forKey: request.id) { return approval }
            if !batchActive, let threshold, waitingRequests.count >= threshold,
               let presentPendingAuth {
                batchActive = true
                activeTask?.cancel()
                let previous = activeContext
                await previous?.cancel()
                do { try await presentPendingAuth() }
                catch {
                    cancelPending()
                    throw error
                }
            }
            if batchActive || activeTask != nil {
                try await Task.sleep(for: .milliseconds(40))
                continue
            }
            evaluating = request.id
            activeContext = context
            var rule = rule(for: request)
            if let choice = choices[request.id] { rule.minutes = choice.minutes }
            let task = evaluation(context, request: request, rule: rule, deadline: deadline)
            activeTask = task
            let success = await withTaskCancellationHandler {
                (try? await task.value) == true
            } onCancel: {
                task.cancel()
                Task { @MainActor in context.laContext?.invalidate() }
            }
            evaluating = nil
            activeContext = nil
            activeTask = nil
            if task.isCancelled && batchActive { continue }
            guard success, !task.isCancelled, waitingRequests.contains(request) else { throw CancellationError() }
            return context
        }
        throw CancellationError()
    }

    public var batchableRequests: [[SignatureRequest]] {
        let pending = waitingRequests.filter { approved[$0.id] == nil }
        return Dictionary(grouping: pending) { request in
            let scope = AuthorizationScope(request)
            let verified = policy == nil ? scope.reusable :
                (activeRequests[request.id] ?? PolicyRequest(request)).authenticationScope != nil
            return Batch(scope: scope, unique: verified ? nil : request.id)
        }.values.map { $0.sorted() }
    }

    private struct Batch: Hashable {
        let scope: AuthorizationScope
        let unique: UUID?
    }

    public func requestAuthentication(for requests: Set<SignatureRequest>) async throws {
        try checkPolicy()
        guard !reviewing, batchActive, let first = requests.first,
              batchableRequests.contains(where: { requests.isSubset(of: $0) }) else { throw PolicyFailure.invalid }
        reviewing = true
        reviewingIDs = Set(requests.map(\.id))
        defer { reviewing = false; reviewingIDs.removeAll() }
        let context = AuthenticationContext(secret: first.secret, requests: requests, force: policy != nil)
        reviewContext = context.laContext
        let task = evaluation(context, request: first, rule: rule(for: first))
        reviewTask = task
        defer { reviewContext = nil; reviewTask = nil }
        let result = try? await task.value
        guard result == true, requests.isSubset(of: waitingRequests) else {
            invalidate(context.laContext)
            waitingRequests.subtract(requests)
            return
        }
        for request in requests { approved[request.id] = context }
    }
}

// MARK: - Delivery and policy commit
extension AuthenticationHandler {
    private func selection(for request: SignatureRequest, baseline: ResolvedPolicy) throws -> ApprovalChoice? {
        guard let item = activeRequests[request.id], item.authenticationScope != nil,
              let choice = try approvalChoice?(item, baseline) else { return nil }
        guard AuthorizationRule.durations.contains(choice.minutes) else { throw PolicyFailure.invalid }
        switch baseline {
        case .unmatched: break
        case .matched(let limit), .chooseUpTo(let limit):
            guard choice.minutes <= limit.rawValue, choice.remember == nil else { throw PolicyFailure.denied }
        default: throw PolicyFailure.denied
        }
        if choice.remember != nil {
            guard policy != nil else { throw PolicyFailure.unavailable }
            proposals[choice.id] = try PendingSave(choice: choice, request: request, item: item,
                                                    snapshot: snapshot, generation: generation)
        }
        return choice
    }

    // Remain registered until the request resumes so adopt() never rejects an
    // unapproved waiter. Stream cancellation affects this socket alone.
    private func waitForSaveChange(_ id: UUID, until deadline: ContinuousClock.Instant) async {
        let (changes, signal) = AsyncStream<Void>.makeStream()
        saveWaiters[id] = signal
        let timer = Task {
            do { try await Task.sleep(until: deadline, clock: .continuous) } catch { return }
            signal.finish()
        }
        defer { timer.cancel() }
        var iterator = changes.makeAsyncIterator()
        _ = await iterator.next()
    }

    private func wakeSaveWaiters() {
        for signal in saveWaiters.values { signal.finish() }
    }

    private func pendingSave(for request: SignatureRequest) -> PendingSave? {
        guard let choice = choices[request.id] else { return nil }
        return pendingSaves[choice.id]
    }

    func waitsForSave(_ request: SignatureRequest) -> Bool {
        if interactive, let grant = grants[AuthorizationScope(request)], grant.uses == 0,
           grant.pending.contains(where: { choices[$0]?.remember != nil }) { return true }
        guard !pendingSaves.isEmpty else { return false }
        let item = activeRequests[request.id] ?? PolicyRequest(request)
        return pendingSaves.values.contains {
            !$0.failed && !$0.deliveries.contains(request.id) && $0.affects(item, current: snapshot)
        }
    }

    /// No suspension point between this registration and the socket write.
    func prepareDelivery(_ request: SignatureRequest) throws {
        guard let choice = choices[request.id], choice.remember != nil else { return }
        if let save = pendingSaves[choice.id] {
            guard save.deliveries.contains(request.id) else { throw PolicyFailure.stale }
            return
        }
        guard let save = proposals.removeValue(forKey: choice.id), generation == save.generation else {
            throw PolicyFailure.stale
        }
        // The exact signature has just passed validate(). A change to a wider
        // selection can invalidate its persistence without blocking delivery.
        if !save.valid(in: snapshot) { save.failed = true }
        if choice.minutes > 0 { save.approval = grants.removeValue(forKey: save.scope) }
        save.deliveries = Set(choices.compactMap { $0.value.id == choice.id ? $0.key : nil })
        pendingSaves[save.id] = save
        if interactive { approvals.reassess { waitsForSave($0) } }
        wakeSaveWaiters()
    }

    private func endDelivery(_ id: UUID) {
        guard let choice = choices.removeValue(forKey: id) else { return }
        guard let save = pendingSaves[choice.id] else {
            if !choices.values.contains(where: { $0.id == choice.id }),
               !flights.values.contains(where: { $0.choice?.id == choice.id }) {
                proposals[choice.id] = nil
            }
            return
        }
        save.deliveries.remove(id)
        guard save.deliveries.isEmpty else { return }
        if save.deliveredAt == nil || save.failed { cancelSave(save.id) }
        else if save.authenticated { commitSave(save) }
    }

    private func delivered(_ request: SignatureRequest, rule: AuthorizationRule) {
        guard let choice = choices[request.id], let save = pendingSaves[choice.id], save.deliveredAt == nil else { return }
        save.deliveredAt = now()
        ruleSaveFailed = false
        guard !save.failed else { reportSaveFailure(save); return }
        guard requiresSaveAuthentication(request.secret) else {
            save.authenticated = true
            return
        }
        let context = LAContext()
        save.authentication = context
        let deadline = ContinuousClock.now.advanced(by: saveTimeout)
        save.timer = Task { [weak self, weak save] in
            do { try await Task.sleep(until: deadline, clock: .continuous) } catch { return }
            if let save { self?.failSaveAuthentication(save) }
        }
        save.task = Task { [weak self, weak save] in
            guard let self, let save else { return }
            do {
                let range = ApprovalRange(save.proposal.scope)
                let reason = "\(String(appLocalized: .approvalSaving)) · \(rule.app) · \(range.ruleTitle(minutes: choice.minutes)) · \(rule.key) · \(rule.scope.operationTitle)"
                if interactive {
                    let offer = ApprovalBatch.Offer(mode: .save, minutes: choice.minutes, sources: [range])
                    _ = try await approvals.enqueue(request, scope: nil, offer: offer, deadline: deadline) {
                        [weak self] batch, _, _, _ in
                        guard let self, self.pendingSaves[save.id] === save else { throw CancellationError() }
                        batch.invalidate = { context.invalidate() }
                        try await self.confirmSave(context, reason: reason)
                        return nil
                    }
                } else { try await confirmSave(context, reason: reason) }
                guard !Task.isCancelled, ContinuousClock.now < deadline,
                      pendingSaves[save.id] === save else { throw CancellationError() }
                save.authenticated = true
                save.timer?.cancel()
                if save.deliveries.isEmpty { commitSave(save) }
            } catch { failSaveAuthentication(save) }
        }
    }

    private func confirmSave(_ context: LAContext, reason: String) async throws {
        let accepted: Bool
        if let saveAuthentication { accepted = try await saveAuthentication(context, reason) }
        else { accepted = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) }
        guard accepted else { throw CancellationError() }
    }

    private func reportSaveFailure(_ save: PendingSave) {
        ruleSaveFailed = true
        if interactive, generation == save.generation { approvals.reportFailure() }
    }

    private func failSaveAuthentication(_ save: PendingSave) {
        guard pendingSaves[save.id] === save, !save.authenticated, !save.failed else { return }
        failPersistence(save)
    }

    private func failPersistence(_ save: PendingSave) {
        save.failed = true
        save.stop()
        if save.deliveredAt != nil { reportSaveFailure(save) }
        wakeSaveWaiters()
        // Frozen deliveries may still be signing. They share this approval,
        // but a failed save must never make it reusable by later requests.
        if save.deliveries.isEmpty { cancelSave(save.id) }
    }

    private func cancelSaves(for scope: AuthorizationScope) {
        for (id, save) in pendingSaves where save.scope == scope { cancelSave(id) }
    }

    private func cancelSave(_ id: UUID) {
        guard let save = pendingSaves.removeValue(forKey: id) else { return }
        save.stop()
        wakeSaveWaiters()
        if save.deliveredAt != nil && !save.failed { reportSaveFailure(save) }
        invalidate(save.approval?.context?.laContext)
        for request in save.deliveries {
            reject(request)
            choices.removeValue(forKey: request)
        }
    }

    private func commitSave(_ save: PendingSave) {
        guard pendingSaves[save.id] === save, !save.failed, save.authenticated, let start = save.deliveredAt,
              let policy, !isPaused, generation == save.generation, sessionActive(),
              save.valid(in: snapshot) else { cancelSave(save.id); return }
        do {
            try checkPolicy()
            let next = save.applying(to: snapshot)
            let anchor = try policy.save(next, replacing: policyData)
            policyData = anchor
            pendingSaves.removeValue(forKey: save.id)
            save.stop()
            adopt(next)
            guard let grant = save.approval else { return }
            let result = next.resolver.resolve(save.origin).policy
            guard case .matched(let decision) = result else { invalidate(grant.context?.laContext); return }
            let minutes = min(decision.rawValue, grant.approvedMinutes)
            // Saving may shorten a grant, but must never restart its original timer.
            let end = minutes == grant.approvedMinutes ? grant.expiry : decision.duration().map { start.advanced(by: $0) }
            guard minutes > 0, end.map({ $0 > now() }) ?? true else { invalidate(grant.context?.laContext); return }
            grants[save.scope] = Grant(id: grant.id, rule: grant.rule, uses: grant.uses, lastUse: grant.lastUse,
                                       expiry: end, baseline: result, approvedMinutes: minutes, context: grant.context,
                                       wallExpiry: minutes == grant.approvedMinutes ? grant.wallExpiry : nil)
            persistGrants()
            log(.granted, rule: grant.rule)
        } catch {
            cancelSave(save.id)
            // Failure after the Keychain update is ambiguous. Read the actual
            // anchor, and never replay a response or manufacture a timed grant.
            do { try reload(policy) } catch { failPolicy(error); lock() }
        }
    }

    private func forgetHardware(_ key: AuthorizationKeyID) {
        guard let policy else { return }
        var next = snapshot
        next.forgetHardware(key)
        guard next != snapshot else { return }
        do {
            try verifyAnchor()
            policyData = try policy.save(next, replacing: policyData)
            adopt(next)
        } catch { failPolicy(error); lock() }
    }
}

// MARK: - Interactive approval
extension AuthenticationHandler {
    /// Start once after the grant store becomes readable, including a delayed
    /// login Keychain unlock. Listening on the socket need not wait for Touch ID.
    private func unlockAtStartup() {
        guard interactive, let startupSecret, let vaultRecovery, startupUnlock == nil,
              approvals.panels.isEmpty, !isPaused else { return }
        let eligible = activeGrants.filter {
            $0.needsUnlock && !$0.isExpired(at: now()) && $0.rule.managementKey?.isHardware == false
        }
        guard let first = eligible.first, let key = first.rule.managementKey,
              let secret = startupSecret(key), PolicyKey(secret: secret) == key,
              !requiresSaveAuthentication(secret) else { return }
        let primary = Self.recoveryContext(for: secret)
        guard let la = primary.laContext else { return }
        let epoch = generation
        let task = Task { @MainActor in
            var prepared = [first.id: primary]
            defer {
                if startupUnlock?.context === la { startupUnlock = nil }
                for unused in prepared.values { invalidate(unused.laContext) }
            }
            do {
                try Task.checkCancellation()
                try checkPolicy()
                let live = eligible.filter {
                    grants[$0.rule.scope]?.id == $0.id && !$0.isExpired(at: now())
                }
                guard epoch == generation, live.first?.id == first.id, startupSecret(key) == secret else { return }
                var others = [UUID: PolicyKey]()
                for grant in live where grant.id != first.id { others[grant.id] = grant.rule.managementKey }
                let reason = "\(String(appLocalized: .grantStartupUnlock)) (\(live.count))"
                la.localizedReason = reason
                let deadline = ContinuousClock.now.advanced(by: approvalTimeout)
                let timeout = Task {
                    do { try await Task.sleep(until: deadline, clock: .continuous) } catch { return }
                    la.invalidate()
                }
                defer { timeout.cancel() }
                confirmations += 1
                let additional = try await vaultRecovery(secret, la, reason, others)
                prepared.merge(additional) { current, _ in current }
                try Task.checkCancellation()
                try checkPolicy()
                guard epoch == generation, ContinuousClock.now < deadline else { return }
                _ = installRecovered(&prepared)
            } catch {
                // Leave the original grants locked. A later explicit request
                // can retry, but background refreshes must never re-prompt.
                return
            }
        }
        startupUnlock = (la, task)
    }

    private func installRecovered(_ prepared: inout [UUID: AuthenticationContext]) -> Set<AuthorizationScope> {
        var unlocked = Set<AuthorizationScope>()
        guard !prepared.isEmpty else { return unlocked }
        for grant in activeGrants where grant.needsUnlock && !grant.isExpired(at: now()) {
            guard let recovered = prepared[grant.id], grant.rule.managementKey?.isHardware == false,
                  PolicyKey(secret: recovered.secret) == grant.rule.managementKey else { continue }
            let scope = grant.rule.scope
            grants[scope]?.context = prepared.removeValue(forKey: grant.id)
            unlocked.insert(scope)
            log(.resumed, rule: grant.rule)
        }
        return unlocked
    }

    private func enqueueApproval(_ request: SignatureRequest, rule: AuthorizationRule, original: ResolvedPolicy,
                                 deadline: ContinuousClock.Instant) async throws -> AuthenticationContext {
        let item = activeRequests[request.id] ?? PolicyRequest(request)
        let restoring = original == .singleRequest ? nil : grants[rule.scope]
        guard let plan = approvalPlan(request, item: item, original: original, restoring: restoring) else {
            throw PolicyFailure.unavailable
        }
        let epoch = generation
        let result = try await approvals.enqueue(request, scope: item.authenticationScope, offer: plan.offer,
                                                 deadline: deadline, received: deadline - approvalTimeout,
                                                 operation: plan.operation)
        guard let result else { throw CancellationError() }
        if Task.isCancelled || generation != epoch || rejected.contains(request.id) || ContinuousClock.now >= deadline {
            release(result, for: request)
            throw CancellationError()
        }
        return result
    }

    private func approvalPlan(_ request: SignatureRequest, item: PolicyRequest, original: ResolvedPolicy,
                              restoring: Grant?, mode displayedMode: ApprovalPanel.Mode? = nil) -> ApprovalBatch.Plan? {
        let state = snapshot
        var offer = ApprovalBatch.Offer(mode: .restricted, minutes: 0, maximum: 0)
        if let restoring {
            offer = .init(mode: .restore, minutes: restoring.approvedMinutes, restoringGrant: restoring.id,
                          providerRecovery: providerRecoveries[request.id] == restoring.id)
        } else if let exact = item.authenticationScope {
            let resolver = state.resolver
            let resolution = resolver.resolve(item)
            switch original {
            case .unavailable, .matched(.deny): return nil
            case .unmatched, .chooseUpTo:
                let preference = preferredMinutes()
                let limit: Int
                if case .chooseUpTo(let decision) = original { limit = decision.rawValue }
                else { limit = PolicyDecision.forever.rawValue }
                let initial = AuthorizationRule.durations.contains(preference) && preference <= limit ? preference : 0
                offer = .init(mode: .first, minutes: initial, maximum: limit, canSave: original == .unmatched)
            case .matched(let decision):
                let mode = displayedMode ?? approvalMode()
                let canSave = mode == .full && resolution.retained.isEmpty
                offer = .init(mode: mode, minutes: decision.rawValue, maximum: canSave ? PolicyDecision.forever.rawValue : decision.rawValue,
                              canSave: canSave)
            case .singleRequest: break
            }
            // The selected duration and local ceiling can both differ from
            // the saved rule. All winning sources have the same decision.
            offer.matchedMinutes = resolution.sources.first?.decision.rawValue
            offer.locallyLimited = !resolution.retained.isEmpty
            offer.sources = resolution.sources.map { ApprovalRange($0.scope) }.sorted {
                String(describing: $0) < String(describing: $1)
            }
            if offer.canSave {
                offer.groups = state.saveGroups(for: exact.key, in: resolver).keys.sorted { $0.uuidString < $1.uuidString }
                offer.existingDecisions = state.savedDecisions(for: exact, groups: offer.groups)
                offer.separateAuthentication = requiresSaveAuthentication(request.secret)
            }
        }
        let epoch = generation
        let operation: ApprovalBatch.Operation = {
            [weak self] batch, minutes, remember, edited in
            guard let self, epoch == self.generation else { throw CancellationError() }
            return try await self.authenticateBatch(batch, minutes: minutes, remember: remember, edited: edited,
                                                    original: original, presented: state, restoring: restoring?.id)
        }
        return (offer, operation)
    }

    private func approvalMode() -> ApprovalPanel.Mode {
        switch matchedMode() {
        case .direct: .direct
        case .simple: .simple
        case .full: .full
        }
    }

    private func authenticateBatch(_ batch: ApprovalBatch, minutes: Int, remember: ApprovalRange?, edited: Bool,
                                   original: ResolvedPolicy, presented: PolicySnapshot,
                                   restoring: UUID?) async throws -> AuthenticationContext {
        try checkPolicy()
        let epoch = generation
        guard let first = batch.members.first?.request, let item = activeRequests[first.id] else {
            throw CancellationError()
        }
        var rule = rule(for: first)
        let scope = rule.scope
        guard !rule.denied, baseline(first, rule: rule) == original else { throw PolicyFailure.stale }
        if waitsForSave(first) { throw ReassessApproval() }
        let prior = original == .singleRequest ? nil : grants[scope]
        guard prior?.id == restoring else { throw ReassessApproval() }
        if let prior, prior.isExpired(at: now()) { expire(); throw ReassessApproval() }
        let selection = item.authenticationScope.flatMap { exact in remember.map { $0.scope(for: exact) } }
        let choice = ApprovalChoice(minutes: minutes, remember: selection)
        if remember != nil {
            let proposal = try PendingSave(choice: choice, request: first, item: item, snapshot: presented,
                                           generation: epoch)
            guard proposal.valid(in: snapshot) else { throw ReassessApproval() }
            proposals[choice.id] = proposal
        }
        rule.minutes = minutes
        let requests = Set(batch.members.map(\.request))
        for request in requests { choices[request.id] = choice }
        if edited && original == .unmatched {
            preferenceSequence += 1
            for request in requests { pendingPreferences[request.id] = preferenceSequence }
        }
        let context = AuthenticationContext(secret: first.secret, requests: requests, force: true)
        batch.invalidate = { [weak self] in self?.invalidate(context.laContext) }
        // Prepared sessions belong to this batch until its primary approval
        // and at least one live caller have passed all post-prompt checks.
        var prepared = [UUID: AuthenticationContext]()
        defer { for unused in prepared.values { invalidate(unused.laContext) } }
        let accepted: Bool
        do {
            accepted = try await evaluate(context, request: first, rule: rule, count: requests.count) {
                prepared = $0
            }
        } catch {
            if let restoring, grants[scope]?.id == restoring, !Task.isCancelled,
               !(error is CancellationError), !Self.userCancelled(error) {
                invalidateApproval(scope)
            }
            throw error
        }
        try Task.checkCancellation()
        try checkPolicy()
        guard accepted, epoch == generation, !batch.members.isEmpty else { throw CancellationError() }
        if let prior {
            guard grants[scope]?.id == prior.id else { throw CancellationError() }
            if prior.isExpired(at: now()) {
                expire()
                throw ReassessApproval()
            }
        }
        let live = Set(batch.members.filter { $0.deadline > .now }.map(\.id))
        guard !live.isEmpty else { throw CancellationError() }
        for request in requests where !live.contains(request.id) { _ = context.finish(request) }
        if minutes > 0 {
            guard item.authenticationScope != nil else { throw PolicyFailure.invalid }
            grants[scope] = Grant(id: batch.id, rule: rule, uses: prior?.uses ?? 0,
                                  pending: prior == nil ? live : [], lastUse: prior?.lastUse,
                                  expiry: prior == nil ? now().advanced(by: approvalTimeout) : prior?.expiry, baseline: original,
                                  approvedMinutes: minutes, context: context,
                                  restoredFrom: batch.offer.providerRecovery ? restoring : nil, wallExpiry: prior?.wallExpiry)
            if prior != nil { log(.resumed, rule: rule) }
            let unlocked = installRecovered(&prepared).union([scope])
            approvals.reassess { unlocked.contains(AuthorizationScope($0)) }
        }
        return context
    }

    private static func userCancelled(_ error: any Error) -> Bool {
        guard let error = error as? LAError else { return false }
        return [.userCancel, .systemCancel, .appCancel].contains(error.code)
    }
}
