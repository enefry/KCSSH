import Foundation
import SecretKit

extension PolicySnapshot {
    // The winning source alone cannot say whether saving a broader scope
    // would replace an existing rule hidden by a more specific one.
    func savedDecisions(for exact: ExactAuthenticationScope, groups: [UUID]) -> [ApprovalRange: PolicyDecision] {
        var result = [ApprovalRange: PolicyDecision]()
        for rule in rules where rule.application == exact.application {
            let range = ApprovalRange(rule.scope)
            if case .group(let id) = range, !groups.contains(id) { continue }
            if range.scope(for: exact) == rule.scope { result[range] = rule.decision }
        }
        return result
    }
}

extension AuthenticationHandler.Event {
    public var knownTarget: AuthorizationRule? {
        guard kind == .signed || kind == .reused || kind == .denied, rule.canSave else { return nil }
        return rule
    }
}

extension ActivityPage {
    @concurrent public func knownTargets() async throws -> [AuthorizationRule] {
        var seen = Set<AuthorizationScope>()
        return try items.compactMap { item in
            try Task.checkCancellation()
            guard let rule = item.event?.knownTarget, seen.insert(rule.id).inserted else { return nil }
            return rule
        }
    }
}

/// One row per signing identity, credential and operation. A recorded request
/// supplies a destination only, never the policy or a reusable approval.
public struct AuthorizationRow: Identifiable, Sendable {
    public let id: ReviewScope
    public let targets: [PolicyTarget]
    public let policy: EffectiveAuthorization
    public let exceptions: [ApplicationRule]
    public let appName: String
    public let keyName: String
}

extension AuthorizationCatalog {
    public func row(application: SigningIdentity, name: String, key: PolicyKey, keyName: String,
                    operation: PolicyOperation, recent: [AuthorizationRule]) -> AuthorizationRow {
        let id = ReviewScope(application: application, key: key, operation: operation)
        let exceptions = applicable(to: key, application: application, operation: operation).filter {
            if case .exact = $0.scope { return true }
            return false
        }
        var seen = Set<PolicyTarget>()
        let matches = recent.compactMap { rule -> ApplicationRule? in
            guard rule.application == application, rule.managementKey == key, rule.canSave else { return nil }
            return rule.applicationRule
        }
        let targets = (exceptions + matches).compactMap { item -> PolicyTarget? in
            guard item.application == application, case .exact(key, let target) = item.scope,
                  target.operation == operation, target.isValid, seen.insert(target).inserted else { return nil }
            return target
        }
        return AuthorizationRow(id: id, targets: targets, policy: effective(application, key: key, operation: operation),
                                exceptions: exceptions, appName: name, keyName: keyName)
    }
}

public struct AuthorizationBatch: Sendable {
    public enum Mode: Sendable { case targets, keys, consolidate }
    public struct Change: Sendable {
        public let rule: ApplicationRule
        public let remove: Bool
        public let before: ResolvedPolicy
        public let after: ResolvedPolicy
        public let adding: Bool
    }
    /// A key default and the exceptions explicitly removed with it are indivisible.
    public struct Item: Identifiable, Sendable {
        public let id = UUID()
        public let changes: [Change]
        public let preserved: [ApplicationRule]
        public var liftsDenial: Bool {
            changes.contains { $0.before == .matched(.deny) && $0.after != .matched(.deny) }
        }
    }

    fileprivate let original: PolicySnapshot
    public let items: [Item]
    public let skipped: Int
    public let mode: Mode
    public let decision: PolicyDecision?
    public let operation: PolicyOperation

    public init(catalog: AuthorizationCatalog, rows: [AuthorizationRow], mode: Mode,
                decision: PolicyDecision?, removeExceptions: Bool = false) throws {
        guard let first = rows.first, Set(rows.map(\.id)).count == rows.count,
              rows.allSatisfy({ $0.id.operation == first.id.operation }),
              Set(rows.map(\.id.application)).count == 1 || Set(rows.map(\.id.key)).count == 1,
              mode == .keys || !removeExceptions, mode != .consolidate || decision == nil
        else { throw PolicyFailure.invalid }
        self.original = catalog.state
        self.operation = first.id.operation
        self.mode = mode
        self.decision = decision
        var output = [Item]()
        var skipped = 0
        for row in rows {
            let app = row.id.application, key = row.id.key
            let keyScope = PolicyScope.key(key, row.id.operation)
            let inherited = catalog.effective(app, key: key, operation: row.id.operation)
            let exceptions = catalog.applicable(to: key, application: app, operation: row.id.operation).filter {
                if case .exact = $0.scope { return true }
                return false
            }
            func resolve(_ state: PolicySnapshot, _ scope: PolicyScope) -> EffectiveAuthorization {
                let resolver = state.resolver
                if case .exact(_, let target) = scope {
                    return .init(resolver.preview(application: app, key: key, target: target))
                }
                return .init(resolver.inheritance(app, key, row.id.operation))
            }
            func change(_ scope: PolicyScope, to value: PolicyDecision?, in state: inout PolicySnapshot) throws -> Change? {
                let old = catalog.rule(app, scope)
                let before = resolve(catalog.state, scope)
                guard !before.limited, before.policy != .unavailable else { throw PolicyFailure.stale }
                let rule: ApplicationRule
                if let value {
                    guard before.policy != .matched(value) else { return nil }
                    rule = ApplicationRule(application: app, name: row.appName, scope: scope, keyName: row.keyName,
                                           decision: value, notices: old?.notices ?? before.notices ?? .summary)
                } else {
                    guard let old else { return nil }
                    rule = old
                }
                state.edit(rule, remove: value == nil)
                let after = resolve(state, scope)
                guard !after.limited, after.policy != .unavailable,
                      value.map({ after.policy == .matched($0) }) ?? true else { throw PolicyFailure.stale }
                return Change(rule: rule, remove: value == nil, before: before.policy, after: after.policy, adding: old == nil)
            }
            switch mode {
            case .keys:
                var state = catalog.state
                var changes = [Change]()
                if let edit = try change(keyScope, to: decision, in: &state) { changes.append(edit) }
                if removeExceptions {
                    for exception in exceptions {
                        if let edit = try change(exception.scope, to: nil, in: &state) { changes.append(edit) }
                    }
                }
                if changes.isEmpty { skipped += 1 }
                else { output.append(Item(changes: changes, preserved: removeExceptions ? [] : exceptions)) }
            case .targets, .consolidate:
                if row.targets.isEmpty { skipped += 1 }
                for target in row.targets {
                    let scope = PolicyScope.exact(key, target)
                    if mode == .consolidate {
                        guard let rule = catalog.rule(app, scope), !inherited.limited,
                              inherited.policy == .matched(rule.decision), inherited.notices == rule.notices,
                              rule.decision != .deny, !catalog.exact(app, key: key, target: target).limited else { continue }
                    }
                    var state = catalog.state
                    if let edit = try change(scope, to: decision, in: &state) {
                        output.append(Item(changes: [edit], preserved: []))
                    } else { skipped += 1 }
                }
            }
        }
        self.items = output
        self.skipped = skipped
    }
}

extension AuthenticationHandler {
    public func apply(_ batch: AuthorizationBatch, selecting ids: Set<UUID>,
                      available: () -> Set<PolicyKey>) async throws {
        let selection = batch.items.filter { ids.contains($0.id) }
        guard !ids.isEmpty, selection.count == ids.count else { throw PolicyFailure.invalid }
        let edits = selection.flatMap(\.changes)
        let keys = Set(edits.compactMap(\.rule.scope.key))
        let count = String(edits.count)
        let apps = Set(edits.map(\.rule.application.identifier)).sorted().joined(separator: ", ")
        let operation = String(appLocalized: batch.operation == .login ? .approvalLogin : .approvalSignature)
        let scope = String(appLocalized: batch.mode == .keys ? .batchDefaults : .batchTargets)
        let action = batch.decision?.title ?? String(appLocalized: .policyRemove)
        var reason = [operation, scope, action, "×" + count]
        if selection.contains(where: \.liftsDenial) { reason.append(String(appLocalized: .batchLiftDeny)) }
        if edits.contains(where: \.remove), batch.decision != nil { reason.append(String(appLocalized: .policyRemove)) }
        if let key = keys.first, keys.count == 1 { reason.append("…" + key.fingerprint.suffix(10)) }
        reason.append(apps)
        try await manage(reason.joined(separator: " · ")) { state in
            // manage runs this both before and after the single authentication.
            guard state == batch.original, keys.isSubset(of: available()) else { throw PolicyFailure.stale }
            for edit in edits { state.edit(edit.rule, remove: edit.remove) }
        }
    }
}
