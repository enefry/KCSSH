import Foundation
import Testing
@testable import SecretAgentKit

@Suite(.serialized) @MainActor struct AuthorizationBatchTests: ApprovalFixture {
    private func row(_ handler: AuthenticationHandler, _ name: String = "primary",
                     hosts: [UInt8] = [1], app identity: SigningIdentity? = nil) throws -> AuthorizationRow {
        let key = try #require(PolicyRequest(request(name)).key)
        return handler.catalog.row(application: identity ?? app, name: "App", key: key, keyName: name,
                                   operation: .login, recent: hosts.map { AuthorizationRule(request(name, host: $0)) })
    }

    @Test func oneAuthenticationForMultipleKeysAndOnlyAffectedGrantsChange() async throws {
        let memory = PolicyMemory()
        let h = try handler(.init(rules: [timed]), memory: memory)
        for id in ["primary", "another", "keep"] { try await deliver(h, request(id)) }
        let keep = try #require(h.grants[AuthorizationScope(request("keep"))])
        let rows = try [row(h, hosts: [1, 1, 2]), row(h, "another")]
        #expect(rows[0].targets.count == 2)
        let batch = try AuthorizationBatch(catalog: h.catalog, rows: rows, mode: .targets, decision: .oneWeek)
        #expect(batch.items.count == 3)
        var prompts = 0
        h.managementAuthentication = { _ in prompts += 1; return true }
        try await h.apply(batch, selecting: Set(batch.items.map(\.id))) { Set(rows.map(\.id.key)) }
        #expect(prompts == 1)
        #expect(h.activeGrants.count == 1 && h.activeGrants.first?.id == keep.id)
        let persisted = try AuthorizationStore(storage: memory).load().1
        #expect(persisted.rules.count == 4)
        #expect(persisted.resolver.resolve(PolicyRequest(request(host: 3))).policy == .matched(.fifteenMinutes))
        #expect(persisted.resolver.resolve(PolicyRequest(request("another"))).policy == .matched(.oneWeek))
        let repeated = try AuthorizationBatch(catalog: h.catalog, rows: [row(h, hosts: [1, 2])], mode: .targets, decision: .oneWeek)
        #expect(repeated.items.isEmpty && repeated.skipped == 2)
        try await deliver(h, request())
        try await deliver(h, request())
        #expect(h.grants[AuthorizationScope(request())]?.uses == 2)
    }

    @Test func previewPreservesOrRemovesExactExceptionsAndProtectsDenials() async throws {
        let key = try #require(PolicyRequest(request()).key)
        let target = try #require(PolicyRequest(request()).target)
        let deny = ApplicationRule(application: app, scope: .exact(key, target), decision: .deny)
        let h = try handler(.init(rules: [timed, deny]))
        let rows = try [row(h)]
        let normal = try AuthorizationBatch(catalog: h.catalog, rows: rows, mode: .keys, decision: .oneHour)
        let first = try #require(normal.items.first)
        #expect(first.preserved == [deny] && !first.liftsDenial)
        let merged = try AuthorizationBatch(catalog: h.catalog, rows: rows, mode: .keys, decision: .oneHour, removeExceptions: true)
        let item = try #require(merged.items.first)
        #expect(item.changes.count == 2 && item.liftsDenial)
        #expect(item.changes.last?.after == .matched(.oneHour))
        h.managementAuthentication = { _ in true }
        try await h.apply(merged, selecting: [item.id]) { [key] }
        #expect(h.catalog.rule(app, deny.scope) == nil)
        #expect(h.catalog.exact(app, key: key, target: target).policy == .matched(.oneHour))
        await #expect(throws: PolicyFailure.self) { try await h.apply(normal, selecting: [first.id]) { [key] } }
    }

    @Test func consolidateDoesNotDropDifferentNoticesOrExpandScope() async throws {
        let key = try #require(PolicyRequest(request()).key)
        let t1 = try #require(PolicyRequest(request()).target)
        let t2 = try #require(PolicyRequest(request(host: 2)).target)
        let a = ApplicationRule(application: app, scope: .exact(key, t1), decision: timed.decision)
        let b = ApplicationRule(application: app, scope: .exact(key, t2), decision: timed.decision, notices: .every)
        let h = try handler(.init(rules: [timed, a, b]))
        let clean = try AuthorizationBatch(catalog: h.catalog, rows: [row(h)], mode: .consolidate, decision: nil)
        #expect(clean.items.count == 1 && clean.items.first?.changes.first?.rule == a)
        h.managementAuthentication = { _ in true }
        try await h.apply(clean, selecting: Set(clean.items.map(\.id))) { [key] }
        #expect(h.catalog.rules == [timed, b])
    }

    @Test func cancelOrDisappearingKeyLeavesNoPartialEdits() async throws {
        let memory = PolicyMemory()
        let h = try handler(.init(rules: [timed]), memory: memory)
        let anchor = memory.anchor
        let rows = try [row(h), row(h, "other")]
        let batch = try AuthorizationBatch(catalog: h.catalog, rows: rows, mode: .keys, decision: .oneDay)
        let ids = Set(batch.items.map(\.id))
        var available = Set(rows.map(\.id.key))
        h.managementAuthentication = { _ in false }
        await #expect(throws: PolicyFailure.self) { try await h.apply(batch, selecting: ids) { available } }
        h.managementAuthentication = { _ in available.remove(rows[0].id.key); return true }
        await #expect(throws: PolicyFailure.self) { try await h.apply(batch, selecting: ids) { available } }
        #expect(memory.anchor == anchor && h.catalog.rules == [timed])
    }

    @Test func historyOnlyIncludesVerifiedRequestsAndDeduplicatesTargets() async throws {
        var page = ActivityPage()
        for (index, kind) in [ActivityKind.signed, .reused, .removed, .unapproved, .single, .failed, .denied].enumerated() {
            let request = request(host: UInt8(max(1, index)))
            let rule = AuthorizationRule(request)
            page.items.append(.init(id: Int64(index), date: .now, kind: kind, rule: rule, label: nil))
        }
        let targets = try await page.knownTargets()
        #expect(targets.count == 2)
        #expect(targets.map(\.id) == [AuthorizationRule(request(host: 1)).id, AuthorizationRule(request(host: 6)).id])
    }

    @Test func failureToCommitKeepsOriginalRulesAndGrants() async throws {
        let memory = PolicyMemory()
        let h = try handler(.init(rules: [timed]), memory: memory)
        try await deliver(h, request())
        let grant = try #require(h.activeGrants.first)
        let rows = try [row(h), row(h, "other")]
        let batch = try AuthorizationBatch(catalog: h.catalog, rows: rows, mode: .keys, decision: .oneWeek)
        h.managementAuthentication = { _ in true }
        memory.failCommit = true
        await #expect(throws: PolicyFailure.self) {
            try await h.apply(batch, selecting: Set(batch.items.map(\.id))) { Set(rows.map(\.id.key)) }
        }
        #expect(h.catalog.rules == [timed])
        #expect(h.activeGrants.first?.id == grant.id)
        #expect(try AuthorizationStore(storage: memory).load().1.rules == [timed])
    }

    @Test func fullApprovalShowsOverridesAndRefreshesWhenHiddenRuleChanges() async throws {
        let key = try #require(PolicyRequest(request()).key)
        let target = try #require(PolicyRequest(request()).target)
        let exact = ApplicationRule(application: app, scope: .exact(key, target), decision: .oneDay)
        let h = try handler(.init(rules: [timed, exact]))
        h.interactive = true
        h.matchedMode = { .full }
        h.managementAuthentication = { _ in true }
        let caller = Task { try await deliver(h, request()) }
        defer { h.approvals.rejectAll() }
        try await wait { h.approvals.panels.first != nil }
        let old = try #require(h.approvals.panels.first)
        #expect(old.existingDecisions == [.all: .fifteenMinutes, .exact: .oneDay])
        try await h.editRule(.init(application: app, scope: .key(key, .login), decision: .oneWeek), in: h.catalog, remove: false)
        let current = try #require(h.approvals.panels.first)
        #expect(current.id != old.id && current.existingDecisions[.key] == .oneWeek)
        #expect(!h.approvals.approve(old, minutes: 5, remember: .key, edited: true))
        h.approvals.rejectAll()
        await #expect(throws: CancellationError.self) { try await caller.value }
    }

    @Test func byKeyEditsOnlyCheckedAppsAndNoOtherOperation() async throws {
        let other = try #require(SigningIdentity("TEAM:other"))
        let h = try handler(.init(rules: [timed]))
        let rows = try [row(h), row(h, app: other)]
        #expect(rows[1].targets.isEmpty)
        let batch = try AuthorizationBatch(catalog: h.catalog, rows: rows, mode: .keys, decision: .oneWeek)
        let second = try #require(batch.items.last)
        h.managementAuthentication = { _ in true }
        try await h.apply(batch, selecting: [second.id]) { [rows[0].id.key] }
        #expect(h.catalog.rules.count == 2)
        #expect(h.catalog.effective(app, key: rows[0].id.key, operation: .login).policy == .matched(.fifteenMinutes))
        #expect(h.catalog.effective(other, key: rows[0].id.key, operation: .signature).policy == .unmatched)
    }
}
