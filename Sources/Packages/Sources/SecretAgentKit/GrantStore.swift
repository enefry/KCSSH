import CryptoKit
import Foundation
import SecretKit

/// Only metadata about completed approvals. Live authentication, password and signing
/// material never enter this structure. Each launch issues fresh in-process IDs.
struct GrantSnapshot: ProtectedSnapshot {
    static var domain: String { "grants" }
    struct Entry: Codable, Equatable {
        let rule: AuthorizationRule
        let baseline: ResolvedPolicy
        let minutes: Int
        let uses: Int
        let lastUse: Date
        let expires: Date?
        let remaining: Double?
        let revision: Data?
    }

    let policyDigest: Data
    let saved: Date
    let uptime: Double
    let boot: String?
    let entries: [Entry]

    func validate() throws {
        guard Set(entries.map(\.rule.scope)).count == entries.count else { throw PolicyFailure.invalid }
        for entry in entries {
            let rule = entry.rule
            guard rule.canSave, !rule.denied, entry.uses > 0,
                  entry.minutes > 0, let duration = PolicyDecision(rawValue: entry.minutes),
                  (entry.expires == nil) == (duration == .forever),
                  (entry.remaining == nil) == (duration == .forever),
                  let source = rule.applicationRule, case .exact(let key, let target) = source.scope,
                  key == rule.managementKey, key.storageKey == rule.scope.keyID,
                  key.fingerprint == rule.scope.fingerprint, target.isValid,
                  !rule.scope.identity.isEmpty, rule.scope.identity.count == rule.scope.executableChain.count
            else { throw PolicyFailure.invalid }
            switch entry.baseline {
            case .unmatched: break
            case .matched(let limit), .chooseUpTo(let limit):
                guard entry.minutes <= limit.rawValue else { throw PolicyFailure.invalid }
            default: throw PolicyFailure.invalid
            }
        }
    }
}

@MainActor final class GrantStore {
    private let store: SealedSnapshotStore<GrantSnapshot>
    private var anchor: Data?
    private var lastWrite: Date?
    private var needsReset = false
    private var markedHere = false
    private(set) var needsPruning = false
    private(set) var expired = [AuthorizationRule]()
    private let date: () -> Date
    private let elapsed: () -> Double
    private let boot: String?
    private let revision: (PolicyKey) -> Data?

    private static func bootID() -> String? {
        var bytes = [UInt8](repeating: 0, count: 64)
        var count = bytes.count
        guard unsafe sysctlbyname("kern.bootsessionuuid", &bytes, &count, nil, 0) == 0,
              let value = String(validating: bytes.prefix { $0 != 0 }, as: UTF8.self), UUID(uuidString: value) != nil else { return nil }
        return value
    }

    init(storage: any PolicyStorage, date: @escaping () -> Date = { Date() },
         elapsed: @escaping () -> Double = { Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1e9 },
         revision: @escaping (PolicyKey) -> Data? = { _ in nil }) {
        store = .init(storage: storage)
        self.date = date
        self.elapsed = elapsed
        self.revision = revision
        boot = Self.bootID()
    }

    func load(policy: Data, resolver: AuthorizationResolver, keys: Set<PolicyKey>,
              now: ContinuousClock.Instant) throws -> [AuthorizationScope: AuthenticationHandler.Grant] {
        guard let current = try store.storage.read() else { return [:] }
        anchor = current
        needsPruning = true
        if current.isEmpty || (!markedHere && (store.storage as? PolicyFiles)?.revocationPending == true) {
            needsReset = true
            return [:]
        }
        let (verified, snapshot) = try store.load()
        guard verified == current else { throw PolicyFailure.stale }
        let wall = date()
        let uptime = elapsed()
        guard snapshot.policyDigest == Data(SHA256.hash(data: policy)), wall >= snapshot.saved else { return [:] }
        let sameBoot = boot != nil && boot == snapshot.boot
        if sameBoot && uptime < snapshot.uptime { return [:] }
        lastWrite = wall
        var result = [AuthorizationScope: AuthenticationHandler.Grant]()
        for entry in snapshot.entries {
            guard let source = entry.rule.applicationRule, case .exact(let key, let target) = source.scope,
                  keys.contains(key), entry.revision == revision(key),
                  resolver.preview(application: source.application, key: key, target: target).policy == entry.baseline
            else { continue }
            var deadline: ContinuousClock.Instant?
            if let expires = entry.expires, let remaining = entry.remaining {
                let seconds = min(expires.timeIntervalSince(wall), remaining - (sameBoot ? uptime - snapshot.uptime : 0))
                guard seconds > 0 else { expired.append(entry.rule); continue }
                deadline = now.advanced(by: .seconds(seconds))
            }
            result[entry.rule.scope] = .init(id: UUID(), rule: entry.rule, uses: entry.uses, lastUse: entry.lastUse,
                expiry: deadline, baseline: entry.baseline, approvedMinutes: entry.minutes, context: nil,
                wallExpiry: entry.expires)
        }
        needsPruning = result.count != snapshot.entries.count
        return result
    }

    func save(_ grants: [AuthenticationHandler.Grant], policy: Data, now: ContinuousClock.Instant) throws {
        let wall = date()
        guard wall >= (lastWrite ?? .distantPast) else { throw PolicyFailure.invalid }
        let entries = grants.compactMap { grant -> GrantSnapshot.Entry? in
            guard grant.uses > 0, let last = grant.lastUse, !grant.isExpired(at: now),
                  let key = grant.rule.managementKey else { return nil }
            let seconds = grant.expiry.map { now.duration(to: $0).timeInterval }
            let expires = seconds.map { min(grant.wallExpiry ?? .distantFuture, wall.addingTimeInterval($0)) }
            return .init(rule: grant.rule, baseline: grant.baseline, minutes: grant.approvedMinutes,
                         uses: grant.uses, lastUse: last, expires: expires, remaining: seconds, revision: revision(key))
        }
        guard anchor != nil || !entries.isEmpty else { return }
        let snapshot = GrantSnapshot(policyDigest: Data(SHA256.hash(data: policy)), saved: wall,
                                     uptime: elapsed(), boot: boot, entries: entries)
        let previous = anchor
        anchor = try store.save(snapshot, replacing: anchor, reset: needsReset)
        if needsReset, let previous,
           let old = try? JSONDecoder().decode(SealedSnapshotStore<GrantSnapshot>.Anchor.self, from: previous) {
            store.storage.discard(old.file)
        }
        try (store.storage as? PolicyFiles)?.completeRevocation()
        markedHere = false
        needsPruning = false
        needsReset = false
        lastWrite = wall
    }

    func markRevoked() throws {
        guard let files = store.storage as? PolicyFiles, !files.revocationPending else { return }
        try files.markRevoked()
        // Only this process has the pending exclusions. If it quits before
        // committing them, the next launch must reject the old snapshot.
        markedHere = true
    }

    /// A failed revocation must not leave yesterday's readable snapshot in place.
    func invalidate() {
        // Keep the expected anchor for a compare-and-replace repair. Never
        // adopt a different writer's snapshot as the basis for a reset.
        needsReset = true
        try? markRevoked()
        if let anchor, let prior = try? JSONDecoder().decode(SealedSnapshotStore<GrantSnapshot>.Anchor.self, from: anchor) {
            store.storage.discard(prior.file)
        }
        if let current = try? store.storage.read(), current == anchor {
            // A tombstone also protects against an old file reappearing.
            do {
                try store.storage.commit(Data(), replacing: current)
                anchor = Data()
            } catch {
                if (try? store.storage.read()) == Data() { anchor = Data() }
            }
        }
    }
}

extension Duration {
    var timeInterval: TimeInterval {
        Double(components.seconds) + Double(components.attoseconds) / 1e18
    }
}
