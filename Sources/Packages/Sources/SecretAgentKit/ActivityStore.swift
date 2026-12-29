import CryptoKit
import Foundation
import SQLite3
import SecretKit

/// Stable integer codes on disk. Text is localized when the history is displayed.
public enum ActivityKind: Int64, CaseIterable, Sendable {
    case signed = 1, reused, single, denied, unapproved, failed
    case granted = 10, revoked, expired, restored
    case added = 20, changed, removed
    case started = 30, locked, resumed, stopped

    public var title: String {
        let label: LocalizedStringResource = switch self {
        case .signed: .activitySigned
        case .reused: .activityReused
        case .single: .activitySingle
        case .denied: .activityDenied
        case .unapproved: .activityUnapproved
        case .failed: .historyFailed
        case .granted: .historyGranted
        case .revoked: .historyRevoked
        case .expired: .historyExpired
        case .restored: .historyRestored
        case .added: .historyAdded
        case .changed: .historyChanged
        case .removed: .historyRemoved
        case .started: .historyStarted
        case .locked: .historyLocked
        case .resumed: .historyResumed
        case .stopped: .historyStopped
        }
        return String(appLocalized: label)
    }
}

public struct ActivityItem: Identifiable, Sendable {
    struct Details: Codable, Sendable {
        var rule: AuthorizationRule?
        var label: String?
    }
    public let id: Int64
    public let date: Date
    public let kind: ActivityKind
    public let rule: AuthorizationRule?
    public let label: String?
    func matches(_ search: String) -> Bool {
        if search.isEmpty { return true }
        let fields = [rule?.app, rule?.key, rule?.scope.fingerprint, rule?.scope.operationTitle,
                      rule?.application?.identifier, label]
        return fields.contains { $0?.localizedCaseInsensitiveContains(search) == true }
    }

    public var event: AuthenticationHandler.Event? {
        rule.map { .init(date: date, rule: $0, kind: kind) }
    }
}

public struct ActivityPage: Sendable {
    public internal(set) var items = [ActivityItem]()
    public internal(set) var hasMore = false
    public internal(set) var damaged = false
    public internal(set) var signatures = 0
    public internal(set) var reused = 0
    public internal(set) var denied = 0
    public init() {}

    mutating func count(_ kind: ActivityKind, by count: Int = 1) {
        switch kind {
        case .signed, .single: signatures += count
        case .reused: signatures += count; reused += count
        case .denied, .unapproved: denied += count
        default: break
        }
    }
}

/// Use separate connections for the single writer and background history queries.
/// All SQLite pointers stay inside their connection's synchronous methods.
@safe final class ActivityStore {
    struct Reader: Sendable {
        let url: URL
        let key: SymmetricKey

        @concurrent func page(since: Date, kind: ActivityKind?, search: String, limit: Int) async throws -> ActivityPage {
            try ActivityStore(url: url, key: key, readOnly: true).query(since: since, kind: kind, search: search, limit: limit)
        }
    }

    let reader: Reader
    private let db: OpaquePointer
    static let capacity = 10_000
    static let retention: TimeInterval = 90 * 86400

    static func open() throws -> ActivityStore {
        let directory = URL.homeDirectory.appending(path: "Library/Application Support/KCSSHAgent/activity")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let url = directory.appending(path: "history.sqlite")
        let storage = PolicyFiles(.activity)
        let key: SymmetricKey
        if let bytes = try storage.read() {
            guard bytes.count == 32 else { throw PolicyFailure.invalid }
            key = SymmetricKey(data: bytes)
        } else {
            guard !FileManager.default.fileExists(atPath: url.path) else { throw PolicyFailure.missing }
            key = SymmetricKey(size: .bits256)
            let data = unsafe key.withUnsafeBytes { unsafe Data($0) }
            try storage.commit(data, replacing: nil)
        }
        return try ActivityStore(url: url, key: key)
    }

    init(url: URL, key: SymmetricKey, readOnly: Bool = false) throws {
        reader = Reader(url: url, key: key)
        var connection: OpaquePointer?
        let flags = (readOnly ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE) | SQLITE_OPEN_NOFOLLOW
        let status = unsafe sqlite3_open_v2(url.path, &connection, flags, nil)
        guard status == SQLITE_OK, let connection = unsafe connection else {
            unsafe sqlite3_close(connection)
            throw PolicyFailure.unavailable
        }
        unsafe self.db = connection
        unsafe sqlite3_busy_timeout(db, 100)
        if !readOnly {
            try run("PRAGMA journal_mode=WAL")
            try run("PRAGMA synchronous=FULL")
            try run("PRAGMA secure_delete=ON")
            try run("CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, time INTEGER NOT NULL, kind INTEGER NOT NULL, payload BLOB NOT NULL)")
            try run("CREATE INDEX IF NOT EXISTS history_time ON history(time DESC,id DESC)")
            try trim(at: Date())
        }
    }

    deinit { unsafe sqlite3_close(db) }

    @safe private struct Row {
        let statement: OpaquePointer
        func integer(_ index: Int32) -> Int64 { unsafe sqlite3_column_int64(statement, index) }
        func data(_ index: Int32) -> Data? {
            let size = unsafe Int(sqlite3_column_bytes(statement, index))
            guard size > 0, size < 1_048_576, let bytes = unsafe sqlite3_column_blob(statement, index) else { return nil }
            return unsafe Data(bytes: bytes, count: size)
        }
    }

    private func run(_ sql: String, integers: [Int64] = [], payload: Data? = nil,
                     row: (Row) throws -> Bool = { _ in true }) throws {
        var statement: OpaquePointer?
        guard unsafe sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement = unsafe statement else {
            throw PolicyFailure.invalid
        }
        defer { unsafe sqlite3_finalize(statement) }
        for (i, value) in integers.enumerated() {
            guard unsafe sqlite3_bind_int64(statement, Int32(i + 1), value) == SQLITE_OK else { throw PolicyFailure.invalid }
        }
        if let payload {
            // SQLITE_STATIC: step and clear the binding while the buffer is still borrowed.
            try unsafe payload.withUnsafeBytes { buffer in
                let index = Int32(integers.count + 1)
                guard unsafe sqlite3_bind_blob(statement, index, buffer.baseAddress, Int32(buffer.count), nil) == SQLITE_OK
                else { throw PolicyFailure.invalid }
                defer { unsafe sqlite3_clear_bindings(statement) }
                guard unsafe sqlite3_step(statement) == SQLITE_DONE else { throw PolicyFailure.unavailable }
            }
            return
        }
        while true {
            switch unsafe sqlite3_step(statement) {
            case SQLITE_DONE: return
            case SQLITE_ROW: if try unsafe !row(Row(statement: statement)) { return }
            default: throw PolicyFailure.unavailable
            }
        }
    }

    private func milliseconds(_ date: Date) -> Int64 { Int64(date.timeIntervalSince1970 * 1000) }
    private func aad(_ time: Int64, _ kind: ActivityKind) -> Data {
        Data("activity/v1/\(time)/\(kind.rawValue)".utf8)
    }

    func append(_ kind: ActivityKind, rule: AuthorizationRule? = nil, label: String? = nil, at date: Date = .now) throws {
        let time = milliseconds(date)
        let data = try JSONEncoder().encode(ActivityItem.Details(rule: rule, label: label))
        guard let box = try AES.GCM.seal(data, using: reader.key, authenticating: aad(time, kind)).combined else {
            throw PolicyFailure.invalid
        }
        try run("BEGIN IMMEDIATE")
        do {
            try run("INSERT INTO history(time,kind,payload) VALUES(?,?,?)", integers: [time, kind.rawValue], payload: box)
            try trim(at: date)
            try run("COMMIT")
        } catch {
            try? run("ROLLBACK")
            throw error
        }
    }

    func trim(at date: Date, capacity: Int = capacity) throws {
        try run("DELETE FROM history WHERE time < ?", integers: [milliseconds(date.addingTimeInterval(-Self.retention))])
        try run("DELETE FROM history WHERE id <= (SELECT id FROM history ORDER BY id DESC LIMIT 1 OFFSET ?)",
                integers: [Int64(capacity)])
    }

    func clear() throws {
        try run("DELETE FROM history")
        try run("PRAGMA wal_checkpoint(TRUNCATE)")
    }

    func query(since: Date, kind: ActivityKind? = nil, search: String = "", limit: Int = 100,
               requestsOnly: Bool = false) throws -> ActivityPage {
        var page = ActivityPage()
        let start = milliseconds(max(since, Date().addingTimeInterval(-Self.retention)))
        // Period totals and rows must reflect the same snapshot, even if
        // the writer clears or appends while this reader is paging.
        try run("BEGIN")
        defer { try? run("ROLLBACK") }
        try run("SELECT kind,count(*) FROM history WHERE time >= ? GROUP BY kind", integers: [start]) { statement in
            if let type = ActivityKind(rawValue: statement.integer(0)) {
                page.count(type, by: Int(statement.integer(1)))
            }
            return true
        }
        var sql = "SELECT id,time,kind,payload FROM history WHERE time >= ?"
        var values = [start]
        if requestsOnly { sql += " AND kind BETWEEN 1 AND 6" }
        if let kind { sql += " AND kind = ?"; values.append(kind.rawValue) }
        sql += " ORDER BY time DESC,id DESC"
        try run(sql, integers: values) { statement in
            try Task.checkCancellation()
            let time = statement.integer(1)
            guard let type = ActivityKind(rawValue: statement.integer(2)),
                  let data = statement.data(3) else {
                page.damaged = true
                return true
            }
            guard let plain = try? AES.GCM.open(.init(combined: data), using: reader.key, authenticating: aad(time, type)),
                  let details = try? JSONDecoder().decode(ActivityItem.Details.self, from: plain) else {
                page.damaged = true
                return true
            }
            let item = ActivityItem(id: statement.integer(0), date: Date(timeIntervalSince1970: Double(time) / 1000),
                                    kind: type, rule: details.rule, label: details.label)
            guard item.matches(search) else { return true }
            if page.items.count >= limit { page.hasMore = true; return false }
            page.items.append(item)
            return true
        }
        return page
    }
}
