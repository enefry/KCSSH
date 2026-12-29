import Foundation

struct ItemIcon: Codable, Equatable, Sendable {
    var symbol: String
    var tint = "blue"
    var emoji: String?
}

struct ServerFolder: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var name: String
    var parent: UUID?
    var icon: ItemIcon?
}

struct SavedCommand: Codable, Identifiable, Equatable, Sendable {
    var id = UUID()
    var name = ""
    var body = ""
    var icon: ItemIcon?

    // Shells receive bytes. Swift String equality folds canonical Unicode
    // equivalents, which can refer to different paths on the remote host.
    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.id == rhs.id && lhs.name == rhs.name && lhs.icon == rhs.icon &&
            lhs.body.utf8.elementsEqual(rhs.body.utf8)
    }

    func checked() throws -> Self {
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !body.utf8.contains(0) else { throw ClientError.invalid }
        return self
    }
}

// A single layout revision keeps moves and folder deletion atomic. It never
// rewrites Server, which remains independently editable on the phone.
struct ServerLayout: Codable, Equatable, Sendable {
    struct Placement: Codable, Equatable, Sendable {
        let id: UUID
        var folder: UUID?
        var icon: ItemIcon?
    }
    var folders = [ServerFolder]()
    var placements = [Placement]()

    func checked() throws -> Self {
        let ids = Set(folders.map(\.id))
        guard ids.count == folders.count, Set(placements.map(\.id)).count == placements.count else {
            throw ClientError.conflict
        }
        let byID = Dictionary(uniqueKeysWithValues: folders.map { ($0.id, $0) })
        for folder in folders {
            guard !folder.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw ClientError.invalid
            }
            var visited = Set<UUID>()
            var current: UUID? = folder.id
            while let id = current {
                guard visited.insert(id).inserted, let node = byID[id] else { throw ClientError.conflict }
                current = node.parent
            }
        }
        return self
    }

    func placement(_ id: UUID) -> Placement {
        var result = placements.first { $0.id == id } ?? Placement(id: id)
        if !folders.contains(where: { $0.id == result.folder }) { result.folder = nil }
        return result
    }

    mutating func removeFolder(_ id: UUID) {
        guard let folder = folders.first(where: { $0.id == id }) else { return }
        folders.removeAll { $0.id == id }
        for index in folders.indices where folders[index].parent == id { folders[index].parent = folder.parent }
        for index in placements.indices where placements[index].folder == id {
            placements[index].folder = folder.parent
        }
    }

    // Servers without a placement follow the explicitly ordered rows.
    // Capture that order before adding an icon or moving a row.
    mutating func recordOrder(of servers: [Server]) {
        var recorded = Set(placements.map(\.id))
        for server in servers where recorded.insert(server.id).inserted {
            placements.append(Placement(id: server.id))
        }
    }

    mutating func move(_ id: UUID, to folder: UUID?, before next: UUID? = nil) {
        guard id != next else { return }
        var item = placement(id)
        item.folder = folder
        placements.removeAll { $0.id == id }
        if let next, let index = placements.firstIndex(where: { $0.id == next }) {
            placements.insert(item, at: index)
        } else {
            placements.append(item)
        }
    }

    func ordered(_ servers: [Server]) -> [Server] {
        var remaining = Dictionary(uniqueKeysWithValues: servers.map { ($0.id, $0) })
        return placements.compactMap { remaining.removeValue(forKey: $0.id) }
            + servers.filter { remaining[$0.id] != nil }
    }

    func targets(_ folder: UUID?, in servers: [Server]) -> [Server] {
        guard let folder else { return ordered(servers).filter { placement($0.id).folder == nil } }
        var included: Set<UUID> = [folder]
        var stack = [folder]
        while let id = stack.popLast() {
            for child in folders where child.parent == id && included.insert(child.id).inserted {
                stack.append(child.id)
            }
        }
        return ordered(servers).filter { placement($0.id).folder.map(included.contains) == true }
    }
}

#if os(macOS)
// A sidebar refresh must not advance an open editor's comparison baseline.
struct OrganizationEdit {
    let original: ServerLayout
    var server: Server?
    var folder: ServerFolder

    func save(to store: ClientStore, servers: [Server]) throws {
        var next = original
        if let server {
            try store.requireCurrent(server)
            let placement = ServerLayout.Placement(id: server.id, folder: folder.parent, icon: folder.icon)
            if next.placement(server.id) == placement { return }
            if !next.placements.contains(where: { $0.id == server.id }) {
                next.recordOrder(of: servers)
            }
            guard let index = next.placements.firstIndex(where: { $0.id == server.id }) else {
                throw ClientError.conflict
            }
            next.placements[index] = placement
        } else if let index = next.folders.firstIndex(where: { $0.id == folder.id }) {
            next.folders[index] = folder
        } else { next.folders.append(folder) }
        try store.saveLayout(next, replacing: original)
    }
}
#endif

extension ClientStore {
    func layout() throws -> ServerLayout {
        guard let bytes = try records.read(.layout, "v1") else { return ServerLayout() }
        return try PropertyListDecoder().decode(ServerLayout.self, from: bytes).checked()
    }

    func requireCurrent(_ command: SavedCommand) throws {
        guard let data = try records.read(.command, command.id.uuidString),
              let current = try? JSONDecoder().decode(SavedCommand.self, from: data).checked(),
              current == command
        else { throw ClientError.conflict }
    }

    func commands() throws -> [SavedCommand] {
        try records.ids(.command).compactMap { id -> SavedCommand? in
            guard let data = try records.read(.command, id),
                  let value = try? JSONDecoder().decode(SavedCommand.self, from: data).checked(),
                  value.id.uuidString == id else { return nil }
            return value
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    #if os(macOS)
    func saveLayout(_ next: ServerLayout, replacing old: ServerLayout) throws {
        let bytes = try PropertyListEncoder().encode(next.checked())
        guard try layout() == old else { throw ClientError.conflict }
        try records.put(.layout, "v1", bytes)
    }

    func saveCommand(_ next: SavedCommand?, replacing old: SavedCommand?) throws {
        guard let id = (old ?? next)?.id, next == nil || next?.id == id else { throw ClientError.invalid }
        let current = try records.read(.command, id.uuidString).map {
            try JSONDecoder().decode(SavedCommand.self, from: $0)
        }
        guard current == old else { throw ClientError.conflict }
        try records.put(.command, id.uuidString, next.map { try JSONEncoder().encode($0.checked()) })
    }
    #endif
}
