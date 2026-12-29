#if os(macOS)
import AppKit

/// Each row contains the current SF Symbol name followed by its older aliases.
/// The picker only loads names. SwiftUI renders the visible symbols on demand.
struct SymbolCatalog: Sendable {
    static let shared: SymbolCatalog = {
        let url = Bundle.module.url(forResource: "SFSymbols", withExtension: "txt")
        let index = url.flatMap { try? String(contentsOf: $0, encoding: .utf8) }
        return SymbolCatalog(index ?? "")
    }()

    let names: [String]
    private let aliases: [String: String]

    init(_ index: String, version: OperatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion) {
        let release = "\(version.majorVersion).\(version.minorVersion)"
        var names = [String]()
        var aliases = [String: String]()
        for line in index.split(separator: "\n") {
            var preferred: String?
            for item in line.split(separator: " ") {
                let parts = item.split(separator: "@")
                guard parts.count == 2, release.compare(String(parts[1]), options: .numeric) != .orderedAscending else {
                    continue
                }
                let name = String(parts[0])
                if let preferred {
                    aliases[name] = preferred
                } else {
                    preferred = name
                    names.append(name)
                }
            }
        }
        self.names = names
        self.aliases = aliases
    }

    func canonical(_ name: String) -> String { aliases[name] ?? name }

    @MainActor
    func matches(_ query: String) -> [String] {
        let terms = query.lowercased().split(whereSeparator: \.isWhitespace).map(String.init)
        guard !terms.isEmpty else { return names }
        func matchesAll(_ name: String) -> Bool {
            terms.allSatisfy { name.contains($0) }
        }
        let others = Set(aliases.compactMap { matchesAll($0.key) ? $0.value : nil })
        let exact = terms.joined(separator: ".")
        let preferred = canonical(exact)
        var results = names.filter { $0 != preferred && (others.contains($0) || matchesAll($0)) }
        // An exact name can be newer than the bundled index.
        if NSImage(systemSymbolName: exact, accessibilityDescription: nil) != nil {
            results.insert(exact, at: 0)
        }
        return results
    }
}
#endif
