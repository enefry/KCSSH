import Foundation

/// Exact names and OpenSSH hashed names only. Never interpret a CA or revoked
/// record as a machine's own host key.
public struct KnownHostEntry: Sendable {
    public let names: String
    public let blob: Data

    public init?(_ line: String) {
        let fields = line.split(maxSplits: 3, whereSeparator: \.isWhitespace)
        guard fields.count >= 3, !fields[0].hasPrefix("#"), !fields[0].hasPrefix("@"),
              !fields[0].contains(where: { "*?!".contains($0) }),
              fields[0].utf8.count <= 4096, fields[2].utf8.count <= 32768,
              let data = Data(base64Encoded: String(fields[2])),
              let algorithm = try? OpenSSHReader(data: data).readNextChunkAsString(),
              algorithm == fields[1], data.count > 4 + algorithm.utf8.count else { return nil }
        names = String(fields[0])
        blob = data
    }
}
