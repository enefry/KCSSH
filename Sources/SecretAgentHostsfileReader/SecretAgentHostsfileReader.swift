import Foundation
import OSLog
import XPCWrappers
import SSHProtocolKit

final class SecretAgentHostsfileReader: NSObject, XPCProtocol {

    private let logger = Logger(subsystem: "com.maxgoedjen.secretive.SecretAgentHostsfileReader", category: "SecretAgentHostsfileReader")

    func process(_ data: Data) async throws -> [Data: String] {
        logger.log("Parsing hostsfile")
        var result: [Data: String] = [:]
        for try await line in URL(filePath: NSHomeDirectory().appending("/.ssh/known_hosts")).lines {
            guard let entry = KnownHostEntry(line) else { continue }
            if let current = result[entry.blob] {
                result[entry.blob] = current + "," + entry.names
            } else {
                result[entry.blob] = entry.names
            }
        }
        return result
    }

}
