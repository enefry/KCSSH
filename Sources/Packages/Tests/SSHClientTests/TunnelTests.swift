#if os(macOS)
import Foundation
import Testing
import Synchronization
@testable import SSHClient

struct TunnelTests {
    private static func client(_ port: Int) throws -> Int32 {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ClientError.network }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(port).bigEndian
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        let status = withUnsafePointer(to: &address) { ptr in
            unsafe ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                unsafe Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard status == 0 else { Darwin.close(fd); throw ClientError.network }
        return fd
    }

    private static func verify(_ port: Int) throws {
        let first = try client(port)
        defer { Darwin.close(first) }
        let second = try client(port)
        defer { Darwin.close(second) }
        let proxy = ProxyConnection(endpoint: SOCKSEndpoint(host: "127.0.0.1", port: port),
                                    item: .localProxyPassword, store: ClientStore(records: TestRecords()))
        let server = Server(host: "example.invalid", user: "fixture")
        let a = SOCKSHandshake(fd: first), b = SOCKSHandshake(fd: second)
        try a.connect(server, via: proxy)
        try b.connect(server, via: proxy)
        let denied = try client(port)
        defer { Darwin.close(denied) }
        let unserved = Server(host: "denied.invalid", user: "fixture")
        #expect(throws: ClientError.proxyUnavailable) {
            try SOCKSHandshake(fd: denied).connect(unserved, via: proxy)
        }
        try a.write([1, 3, 5])
        try b.write([2, 4])
        #expect(try b.read(2) == [2, 4])
        #expect(try a.read(3) == [1, 3, 5])
        #expect(throws: ClientError.listen) { try Transport.listener(port) }
    }

    private func withPeer(_ mode: String, test: (Transport, Process) async throws -> Void) async throws {
        let peer = Process()
        peer.executableURL = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"]))
        peer.arguments = ["password", mode]
        let pipe = Pipe()
        peer.standardOutput = pipe
        try peer.run()
        defer { if peer.isRunning { peer.terminate() } }
        let fields = String(decoding: pipe.fileHandleForReading.availableData, as: UTF8.self).split(whereSeparator: \.isWhitespace)
        try #require(fields.count == 2)
        let server = Server(host: "127.0.0.1", port: try #require(Int(fields[0])), user: "fixture")
        let transport = Transport(route: SSHRoute(target: server), output: { _ in }) { _, host in
            guard fingerprint(host) == fields[1] else { throw ClientError.hostChanged }
            return .password(Data("fixture-only".utf8))
        }
        defer { transport.stop() }
        try await test(transport, peer)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil))
    func idleTunnelAnswersKeepaliveAndNoticesDisconnect() async throws {
        try await withPeer("--tunnel-idle") { transport, peer in
            let reason: String? = await withCheckedContinuation { done in
                transport.tunnel(port: 0) { _ in
                    DispatchQueue.global().asyncAfter(deadline: .now() + 4) { transport.stop() }
                } failure: { _ in Issue.record("No client requested forwarding") }
                ended: { done.resume(returning: $0) }
            }
            #expect(reason == ClientError.network.localizedDescription)
            peer.waitUntilExit()
            #expect(peer.terminationStatus == 0)
        }
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TERMINAL_FIXTURE"] != nil))
    func twoSimultaneousClientsAndRebind() async throws {
        try await withPeer("--tunnel") { transport, _ in try await verifyClients(transport) }
    }

    private func verifyClients(_ transport: Transport) async throws {
        let result = Mutex<Result<Int, Error>?>(nil)
        let errors = Mutex([String]())
        let reason: String? = await withCheckedContinuation { done in
            transport.tunnel(port: 0) { port in
                DispatchQueue.global().async {
                    let status = Result { try Self.verify(port); return port }
                    result.withLock { $0 = status }
                    transport.stop()
                }
            } failure: { message in errors.withLock { $0.append(message) } }
            ended: { done.resume(returning: $0) }
        }
        #expect(reason == nil)
        #expect(errors.withLock { $0 } == [ClientError.forwarding.localizedDescription])
        let bound = try #require(result.withLock { $0 }).get()
        let fd = try Transport.listener(bound)
        Darwin.close(fd)
    }
}
#endif
