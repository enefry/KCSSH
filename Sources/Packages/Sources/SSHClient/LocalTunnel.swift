#if os(macOS)
import CSSH2
import CSSHCommandStatus
import Darwin
import Foundation
import Synchronization
import SwiftUI

/// Negotiate each local client independently. Only Transport's serial worker
/// touches SSH channels, including while a new connection is being opened.
private final class LocalClient: Sendable {
    let fd: Int32
    private let request = Mutex<Result<(String, Int), Error>?>(nil)
    var destination: Result<(String, Int), Error>? { request.withLock { $0 } }
    init(_ fd: Int32) {
        self.fd = fd
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            let result = Result { try SOCKSHandshake(fd: fd).acceptRequest() }
            request.withLock { $0 = result }
        }
    }
    deinit { Darwin.close(fd) }
}

@safe private final class TunnelStream {
    let client: LocalClient
    let channel: OpaquePointer
    private var up = [CChar](repeating: 0, count: 16384)
    private var down = [CChar](repeating: 0, count: 16384)
    private var upCount = 0, sent = 0, downCount = 0, written = 0
    private var inputClosed = false
    private var sentEOF = false
    private(set) var ending = false
    @unsafe init(_ client: LocalClient, _ channel: OpaquePointer) {
        self.client = client
        unsafe self.channel = channel
    }
    var events: Int16 {
        Int16((upCount == sent && !inputClosed ? POLLIN : 0) | (downCount > written ? POLLOUT : 0))
    }

    // Keep both buffers stable across EAGAIN. A half-closed client can still
    // receive a response after sending the last byte of its request.
    func pump() -> Bool {
        var progressed = false
        if upCount == sent && !inputClosed {
            let count = unsafe Darwin.read(client.fd, &up, up.count)
            if count == 0 { inputClosed = true }
            else if count > 0 { upCount = count; sent = 0 }
            else if errno != EINTR && errno != EAGAIN { ending = true; return false }
        }
        if upCount > sent {
            let count = up.withUnsafeBufferPointer {
                unsafe libssh2_channel_write_ex(channel, 0, $0.baseAddress! + sent, upCount - sent)
            }
            if count > 0 { sent += count; progressed = true }
            else if count < 0 && count != LIBSSH2_ERROR_EAGAIN { ending = true; return false }
        } else if inputClosed && !sentEOF {
            let code = unsafe libssh2_channel_send_eof(channel)
            if code == 0 { sentEOF = true }
            else if code != LIBSSH2_ERROR_EAGAIN { ending = true; return false }
        }
        if downCount == written {
            let count = unsafe libssh2_channel_read_ex(channel, 0, &down, down.count)
            if count > 0 { downCount = count; written = 0 }
            else if (count < 0 && count != LIBSSH2_ERROR_EAGAIN) || (unsafe libssh2_channel_eof(channel) != 0) {
                ending = true
                return false
            }
        }
        if written < downCount {
            let count = down.withUnsafeBufferPointer {
                unsafe Darwin.write(client.fd, $0.baseAddress! + written, downCount - written)
            }
            if count > 0 { written += count; progressed = true }
            else if count < 0 && errno != EAGAIN && errno != EINTR { ending = true }
        }
        return progressed
    }
}

extension Transport {
    func tunnel(port: Int, ready: @escaping @MainActor @Sendable (Int) -> Void,
                failure: @escaping @MainActor @Sendable (String) -> Void,
                ended: @escaping @MainActor @Sendable (String?) -> Void) {
        worker.async { [self] in
            do {
                let listener = try Self.listener(port)
                defer { Darwin.close(listener) }
                try unsafe connected { session, fd in
                    let bound = try Self.port(of: listener)
                    Task { @MainActor in ready(bound) }
                    try unsafe serve(listener, session: session, network: fd, failure: failure)
                }
                stop()
                Task { @MainActor in ended(nil) }
            } catch {
                let message = closed ? nil : error.localizedDescription
                stop()
                Task { @MainActor in ended(message) }
            }
        }
    }

    static func listener(_ port: Int) throws -> Int32 {
        guard let number = UInt16(exactly: port) else { throw ClientError.invalid }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ClientError.network }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = number.bigEndian
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        var yes: Int32 = 1
        _ = unsafe setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, 4)
        let status = withUnsafePointer(to: &address) { ptr in
            unsafe ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                unsafe Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard status == 0, listen(fd, 32) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
            Darwin.close(fd)
            throw ClientError.listen
        }
        return fd
    }

    private static func port(of fd: Int32) throws -> Int {
        var address = sockaddr_in()
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let status = withUnsafeMutablePointer(to: &address) { ptr in
            unsafe ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                unsafe getsockname(fd, $0, &size)
            }
        }
        guard status == 0 else { throw ClientError.listen }
        return Int(UInt16(bigEndian: address.sin_port))
    }

    @unsafe private func serve(_ listener: Int32, session: OpaquePointer, network: Int32,
                               failure: @escaping @MainActor @Sendable (String) -> Void) throws {
        var pending = [LocalClient]()
        var streams = [TunnelStream]()
        var opening: LocalClient?
        var deadline = ContinuousClock.now
        unsafe libssh2_session_set_blocking(session, 0)
        unsafe libssh2_keepalive_config(session, 1, 15)
        var nextProbe = ContinuousClock.now + .seconds(15)
        defer {
            for client in pending { shutdown(client.fd, SHUT_RDWR) }
            for stream in streams { shutdown(stream.client.fd, SHUT_RDWR) }
        }
        while !closed {
            if ContinuousClock.now >= nextProbe {
                var seconds: Int32 = 0
                let result = unsafe libssh2_keepalive_send(session, &seconds)
                guard result == 0 || result == LIBSSH2_ERROR_EAGAIN else { throw ClientError.network }
                nextProbe = .now + .seconds(max(1, Int(seconds)))
            }
            let clientFD = Darwin.accept(listener, nil, nil)
            if clientFD >= 0 {
                var yes: Int32 = 1
                if pending.count + streams.count >= 64 ||
                    (unsafe setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &yes, 4)) != 0 ||
                    fcntl(clientFD, F_SETFL, O_NONBLOCK) != 0 {
                    Darwin.close(clientFD)
                } else { pending.append(LocalClient(clientFD)) }
            } else if errno != EAGAIN && errno != EINTR { throw ClientError.listen }
            // libssh2 permits a single in-flight direct-tcpip open per session.
            if opening == nil, let index = pending.firstIndex(where: { $0.destination != nil }) {
                opening = pending.remove(at: index)
                deadline = .now + .seconds(20)
            }
            if let client = opening, let destination = client.destination {
                if case .success(let (host, port)) = destination {
                    guard ContinuousClock.now < deadline else { throw ClientError.network }
                    let handshake = SOCKSHandshake(fd: client.fd)
                    if let channel = unsafe libssh2_channel_direct_tcpip_ex(session, host, Int32(port), "127.0.0.1", 0) {
                        opening = nil
                        do {
                            try handshake.reply(0)
                            streams.append(unsafe TunnelStream(client, channel))
                        } catch { unsafe libssh2_channel_free(channel) }
                    } else if unsafe libssh2_session_last_errno(session) != LIBSSH2_ERROR_EAGAIN {
                        try? handshake.reply(5)
                        opening = nil
                        Task { @MainActor in failure(ClientError.forwarding.localizedDescription) }
                    }
                } else { opening = nil }
            }
            var progress = false
            for stream in streams where !stream.ending {
                if stream.pump() { progress = true }
            }
            streams.removeAll { stream in
                guard stream.ending else { return false }
                return unsafe libssh2_channel_free(stream.channel) != LIBSSH2_ERROR_EAGAIN
            }
            if progress { continue }
            if streams.isEmpty && opening == nil {
                // libssh2 can already have buffered packets even when poll
                // reports no more socket bytes. Drain them before sleeping.
                let packet = unsafe kcssh_read_idle_packet(session)
                if packet > 0 { continue }
                guard packet == 0 || packet == LIBSSH2_ERROR_EAGAIN else { throw ClientError.network }
            }
            let writing = unsafe libssh2_session_block_directions(session) & LIBSSH2_SESSION_BLOCK_OUTBOUND != 0
            var fds = [pollfd(fd: listener, events: Int16(POLLIN), revents: 0),
                       pollfd(fd: network, events: Int16(POLLIN | (writing ? POLLOUT : 0)), revents: 0)]
            fds += streams.filter { !$0.ending }.map { pollfd(fd: $0.client.fd, events: $0.events, revents: 0) }
            let count = nfds_t(fds.count)
            if unsafe poll(&fds, count, pending.isEmpty ? 100 : 10) < 0 && errno != EINTR { throw ClientError.network }
            if fds[1].revents & Int16(POLLHUP | POLLERR | POLLNVAL) != 0 { throw ClientError.network }
        }
    }
}

@MainActor @Observable final class TunnelManager {
    struct Entry: Identifiable {
        let id = UUID()
        let server: Server
        let port: Int
        var transport: Transport?
        var ready = false
        var error: String?
    }
    private(set) var entries: [Entry] = []

    func start(server: Server, port: Int, store: ClientStore, keys: KeyProvider, prompts: Prompts) throws {
        guard (1...65535).contains(port), !entries.contains(where: { $0.port == port && $0.transport != nil })
        else { throw ClientError.listen }
        let route = try store.route(to: server)
        let transport = Transport(route: route, output: { _ in }, authenticate: sshAuthentication(keys, prompts, store, route: route))
        let entry = Entry(server: server, port: port, transport: transport)
        entries.append(entry)
        transport.tunnel(port: port) { [weak self] _ in
            self?.update(entry.id) { $0.ready = true }
        } failure: { [weak self] message in
            self?.update(entry.id) { $0.error = message }
        } ended: { [weak self] message in
            self?.update(entry.id) { $0.transport = nil; $0.ready = false; $0.error = message }
        }
    }

    private func update(_ id: UUID, change: (inout Entry) -> Void) {
        if let index = entries.firstIndex(where: { $0.id == id }) { change(&entries[index]) }
    }

    func remove(_ entry: Entry) {
        entry.transport?.stop()
        entries.removeAll { $0.id == entry.id }
    }

    func stopAll() {
        for entry in entries { entry.transport?.stop() }
        entries = []
    }
    isolated deinit { stopAll() }
}

struct TunnelPanel: View {
    @Environment(\.dismiss) private var dismiss
    let manager: TunnelManager
    let servers: [Server]
    let start: (Server, Int) throws -> Void
    @State private var serverID: UUID?
    @State private var port = "1080"
    @State private var error = ""

    var body: some View {
        NavigationStack {
            Form {
                Picker(tr("Server"), selection: $serverID) {
                    Text(tr("Select")).tag(nil as UUID?)
                    ForEach(servers) { server in Text(verbatim: server.title).tag(Optional(server.id)) }
                }
                TextField("127.0.0.1", text: $port)
                Button(tr("Start")) {
                    guard let server = servers.first(where: { $0.id == serverID }) else { return }
                    do { try start(server, Int(port) ?? 0); error = "" }
                    catch { self.error = error.localizedDescription }
                }.disabled(serverID == nil)
                if !error.isEmpty { Text(error).foregroundStyle(.red) }
                ForEach(manager.entries) { entry in
                    HStack {
                        Circle().fill(entry.ready ? Color.green : .secondary).frame(width: 8, height: 8)
                        VStack(alignment: .leading) {
                            Text(verbatim: entry.server.title + " · 127.0.0.1:\(entry.port)")
                            if let reason = entry.error { Text(reason).foregroundStyle(.red) }
                            else if !entry.ready { Text(tr("Connecting…")) }
                        }
                        Spacer()
                        Button(tr(entry.transport == nil ? "Delete" : "Stop")) { manager.remove(entry) }
                    }
                }
            }.formStyle(.grouped).navigationTitle(tr("Tunnels"))
                .toolbar { Button(tr("Done")) { dismiss() } }
                .onAppear { serverID = servers.first?.id }
        }.frame(width: 490, height: 380)
    }
}
#endif
