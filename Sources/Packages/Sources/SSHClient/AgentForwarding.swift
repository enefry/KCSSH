import CSSH2
import Foundation
import SSHProtocolKit
import Synchronization

// An SSH shell may offer one explicitly selected identity. Never pass a
// remote stream to the local agent socket or reuse the first hop's proof.
struct ForwardedIdentity: Sendable {
    let blob: Data
    let validate: @Sendable () throws -> Void
    let sign: @Sendable (Data, String) async throws -> Data

    func reply(_ request: Data) async -> Data {
        do {
            try Task.checkCancellation()
            try validate()
            if request == Data([11]) {
                return Data([12, 0, 0, 0, 1]) + blob.lengthAndData + "KCSSH".lengthAndData
            }
            guard request.first == 13 else { return Data([5]) }
            var input = SSHBlob(Data(request.dropFirst()))
            guard try input.field() == blob else { return Data([5]) }
            let message = try input.field()
            let flags = try input.length()
            guard input.data.isEmpty else { return Data([5]) }

            // Accept signed SSH login requests only. No file signatures,
            // arbitrary payloads, key management, or forwarding extensions.
            var login = SSHBlob(message)
            guard [20, 32, 48, 64].contains(try login.field().count),
                  login.data.first == 50 else { return Data([5]) }
            login.data.removeFirst()
            let user = String(decoding: try login.field(), as: UTF8.self)
            guard SSHAgent.validUsername(user),
                  try login.field() == Data("ssh-connection".utf8),
                  try login.field() == Data("publickey".utf8), login.data.first == 1 else { return Data([5]) }
            login.data.removeFirst()
            let algorithm = try login.field()
            guard try login.field() == blob, login.data.isEmpty else { return Data([5]) }
            let rsa = try SSHBlob.rsaAlgorithm(message: message, key: blob)
            var key = SSHBlob(blob)
            let signatureType = try SSHBlob.signatureType(blob, rsa: rsa)
            let requestedType = try key.field()
            guard flags == Int(rsa?.flags ?? 0), rsa != nil || algorithm == requestedType else { return Data([5]) }
            let raw = try await sign(message, user)
            try Task.checkCancellation()
            try validate()
            guard !raw.isEmpty else { return Data([5]) }
            return Data([14]) + (signatureType.lengthAndData + raw.lengthAndData).lengthAndData
        } catch { return Data([5]) }
    }
}

// Owned exclusively by the terminal worker. The libssh2 callback only
// registers channels. It must not re-enter libssh2 from packet processing.
@safe final class AgentChannels {
    private typealias Open = @convention(c) (OpaquePointer?, OpaquePointer?,
                                             UnsafeMutablePointer<UnsafeMutableRawPointer?>?) -> Void
    @safe private final class Stream {
        let channel: OpaquePointer
        var incoming = Data()
        var pending = [CChar]()
        var offset = 0
        var job: Task<Void, Never>?
        final class Reply: Sendable { let value = Mutex<Data?>(nil) }
        let answer = Reply()
        var closing = false

        @unsafe init(_ channel: OpaquePointer) { unsafe self.channel = channel }
        deinit { job?.cancel() }

        @unsafe func service(_ identity: ForwardedIdentity) -> Bool {
            if unsafe libssh2_channel_eof(channel) != 0 { closing = true }
            if closing {
                job?.cancel()
                return unsafe libssh2_channel_free(channel) != LIBSSH2_ERROR_EAGAIN
            }
            if job != nil {
                guard let data = answer.value.withLock({ value in defer { value = nil }; return value }) else { return false }
                job = nil
                pending = data.lengthAndData.map { CChar(bitPattern: $0) }
                offset = 0
            }
            if offset < pending.count {
                let written = pending.withUnsafeBufferPointer {
                    unsafe libssh2_channel_write_ex(channel, 0, $0.baseAddress! + offset, $0.count - offset)
                }
                if written > 0 { offset += written }
                else if written != LIBSSH2_ERROR_EAGAIN { closing = true }
                return false
            }
            // Read exactly one frame, including when headers are fragmented.
            var needed = 4
            if incoming.count >= 4 {
                var header = SSHBlob(incoming)
                guard let length = try? header.length(), (1...262144).contains(length) else {
                    closing = true
                    return false
                }
                needed += length
                if incoming.count == needed {
                    let request = Data(incoming.dropFirst(4))
                    incoming = Data()
                    job = Task.detached(priority: .userInitiated) { [answer] in
                        let reply = await identity.reply(request)
                        answer.value.withLock { $0 = reply }
                    }
                    return false
                }
            }
            var bytes = [CChar](repeating: 0, count: min(16384, needed - incoming.count))
            let count = unsafe libssh2_channel_read_ex(channel, 0, &bytes, bytes.count)
            if count > 0 { incoming.append(unsafe Data(bytes: bytes, count: count)) }
            else if count < 0 && count != LIBSSH2_ERROR_EAGAIN { closing = true }
            return false
        }
    }

    private var streams: [Stream] = []
    private var overflow = false
    private let identity: ForwardedIdentity
    init(_ identity: ForwardedIdentity) { self.identity = identity }

    @unsafe func install(_ session: OpaquePointer) {
        let open: Open = { _, channel, context in
            guard let channel = unsafe channel, let pointer = unsafe context?.pointee else { return }
            let owner = unsafe Unmanaged<AgentChannels>.fromOpaque(pointer).takeUnretainedValue()
            guard owner.streams.count < 8 else { owner.overflow = true; return }
            owner.streams.append(unsafe Stream(channel))
        }
        unsafe libssh2_session_abstract(session)!.pointee = Unmanaged.passUnretained(self).toOpaque()
        let callback = unsafe unsafeBitCast(open, to: (@convention(c) () -> Void).self)
        _ = unsafe libssh2_session_callback_set2(session, LIBSSH2_CALLBACK_AUTHAGENT, callback)
    }

    @unsafe func uninstall(_ session: OpaquePointer) {
        _ = unsafe libssh2_session_callback_set2(session, LIBSSH2_CALLBACK_AUTHAGENT, nil)
        unsafe libssh2_session_abstract(session)!.pointee = nil
        streams.removeAll()
    }

    @unsafe func service() throws {
        if overflow { throw ClientError.agent }
        // A read may register another channel. Do not hold a mutable
        // access to the array through that callback.
        for stream in streams where unsafe stream.service(identity) {
            streams.removeAll { $0 === stream }
        }
    }
}
