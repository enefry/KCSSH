import Foundation
import SSHProtocolKit
import VaultKit
import SecretKit
import CertificateKit
import LocalAuthentication
#if os(macOS)
import Common
import Synchronization
#endif

struct SSHBlob {
    var data: Data
    init(_ data: Data) { self.data = data }

    mutating func length() throws -> Int {
        guard data.count >= 4 else { throw ClientError.agent }
        defer { data.removeFirst(4) }
        return data.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
    }

    mutating func field() throws -> Data {
        let count = try length()
        guard count <= data.count else { throw ClientError.agent }
        defer { data.removeFirst(count) }
        return Data(data.prefix(count))
    }

    static func certificateType(_ blob: Data) -> OpenSSHCertificate.CertificateType? {
        var key = SSHBlob(blob)
        guard let name = try? key.field() else { return nil }
        return .init(rawValue: String(decoding: name, as: UTF8.self))
    }

    // Certificate requests carry the certificate algorithm, but signatures
    // carry the underlying key algorithm (or the negotiated RSA SHA-2 name).
    static func signatureType(_ key: Data, rsa: RSASignatureAlgorithm?) throws -> Data {
        if let rsa { return Data(rsa.rawValue.utf8) }
        if let certificate = certificateType(key) { return Data(certificate.keyIdentifier.utf8) }
        var blob = SSHBlob(key)
        return try blob.field()
    }

    // libssh2 passes the negotiated algorithm in USERAUTH_REQUEST, not in the key blob.
    static func rsaAlgorithm(message: Data, key: Data) throws -> RSASignatureAlgorithm? {
        let certificate = key.starts(with: OpenSSHCertificate.CertificateType.rsa.rawValue.lengthAndData)
        guard certificate || key.starts(with: "ssh-rsa".lengthAndData) else { return nil }
        var packet = SSHBlob(message)
        guard try !packet.field().isEmpty, packet.data.first == 50 else { throw ClientError.invalidSignature }
        packet.data.removeFirst()
        guard try !packet.field().isEmpty, try packet.field() == Data("ssh-connection".utf8) else { throw ClientError.invalidSignature }
        guard try packet.field() == Data("publickey".utf8), packet.data.first == 1 else {
            throw ClientError.invalidSignature
        }
        packet.data.removeFirst()
        let algorithm = try packet.field()
        guard let rsa = [RSASignatureAlgorithm.sha512, .sha256].first(where: {
            algorithm == Data(($0.rawValue + (certificate ? "-cert-v01@openssh.com" : "")).utf8)
        }), try packet.field() == key, packet.data.isEmpty else { throw ClientError.invalidSignature }
        return rsa
    }

    static func signature(_ response: Data, for key: Data, rsa: RSASignatureAlgorithm? = nil) throws -> Data {
        var packet = SSHBlob(response)
        var fields = SSHBlob(try packet.field())
        let expected = try signatureType(key, rsa: rsa)
        guard packet.data.isEmpty, try fields.field() == expected else { throw ClientError.invalidSignature }
        let result = try fields.field()
        guard !result.isEmpty, fields.data.isEmpty else { throw ClientError.invalidSignature }
        return result
    }
}

#if os(macOS)
// Sign through the same approval and cancellation path as external clients.
// A session binding is connection-local and must precede signing on that same socket.
struct MacAgent: Sendable {
    let path: String
    init(path: String = URL.socketPath) { self.path = path }

    private func packet(_ bytes: Data) -> Data {
        var size = UInt32(bytes.count).bigEndian
        return withUnsafeBytes(of: &size) { unsafe Data($0) } + bytes
    }

    private func exchange(_ bytes: Data, response type: UInt8, binding: Data? = nil) async throws -> Data {
        try Task.checkCancellation()
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ClientError.agent }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        let cancelled = Mutex(false)
        // Keep the handle alive in both closures. Only shutdown interrupts reads,
        // so a racing cancellation cannot close another request's descriptor.
        return try await withTaskCancellationHandler {
            let response: Data = try await withCheckedThrowingContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    continuation.resume(with: Result {
                        try exchange(bytes, response: type, binding: binding, handle: handle, cancelled: cancelled)
                    })
                }
            }
            try Task.checkCancellation()
            return response
        } onCancel: {
            cancelled.withLock { $0 = true }
            shutdown(handle.fileDescriptor, SHUT_RDWR)
        }
    }

    private func exchange(_ bytes: Data, response type: UInt8, binding: Data?, handle: FileHandle,
                          cancelled: borrowing Mutex<Bool>) throws -> Data {
        let fd = handle.fileDescriptor
        var address = sockaddr_un()
        let length = MemoryLayout<sockaddr_un>.size
        guard !path.isEmpty, path.utf8.count < MemoryLayout.size(ofValue: address.sun_path) else { throw ClientError.agent }
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(length)
        withUnsafeMutableBytes(of: &address.sun_path) { unsafe $0.copyBytes(from: path.utf8) }
        // Exceed SecretAgentKit's 120s approval timeout so an approval near the deadline still delivers.
        var timeout = timeval(tv_sec: 125, tv_usec: 0)
        var yes: Int32 = 1
        _ = unsafe setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, 4)
        _ = unsafe setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        let connectError = withUnsafePointer(to: &address) { pointer in
            unsafe pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                unsafe Darwin.connect(fd, $0, socklen_t(length)) == 0 ? 0 : errno
            }
        }
        if connectError == ENOENT || connectError == ECONNREFUSED { throw ClientError.agentNotListening }
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard connectError == 0, unsafe getpeereid(fd, &uid, &gid) == 0, uid == geteuid() else { throw ClientError.agent }
        if cancelled.withLock({ $0 }) { throw CancellationError() }
        func read(_ count: Int) throws -> Data {
            var result = Data()
            while result.count < count {
                guard let part = try handle.read(upToCount: count - result.count), !part.isEmpty
                else { throw ClientError.agent }
                result.append(part)
            }
            return result
        }
        func transact(_ request: Data) throws -> Data {
            try handle.write(contentsOf: packet(request))
            var header = SSHBlob(try read(4))
            let count = try header.length()
            guard (1...262144).contains(count) else { throw ClientError.agent }
            return try read(count)
        }
        if let binding {
            let result = try transact(binding)
            // A rejected proof leaves this Agent socket restricted to one-time
            // approval. Never reconnect or retry a signing request.
            guard result == Data([6]) || result == Data([5]) else { throw ClientError.agent }
            if cancelled.withLock({ $0 }) { throw CancellationError() }
        }
        let body = try transact(bytes)
        if type == 14, body == Data([5]) { throw ClientError.agentRefused }
        guard body.first == type else { throw ClientError.agent }
        return Data(body.dropFirst())
    }

    private func requestIdentities() async throws -> Data {
        // The terminal can open before the embedded Agent binds its socket.
        // Retry only pre-connect failures for listing keys, never signing.
        var delays = [100, 250, 500].makeIterator()
        while true {
            do { return try await exchange(Data([11]), response: 12) }
            catch ClientError.agentNotListening {
                guard let delay = delays.next() else { throw ClientError.agentNotListening }
                try await Task.sleep(for: .milliseconds(delay))
            }
        }
    }

    func identities() async throws -> [Identity] {
        try Self.decodeIdentities(await requestIdentities())
    }

    static func decodeIdentities(_ data: Data) throws -> [Identity] {
        var reply = SSHBlob(data)
        let count = try reply.length()
        guard count <= 4096 else { throw ClientError.agent }
        var result = [Identity]()
        for _ in 0..<count {
            let key = try reply.field()
            let name = try reply.field()
            var raw = SSHBlob(key)
            let algorithm = String(decoding: try raw.field(), as: UTF8.self)
            guard ["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-ed25519",
                   "ssh-rsa"].contains(algorithm) || OpenSSHCertificate.CertificateType(rawValue: algorithm) != nil
            else { continue }
            result.append(Identity(name: String(decoding: name, as: UTF8.self), blob: key))
        }
        let grouped = Dictionary(grouping: result, by: \.id)
        return result.filter { grouped[$0.id]?.count == 1 }
    }

    func sign(_ message: Data, key: Data, proof: HostProof? = nil) async throws -> Data {
        var binding: Data?
        if let proof {
            var payload = SSHBlob(message)
            let sessionID = try payload.field()
            guard !sessionID.isEmpty, payload.data.first == 50 else { throw ClientError.agent }
            var bind = Data([27]) + packet(Data("session-bind@openssh.com".utf8))
            bind += packet(proof.key)
            bind += packet(sessionID)
            bind += packet(proof.signature)
            bind.append(0) // Direct authentication, not agent forwarding.
            binding = bind
        }
        let rsa = try SSHBlob.rsaAlgorithm(message: message, key: key)
        let request = Data([13]) + packet(key) + packet(message) + Data([0, 0, 0, UInt8(rsa?.flags ?? 0)])
        return try await SSHBlob.signature(exchange(request, response: 14, binding: binding), for: key, rsa: rsa)
    }
}
#endif

@MainActor final class KeyProvider {
    #if os(iOS)
    let vault = VaultStore()
    let certificates = CertificateStore()
    #else
    let identities: @MainActor () async throws -> Data

    init(identities: @escaping @MainActor () async throws -> Data) {
        self.identities = identities
    }
    #endif

    func list() async throws -> [Identity] {
        #if os(macOS)
        return try MacAgent.decodeIdentities(await identities())
        #else
        await vault.reloadSecrets()
        if vault.lastError != nil { throw ClientError.storage }
        certificates.reloadCertificates()
        let entries = vault.snapshot.entries.flatMap { entry in
            let secret = entry.secret
            let plain = Identity(name: secret.name, blob: OpenSSHPublicKeyWriter().data(secret: secret))
            return [plain] + certificates.certificates(for: secret).map {
                Identity(name: secret.name + " · " + $0.keyID + " (-cert.pub)", blob: $0.data)
            }
        }
        let grouped = Dictionary(grouping: entries, by: \.id)
        return entries.filter { grouped[$0.id]?.count == 1 }
        #endif
    }

    func credential(_ identity: Identity, server: Server,
                    prompt: @escaping @MainActor @Sendable (String) async throws -> VaultStore.TerminalPassword) async throws -> Transport.Credential {
        let blob = identity.blob
        #if os(macOS)
        return .key(blob) { data, proof in try await MacAgent().sign(data, key: blob, proof: proof) }
        #else
        let certificate = SSHBlob.certificateType(blob) != nil
        let matches = vault.snapshot.entries.filter { entry in
            if certificate { return certificates.certificates(for: entry.secret).contains { $0.data == blob } }
            return OpenSSHPublicKeyWriter().data(secret: entry.secret) == blob
        }
        guard matches.count == 1, let secret = matches.first?.secret else { throw ClientError.unavailable }
        return .key(blob) { [vault, certificates] data, _ in
            try await Self.signWithVault(vault, data: data, identity: identity, server: server,
                                         certificateKey: certificate ? secret : nil, certificates: certificates, prompt: prompt)
        }
        #endif
    }

    static func signWithVault(_ vault: VaultStore, data: Data, identity: Identity, server: Server,
                              certificateKey: VaultSecret? = nil, certificates: CertificateStore? = nil,
                              prompt: @escaping @MainActor @Sendable (String) async throws -> VaultStore.TerminalPassword) async throws -> Data {
        let rsa = try SSHBlob.rsaAlgorithm(message: data, key: identity.blob)
        func valid(_ key: VaultSecret) -> Bool {
            if let certificateKey {
                return certificateKey == key && certificates?.certificates(for: key).contains { $0.data == identity.blob } == true
            }
            return OpenSSHPublicKeyWriter().data(secret: key) == identity.blob
        }
        if let certificateKey, !valid(certificateKey) { throw ClientError.unavailable }
        let reason = server.address + "\n" + identity.id
        let (secret, result) = try await vault.signForTerminal(
            data, fingerprint: certificateKey?.fingerprint ?? identity.id, enableReason: tr("Enable key") + "\n" + reason,
            signReason: reason, enrollmentReason: tr("Unlock the vault with Face ID or Touch ID on this device"), rsa: rsa ?? .sha512, prompt: prompt)
        guard valid(secret) else { throw ClientError.conflict }
        let encoded = OpenSSHSignatureWriter().data(secret: secret, signature: result, rsa: rsa ?? .sha512)
        return try SSHBlob.signature(encoded, for: identity.blob, rsa: rsa)
    }
}
