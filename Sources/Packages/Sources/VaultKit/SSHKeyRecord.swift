import Foundation
import CryptoKit
import Security
import CRSAImport
import SecretKit
import SSHProtocolKit

public enum VaultAlgorithm: UInt8, Sendable, CaseIterable {
    case p384 = 1, ed25519, rsa2048, rsa3072, rsa4096
    public var name: String {
        switch self {
        case .p384: "ECDSA-384"
        case .ed25519: "Ed25519"
        case .rsa2048, .rsa3072, .rsa4096: "RSA-\(type.size)"
        }
    }
    public var isRSA: Bool { type.algorithm == .rsa }
    var type: KeyType {
        switch self {
        case .p384: .ecdsa384
        case .ed25519: .ed25519
        case .rsa2048: .rsa2048
        case .rsa3072: .init(algorithm: .rsa, size: 3072)
        case .rsa4096: .init(algorithm: .rsa, size: 4096)
        }
    }
}

public struct VaultSecret: Secret, AuthorizationKeyProviding {
    package var authorizationKeyID: AuthorizationKeyID { .vault(id) }
    public let id: String
    public let name: String
    public let publicKey: Data
    public let attributes: Attributes
    public let revisionDigest: Data

    init(account: String, name: String, publicKey: Data, algorithm: VaultAlgorithm, digest: Data) {
        id = account
        self.name = name
        self.publicKey = publicKey
        attributes = Attributes(keyType: algorithm.type, authentication: .presenceRequired,
                                publicKeyAttribution: "KCSSH")
        revisionDigest = digest
    }

    public var fingerprint: String { OpenSSHPublicKeyWriter().openSSHSHA256Fingerprint(secret: self) }
    public var openSSH: String { OpenSSHPublicKeyWriter().openSSHString(secret: self) }
}

private enum Material {
    case p384(P384.Signing.PrivateKey)
    case ed(Curve25519.Signing.PrivateKey)
    case rsa(SecKey, VaultAlgorithm)

    init(_ algorithm: VaultAlgorithm) throws {
        switch algorithm {
        case .p384: self = .p384(.init())
        case .ed25519: self = .ed(.init())
        case .rsa2048, .rsa3072, .rsa4096:
            let options: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA,
                kSecAttrKeySizeInBits: algorithm.type.size, kSecAttrIsPermanent: false]
            guard let key = SecKeyCreateRandomKey(options as CFDictionary, nil) else { throw VaultError.signing }
            self = .rsa(key, algorithm)
        }
    }

    static func rsaKey(_ raw: Data) throws -> SecKey {
        let options = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate]
        guard let key = SecKeyCreateWithData(raw as CFData, options as CFDictionary, nil) else { throw VaultError.invalid }
        return key
    }

    init(_ data: Data, algorithm: VaultAlgorithm) throws {
        guard data.first == algorithm.rawValue else { throw VaultError.invalid }
        let raw = data.dropFirst()
        switch algorithm {
        case .p384: self = .p384(try .init(rawRepresentation: raw))
        case .ed25519: self = .ed(try .init(rawRepresentation: raw))
        case .rsa2048, .rsa3072, .rsa4096:
            let key = try Self.rsaKey(raw)
            guard SecKeyGetBlockSize(key) * 8 == algorithm.type.size else { throw VaultError.invalid }
            self = .rsa(key, algorithm)
        }
    }

    func serialized() throws -> Data {
        switch self {
        case .p384(let key): return Data([VaultAlgorithm.p384.rawValue]) + key.rawRepresentation
        case .ed(let key): return Data([VaultAlgorithm.ed25519.rawValue]) + key.rawRepresentation
        case .rsa(let key, let algorithm):
            guard var bytes = SecKeyCopyExternalRepresentation(key, nil) as Data? else { throw VaultError.invalid }
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            return Data([algorithm.rawValue]) + bytes
        }
    }

    func publicKey() throws -> Data {
        switch self {
        case .p384(let key): return key.publicKey.x963Representation
        case .ed(let key): return key.publicKey.rawRepresentation
        case .rsa(let key, let algorithm):
            guard let pub = SecKeyCopyPublicKey(key),
                  let der = SecKeyCopyExternalRepresentation(pub, nil) as Data? else { throw VaultError.invalid }
            return try OpenSSHPublicKeyWriter.rsaMPInts(der: der, bits: algorithm.type.size)
        }
    }

    func sign(_ data: Data, rsa: RSASignatureAlgorithm) throws -> Data {
        switch self {
        case .p384(let key): return try key.signature(for: data).rawRepresentation
        case .ed(let key): return try key.signature(for: data)
        case .rsa(let key, _):
            guard let result = SecKeyCreateSignature(key, rsa.securityAlgorithm, data as CFData, nil)
            else { throw VaultError.signing }
            return result as Data
        }
    }
}

/// Parsed public fields are untrusted until verify() or a previously verified local digest matches.
struct SSHKeyRecord {
    struct Field {
        let flags: UInt8
        let value: Data
    }

    enum Tag: UInt16 {
        case name = 1, note, created, modified, algorithm, publicBlob, fingerprint, secret, privateNote
        var flags: UInt8 {
            switch self {
            case .note: 0
            case .secret: 3
            case .privateNote: 2
            default: 1
            }
        }
    }

    let envelope: Envelope
    let secret: VaultSecret
    let algorithm: VaultAlgorithm
    let note: String
    var hasSecretNote: Bool { fields[Tag.privateNote.rawValue] != nil }
    private let fields: [UInt16: Field]
    private var identity: Data { envelope.identity + Data([algorithm.rawValue]) + fingerprint }
    private var fingerprint: Data { OpenSSHPublicKeyWriter().data(secret: secret).digest }

    init(_ bytes: Data) throws {
        let e = try Envelope(bytes)
        guard e.kind == .key else { throw VaultError.invalid }
        var reader = Reader(input: e.body)
        var values = [UInt16: Field]()
        var last: UInt16 = 0
        while reader.remaining > 0 {
            let id = try reader.number(UInt16.self)
            let flags = try reader.number(UInt8.self)
            guard id > last else { throw VaultError.invalid }
            if let tag = Tag(rawValue: id) {
                guard flags == tag.flags else { throw VaultError.invalid }
            } else if flags & 1 != 0 {
                throw VaultError.unsupported
            }
            let size = try reader.number(UInt16.self)
            let data = try reader.read(Int(size))
            values[id] = Field(flags: flags, value: data)
            last = id
        }
        func required(_ tag: Tag) throws -> Data {
            guard let value = values[tag.rawValue]?.value else { throw VaultError.invalid }
            return value
        }
        let descriptor = try required(.algorithm)
        guard descriptor.count == 1, let algorithm = VaultAlgorithm(rawValue: descriptor[0]),
              try required(.created).count == 8, try required(.modified).count == 8 else { throw VaultError.invalid }
        let blob = try required(.publicBlob)
        let size = try required(.secret).count
        guard try blob.digest == required(.fingerprint) else { throw VaultError.invalid }
        let publicKey: Data
        if algorithm.type.algorithm == .rsa {
            let prefix = "ssh-rsa".lengthAndData
            guard (1024...2600).contains(size), blob.starts(with: prefix) else { throw VaultError.invalid }
            publicKey = Data(blob.dropFirst(prefix.count))
            do { try OpenSSHPublicKeyWriter.validateRSA(publicKey, bits: algorithm.type.size) }
            catch { throw VaultError.invalid }
        } else {
            guard size == (algorithm == .p384 ? 77 : 61) else { throw VaultError.invalid }
            publicKey = Data(blob.suffix(algorithm == .p384 ? 97 : 32))
        }
        let name = try required(.name).text(limit: 160)
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw VaultError.invalid
        }
        let candidate = VaultSecret(account: e.account, name: name, publicKey: publicKey,
                                    algorithm: algorithm, digest: bytes.digest)
        guard OpenSSHPublicKeyWriter().data(secret: candidate) == blob else { throw VaultError.invalid }
        self.secret = candidate
        self.algorithm = algorithm
        if let encrypted = values[Tag.privateNote.rawValue] {
            guard (29...1052).contains(encrypted.value.count) else { throw VaultError.invalid }
        }
        self.note = try values[Tag.note.rawValue]?.value.text(limit: 1024) ?? ""
        self.fields = values
        self.envelope = e
    }

    private static func pack(_ fields: [UInt16: Field], identity: Envelope, old: Envelope?,
                             master: SymmetricKey) throws -> Self {
        guard (fields[Tag.name.rawValue]?.value.count ?? 0) <= 160,
              (fields[Tag.note.rawValue]?.value.count ?? 0) <= 1024 else { throw VaultError.tooLarge }
        var body = Data()
        for (id, field) in fields.sorted(by: { $0.key < $1.key }) {
            guard field.value.count <= Envelope.limit else { throw VaultError.tooLarge }
            body += Data.be(id) + Data([field.flags]) + Data.be(UInt16(field.value.count)) + field.value
        }
        let head = try Envelope.prefix(kind: .key, vault: identity.vault, id: identity.id, old: old, size: body.count)
        let mac = HMAC<SHA256>.authenticationCode(for: identity.domain + head.framed + body.framed,
                                                  using: identity.derive(master, purpose: "recordMAC"))
        return try Self(head + body + Data(mac))
    }

    func verify(_ master: SymmetricKey) throws {
        let auth = envelope.authenticatedHeader + envelope.body.framed
        guard HMAC<SHA256>.isValidAuthenticationCode(envelope.bytes.suffix(32), authenticating: auth,
                                                       using: envelope.derive(master, purpose: "recordMAC"))
        else { throw VaultError.invalid }
    }

    private static func set(_ tag: Tag, _ value: Data?, in fields: inout [UInt16: Field]) {
        fields[tag.rawValue] = value.map { Field(flags: tag.flags, value: $0) }
    }

    private static func encrypt(_ data: Data, tag: Tag, master: SymmetricKey,
                                envelope: Envelope, identity: Data) throws -> Data {
        let key = envelope.derive(master, purpose: "field/\(tag.rawValue)")
        guard data.count <= (tag == .secret ? 2572 : 1024), let sealed = try AES.GCM.seal(data, using: key,
            authenticating: identity + Data.be(tag.rawValue)).combined else { throw VaultError.tooLarge }
        return sealed
    }

    static func create(vault: Data, master: SymmetricKey, name: String, note: String,
                       secretNote: String, algorithm: VaultAlgorithm = .p384) throws -> Self {
        try create(vault: vault, master: master, name: name, note: note, secretNote: secretNote,
                   algorithm: algorithm, material: Material(algorithm))
    }

    static func importPrivateKey(vault: Data, master: SymmetricKey, name: String,
                                 file: Data, passphrase: String, note: String = "", secretNote: String = "") throws -> Self {
        guard !file.isEmpty, file.count <= 32768, passphrase.utf8.count <= 1024,
              !passphrase.utf8.contains(0), file.starts(with: Data("-----BEGIN ".utf8)),
              file.dropFirst().range(of: Data("-----BEGIN ".utf8)) == nil else { throw VaultError.invalid }
        var raw = Data(count: 2560)
        defer { raw.resetBytes(in: 0..<raw.count) }
        let count = unsafe raw.withUnsafeMutableBytes { output in
            unsafe file.withUnsafeBytes { input in
                passphrase.withCString { password in
                    unsafe kc_private_key_import(input.bindMemory(to: UInt8.self).baseAddress, input.count,
                                                 password, output.bindMemory(to: UInt8.self).baseAddress, output.count)
                }
            }
        }
        guard count > 0 else { throw VaultError.invalid }
        let algorithm: VaultAlgorithm
        let material: Material
        switch count {
        case 32:
            algorithm = .ed25519
            material = .ed(try .init(rawRepresentation: raw.prefix(count)))
        case 48:
            algorithm = .p384
            material = .p384(try .init(rawRepresentation: raw.prefix(count)))
        default:
            let key = try Material.rsaKey(raw.prefix(count))
            guard let type = VaultAlgorithm.allCases.first(where: {
                $0.isRSA && $0.type.size == SecKeyGetBlockSize(key) * 8
            }) else { throw VaultError.unsupported }
            algorithm = type
            material = .rsa(key, type)
        }
        return try create(vault: vault, master: master, name: name, note: note, secretNote: secretNote,
                          algorithm: algorithm, material: material)
    }

    private static func create(vault: Data, master: SymmetricKey, name: String, note: String, secretNote: String,
                               algorithm: VaultAlgorithm, material: Material) throws -> Self {
        let id = Data.random16()
        let prefix = try Envelope.prefix(kind: .key, vault: vault, id: id, size: 0)
        let e = try Envelope(prefix + Envelope.zeroDigest)
        let temp = VaultSecret(account: e.account, name: name, publicKey: try material.publicKey(),
                               algorithm: algorithm, digest: Data())
        let blob = OpenSSHPublicKeyWriter().data(secret: temp)
        let identity = e.identity + Data([algorithm.rawValue]) + blob.digest
        var values = [UInt16: Field]()
        let now = Data.be(UInt64(Date().timeIntervalSince1970))
        set(.created, now, in: &values)
        set(.modified, now, in: &values)
        set(.algorithm, Data([algorithm.rawValue]), in: &values)
        set(.publicBlob, blob, in: &values)
        set(.fingerprint, blob.digest, in: &values)
        set(.name, Data(name.utf8), in: &values)
        if !note.isEmpty { set(.note, Data(note.utf8), in: &values) }
        if !secretNote.isEmpty {
            set(.privateNote, try encrypt(Data(secretNote.utf8), tag: .privateNote, master: master,
                                          envelope: e, identity: identity), in: &values)
        }
        var serialized = try material.serialized()
        defer { serialized.resetBytes(in: 0..<serialized.count) }
        set(.secret, try encrypt(serialized, tag: .secret, master: master,
                                 envelope: e, identity: identity), in: &values)
        return try pack(values, identity: e, old: nil, master: master)
    }

    /// Re-key only the selected record. Unknown fields may be bound to the old vault,
    /// so refuse this transfer unless we can preserve every field.
    func rewrap(from source: SymmetricKey, to destination: SymmetricKey, vault: Data) throws -> Self {
        try verify(source)
        guard fields.keys.allSatisfy({ Tag(rawValue: $0) != nil }) else { throw VaultError.unsupported }
        let head = try Envelope.prefix(kind: .key, vault: vault, id: .random16(), size: 0)
        let fresh = try Envelope(head + Envelope.zeroDigest)
        let binding = fresh.identity + Data([algorithm.rawValue]) + fingerprint
        var values = fields
        for tag in [Tag.secret, .privateNote] {
            guard let field = fields[tag.rawValue] else { continue }
            let key = envelope.derive(source, purpose: "field/\(tag.rawValue)")
            var plain = try AES.GCM.open(.init(combined: field.value), using: key,
                                         authenticating: identity + Data.be(tag.rawValue))
            defer { plain.resetBytes(in: 0..<plain.count) }
            if tag == .privateNote { _ = try plain.text(limit: 1024) }
            Self.set(tag, try Self.encrypt(plain, tag: tag, master: destination,
                                           envelope: fresh, identity: binding), in: &values)
        }
        let result = try Self.pack(values, identity: fresh, old: nil, master: destination)
        try result.selfTest(destination)
        return result
    }

    // nil preserves the opaque note. An explicit empty string removes that field.
    func updated(master: SymmetricKey, name: String, note: String, secretNote: String?) throws -> Self {
        try verify(master)
        var values = fields
        Self.set(.name, Data(name.utf8), in: &values)
        Self.set(.note, note.isEmpty ? nil : Data(note.utf8), in: &values)
        if let secretNote {
            let bytes = secretNote.isEmpty ? nil : try Self.encrypt(Data(secretNote.utf8), tag: .privateNote,
                                                    master: master, envelope: envelope, identity: identity)
            Self.set(.privateNote, bytes, in: &values)
        }
        Self.set(.modified, Data.be(UInt64(Date().timeIntervalSince1970)), in: &values)
        return try Self.pack(values, identity: envelope, old: envelope, master: master)
    }

    func readNote(_ master: SymmetricKey) throws -> String {
        try verify(master)
        let tag = Tag.privateNote
        guard let field = fields[tag.rawValue] else { return "" }
        let key = envelope.derive(master, purpose: "field/\(tag.rawValue)")
        return try AES.GCM.open(.init(combined: field.value), using: key,
                                authenticating: identity + Data.be(tag.rawValue)).text(limit: 1024)
    }

    func signingKey(_ master: SymmetricKey) throws -> SymmetricKey {
        try verify(master)
        return envelope.derive(master, purpose: "field/\(Tag.secret.rawValue)")
    }

    func sign(_ data: Data, fieldKey: SymmetricKey, rsa: RSASignatureAlgorithm = .sha512) throws -> Data {
        guard let sealed = fields[Tag.secret.rawValue] else { throw VaultError.invalid }
        var plain = try AES.GCM.open(.init(combined: sealed.value), using: fieldKey,
                                     authenticating: identity + Data.be(Tag.secret.rawValue))
        defer { plain.resetBytes(in: 0..<plain.count) }
        let key = try Material(plain, algorithm: algorithm)
        guard try key.publicKey() == secret.publicKey else { throw VaultError.invalid }
        return try key.sign(data, rsa: rsa)
    }

    func selfTest(_ master: SymmetricKey) throws {
        let challenge = Data.random16()
        let result = try sign(challenge, fieldKey: signingKey(master))
        let valid: Bool
        switch algorithm {
        case .p384:
            valid = try P384.Signing.PublicKey(x963Representation: secret.publicKey)
                .isValidSignature(.init(rawRepresentation: result), for: challenge)
        case .ed25519:
            valid = try Curve25519.Signing.PublicKey(rawRepresentation: secret.publicKey)
                .isValidSignature(result, for: challenge)
        case .rsa2048, .rsa3072, .rsa4096:
            let blob = OpenSSHPublicKeyWriter().data(secret: secret)
            let signature = "rsa-sha2-512".lengthAndData + result.lengthAndData
            valid = try SSHAgentInputParser.validHostSignature(blob, signature: signature, session: challenge)
        }
        guard valid else { throw VaultError.invalid }
    }
}
