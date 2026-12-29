import CryptoKit
import Foundation
import Security
import SecretKit
import Synchronization
import SSHProtocolKit
@testable import CertificateKit
import Testing
@testable import SSHClient
@testable import VaultKit

final class MemoryVaultStorage: VaultStorage {
    let failNextMarker = Mutex(false)
    private let rows = Mutex([VaultKit.Collection: [String: Data]]())

    func list(_ collection: VaultKit.Collection) -> [String: Data] {
        rows.withLock { $0[collection] ?? [:] }
    }

    func read(_ collection: VaultKit.Collection, _ id: String) -> Data? {
        rows.withLock { $0[collection]?[id] }
    }

    func put(_ collection: VaultKit.Collection, _ id: String, _ value: Data, replacing: Data?) throws {
        if collection == .deletion, failNextMarker.withLock({ flag in
            defer { flag = false }
            return flag
        }) { throw VaultError.busy }
        try rows.withLock {
            guard $0[collection]?[id] == replacing else { throw VaultError.conflict }
            $0[collection, default: [:]][id] = value
        }
    }

    func remove(_ collection: VaultKit.Collection, _ id: String) {
        rows.withLock { $0[collection]?[id] = nil }
    }

    func syncToPeer(_ peer: MemoryVaultStorage) {
        let synced = rows.withLock { store in
            store.filter { $0.key.sync }
        }
        peer.rows.withLock { target in
            for (kind, items) in synced { target[kind] = items }
        }
    }
}

struct RSAClientTests {
    @Test func firstRSAUpgradeWarning() async throws {
        let store = await VaultStore(storage: MemoryVaultStorage())
        #expect(!VaultSnapshot.empty.needsRSAUpgradeWarning(addingRSA: true))
        let password = "warning-test-vault"
        try await store.perform(.initialize(password))
        let empty = await store.snapshot
        for algorithm in VaultAlgorithm.allCases {
            let expected = [VaultAlgorithm.rsa2048, .rsa3072, .rsa4096].contains(algorithm)
            #expect(empty.needsRSAUpgradeWarning(addingRSA: algorithm.isRSA) == expected)
        }
        try await store.perform(.create("first", "", "", .rsa2048), password: password)
        let withRSA = await store.snapshot
        #expect(!withRSA.needsRSAUpgradeWarning(addingRSA: true))
        let key = try #require(withRSA.entries.first?.secret)
        try await store.perform(.disable(key))
        #expect(await !store.snapshot.needsRSAUpgradeWarning(addingRSA: true))
    }

    @Test func conflictingDeviceImports() async throws {
        let source = MemoryVaultStorage()
        let target = MemoryVaultStorage()
        let store = await VaultStore(storage: source)
        let password = "isolated-test-vault"
        try await store.perform(.initialize(password))
        try await store.perform(.create("unrelated", "", "", .ed25519), password: password)
        let original = await store.snapshot
        #expect(original.needsRSAUpgradeWarning(addingRSA: true))
        let ed = try #require(original.entries.first?.secret)
        let digest = try #require(original.headerDigest)
        source.syncToPeer(target)
        let peer = await VaultStore(storage: target)
        await peer.reloadSecrets()
        let options: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048]
        let generated = SecKeyCreateRandomKey(options as CFDictionary, nil)
        let key = try #require(generated)
        let der = try #require(SecKeyCopyExternalRepresentation(key, nil) as Data?)
        let pem = "-----BEGIN RSA PRIVATE KEY-----\n" + der.base64EncodedString(options: .lineLength64Characters)
            + "\n-----END RSA PRIVATE KEY-----\n"
        for (device, name) in [(store, "Mac"), (peer, "Phone")] {
            try await device.perform(.importPrivateKey(name: name, file: Data(pem.utf8), passphrase: ""), password: password)
            #expect(await !device.snapshot.needsRSAUpgradeWarning(addingRSA: true))
        }
        let repo = VaultRepository(storage: source)
        let master = try await repo.current(digest).unlock(password)
        let keys = await store.secrets
        let rsa = try #require(keys.first { $0.name == "Mac" })
        let cached = try await repo.signingField(rsa, master: master, expected: digest)
        for (id, raw) in target.list(.key) where source.read(.key, id) == nil {
            try source.put(.key, id, raw, replacing: nil)
        }
        source.syncToPeer(target)
        // The Agent's previous snapshot and cached field cannot bypass new conflicts.
        await #expect(throws: VaultError.revoked) {
            try await repo.sign(Data([1]), secret: rsa, field: cached, expected: digest)
        }
        await #expect(throws: VaultError.revoked) {
            try await repo.enable(rsa, master: master, expected: digest)
        }
        await store.reloadSecrets()
        await peer.reloadSecrets()
        let snapshot = await store.snapshot
        #expect(await store.lastError == nil)
        #expect(await store.secrets == [ed])
        #expect(snapshot.entries.map(\.secret) == [ed])
        #expect(!snapshot.needsRSAUpgradeWarning(addingRSA: true))
        #expect(snapshot.keyConflicts.count == 1)
        let peerConflicts = await peer.snapshot.keyConflicts
        #expect(snapshot.keyConflicts == peerConflicts)
        let conflict = try #require(snapshot.keyConflicts.first)
        #expect(!conflict.retained.enabled && !conflict.duplicate.enabled)
        let field = try await repo.signingField(ed, master: master, expected: digest)
        #expect(try await !repo.sign(Data([2]), secret: ed, field: field, expected: digest).isEmpty)
        // A normal delete sheet opened before the conflicting copy arrived
        // must not be allowed to commit either side after a refresh.
        for entry in [conflict.retained, conflict.duplicate] {
            await #expect(throws: VaultError.conflict) {
                try await repo.delete(entry.secret, master: master, expected: digest)
            }
        }
        #expect(source.list(.deletion).isEmpty)
        await #expect(throws: VaultError.revoked) {
            try await repo.backupBatch([ed, rsa], expected: digest, password: password)
        }
        let reversed = VaultKeyConflict(retained: conflict.duplicate, duplicate: conflict.retained)
        await #expect(throws: VaultError.conflict) {
            try await repo.removeDuplicate(reversed, master: master, expected: digest)
        }
        #expect(source.list(.key).count == 3)
        try await repo.removeDuplicate(conflict, master: master, expected: digest)
        await #expect(throws: VaultError.conflict) {
            try await repo.removeDuplicate(conflict, master: master, expected: digest)
        }
        #expect(source.list(.key).count == 2)
        #expect(source.read(.deletion, conflict.id) != nil)
        let resolvedSnapshot = try await repo.snapshot()
        try Self.verifyLinkRemoval(conflict, snapshot: resolvedSnapshot)
        // Even if the remote deletion reaches the Mac before the duplicate itself,
        // a prior confirmation cannot delete the last surviving identity.
        let delayed = MemoryVaultStorage()
        source.syncToPeer(delayed)
        let peerRepo = VaultRepository(storage: delayed)
        await #expect(throws: VaultError.conflict) {
            try await peerRepo.delete(conflict.retained.secret, master: master, expected: digest,
                                      reviewedDeletions: original.deletionIDs)
        }
        #expect(delayed.read(.key, conflict.retained.id) != nil)
        try await peerRepo.delete(conflict.retained.secret, master: master, expected: digest,
                                  reviewedDeletions: resolvedSnapshot.deletionIDs)
        #expect(delayed.read(.key, conflict.retained.id) == nil)
        source.syncToPeer(target)
        for device in [store, peer] {
            await device.reloadSecrets()
            let resolved = await device.snapshot
            #expect(resolved.keyConflicts.isEmpty)
            #expect(resolved.entries.contains(conflict.retained))
            #expect(resolved.entries.count == 2)
        }
        try await repo.enable(conflict.retained.secret, master: master, expected: digest)
        let retained = conflict.retained.secret
        let fresh = try await repo.signingField(retained, master: master, expected: digest)
        #expect(try await !repo.sign(Data([3]), secret: retained, field: fresh, expected: digest).isEmpty)
    }

    private static func verifyLinkRemoval(_ conflict: VaultKeyConflict, snapshot: VaultSnapshot) throws {
        let records = TestRecords()
        let client = ClientStore(records: records)
        let host = Data("fixture-host".utf8)
        let key = conflict.retained.secret
        let server = Server(host: "example.invalid", port: 9301, user: "root", key: key.fingerprint)
        try client.save(server, original: nil, localKey: nil, password: nil, forget: false)
        try client.trust(server, key: host)
        func insert(_ entry: VaultEntry, hostID: String) throws -> String {
            let id = UUID().uuidString
            let value: [String: Any] = ["id": id, "host": server.host, "port": server.port, "user": server.user,
                                        "hostFingerprints": [hostID],
                                        "key": ["id": "vault:" + entry.id, "fingerprint": key.fingerprint]]
            try records.put(.agentLink, id, JSONSerialization.data(withJSONObject: value))
            return id
        }
        let old = try insert(conflict.duplicate, hostID: fingerprint(host))
        let other = try insert(conflict.retained, hostID: fingerprint(Data([1])))
        let peer = TestRecords()
        peer.receive(.agentLink, from: records)
        try client.removeRetiredLinks(in: snapshot)
        try client.removeRetiredLinks(in: snapshot)
        peer.receive(.agentLink, from: records)
        #expect(peer.read(.agentLink, old) == nil)
        #expect(peer.read(.agentLink, other) != nil)
        #if os(macOS)
        let remote = ClientStore(records: peer)
        try remote.save(server, original: nil, localKey: nil, password: nil, forget: false)
        try remote.trust(server, key: host)
        // Trust is shared by links at the same endpoint. Only the surviving
        // record may match, even though the retired key had the same fingerprint.
        let retained = PolicyKey(id: .vault(key.id), fingerprint: key.fingerprint)
        #expect(try remote.agentSelection(hostKey: host, names: nil) == .linked([retained]))
        try peer.put(.agentLink, other, nil)
        #expect(try remote.agentSelection(hostKey: host, names: nil) == .server([key.fingerprint]))
        #endif
    }

    @Test(arguments: [false, true], [VaultAlgorithm.ed25519, .p384, .rsa2048])
    func resolveAfterMissedRevisions(oversized: Bool, algorithm: VaultAlgorithm) async throws {
        let storage = MemoryVaultStorage()
        let repo = VaultRepository(storage: storage)
        let password = "review-test-vault"
        let digest = try await repo.initialize(password: password)
        let header = try await repo.current(digest)
        let master = try header.unlock(password)
        let id = header.envelope.vault
        let a = try SSHKeyRecord.create(vault: id, master: master, name: "one",
                                        note: "first", secretNote: "private A", algorithm: algorithm)
        let b = try a.rewrap(from: master, to: master, vault: id)
        let (kept, copy) = a.secret.id < b.secret.id ? (a, b) : (b, a)
        try storage.put(.key, copy.secret.id, copy.envelope.bytes, replacing: nil)
        try await repo.enable(copy.secret, master: master, expected: digest)
        let middle = try copy.updated(master: master, name: "copy", note: "middle", secretNote: nil)
        let extra = oversized ? String(repeating: "X", count: 1024) : "private B"
        let latest = try middle.updated(master: master, name: "copy", note: "second", secretNote: extra)
        try storage.put(.key, copy.secret.id, latest.envelope.bytes, replacing: copy.envelope.bytes)
        try storage.put(.key, kept.secret.id, kept.envelope.bytes, replacing: nil)
        let before = try await repo.snapshot()
        let conflict = try #require(before.keyConflicts.first)
        #expect(try await repo.readConflictNote(conflict, id: conflict.id, master: master, expected: digest) == extra)
        await #expect(throws: VaultError.conflict) {
            try await repo.readConflictNote(conflict, id: "unrelated", master: master, expected: digest)
        }
        if oversized {
            let original = storage.list(.key)
            await #expect(throws: VaultError.tooLarge) {
                try await repo.removeDuplicate(conflict, master: master, expected: digest)
            }
            #expect(storage.list(.key) == original && storage.list(.deletion).isEmpty)
            try await repo.removeDuplicate(conflict, master: master, expected: digest, mergeNotes: false)
        } else {
            storage.failNextMarker.withLock { $0 = true }
            await #expect(throws: VaultError.busy) {
                try await repo.removeDuplicate(conflict, master: master, expected: digest)
            }
            let interrupted = try await repo.snapshot()
            let refreshed = try #require(interrupted.keyConflicts.first)
            #expect(storage.list(.key).count == 2 && storage.list(.deletion).isEmpty)
            await #expect(throws: VaultError.conflict) {
                try await repo.removeDuplicate(conflict, master: master, expected: digest)
            }
            // Receiving an older revision after authenticated review remains a conflict.
            try storage.put(.key, copy.secret.id, middle.envelope.bytes, replacing: latest.envelope.bytes)
            await #expect(throws: VaultError.conflict) { try await repo.snapshot() }
            try storage.put(.key, copy.secret.id, latest.envelope.bytes, replacing: middle.envelope.bytes)
            try await repo.removeDuplicate(refreshed, master: master, expected: digest)
        }
        let result = try await repo.snapshot()
        let entry = try #require(result.entries.first)
        #expect(result.entries.count == 1 && result.keyConflicts.isEmpty && !entry.enabled)
        #expect(entry.id == kept.secret.id)
        #expect(entry.note == (oversized ? "first" : "first\n\nsecond"))
        let note = try await repo.readNote(entry.secret, master: master, expected: digest)
        #expect(note == (oversized ? "private A" : "private A\n\nprivate B"))
    }

    @Test func rsaVaultOnDevice() async throws {
        let master = SymmetricKey(size: .bits256)
        let vault = Data(repeating: 1, count: 16)
        let generated = try SSHKeyRecord.create(vault: vault, master: master, name: "mobile",
                                                note: "", secretNote: "", algorithm: .rsa3072)
        try generated.selfTest(master)
        let settings: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048]
        let key = SecKeyCreateRandomKey(settings as CFDictionary, nil)
        let privateKey = try #require(key)
        let publicKey = try #require(SecKeyCopyPublicKey(privateKey))
        let der = try #require(SecKeyCopyExternalRepresentation(privateKey, nil) as Data?)
        let pem = "-----BEGIN RSA PRIVATE KEY-----\n" + der.base64EncodedString(options: .lineLength64Characters)
            + "\n-----END RSA PRIVATE KEY-----\n"
        let imported = try SSHKeyRecord.importPrivateKey(vault: vault, master: master, name: "import",
                                                 file: Data(pem.utf8), passphrase: "")
        try imported.selfTest(master)
        let blob = try #require(Data(base64Encoded: String(imported.secret.openSSH.split(separator: " ")[1])))
        func field(_ data: Data) -> Data {
            Data([0, 0, UInt8(data.count / 256), UInt8(data.count % 256)]) + data
        }
        func login(_ algorithm: String) -> Data {
            var message = field(Data([1])) + Data([50]) + field(Data("user".utf8))
            message += field(Data("ssh-connection".utf8)) + field(Data("publickey".utf8)) + Data([1])
            return message + field(Data(algorithm.utf8)) + field(blob)
        }
        for name in ["rsa-sha2-256", "rsa-sha2-512"] {
            let message = login(name)
            let selected = try SSHBlob.rsaAlgorithm(message: message, key: blob)
            let rsa = try #require(selected)
            let signature = try imported.sign(message, fieldKey: imported.signingKey(master), rsa: rsa)
            let algorithm: SecKeyAlgorithm = name == "rsa-sha2-256" ? .rsaSignatureMessagePKCS1v15SHA256 : .rsaSignatureMessagePKCS1v15SHA512
            let verified = SecKeyVerifySignature(publicKey, algorithm, message as CFData, signature as CFData, nil)
            #expect(verified)
            let wrong = field(field(Data("ssh-rsa".utf8)) + field(signature))
            #expect(throws: ClientError.invalidSignature) { try SSHBlob.signature(wrong, for: blob, rsa: rsa) }
        }
        #expect(throws: ClientError.invalidSignature) { try SSHBlob.rsaAlgorithm(message: login("ssh-rsa"), key: blob) }
        let store = await VaultStore(storage: MemoryVaultStorage())
        let password = "rsa-test-vault-only"
        try await store.perform(.initialize(password))
        await #expect(throws: RSAConfirmationRequired.self) {
            try await store.perform(.importPrivateKey(name: "test", file: Data(pem.utf8), passphrase: "", allowRSA: false),
                                    password: password)
        }
        #expect(await store.snapshot.entries.isEmpty)
        let command = VaultStore.Command.importPrivateKey(name: "test", file: Data(pem.utf8), passphrase: "")
        try await store.perform(command, password: password)
        await #expect(throws: VaultError.duplicate) { try await store.perform(command, password: password) }
        let keys = await store.secrets
        try #require(keys.count == 1)
        let secret = try #require(keys.first)
        #expect(secret.fingerprint == imported.secret.fingerprint)

        // Make a short-lived, locally signed user certificate without a file or external CA.
        let ca = Curve25519.Signing.PrivateKey()
        let caBlob = field(Data("ssh-ed25519".utf8)) + field(ca.publicKey.rawRepresentation)
        let type = "ssh-rsa-cert-v01@openssh.com"
        var cert = field(Data(type.utf8)) + field(Data(repeating: 42, count: 32)) + secret.publicKey
        cert += Data(repeating: 0, count: 8) + Data([0, 0, 0, 1]) + field(Data("test".utf8))
        cert += field(field(Data("user".utf8))) + Data(repeating: 0, count: 8) + Data(repeating: 255, count: 8)
        cert += Data(repeating: 0, count: 12) + field(caBlob)
        let signed = try ca.signature(for: cert)
        cert += field(field(Data("ssh-ed25519".utf8)) + field(signed))
        let line = Data((type + " " + cert.base64EncodedString()).utf8)
        let parsed = try OpenSSHCertificateParser().parse(data: line)
        let row = Certificate(openSSHCertificate: parsed, rawData: line)
        let commented = line + Data(" second-comment\n".utf8)
        let other = Certificate(openSSHCertificate: try OpenSSHCertificateParser().parse(data: commented),
                                rawData: commented)
        #expect(row.id != other.id)
        #expect(row.data == other.data)
        let certificates = await CertificateStore(testCertificates: [row, other])
        try await certificates.save(certificate: other)
        let matched = await certificates.certificates(for: secret)
        #expect(matched == [row])
        #if os(macOS)
        var packet = Data([0, 0, 0, UInt8(matched.count)])
        for item in matched { packet += field(item.data) + field(Data(item.name.utf8)) }
        #expect(try MacAgent.decodeIdentities(packet).map(\.blob) == [cert])
        #endif
        let identity = Identity(name: "certificate", blob: cert)
        let server = Server(host: "test.invalid", user: "user")
        var request = field(Data([1])) + Data([50]) + field(Data(server.user.utf8))
        request += field(Data("ssh-connection".utf8)) + field(Data("publickey".utf8)) + Data([1])
        request += field(Data("rsa-sha2-512-cert-v01@openssh.com".utf8)) + field(cert)
        let response = try await KeyProvider.signWithVault(store, data: request, identity: identity, server: server,
            certificateKey: secret, certificates: certificates) { _ in .init(password) }
        let valid = SecKeyVerifySignature(publicKey, .rsaSignatureMessagePKCS1v15SHA512,
                                          request as CFData, response as CFData, nil)
        #expect(valid)
        // A renewal for the very same key has a different signed blob.
        var renewed = Data(cert.dropLast(field(field(Data("ssh-ed25519".utf8)) + field(signed)).count))
        renewed[field(Data(type.utf8)).count + 4] = 43
        let renewedSignature = try ca.signature(for: renewed)
        renewed += field(field(Data("ssh-ed25519".utf8)) + field(renewedSignature))
        let renewalLine = Data((type + " " + renewed.base64EncodedString()).utf8)
        let renewal = Certificate(openSSHCertificate: try OpenSSHCertificateParser().parse(data: renewalLine),
                                  rawData: renewalLine)
        let originalDetails = await VaultKeysView.certificateDetails(row)
        let renewedDetails = await VaultKeysView.certificateDetails(renewal)
        #expect(row.keyID == renewal.keyID && originalDetails != renewedDetails)
        #expect(originalDetails.contains("#0") && originalDetails.contains("∞"))
        #expect(renewedDetails.contains(String(fingerprint(renewal.data).suffix(8))))
        try await certificates.save(certificate: renewal)
        #expect(await certificates.certificates(for: secret).count == 2)
        try await certificates.delete(certificate: row)
        #expect(await certificates.certificates(for: secret) == [renewal])
        try await certificates.save(certificate: row)
        try await certificates.save(certificate: other)
        #expect(await certificates.certificates(for: secret) == [renewal, row])

        let single = try KeyBackup(record: imported, master: master, password: "test-password-only")
        let verified = try await single.verifiedIdentity(password: "test-password-only")
        #expect(verified.algorithm.isRSA && verified.fingerprint == imported.secret.fingerprint)
        let backup = try KeyBatchBackup(records: [imported, generated], master: master, password: "test-password-only")
        let restored = try backup.restore(password: "test-password-only", master: master, vault: vault,
                                          confirmedFingerprints: [imported.secret.fingerprint, generated.secret.fingerprint])
        #expect(restored.map { $0.secret.fingerprint } == [imported.secret.fingerprint, generated.secret.fingerprint])
    }
}

extension RSAClientTests {
    @Test(arguments: [VaultAlgorithm.ed25519, .p384])
    func importedKeyAndCertificate(algorithm: VaultAlgorithm) async throws {
        func field(_ bytes: Data) -> Data {
            Data([0, 0, UInt8(bytes.count / 256), UInt8(bytes.count % 256)]) + bytes
        }
        let pem: String
        let publicKey: Data
        let type: String
        if algorithm == .ed25519 {
            let key = Curve25519.Signing.PrivateKey()
            publicKey = key.publicKey.rawRepresentation
            type = "ssh-ed25519"
            // RFC 8410 PKCS#8 wrapping an ephemeral seed.
            let der = Data([0x30, 46, 2, 1, 0, 0x30, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32]) + key.rawRepresentation
            pem = "-----BEGIN PRIVATE KEY-----\n" + der.base64EncodedString() + "\n-----END PRIVATE KEY-----\n"
        } else {
            let key = P384.Signing.PrivateKey()
            publicKey = key.publicKey.x963Representation
            type = "ecdsa-sha2-nistp384"
            pem = key.pemRepresentation
        }
        let store = await VaultStore(storage: MemoryVaultStorage())
        let password = "isolated import tests"
        try await store.perform(.initialize(password))
        let command = VaultStore.Command.importPrivateKey(name: "import", file: Data(pem.utf8), passphrase: "",
                                                          note: "visible", secretNote: "hidden", allowRSA: false)
        try await store.perform(command, password: password)
        await #expect(throws: VaultError.duplicate) { try await store.perform(command, password: password) }
        let snapshot = await store.snapshot
        let entry = try #require(snapshot.entries.first)
        #expect(entry.algorithm == algorithm && entry.secret.publicKey == publicKey && entry.enabled)
        #expect(entry.note == "visible" && entry.hasSecretNote)
        #expect(snapshot.needsRSAUpgradeWarning(addingRSA: true))

        let ca = Curve25519.Signing.PrivateKey()
        let caType = field(Data("ssh-ed25519".utf8))
        let certType = type + "-cert-v01@openssh.com"
        var body = field(Data(certType.utf8)) + field(Data(repeating: 42, count: 32))
        if algorithm == .p384 { body += field(Data("nistp384".utf8)) }
        body += field(publicKey) + Data(repeating: 0, count: 8) + Data([0, 0, 0, 1])
        body += field(Data("user".utf8)) + field(field(Data("user".utf8)))
        body += Data(repeating: 0, count: 8) + Data(repeating: 255, count: 8)
        body += Data(repeating: 0, count: 12) + field(caType + field(ca.publicKey.rawRepresentation))
        let cert = try body + field(caType + field(ca.signature(for: body)))
        let line = Data((certType + " " + cert.base64EncodedString()).utf8)
        let parsed = try OpenSSHCertificateParser().parse(data: line)
        #expect(parsed.matches(entry.secret))
        let row = Certificate(openSSHCertificate: parsed, rawData: line)
        let certificates = await CertificateStore(testCertificates: [row])
        let identity = Identity(name: "certificate", blob: cert)
        let server = Server(host: "test.invalid", user: "user")
        var request = field(Data(repeating: 1, count: 32)) + Data([50]) + field(Data(server.user.utf8))
        request += field(Data("ssh-connection".utf8)) + field(Data("publickey".utf8)) + Data([1])
        request += field(Data(certType.utf8)) + field(cert)
        let signature = try await KeyProvider.signWithVault(store, data: request, identity: identity, server: server,
            certificateKey: entry.secret, certificates: certificates) { _ in .init(password) }
        let payload = field(Data(type.utf8)) + field(signature)
        #expect(try SSHBlob.signature(field(payload), for: cert) == signature)
        let wrong = field(field(Data(certType.utf8)) + field(signature))
        #expect(throws: ClientError.invalidSignature) { try SSHBlob.signature(wrong, for: cert) }
        let forwarded = ForwardedIdentity(blob: cert, validate: {}) { _, _ in signature }
        let packet = Data([13]) + field(cert) + field(request) + Data(repeating: 0, count: 4)
        #expect(await forwarded.reply(packet) == Data([14]) + field(payload))
        try await certificates.delete(certificate: row)
        await #expect(throws: ClientError.unavailable) {
            try await KeyProvider.signWithVault(store, data: request, identity: identity, server: server,
                certificateKey: entry.secret, certificates: certificates) { _ in .init(password) }
        }
    }
}

#if os(iOS)
import SwiftUI
import UIKit

extension RSAClientTests {
    @MainActor @Test(.enabled(if: ProcessInfo.processInfo.environment["KCSSH_TEST_SURFACES"] == "1"))
    func unifiedKeyForm() async throws {
        let vault = VaultStore(storage: MemoryVaultStorage())
        try await vault.perform(.initialize("isolated UI test vault"))
        let screen = VaultKeysView(vault: vault, certificates: CertificateStore(testCertificates: []),
                                   parse: { _ in throw VaultError.invalid }, close: {})
        let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.rootViewController = UIHostingController(rootView: screen)
        window.isHidden = false
        defer { window.isHidden = true; window.rootViewController = nil }

        func findPicker(_ view: UIView) -> UISegmentedControl? {
            if let picker = view as? UISegmentedControl { return picker }
            for child in view.subviews {
                if let picker = findPicker(child) { return picker }
            }
            return nil
        }
        for _ in 0..<30 where findPicker(window) == nil {
            window.layoutIfNeeded()
            try await Task.sleep(for: .milliseconds(50))
        }
        let picker = try #require(findPicker(window))
        let modes = VaultKeysView.Mode.allCases
        #expect(picker.numberOfSegments == 3 && picker.selectedSegmentIndex == 0)
        for (index, mode) in modes.enumerated() {
            #expect(picker.titleForSegment(at: index) == mode.title)
            picker.selectedSegmentIndex = index
            picker.sendActions(for: .valueChanged)
            try await Task.sleep(for: .milliseconds(100))
            #expect(findPicker(window)?.selectedSegmentIndex == index)
        }
    }
}
#endif
