import Foundation
import Observation
import Security
import OSLog
import SecretKit

public extension OpenSSHCertificate {
    func matches(_ secret: any Secret) -> Bool {
        guard publicKey.data == secret.publicKey else { return false }
        switch type {
        case .rsa: return secret.keyType.algorithm == .rsa
        case .ed25519: return secret.keyType == .ed25519
        case .ecdsa256: return secret.keyType == .ecdsa256
        case .ecdsa384: return secret.keyType == .ecdsa384
        case .nistp521: return secret.keyType == KeyType(algorithm: .ecdsa, size: 521)
        }
    }
}

@Observable @MainActor public final class CertificateStore: Sendable {

    public private(set) var certificates: [Certificate] = []
    // Preserve the original Keychain account IDs for edits and deletion, but
    // present each signed blob only once regardless of file comments or EOLs.
    private var rows: [Certificate] = [] {
        didSet {
            var seen = Set<Data>()
            certificates = rows.filter { seen.insert($0.data).inserted }
        }
    }

    #if DEBUG
    /// Test stores do not read or subscribe to the user's certificate collection.
    private var inMemory = false
    convenience init(testCertificates: [Certificate]) {
        self.init(inMemory: true)
        rows = testCertificates
    }
    #endif

    /// Initializes a Store.
    public convenience init() { self.init(inMemory: false) }

    private init(inMemory: Bool) {
        #if DEBUG
        self.inMemory = inMemory
        if inMemory { return }
        #endif
        loadCertificates()
        #if os(macOS)
        Task {
            for await note in DistributedNotificationCenter.default().notifications(named: .certificateStoreUpdated) {
                guard Constants.notificationToken != (note.object as? String) else {
                    // Don't reload if we're the ones triggering this by reloading.
                    continue
                }
                loadCertificates()
            }
        }
        #endif
    }

    public func reloadCertificates() {
        let before = certificates
        loadCertificates()
        if certificates != before {
            NotificationCenter.default.post(name: .certificateStoreReloaded, object: self)
            #if os(macOS)
            DistributedNotificationCenter.default().postNotificationName(.certificateStoreUpdated, object: Constants.notificationToken, deliverImmediately: true)
            #endif
        }
    }

    public func save(certificate: Certificate) throws {
        reloadCertificates()
        guard !certificates.contains(where: { $0.data == certificate.data }) else { return }
        #if DEBUG
        if inMemory { rows.append(certificate); return }
        #endif
        let attributes = try JSONEncoder().encode(certificate.openSSHCertificate)
        let keychainAttributes = KeychainDictionary([
            kSecClass: Constants.keyClass,
            kSecAttrService: Constants.keyTag,
            kSecAttrAccount: certificate.id,
            kSecUseDataProtectionKeychain: true,
            // Note: Previous versions used kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData: certificate.rawData,
            kSecAttrGeneric: attributes
        ])
        let status = SecItemAdd(keychainAttributes, nil)
        if status != errSecSuccess && status != errSecDuplicateItem {
            throw KeychainError(statusCode: status)
        }
        reloadCertificates()
    }

    public func delete(certificate: Certificate) throws {
        reloadCertificates()
        #if DEBUG
        if inMemory { rows.removeAll { $0.data == certificate.data }; return }
        #endif
        let matches = rows.filter { $0.data == certificate.data }
        guard !matches.isEmpty else { throw KeychainError(statusCode: errSecItemNotFound) }
        defer { reloadCertificates() }
        for row in matches { try deleteRow(row) }
    }

    private func deleteRow(_ certificate: Certificate) throws {
        let deleteAttributes = KeychainDictionary([
            kSecClass: Constants.keyClass,
            kSecAttrService: Constants.keyTag,
            kSecUseDataProtectionKeychain: true,
            kSecAttrAccount: certificate.id,
        ])
        let status = SecItemDelete(deleteAttributes)
        if status != errSecSuccess {
            throw KeychainError(statusCode: status)
        }
    }

    public func update(certificate: Certificate) throws {
        #if DEBUG
        if inMemory {
            if let i = rows.firstIndex(where: { $0.id == certificate.id }) { rows[i] = certificate }
            return
        }
        #endif
        let updateQuery = KeychainDictionary([
            kSecClass: Constants.keyClass,
            kSecUseDataProtectionKeychain: true,
            kSecAttrService: Constants.keyTag,
            kSecAttrAccount: certificate.id,
        ])

        let cert = try JSONEncoder().encode(certificate.openSSHCertificate)
        let updatedAttributes = KeychainDictionary([
            kSecAttrGeneric: cert,
        ])

        let status = SecItemUpdate(updateQuery, updatedAttributes)
        if status != errSecSuccess {
            throw KeychainError(statusCode: status)
        }
        reloadCertificates()
    }

    public func certificates(for secret: any Secret) -> [Certificate] {
        certificates.filter {
            $0.openSSHCertificate.matches(secret) &&
            ($0.validityRange?.contains(Date()) ?? true)
        }
    }


}

extension CertificateStore {

    /// Loads all certificates from the store.
    private func loadCertificates() {
        #if DEBUG
        if inMemory { return }
        #endif
        guard let typed = try? PasswordItemReader.rows(matching: [
            kSecClass: Constants.keyClass,
            kSecAttrService: Constants.keyTag,
            kSecUseDataProtectionKeychain: true,
            kSecAttrSynchronizable: false
        ]) else { rows = []; return }
        let decoder = JSONDecoder()
        let wrapped: [Certificate] = typed.compactMap {
            do {
                guard let data = $0[kSecValueData] as? Data,
                      let attributesData = $0[kSecAttrGeneric] as? Data else {
                    throw MissingAttributesError()
                }
                return Certificate(openSSHCertificate: try decoder.decode(OpenSSHCertificate.self, from: attributesData), rawData: data)
            } catch {
                return nil
            }
        }
            .filter {
                if let validityRange = $0.validityRange {
                    validityRange.contains(Date())
                } else {
                    true
                }
            }

        rows = wrapped
    }

    
}

extension CertificateStore {

    enum Constants {
        static let keyClass = kSecClassGenericPassword as String
        static let keyTag = KCSSHIdentifier.base + ".certificates"
        static let notificationToken = UUID().uuidString
    }
    
    struct UnsupportedAlgorithmError: Error {}
    struct MissingAttributesError: Error {}

}

extension NSNotification.Name {

    // Distributed notification that keys were modified out of process (ie, that the management tool added/removed certificates)
    public static let certificateStoreUpdated = NSNotification.Name(KCSSHIdentifier.base + ".certificateStore.updated")
    // Internal notification that certificates were reloaded from the backing store.
    public static let certificateStoreReloaded = NSNotification.Name(KCSSHIdentifier.base + ".certificateStore.reloaded")

}
