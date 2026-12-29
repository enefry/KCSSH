import Foundation
import CryptoKit
import SecretKit

/// Generates OpenSSH representations of the public key sof secrets.
public struct OpenSSHPublicKeyWriter: Sendable {

    /// Initializes the writer.
    public init() {
    }

    /// Generates an OpenSSH data payload identifying the secret.
    /// - Returns: OpenSSH data payload identifying the secret.
    public func data<SecretType: Secret>(secret: SecretType) -> Data {
        switch secret.keyType.algorithm {
        case .ecdsa:
            // https://datatracker.ietf.org/doc/html/rfc5656#section-3.1
            openSSHIdentifier(for: secret.keyType).lengthAndData +
            ("nistp" + String(describing: secret.keyType.size)).lengthAndData +
            secret.publicKey.lengthAndData
        case .mldsa, .ed25519:
            // https://datatracker.ietf.org/doc/html/draft-sfluhrer-ssh-mldsa-05
            openSSHIdentifier(for: secret.keyType).lengthAndData +
            secret.publicKey.lengthAndData
        case .rsa:
            // https://datatracker.ietf.org/doc/html/rfc4253#section-6.6
            openSSHIdentifier(for: secret.keyType).lengthAndData +
            rsaPublicKeyBlob(secret: secret)
        }
    }

    /// Generates an OpenSSH string representation of the secret.
    /// - Returns: OpenSSH string representation of the secret.
    public func openSSHString<SecretType: Secret>(secret: SecretType) -> String {
        return [openSSHIdentifier(for: secret.keyType), data(secret: secret).base64EncodedString(), comment(secret: secret)]
            .compactMap { $0 }
            .joined(separator: " ")
    }

    /// Generates an OpenSSH SHA256 fingerprint string.
    /// - Returns: OpenSSH SHA256 fingerprint string.
    public func openSSHSHA256Fingerprint<SecretType: Secret>(secret: SecretType) -> String {
        // OpenSSL format seems to strip the padding at the end.
        openSSHSHA256Fingerprint(blob: data(secret: secret))
    }

    package func openSSHSHA256Fingerprint(blob: Data) -> String {
        let cleaned = SHA256.hash(data: blob).formatted(.base64(stripPadding: true))
        return "SHA256:\(cleaned)"
    }

    /// Generates an OpenSSH MD5 fingerprint string.
    /// - Returns: OpenSSH MD5 fingerprint string.
    public func openSSHMD5Fingerprint<SecretType: Secret>(secret: SecretType) -> String {
        openSSHMD5Fingerprint(blob: data(secret: secret))
    }

    public func openSSHMD5Fingerprint(blob: Data) -> String {
        Insecure.MD5.hash(data: blob).formatted(.hex(separator: ":"))
    }

    public func comment<SecretType: Secret>(secret: SecretType) -> String {
        if let comment = secret.publicKeyAttribution {
            return comment
        } else {
            let dashedKeyName = secret.name.replacingOccurrences(of: " ", with: "-")
            #if os(macOS)
            let host = Host.current().localizedName
            #else
            let host: String? = nil
            #endif
            let dashedHostName = ["kcssh", host, "local"]
                .compactMap { $0 }
                .joined(separator: ".")
                .replacingOccurrences(of: " ", with: "-")
            return "\(dashedKeyName)@\(dashedHostName)"
        }

    }
}

extension OpenSSHPublicKeyWriter {

    /// The fully qualified OpenSSH identifier for the algorithm.
    /// - Parameters:
    ///   - algorithm: The algorithm to identify.
    ///   - length: The key length of the algorithm.
    /// - Returns: The OpenSSH identifier for the algorithm.
    public func openSSHIdentifier(for keyType: KeyType) -> String {
        switch keyType {
        case .ed25519:
            "ssh-ed25519"
        case .ecdsa256:
            "ecdsa-sha2-nistp256"
        case .ecdsa384:
            "ecdsa-sha2-nistp384"
        case .mldsa65:
            "ssh-mldsa-65"
        case .mldsa87:
            "ssh-mldsa-87"
        case _ where keyType.algorithm == .rsa:
            "ssh-rsa"
        default:
            "unknown"
        }
    }

}

extension OpenSSHPublicKeyWriter {

    func rsaPublicKeyBlob<SecretType: Secret>(secret: SecretType) -> Data {
        // Vault RSA keys already contain SSH mpints. Security.framework smart cards use PKCS#1.
        if secret.publicKey.first == 0 { return secret.publicKey }
        return (try? Self.rsaMPInts(der: secret.publicKey, bits: secret.keyType.size)) ?? Data()
    }

    package static func rsaMPInts(der: Data, bits: Int) throws -> Data {
        // For the supported sizes both the sequence and the positive modulus have
        // two-byte DER lengths. The exponent is a short positive integer.
        let bytes = Data(der)
        let length = bits / 8 + 1
        guard [2048, 3072, 4096].contains(bits), bytes.count >= 10 + length,
              bytes[0] == 0x30, bytes[1] == 0x82, Int(bytes[2]) * 256 + Int(bytes[3]) == bytes.count - 4,
              bytes[4] == 2, bytes[5] == 0x82, Int(bytes[6]) * 256 + Int(bytes[7]) == length,
              bytes[8] == 0, bytes[9] >= 128, bytes[8 + length] == 2,
              Int(bytes[9 + length]) == bytes.count - 10 - length else { throw OpenSSHReaderError.incorrectFormat }
        let result = Data(bytes.dropFirst(10 + length)).lengthAndData + Data(bytes[8..<(8 + length)]).lengthAndData
        try validateRSA(result, bits: bits)
        return result
    }

    package static func validateRSA(_ mpints: Data, bits: Int) throws {
        let reader = OpenSSHReader(data: mpints)
        let (_, n) = try reader.rsaComponents()
        guard reader.done, n.first == 0, n.count == bits / 8 + 1 else { throw OpenSSHReaderError.incorrectFormat }
    }
}
