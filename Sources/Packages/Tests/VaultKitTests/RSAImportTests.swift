import CryptoKit
import Foundation
import SSHProtocolKit
import Testing
@testable import VaultKit

struct RSAImportTests {
    @Test(arguments: [("openssh", VaultAlgorithm.ed25519),
                      ("openssh", .p384), ("PEM", .p384), ("PKCS8", .p384),
                      ("openssh", .rsa2048), ("PEM", .rsa2048), ("PKCS8", .rsa2048),
                      ("openssh", .rsa3072), ("openssh", .rsa4096)])
    func importKey(format: String, algorithm: VaultAlgorithm) throws {
        let type = algorithm.isRSA ? "rsa" : algorithm == .p384 ? "ecdsa" : "ed25519"
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        let folder = root.appending(path: ".noindex/tmp")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        for password in ["", "test 密码"] {
            let file = folder.appending(path: "ssh-import-\(UUID())")
            let pub = file.appendingPathExtension("pub")
            defer {
                try? FileManager.default.removeItem(at: file)
                try? FileManager.default.removeItem(at: pub)
            }
            let tool = Process()
            tool.executableURL = URL(filePath: "/usr/bin/ssh-keygen")
            tool.arguments = ["-q", "-t", type, "-b", String(algorithm.type.size), "-f", file.path, "-N", password]
                + (format == "openssh" ? [] : ["-m", format])
            try tool.run()
            tool.waitUntilExit()
            try #require(tool.terminationStatus == 0)
            let master = SymmetricKey(size: .bits256)
            let data = try Data(contentsOf: file)
            let line = try String(contentsOf: pub, encoding: .utf8)
            func load(_ password: String) throws -> SSHKeyRecord {
                try SSHKeyRecord.importPrivateKey(vault: .random16(), master: master, name: type,
                                                  file: data, passphrase: password)
            }
            if !password.isEmpty { #expect(throws: VaultError.invalid) { try load("incorrect") } }
            if password.isEmpty && format == "openssh" {
                let armor = String(decoding: data, as: UTF8.self).split(separator: "\n")
                var raw = try #require(Data(base64Encoded: armor.dropFirst().dropLast().joined()))
                let blob = try #require(Data(base64Encoded: String(line.split(separator: " ")[1])))
                let range = try #require(raw.range(of: blob))
                raw[range.upperBound - 1] ^= 1
                let mismatch = Data(("-----BEGIN OPENSSH PRIVATE KEY-----\n" +
                    raw.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]) +
                    "\n-----END OPENSSH PRIVATE KEY-----\n").utf8)
                #expect(throws: VaultError.invalid) {
                    try SSHKeyRecord.importPrivateKey(vault: .random16(), master: master, name: type,
                                                      file: mismatch, passphrase: "")
                }
            }
            let record = try load(password)
            #expect(record.algorithm == algorithm)
            #expect(line.split(separator: " ")[1] == record.secret.openSSH.split(separator: " ")[1])
            try record.selfTest(master)
            guard algorithm.isRSA else { continue }
            let challenge = Data("example".utf8)
            let signature = try record.sign(challenge, fieldKey: record.signingKey(master), rsa: .sha256)
            let blob = OpenSSHPublicKeyWriter().data(secret: record.secret)
            #expect(try SSHAgentInputParser.validHostSignature(blob,
                signature: "rsa-sha2-256".lengthAndData + signature.lengthAndData, session: challenge))
        }
    }
}
