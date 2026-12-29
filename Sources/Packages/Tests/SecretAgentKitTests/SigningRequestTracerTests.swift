import CoreServices
import Foundation
import Security
import Testing
@testable import SecretAgentKit

struct SigningRequestTracerTests {
    @Test func unreadableHelperUsesLiveSignature() throws {
        let helper = Process()
        helper.executableURL = URL(filePath: "/bin/sleep")
        helper.arguments = ["30"]
        try helper.run()
        defer { helper.terminate(); helper.waitUntilExit() }

        let pid = helper.processIdentifier
        let tracer = SigningRequestTracer()
        let expected = try #require(tracer.signingIdentity(pid: pid, token: nil))
        #expect(expected.hasPrefix("apple:"))
        var attempts = 0
        let actual = tracer.signingIdentity(pid: pid, token: nil) { attributes, code in
            attempts += 1
            #expect(attributes[kSecGuestAttributePid] as? pid_t == pid)
            #expect(attributes[kSecGuestAttributeAudit] == nil)
            if attempts == 1 {
                #expect(attributes[kSecGuestAttributeDynamicCode] == nil)
                return OSStatus(kPOSIXErrorEPERM)
            }
            #expect(attributes[kSecGuestAttributeDynamicCode] as? Bool == true)
            return unsafe SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &code)
        }
        #expect(attempts == 2)
        #expect(actual == expected)
    }

    @Test func inaccessiblePeerNeverFallsBackToPID() {
        let token = Data(repeating: 7, count: MemoryLayout<audit_token_t>.size)
        var attempts = 0
        let result = SigningRequestTracer().signingIdentity(pid: getpid(), token: token) { attributes, _ in
            attempts += 1
            #expect(attributes[kSecGuestAttributeAudit] as? Data == token)
            #expect(attributes[kSecGuestAttributePid] == nil)
            return OSStatus(kPOSIXErrorEACCES)
        }
        #expect(attempts == 2)
        #expect(result == nil)
    }

    @Test func otherFailuresNeverRetry() {
        for status in [errSecCSUnsigned, errSecCSReqFailed, OSStatus(kPOSIXErrorESRCH), errSecSuccess] {
            var attempts = 0
            let result = SigningRequestTracer().signingIdentity(pid: getpid(), token: nil) { _, _ in
                attempts += 1
                return status
            }
            #expect(result == nil)
            #expect(attempts == 1)
        }
    }
}
