import Foundation
import SecretKit
import Testing
@testable import SecretAgentKit

struct RequestDiagnosticsTests {
    @Test func preservesJumpRouteButHidesScriptsAndOptions() {
        let route = ["-p", "8322", "jump", "-W", "192.0.2.1:8322"]
        #expect(RequestDiagnostics.summary(tool: "ssh", arguments: route) == "ssh -p 8322 jump -W 192.0.2.1:8322")
        #expect(RequestDiagnostics.summary(tool: "ssh", arguments: ["-p8322", "jump"]) == "ssh -p 8322 jump")
        let direct = ["-T", "-oProxyCommand=secret", "-i", "/private/key", "-R", "private:port",
                      "host", "sh", "-c", "TOKEN=secret"]
        #expect(RequestDiagnostics.summary(tool: "ssh", arguments: direct) == "ssh -T -o … -i … -R … host …")
        #expect(RequestDiagnostics.summary(tool: "ssh", arguments: ["-W[::1]:22", "jump"]) == "ssh -W [::1]:22 jump")
        #expect(RequestDiagnostics.summary(tool: "ssh-keygen", arguments: ["-P", "secret"]) == "ssh-keygen …")
    }

    @Test func unknownAndUnsafeArgumentsFailClosed() {
        for args in [["-Z", "secret"], ["-o"], ["host\nsecret"], ["-psecret"], ["-W", "secret"],
                     ["user:secret@example.com"], ["ssh://user:secret@example.com"], ["host", "echo", "secret"]] {
            let result = RequestDiagnostics.summary(tool: "ssh", arguments: args)
            #expect(!result.contains("secret"))
            #expect(result.hasSuffix("…"))
        }
        #expect(RequestDiagnostics.singleLine("name\n\u{202e}123") == "name��123")
    }

    @Test func argumentBoundariesExcludeEnvironment() {
        var bytes: [UInt8] = [4, 0, 0, 0]
        bytes += "/usr/bin/ssh\0\0\0ssh\0-o\0\0jump\0TOKEN=secret\0".utf8
        #expect(RequestDiagnostics.decodeArguments(bytes[...]) == ["-o", "", "jump"])
        #expect(RequestDiagnostics.decodeArguments(bytes.prefix(10)) == nil)
        bytes[0] = 255
        #expect(RequestDiagnostics.decodeArguments(bytes[...]) == nil)
    }

    @Test func liveSnapshotDoesNotExtendTrustOrFollowReusedPID() throws {
        let pid = getpid()
        let info = try #require(SigningRequestTracer().info(pid))
        func chain(_ start: UInt64?) -> SigningRequestProvenance {
            .init(root: .init(pid: pid, processName: "test", appName: nil, iconURL: nil,
                              path: "/test", validSignature: false, parentPID: info.parent, startTime: start))
        }
        let original = chain(info.start)
        let snapshot = try #require(RequestDiagnostics.capture(original))
        #expect(snapshot.group == UInt32(getpgrp()))
        #expect(snapshot.command == nil)
        #expect(original.origin.appName == nil)
        #expect(original.chain.count == 1)
        #expect(RequestDiagnostics.capture(chain(nil)) == nil)
        #expect(RequestDiagnostics.capture(chain(info.start + 1)) == nil)
    }
}
