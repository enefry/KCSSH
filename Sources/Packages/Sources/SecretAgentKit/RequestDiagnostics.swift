import AppKit
import SecretKit

/// Ephemeral display data only. Never add the group leader to the verified chain.
public struct RequestDiagnostics: Sendable {
    public let group: UInt32
    public let possibleApplication: String?
    public let command: String?

    public static func capture(_ provenance: SigningRequestProvenance) -> Self? {
        guard let peer = provenance.chain.first, let start = peer.startTime, peer.pid > 1 else { return nil }
        let tracer = SigningRequestTracer()
        guard let before = tracer.info(peer.pid), before.start == start else { return nil }
        var application: String?
        if provenance.origin.appName == nil, let leader = pid_t(exactly: before.group),
           leader > 1, leader != peer.pid,
           let info = tracer.info(leader), info.group == before.group, info.start <= start,
           let app = NSRunningApplication(processIdentifier: leader), app.bundleURL?.pathExtension == "app",
           let name = app.localizedName, !name.isEmpty, !app.isTerminated,
           let current = tracer.info(leader), current.start == info.start, current.group == info.group {
            application = singleLine(name)
        }
        var command: String?
        if peer.validSignature, peer.signingIdentity?.hasPrefix("apple:") == true,
           peer.path == "/usr/bin/ssh" || peer.path == "/usr/bin/ssh-keygen",
           let arguments = arguments(peer.pid) {
            command = summary(tool: peer.processName, arguments: arguments)
        }
        guard let after = tracer.info(peer.pid), before == after else { return nil }
        return Self(group: before.group, possibleApplication: application, command: command)
    }

    public static func singleLine(_ value: String) -> String {
        String(value.unicodeScalars.prefix(256).map {
            switch $0.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: Character("�")
            default: Character($0)
            }
        })
    }

    private static func arguments(_ pid: pid_t) -> [String]? {
        var mib = [CTL_KERN, KERN_PROCARGS2, pid]
        var length = Int(ARG_MAX)
        var bytes = [UInt8](repeating: 0, count: length)
        guard unsafe sysctl(&mib, 3, &bytes, &length, nil, 0) == 0, length <= bytes.count else { return nil }
        return decodeArguments(bytes.prefix(length))
    }

    // KERN_PROCARGS2 includes environment data after argv. Stop at argc, including empty arguments.
    static func decodeArguments(_ bytes: ArraySlice<UInt8>) -> [String]? {
        guard bytes.count >= 4 else { return nil }
        let count = bytes.prefix(4).reversed().reduce(0) { ($0 << 8) | Int($1) }
        guard (1...1024).contains(count), let end = bytes.dropFirst(4).firstIndex(of: 0) else { return nil }
        var rest = bytes[end...].drop(while: { $0 == 0 })
        var args = [String]()
        for index in 0..<count {
            guard let zero = rest.firstIndex(of: 0) else { return nil }
            if index > 0 { args.append(String(decoding: rest[..<zero], as: UTF8.self)) }
            rest = rest[(zero + 1)...]
        }
        return args
    }

    // Keep routing information, never arbitrary option values, paths or remote commands.
    // ProxyCommand commonly puts -W *after* the destination.
    static func summary(tool: String, arguments: [String]) -> String {
        guard tool == "ssh" else { return arguments.isEmpty ? tool : tool + " …" }
        var output = [tool]
        var rest = arguments[...]
        var destination = false
        while let arg = rest.popFirst() {
            if output.count > 32 { output.append("…"); break }
            if destination && !arg.hasPrefix("-W") { output.append("…"); break }
            if !arg.hasPrefix("-") {
                guard validHost(arg) else { output.append("…"); break }
                output.append(arg)
                destination = true
                continue
            }
            guard arg.count > 1 else { output.append("…"); break }
            if arg.utf8.count <= 12 && arg.dropFirst().allSatisfy({ "46AaCfGgKkMNnqsTtVvXxYy".contains($0) }) {
                output.append(arg)
                continue
            }
            let flag = String(arg.prefix(2))
            guard ["-p", "-W", "-o", "-i", "-F", "-J", "-l", "-L", "-R", "-D", "-S", "-E"].contains(flag),
                  let value = arg.count == 2 ? rest.popFirst() : String(arg.dropFirst(2)) else {
                output.append("…")
                break
            }
            let visible = (flag == "-p" && validPort(value)) || (flag == "-W" && validForward(value))
            output += [flag, visible ? value : "…"]
            if destination {
                if !rest.isEmpty { output.append("…") }
                break
            }
        }
        return output.joined(separator: " ")
    }

    private static func validPort(_ value: String) -> Bool {
        value.count <= 5 && value.allSatisfy { $0.isASCII && $0.isNumber } && UInt16(value) != nil
    }

    private static func validHost(_ value: String) -> Bool {
        guard !value.isEmpty, value.utf8.count <= 255 else { return false }
        if value.contains(":") {
            guard value.first == "[", value.last == "]" else { return false }
            var address = in6_addr()
            return unsafe inet_pton(AF_INET6, String(value.dropFirst().dropLast()), &address) == 1
        }
        return value.utf8.allSatisfy {
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || ".-_@".utf8.contains($0)
        }
    }

    private static func validForward(_ value: String) -> Bool {
        guard let colon = value.lastIndex(of: ":") else { return false }
        return validHost(String(value[..<colon])) && validPort(String(value[value.index(after: colon)...]))
    }
}
