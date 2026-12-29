import Darwin
import Foundation
import Network

enum TailMode: String, CaseIterable, Sendable {
    case direct = "Direct"
    case system = "System Tailscale"
    case embedded = "Built-in Tailscale"
}

extension Server {
    // Unknown proxy digests block connections on older clients. Keep the
    // previous system marker intact and never sync the embedded node's keys.
    var tailMode: TailMode {
        get {
            switch localProxyDigest {
            case "tailscale:v1": .system
            case "tailscale:embedded:v1": .embedded
            default: .direct
            }
        }
        set {
            switch newValue {
            case .system: localProxyDigest = "tailscale:v1"
            case .embedded: localProxyDigest = "tailscale:embedded:v1"
            case .direct: if tailscaleOnly { localProxyDigest = nil }
            }
        }
    }
    var tailscaleOnly: Bool { tailMode != .direct }
}

extension SSHRoute {
    func checkTailscale() throws {
        let path = jumps + [target]
        // Only the first hop uses a socket we can bind. Later hops are
        // opened by a remote SSH server and cannot enforce this policy.
        if path.dropFirst().contains(where: \.tailscaleOnly) ||
            (path[0].tailscaleOnly && (proxy != nil || path[0].jumpID != nil)) {
            throw ClientError.tailscaleProxy
        }
    }
}

enum TailAddress {
    // https://tailscale.com/docs/reference/reserved-ip-addresses
    static func family(_ literal: String) -> Int32? {
        guard !literal.contains("%"), !literal.utf8.contains(0) else { return nil }
        if let ip = IPv4Address(literal) {
            let b = ip.rawValue
            guard b[0] == 100, (64...127).contains(b[1]),
                  !(b[1] == 100 && (b[2] == 0 || b[2] == 100)),
                  !(b[1] == 115 && (92...93).contains(b[2])),
                  b != Data([100, 101, 102, 103]) else { return nil }
            return AF_INET
        }
        if let ip = IPv6Address(literal) {
            let b = ip.rawValue
            guard b.starts(with: [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]),
                  !b.dropFirst(6).starts(with: [0x0b, 0x1a]), // 4via6 subnet routes
                  ip != IPv6Address("fd7a:115c:a1e0::53") else { return nil }
            return AF_INET6
        }
        return nil
    }

    static func checkDestination(_ addresses: [String]) throws {
        guard !addresses.isEmpty, addresses.allSatisfy({ family($0) != nil }) else {
            throw ClientError.tailscaleAddress
        }
    }

    @unsafe static func numeric(_ address: UnsafePointer<sockaddr>) throws -> String {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard unsafe getnameinfo(address, socklen_t(address.pointee.sa_len), &host,
                                 socklen_t(NI_MAXHOST), nil, 0, NI_NUMERICHOST) == 0 else {
            throw ClientError.tailscaleAddress
        }
        return String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

struct TailInterface: Equatable, Sendable {
    let name: String
    let index: UInt32
    let addresses: Set<String>

    // CGNAT alone is also used by carriers and other VPNs. Require a
    // unique active tunnel with the Tailscale ULA, even for IPv4 dials.
    static func select(_ interfaces: [Self]) throws -> Self {
        let matches = interfaces.filter { item in
            item.index != 0 && item.name.hasPrefix("utun") &&
            item.addresses.contains { TailAddress.family($0) == AF_INET6 }
        }
        guard matches.count == 1 else { throw ClientError.tailscaleOffline }
        return matches[0]
    }

    static func current() throws -> Self {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard unsafe getifaddrs(&list) == 0, let first = unsafe list else { throw ClientError.tailscaleOffline }
        defer { unsafe freeifaddrs(first) }
        var groups = [String: Set<String>]()
        while let entry = unsafe list {
            let item = unsafe entry.pointee
            unsafe list = item.ifa_next
            let flags = UInt32(IFF_UP | IFF_RUNNING | IFF_POINTOPOINT)
            guard unsafe item.ifa_flags & flags == flags, let addr = unsafe item.ifa_addr,
                  let name = unsafe item.ifa_name else { continue }
            let family = unsafe Int32(addr.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            let device = unsafe String(cString: name)
            guard device.hasPrefix("utun"), let ip = try? unsafe TailAddress.numeric(addr),
                  TailAddress.family(ip) != nil else { continue }
            groups[device, default: []].insert(ip)
        }
        return try select(groups.map { Self(name: $0.key, index: unsafe if_nametoindex($0.key), addresses: $0.value) })
    }

    func constrain(_ fd: Int32, family: Int32) throws {
        guard addresses.contains(where: { TailAddress.family($0) == family }),
              try Self.current() == self else { throw ClientError.tailscaleOffline }
        try Self.bindSocket(fd, family: family, index: index)
        guard try Self.current() == self else { throw ClientError.tailscaleOffline }
    }

    static func bindSocket(_ fd: Int32, family: Int32, index: UInt32) throws {
        guard index != 0, family == AF_INET || family == AF_INET6 else { throw ClientError.tailscaleOffline }
        let level = family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6
        let option = family == AF_INET ? IP_BOUND_IF : IPV6_BOUND_IF
        var value = index
        var size = socklen_t(MemoryLayout<UInt32>.size)
        guard unsafe setsockopt(fd, level, option, &value, size) == 0 else { throw ClientError.tailscaleOffline }
        value = 0
        guard unsafe getsockopt(fd, level, option, &value, &size) == 0, value == index else {
            throw ClientError.tailscaleOffline
        }
    }

    func verifySource(_ fd: Int32) throws {
        var storage = sockaddr_storage()
        var length = socklen_t(MemoryLayout.size(ofValue: storage))
        let local = try withUnsafeMutablePointer(to: &storage) { ptr in
            try unsafe ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { addr in
                guard unsafe getsockname(fd, addr, &length) == 0 else { throw ClientError.tailscaleOffline }
                return try unsafe TailAddress.numeric(addr)
            }
        }
        guard addresses.contains(local), try Self.current() == self else { throw ClientError.tailscaleOffline }
    }
}
