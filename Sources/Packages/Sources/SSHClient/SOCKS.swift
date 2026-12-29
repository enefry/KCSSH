import Foundation
import Darwin

/// An exact-length handshake. Never read ahead into the SSH banner or the
/// first application packet. The worker owns fd; shutdown interrupts waits.
struct SOCKSHandshake {
    let fd: Int32
    let deadline = ContinuousClock.now + .seconds(10)

    private func wait(_ event: Int32) throws {
        var descriptor = pollfd(fd: fd, events: Int16(event), revents: 0)
        while ContinuousClock.now < deadline {
            let status = unsafe poll(&descriptor, 1, 100)
            if status == 0 || (status < 0 && errno == EINTR) { continue }
            guard status > 0, descriptor.revents & Int16(event) != 0 else { throw ClientError.proxyUnavailable }
            return
        }
        throw ClientError.proxyUnavailable
    }

    func read(_ count: Int) throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            try wait(POLLIN)
            let size = bytes.withUnsafeMutableBytes {
                unsafe recv(fd, $0.baseAddress! + offset, count - offset, MSG_DONTWAIT)
            }
            if size < 0 && (errno == EINTR || errno == EAGAIN) { continue }
            guard size > 0 else { throw ClientError.proxyUnavailable }
            offset += size
        }
        return bytes
    }

    func write(_ bytes: [UInt8]) throws {
        var offset = 0
        while offset < bytes.count {
            try wait(POLLOUT)
            let size = bytes.withUnsafeBytes {
                unsafe send(fd, $0.baseAddress! + offset, bytes.count - offset, MSG_DONTWAIT)
            }
            if size < 0 && (errno == EINTR || errno == EAGAIN) { continue }
            guard size > 0 else { throw ClientError.proxyUnavailable }
            offset += size
        }
    }

    static func address(_ host: String) throws -> [UInt8] {
        var v4 = in_addr()
        if unsafe inet_pton(AF_INET, host, &v4) == 1 {
            return withUnsafeBytes(of: v4) { unsafe [1] + Array($0) }
        }
        var v6 = in6_addr()
        if unsafe inet_pton(AF_INET6, host, &v6) == 1 {
            return withUnsafeBytes(of: v6) { unsafe [4] + Array($0) }
        }
        let name = Array(host.utf8)
        guard (1...255).contains(name.count), !name.contains(0) else { throw ClientError.invalid }
        return [3, UInt8(name.count)] + name
    }

    private func destination(_ type: UInt8) throws -> (String, Int) {
        let host: String
        switch type {
        case 1, 4:
            let raw = try read(type == 1 ? 4 : 16)
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard unsafe inet_ntop(type == 1 ? AF_INET : AF_INET6, raw, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil
            else { throw ClientError.proxyUnavailable }
            host = String(decoding: buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
        case 3:
            let size = try read(1)[0]
            guard size > 0, let value = try String(bytes: read(Int(size)), encoding: .utf8), !value.utf8.contains(0)
            else { throw ClientError.proxyUnavailable }
            host = value
        default: throw ClientError.proxyUnavailable
        }
        let bytes = try read(2)
        return (host, Int(bytes[0]) * 256 + Int(bytes[1]))
    }

    func connect(_ target: Server, via proxy: ProxyConnection) throws {
        let password = try proxy.password()
        let method: UInt8 = password == nil ? 0 : 2
        try write([5, 1, method])
        guard try read(2) == [5, method] else { throw ClientError.proxyUnavailable }
        if let password {
            let name = Array(proxy.endpoint.username.utf8)
            var authentication = [1, UInt8(name.count)] + name
            authentication.append(UInt8(password.count))
            authentication.append(contentsOf: password)
            try write(authentication)
            guard try read(2) == [1, 0] else { throw ClientError.proxyUnavailable }
        }
        var request: [UInt8] = [5, 1, 0]
        request += try Self.address(target.host)
        request += [UInt8(target.port >> 8), UInt8(truncatingIfNeeded: target.port)]
        try write(request)
        let reply = try read(4)
        guard reply.prefix(3) == [5, 0, 0] else { throw ClientError.proxyUnavailable }
        _ = try destination(reply[3])
    }

    #if os(macOS)
    func acceptRequest() throws -> (String, Int) {
        let greeting = try read(2)
        guard greeting[0] == 5, try read(Int(greeting[1])).contains(0) else {
            try write([5, 255])
            throw ClientError.proxyUnsupported
        }
        try write([5, 0])
        let request = try read(4)
        guard request.prefix(3) == [5, 1, 0] else {
            try reply(7)
            throw ClientError.proxyUnsupported
        }
        let value = try destination(request[3])
        guard value.1 > 0 else { throw ClientError.invalid }
        return value
    }

    func reply(_ code: UInt8) throws {
        try write([5, code, 0, 1, 0, 0, 0, 0, 0, 0])
    }
    #endif
}
