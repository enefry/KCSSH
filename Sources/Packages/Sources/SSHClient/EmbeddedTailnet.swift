import Foundation
import Network
import Synchronization
import TailscaleKit

/// Decode only public display fields and the current interactive login URL.
/// Never persist or log the SDK's status response.
struct TailStatus: Decodable, Sendable {
    struct Peer: Decodable, Sendable {
        let DNSName: String?
        let HostName: String?
        let TailscaleIPs: [String]?
        let Online: Bool?
        let Expired: Bool?
        let ShareeNode: Bool?
        let InNetworkMap: Bool?
        let UserID: UInt64?

        var addresses: [String] {
            (TailscaleIPs ?? []).filter { TailAddress.family($0) != nil }
        }
        var address: String? {
            addresses.first(where: { TailAddress.family($0) == AF_INET }) ?? addresses.first
        }
        var fqdn: String {
            let dns = DNSName ?? ""
            return dns.hasSuffix(".") ? String(dns.dropLast()) : dns
        }
        var name: String {
            let label = fqdn.split(separator: ".").first.map(String.init) ?? HostName ?? ""
            guard !label.isEmpty, label.utf8.count <= 255,
                  label.rangeOfCharacter(from: .controlCharacters) == nil else { return address ?? "" }
            return label
        }
    }
    struct Profile: Decodable, Sendable { let LoginName: String? }
    struct NetworkInfo: Decodable, Sendable { let Name: String? }
    let BackendState: String?
    let AuthURL: String?
    let CurrentTailnet: NetworkInfo?
    let User: [String: Profile]?
    let local: Peer?
    let peers: [String: Peer]?

    enum CodingKeys: String, CodingKey {
        case BackendState, AuthURL, CurrentTailnet, User
        case local = "Self", peers = "Peer"
    }

    var running: Bool { BackendState == "Running" }
    var loginURL: URL? {
        guard !running, let AuthURL, let url = URL(string: AuthURL),
              url.scheme == "https", url.host == "login.tailscale.com",
              url.user == nil, url.password == nil, url.port == nil else { return nil }
        return url
    }
    var account: String? {
        local?.UserID.flatMap { User?[String($0)]?.LoginName } ?? CurrentTailnet?.Name
    }
    var visible: [Peer] {
        (peers ?? [:]).values.filter {
            $0.InNetworkMap == true && $0.Expired != true && $0.ShareeNode != true && $0.address != nil
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    func destination(_ host: String, port: Int) throws -> String {
        guard running else { throw ClientError.tailLogin }
        guard (1...65535).contains(port), !host.isEmpty, !host.contains("%"), !host.utf8.contains(0) else {
            throw ClientError.tailPeer
        }
        let literal = TailAddress.family(host)
        let name = (host.hasSuffix(".") ? String(host.dropLast()) : host).lowercased()
        // Only accept MagicDNS names from this node's network map, never
        // display names or system DNS. Dial the resulting numeric address.
        let candidates: [String] = visible.compactMap { peer in
            if let literal {
                return peer.addresses.first { address in
                    guard TailAddress.family(address) == literal else { return false }
                    return literal == AF_INET ? IPv4Address(address) == IPv4Address(host)
                                               : IPv6Address(address) == IPv6Address(host)
                }
            }
            guard !name.isEmpty, !peer.fqdn.isEmpty,
                  name == peer.fqdn.lowercased() || name == peer.name.lowercased() else { return nil }
            return peer.address
        }
        guard candidates.count == 1, let ip = candidates.first else { throw ClientError.tailPeer }
        return ip.contains(":") ? "[\(ip)]:\(port)" : "\(ip):\(port)"
    }
}

/// The worker may be cancelled before a blocking C dial completes. Own the
/// returned descriptor until the worker explicitly takes it for Transport.track.
final class TailSocket: Sendable {
    private let descriptor: Mutex<Int32>
    init(_ fd: Int32) { descriptor = Mutex(fd) }
    func take() -> Int32 { descriptor.withLock { value in defer { value = -1 }; return value } }
    deinit {
        let fd = take()
        if fd >= 0 { Darwin.close(fd) }
    }
}

actor EmbeddedTailnet {
    static let shared = EmbeddedTailnet()
    private static let preference = "KCSSH.embeddedTailscale.enabled"
    private let testDirectory: URL?
    private let controlURL: String
    private var node: TailscaleNode?
    private var stopping = false
    private(set) var enabled: Bool

    private init() {
        testDirectory = nil
        controlURL = kDefaultControlURL
        enabled = UserDefaults.standard.bool(forKey: Self.preference)
    }

    #if DEBUG
    init(testDirectory: URL, controlURL: String) {
        self.testDirectory = testDirectory
        self.controlURL = controlURL
        enabled = true
    }
    #endif

    private func start() throws -> TailscaleNode {
        guard enabled, !stopping else { throw ClientError.tailLogin }
        if let node { return node }
        let files = FileManager.default
        var folder = try testDirectory ?? files.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                     appropriateFor: nil, create: true)
            .appendingPathComponent("KCSSH/Tailscale", isDirectory: true)
        try files.createDirectory(at: folder, withIntermediateDirectories: true,
                                  attributes: [.posixPermissions: 0o700])
        var attributes = URLResourceValues()
        attributes.isExcludedFromBackup = true
        try folder.setResourceValues(attributes)
        #if os(iOS)
        try files.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                                ofItemAtPath: folder.path)
        let host = "kcssh-ios"
        #else
        let host = "kcssh-mac"
        #endif
        let config = Configuration(hostName: host, path: folder.path, authKey: nil, controlURL: controlURL)
        let instance = try TailscaleNode(config: config, logger: nil)
        node = instance
        return instance
    }

    func enable() throws {
        guard !stopping else { throw ClientError.tailUnavailable }
        enabled = true
        do { _ = try start() }
        catch { enabled = false; throw ClientError.tailUnavailable }
        if testDirectory == nil { UserDefaults.standard.set(true, forKey: Self.preference) }
    }

    func stop(logout: Bool) async throws {
        guard !stopping else { throw ClientError.tailUnavailable }
        stopping = true
        defer { stopping = false }
        if logout {
            guard let node, let handle = await node.tailscale, kcssh_logout(handle) == 0 else {
                throw ClientError.tailUnavailable
            }
        }
        enabled = false
        if testDirectory == nil { UserDefaults.standard.set(false, forKey: Self.preference) }
        let prior = node
        node = nil
        try await prior?.close()
    }

    func status() async throws -> TailStatus {
        let current = try start()
        let data = try await current.statusJSON()
        guard current === node, !stopping else { throw ClientError.tailLogin }
        return try JSONDecoder().decode(TailStatus.self, from: data)
    }

    func connect(_ server: Server) async throws -> TailSocket {
        guard server.tailMode == .embedded else { throw ClientError.tailPeer }
        // A restored node needs time to fetch its map. Never wait on a login
        // prompt here: the account panel owns browser authorization.
        let current = try start()
        var snapshot = try await status()
        for _ in 0..<20 where !snapshot.running {
            guard snapshot.loginURL == nil, snapshot.BackendState != "NeedsMachineAuth" else { break }
            try await Task.sleep(for: .milliseconds(250))
            snapshot = try await status()
        }
        try Task.checkCancellation()
        let endpoint = try snapshot.destination(server.host, port: server.port)
        guard let handle = await current.tailscale, current === node, !stopping else { throw ClientError.tailLogin }
        let result: TailSocket? = await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let fd = unsafe kcssh_dial_peer(handle, endpoint)
                guard fd >= 0 else { continuation.resume(returning: nil); return }
                var yes: Int32 = 1
                guard unsafe setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, 4) == 0 else {
                    Darwin.close(fd)
                    continuation.resume(returning: nil)
                    return
                }
                continuation.resume(returning: TailSocket(fd))
            }
        }
        try Task.checkCancellation()
        guard current === node, !stopping, let result else { throw ClientError.network }
        return result
    }
}
