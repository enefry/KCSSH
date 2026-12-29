import CSSH2
import CSSHCommandStatus
import Foundation
import Observation

struct CommandResult: Sendable {
    enum Outcome: Equatable {
        case exited(Int32)
        case failed(String)
        case unknown(String?)
        case cancelled
    }
    var outcome: Outcome
    var stdout = Data()
    var stderr = Data()
    var truncated = false

    var canRetry: Bool {
        switch outcome {
        case .failed: true
        case .exited(let code): code != 0
        case .unknown, .cancelled: false
        }
    }

    mutating func append(_ data: Data, stream: Int32) {
        let available = 1024 * 1024 - stdout.count - stderr.count
        if data.count > available { truncated = true }
        if stream == 0 { stdout.append(data.prefix(available)) }
        else { stderr.append(data.prefix(available)) }
    }
}

extension Transport {
    func execute(_ command: String,
                 validate: @escaping @Sendable () throws -> Void = {},
                 authenticated: @escaping @MainActor @Sendable () -> Void = {},
                 finished: @escaping @MainActor @Sendable (CommandResult) -> Void) {
        worker.async { [self] in
            var result = CommandResult(outcome: .cancelled)
            var submitted = false
            do {
                try unsafe connected { session, fd in
                    try validate()
                    Task { @MainActor in authenticated() }
                    guard !closed, let channel = unsafe libssh2_channel_open_ex(session, "session", 7, 2097152, 32768, nil, 0)
                    else { throw ClientError.terminal }
                    defer {
                        unsafe libssh2_session_set_blocking(session, 1)
                        unsafe libssh2_session_set_timeout(session, 1000)
                        unsafe libssh2_channel_free(channel)
                    }
                    try validate()
                    guard !closed, !command.utf8.contains(0), let size = UInt32(exactly: command.utf8.count) else {
                        throw ClientError.invalid
                    }
                    guard unsafe kcssh_prepare_command(channel) != 0 else { throw ClientError.terminal }
                    submitted = true
                    let status = unsafe libssh2_channel_process_startup(channel, "exec", 4, command, size)
                    if status == LIBSSH2_ERROR_CHANNEL_REQUEST_DENIED { submitted = false }
                    guard status == 0 else { throw ClientError.terminal }
                    _ = unsafe libssh2_channel_send_eof(channel)
                    unsafe libssh2_session_set_blocking(session, 0)
                    var buffer = [CChar](repeating: 0, count: 32768)
                    while !closed {
                        var progressed = false
                        for stream: Int32 in [0, 1] {
                            let count = unsafe libssh2_channel_read_ex(channel, stream, &buffer, buffer.count)
                            if count > 0 {
                                result.append(unsafe Data(bytes: buffer, count: count), stream: stream)
                                progressed = true
                            } else if count < 0 && count != LIBSSH2_ERROR_EAGAIN { throw ClientError.network }
                        }
                        if progressed { continue }
                        if unsafe libssh2_channel_eof(channel) != 0 { break }
                        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                        if unsafe poll(&p, 1, 100) > 0 && p.revents & Int16(POLLIN) == 0 { throw ClientError.network }
                    }
                    unsafe libssh2_session_set_blocking(session, 1)
                    guard !closed, unsafe libssh2_channel_wait_closed(channel) == 0 else { throw ClientError.network }
                    if let code = unsafe Self.exitStatus(channel) { result.outcome = .exited(code) }
                    else { result.outcome = .unknown(nil) }
                }
            } catch {
                if submitted { result.outcome = .unknown(error.localizedDescription) }
                else if !closed && !SSHAuthenticationFailure.isCancellation(error) {
                    result.outcome = .failed(error.localizedDescription)
                }
            }
            stop()
            Task { @MainActor [result] in finished(result) }
        }
    }
}

struct CommandPlan: Identifiable {
    let id = UUID()
    let command: SavedCommand
    let targets: [Server]
    let retryOf: UUID?

    init(_ command: SavedCommand, targets: [Server], retryOf: UUID? = nil) {
        self.retryOf = retryOf
        self.command = command
        var seen = Set<UUID>()
        self.targets = targets.filter { seen.insert($0.id).inserted }
    }

    func excluding(_ ids: Set<UUID>) -> Self {
        CommandPlan(command, targets: targets.filter { !ids.contains($0.id) }, retryOf: retryOf)
    }

    func retrying(_ failed: [Server]) -> Self {
        CommandPlan(command, targets: failed, retryOf: id)
    }
}

@MainActor @Observable
final class CommandRunner {
    private(set) var plan: CommandPlan?
    private(set) var results: [UUID: CommandResult] = [:]
    private(set) var active: [UUID: Transport] = [:]
    private var pending = ArraySlice<SSHRoute>()
    private var authorizing: UUID?
    var busy: Bool { !active.isEmpty || !pending.isEmpty }
    var retryTargets: [Server] { plan?.targets.filter { results[$0.id]?.canRetry == true } ?? [] }

    func start(_ request: CommandPlan, keys: KeyProvider, store: ClientStore, prompts: Prompts) throws {
        guard !busy, !request.targets.isEmpty else { throw ClientError.conflict }
        try store.requireCurrent(request.command)
        let allTargets: [Server]
        if let source = request.retryOf {
            guard let plan, plan.id == source, plan.command == request.command else { throw ClientError.conflict }
            let eligible = Dictionary(uniqueKeysWithValues: retryTargets.map { ($0.id, $0) })
            guard request.targets.allSatisfy({ eligible[$0.id] == $0 })
            else { throw ClientError.conflict }
            allTargets = plan.targets
        } else {
            allTargets = request.targets
        }

        // A local override or a jump can change without changing the target.
        // Freeze every route before authorizing the first job. A route that
        // cannot be resolved at confirmation must not become runnable later.
        var routes = [SSHRoute]()
        var next = request.retryOf == nil ? [:] : results
        for server in request.targets {
            do {
                // route(to:) checks the target revision as well as its jumps.
                // A stale target fails independently of the other selections.
                routes.append(try store.route(to: server))
                next[server.id] = nil
            } catch {
                next[server.id] = CommandResult(outcome: .failed(error.localizedDescription))
            }
        }
        // All windows share the runner. Even a failed retry creates a new
        // attempt and invalidates confirmation sheets for the prior results.
        plan = CommandPlan(request.command, targets: allTargets)
        results = next
        pending = routes[...]
        schedule(keys, store, prompts)
    }

    // Authenticate one target at a time. Already authorized jobs can run
    // together without presenting overlapping password or biometric prompts.
    private func schedule(_ keys: KeyProvider, _ store: ClientStore, _ prompts: Prompts) {
        guard let command = plan?.command, authorizing == nil else { return }
        while !pending.isEmpty && active.count < 4 {
            let route = pending.removeFirst()
            let server = route.target
            let id = server.id
            do {
                @Sendable func validate() throws {
                    try store.requireCurrent(command)
                    guard try store.route(to: server) == route else { throw ClientError.conflict }
                }
                try validate()
                let channel = Transport(route: route, output: { _ in },
                                        authenticate: sshAuthentication(keys, prompts, store, route: route))
                active[id] = channel
                authorizing = id
                channel.execute(command.body, validate: validate, authenticated: { [weak self, weak channel] in
                    guard let self, active[id] === channel, authorizing == id else { return }
                    authorizing = nil
                    schedule(keys, store, prompts)
                }, finished: { [weak self] result in
                    guard let self else { return }
                    results[id] = result
                    active[id] = nil
                    if authorizing == id { authorizing = nil }
                    schedule(keys, store, prompts)
                })
                return
            } catch { results[id] = CommandResult(outcome: .failed(error.localizedDescription)) }
        }
    }

    func stop() {
        for route in pending { results[route.target.id] = CommandResult(outcome: .cancelled) }
        pending.removeAll()
        for transport in active.values { transport.stop() }
    }

    isolated deinit { stop() }
}
