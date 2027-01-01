#if DEBUG
import Darwin
import Foundation
@testable import LocalChecks
import os
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import VPNCore

// PRD #53's root case, the part that runs as the desktop user: the product's
// own checks, and plain sockets bound the same way that tell which call
// failed. Nothing here answers for the network; the root side captures.

/// What the root case asks of its client, one at a time.
enum BoundCheckOrder: Codable, Equatable {
    /// The tunnel of this profile slot is `interface` from now on.
    case begin(slot: Int, interface: String)
    /// The product's three checks of the slot, waiting for how they end.
    case check(slot: Int, address: String)
    /// One product check of the name that the slot's gateway answers, with the
    /// answer it expects, waiting for its verdict.
    case ask(slot: Int)
    /// The same three, with ten seconds each and without waiting for the end.
    case startChecks(slot: Int, address: String)
    /// Whether every check and every connection of a plain socket still waits.
    case pending
    /// Uses the product's sockets with the slot's current path for a second,
    /// without asking the system for the way first, as its checks do.
    case sockets(slot: Int, address: String)
    /// Uses the product's sockets with the slot's path of the period before.
    case stale(slot: Int, address: String)
    /// Tells the product that the slot's tunnel is gone and waits for the checks.
    case endChecks(slot: Int)
    /// Opens bound sockets and uses them. They stay open.
    case probe(slot: Int, address: String)
    /// Opens bound sockets and leaves them unused, beside those held already.
    case hold(slot: Int)
    /// Uses the sockets held longest; `close` closes them.
    case useHeld(address: String)
    /// Unbound sockets: the proof that the capture sees a packet.
    case control(address: String)
    /// Closes every socket except the held ones.
    case close
    /// PRD #138's root case, which uses the same process.
    case website(WebsiteCheckOrder)
    /// PRD #4's case for a silent DNS server, which uses it as well.
    case silentDNS(SilentDNSOrder)
}

/// What one call on a socket returned: 0, or the error number. Nil for a call
/// that was not made.
struct BoundCheckProbe: Codable, Equatable {
    enum Transport: String, Codable, CaseIterable {
        case udp, tcp
        /// Ports that no product check of the case uses.
        var port: UInt16 { self == .udp ? 4053 : 4443 }
    }
    let transport: Transport
    var bind: Int32?
    var connect: Int32?
    var send: Int32?
    /// The socket's own error when it was closed.
    var later: Int32?
}

/// The names the product asks for. Each holds the address of the resolver that
/// it was meant for, so a question tells which step it belongs to.
enum BoundCheckNames {
    static let query = "zeo-bound-check-query-"
    static let named = "zeo-bound-check-named-"

    static func label(_ prefix: String, _ resolver: String) -> String { prefix + resolver.replacingOccurrences(of: ".", with: "-") }
}

struct BoundCheckReply: Codable, Equatable {
    /// The system's number of the interface, after `begin`.
    var index: UInt32?
    /// How the product's checks ended, from a closed list.
    var ends: [String]?
    var isPending: Bool?
    /// After `endChecks`: whether the runs have let go of their sockets.
    var areSocketsClosed: Bool?
    var probes: [BoundCheckProbe]?
    var website: WebsiteCheckReply?
    var silentDNS: SilentDNSRound?
}

/// The client: one order, one reply, until the stop message.
func runBoundCheckClient() async throws {
    // As root the checks would prove nothing about the app.
    guard getuid() >= 500, geteuid() == getuid(), CommandLine.arguments.count == 2 else { throw GuardFailure.desktopRequired }
    var uid: uid_t = 1, gid: gid_t = 1
    guard getpeereid(3, &uid, &gid) == 0, uid == 0, gid == 0, let parent = networkSpikeDesktopParent(getppid()),
          parent.realUID == 0, parent.effectiveUID == 0 else { throw GuardFailure.invokingIdentity }
    try LaneMessage.configureSocket(3)
    let client = BoundCheckClient()
    while true {
        let message = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(180)))
        if message.kind == .stop { return try LaneMessage.requireEnd(from: 3) }
        guard message.kind == .setup else { throw LaneMessageError.unknownKind }
        let reply = try await client.follow(JSONDecoder().decode(BoundCheckOrder.self, from: message.body))
        try LaneMessage(kind: .setup, body: JSONEncoder().encode(reply)).write(to: 3)
    }
}

private actor BoundCheckClient {
    private struct Socket {
        let descriptor: Int32
        var probe: BoundCheckProbe
    }

    private let runner = CheckRunner()
    private var paths: [Int: TunnelPath] = [:]
    /// The path before the current one, and what the product's sockets ask.
    private var stale: [Int: TunnelPath] = [:]
    private let states = TunnelStates()
    private var running: [Task<CheckRunOutcome, Never>] = []
    private var finished = 0
    private var open: [Socket] = []
    private var held: [[Socket]] = []
    private let website = WebsiteCheckClient()
    private let silentDNS = SilentDNSClient()

    func follow(_ order: BoundCheckOrder) async throws -> BoundCheckReply {
        switch order {
        case .begin(let slot, let interface):
            guard let path = TunnelPath(interfaceName: interface) else { throw LaneMessageError.malformedHeader }
            stale[slot] = paths[slot]
            paths[slot] = path
            states.set(.usable(path), for: try profile(slot))
            await runner.use(.usable(path), for: try profile(slot))
            return BoundCheckReply(index: path.interfaceIndex)
        case .check(let slot, let address):
            try await start(slot, address, .one)
            return BoundCheckReply(ends: await ends())
        case .ask(let slot):
            return BoundCheckReply(ends: [try await ask(slot)])
        case .startChecks(let slot, let address):
            try await start(slot, address, .ten)
            return BoundCheckReply()
        case .pending:
            return BoundCheckReply(isPending: !running.isEmpty && finished == 0 && open.allSatisfy(isPending))
        case .sockets(let slot, let address):
            return BoundCheckReply(ends: try await useSockets(slot, address))
        case .stale(let slot, let address):
            return BoundCheckReply(ends: try await useStale(slot, address))
        case .endChecks(let slot):
            states.set(.unavailable(.notConnected), for: try profile(slot))
            await runner.use(.unavailable(.notConnected), for: try profile(slot))
            // The answers come at once, the sockets are closed a little later.
            let answers = await ends()
            let deadline = ContinuousClock.now.advanced(by: .seconds(2))
            while await runner.load.active > 0, ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
            return BoundCheckReply(ends: answers, areSocketsClosed: await runner.load.active == 0)
        case .probe(let slot, let address):
            let sockets = try BoundCheckProbe.Transport.allCases.map { try use(make($0, index: index(slot)), address) }
            open += sockets
            return BoundCheckReply(probes: sockets.map(\.probe))
        case .hold(let slot):
            let sockets = try BoundCheckProbe.Transport.allCases.map { try make($0, index: index(slot)) }
            held.append(sockets)
            return BoundCheckReply(probes: sockets.map(\.probe))
        case .useHeld(let address):
            guard !held.isEmpty else { throw LaneMessageError.malformedHeader }
            let sockets = try held.removeFirst().map { try use($0, address) }
            open += sockets
            return BoundCheckReply(probes: sockets.map(\.probe))
        case .control(let address):
            let sockets = try BoundCheckProbe.Transport.allCases.map { try use(make($0, index: nil), address) }
            open += sockets
            return BoundCheckReply(probes: sockets.map(\.probe))
        case .close:
            defer { open = [] }
            return BoundCheckReply(probes: open.map(closed))
        case .website(let order):
            return BoundCheckReply(website: try await website.follow(order))
        case .silentDNS(let order):
            return BoundCheckReply(silentDNS: try await silentDNS.follow(order))
        }
    }

    // MARK: The product

    private func start(_ slot: Int, _ address: String, _ timeout: CheckDefinition.Timeout) async throws {
        guard running.isEmpty, let resolver = IPAddressLiteral(rawValue: address),
              let name = DNSDomain(rawValue: BoundCheckNames.label(BoundCheckNames.query, address) + ".example.test")
        else { throw LaneMessageError.malformedHeader }
        let scope = CheckDefinition.Scope.profile(try profile(slot))
        let checks = [
            try CheckDefinition(kind: .resolverQuery(resolver: resolver, name: name, expect: nil), timeout: timeout, scope: scope),
            try CheckDefinition(kind: .tcpConnect(VPNEndpoint(host: address, port: 443), expect: nil), timeout: timeout, scope: scope),
            try CheckDefinition(kind: .resolvedConnect(
                VPNEndpoint(host: BoundCheckNames.label(BoundCheckNames.named, address) + ".example.test", port: 443), resolver: resolver, expect: nil
            ), timeout: timeout, scope: scope),
        ]
        await runner.use(checks)
        finished = 0
        running = checks.map { check in
            Task {
                let outcome = await runner.run(check)
                finished += 1
                return outcome
            }
        }
    }

    /// "passed" is the product's own verdict.
    private func ask(_ slot: Int) async throws -> String {
        guard running.isEmpty, let resolver = IPAddressLiteral(rawValue: FixtureCheckQuestion.server),
              let name = DNSDomain(rawValue: FixtureCheckQuestion.name), let answer = IPPrefix(rawValue: FixtureCheckQuestion.answer + "/32")
        else { throw LaneMessageError.malformedHeader }
        let check = try CheckDefinition(kind: .resolverQuery(resolver: resolver, name: name, expect: .addressWithin(answer)),
                                        timeout: .three, scope: .profile(try profile(slot)))
        await runner.use([check])
        let outcome = await runner.run(check)
        guard case .finished(let result) = outcome else { return Self.text(outcome) }
        return result.verdict == .pass ? "passed" : "failed-" + Self.text(outcome)
    }

    /// What became of the product's sockets with the current path. Each has to
    /// say itself that it was used, bound to this tunnel.
    private func useSockets(_ slot: Int, _ address: String) async throws -> [String] {
        let profile = try profile(slot)
        guard let path = paths[slot], states[profile] == .usable(path), let resolver = IPAddressLiteral(rawValue: address),
              let name = DNSDomain(rawValue: BoundCheckNames.label(BoundCheckNames.query, address) + ".example.test") else { throw LaneMessageError.malformedHeader }
        func sockets(_ isUsed: OSAllocatedUnfairLock<Bool>) -> TunnelSockets {
            var binding = TunnelBinding(path: path) { [states] in states.whileCurrent(path, of: profile, $0) }
            binding.didUse = { descriptor in
                var index: UInt32 = 0
                var length = socklen_t(MemoryLayout<UInt32>.size)
                let isBound = getsockopt(descriptor, IPPROTO_IP, IP_BOUND_IF, &index, &length) == 0 && index == path.interfaceIndex
                isUsed.withLock { $0 = isBound }
            }
            return TunnelSockets(binding: binding)
        }
        let (queryUsed, connectionUsed) = (OSAllocatedUnfairLock(initialState: false), OSAllocatedUnfairLock(initialState: false))
        let (forQuery, forConnection) = (sockets(queryUsed), sockets(connectionUsed))
        let query = Task { await forQuery.query(DNSQuestion(name: name, type: .a), resolver: resolver) }
        let connection = Task { await forConnection.connect(to: resolver, port: 443) }
        defer {
            query.cancel()
            connection.cancel()
        }
        // Nothing answers these, so what was sent would wait for ever.
        try await Task.sleep(for: .seconds(1))
        query.cancel()
        connection.cancel()
        let isRefused = (await query.value == .notSent, await connection.value == .notSent)
        func end(_ name: String, _ isUsed: OSAllocatedUnfairLock<Bool>, _ isRefused: Bool) -> String {
            name + (isUsed.withLock { $0 } ? isRefused ? "-not-sent" : "-used" : "-not-reached")
        }
        return [end("query", queryUsed, isRefused.0), end("connection", connectionUsed, isRefused.1)]
    }

    /// The period of this path is over, whatever the number now belongs to.
    private func useStale(_ slot: Int, _ address: String) async throws -> [String] {
        let profile = try profile(slot)
        // While the VPN is gone, its last path is the one that ended.
        var path = paths[slot]
        if case .usable = states[profile] { path = stale[slot] }
        guard let path, let resolver = IPAddressLiteral(rawValue: address),
              let name = DNSDomain(rawValue: BoundCheckNames.label(BoundCheckNames.query, address) + ".example.test") else { throw LaneMessageError.malformedHeader }
        let sockets = TunnelSockets(binding: TunnelBinding(path: path) { [states] in states.whileCurrent(path, of: profile, $0) })
        let answer = await sockets.query(DNSQuestion(name: name, type: .a), resolver: resolver)
        let connection = await sockets.connect(to: resolver, port: 443)
        return [answer == .notSent ? "query-not-sent" : "query-used", connection == .notSent ? "connection-not-sent" : "connection-used"]
    }

    private func ends() async -> [String] {
        var ends: [String] = []
        for run in running { ends.append(Self.text(await run.value)) }
        running = []
        return ends
    }

    private static func text(_ outcome: CheckRunOutcome) -> String {
        switch outcome {
        case .finished(let result):
            switch result.observation {
            case .timedOut: return "timed-out"
            case .notConnected: return "not-connected"
            case .lookupFailed: return "lookup-failed"
            default: return "answered"
            }
        case .skipped(let reason, _):
            switch reason {
            case .notConnected: return "skipped-not-connected"
            case .notReady: return "skipped-not-ready"
            case .noRoute: return "skipped-no-route"
            case .localNetwork: return "skipped-local-network"
            case .routedElsewhere: return "skipped-routed-elsewhere"
            case .routeUnknown: return "skipped-route-unknown"
            case .ipv6: return "skipped-ipv6"
            }
        case .busy, .cancelled: return "not-run"
        }
    }

    private func profile(_ slot: Int) throws -> ProfileID {
        guard let profile = AuthAgentSetup.profiles[slot] else { throw LaneMessageError.malformedHeader }
        return profile.id
    }

    private func index(_ slot: Int) throws -> UInt32 {
        guard let path = paths[slot] else { throw LaneMessageError.malformedHeader }
        return path.interfaceIndex
    }

    // MARK: Plain sockets

    private func make(_ transport: BoundCheckProbe.Transport, index: UInt32?) throws -> Socket {
        let descriptor = socket(AF_INET, transport == .udp ? SOCK_DGRAM : SOCK_STREAM, 0)
        guard descriptor >= 0, fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0, fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0 else {
            if descriptor >= 0 { Darwin.close(descriptor) }
            throw LaneMessageError.ioFailure
        }
        var probe = BoundCheckProbe(transport: transport)
        if var index {
            let result = setsockopt(descriptor, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size))
            probe.bind = result == 0 ? 0 : errno
        }
        return Socket(descriptor: descriptor, probe: probe)
    }

    /// Nothing is done with a socket that could not be bound: it would take
    /// whatever path the system chooses.
    private func use(_ socket: Socket, _ text: String) throws -> Socket {
        var socket = socket
        guard socket.probe.bind ?? 0 == 0 else { return socket }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = socket.probe.transport.port.bigEndian
        guard inet_pton(AF_INET, text, &address.sin_addr) == 1 else { throw LaneMessageError.malformedHeader }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(socket.descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        socket.probe.connect = result == 0 ? 0 : errno
        if socket.probe.transport == .udp {
            let bytes = [UInt8](repeating: 0, count: 12)
            socket.probe.send = send(socket.descriptor, bytes, bytes.count, 0) == bytes.count ? 0 : errno
        }
        return socket
    }

    /// A connection that is still being opened; a datagram socket always is.
    private func isPending(_ socket: Socket) -> Bool {
        guard socket.probe.transport == .tcp else { return socket.probe.send == 0 }
        var state = pollfd(fd: socket.descriptor, events: Int16(POLLOUT), revents: 0)
        return socket.probe.connect == EINPROGRESS && poll(&state, 1, 0) == 0
    }

    private func closed(_ socket: Socket) -> BoundCheckProbe {
        var probe = socket.probe
        var code: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        probe.later = getsockopt(socket.descriptor, SOL_SOCKET, SO_ERROR, &code, &length) == 0 ? code : errno
        Darwin.close(socket.descriptor)
        return probe
    }
}
#endif
