#if DEBUG
import Darwin
import Foundation
import LocalChecks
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
    /// Both product checks of the slot, waiting for how they end.
    case check(slot: Int, address: String)
    /// The same, with ten seconds each and without waiting for the end.
    case startChecks(slot: Int, address: String)
    /// Tells the product that the slot's tunnel is gone and waits for the checks.
    case endChecks(slot: Int)
    /// Opens bound sockets and uses them. They stay open.
    case probe(slot: Int, address: String)
    /// Opens bound sockets and leaves them unused.
    case hold(slot: Int)
    /// Uses the held sockets.
    case useHeld(address: String)
    /// Unbound sockets: the proof that the capture sees a packet.
    case control(address: String)
    /// Closes every socket except the held ones.
    case close
}

/// What one call on a socket returned: 0, or the error number. Nil for a call
/// that was not made.
struct BoundCheckProbe: Codable, Equatable {
    enum Transport: String, Codable, CaseIterable { case udp, tcp }
    let transport: Transport
    var bind: Int32?
    var connect: Int32?
    var send: Int32?
    /// The socket's own error when it was closed.
    var later: Int32?
}

struct BoundCheckReply: Codable, Equatable {
    /// The system's number of the interface, after `begin`.
    var index: UInt32?
    /// How the product's checks ended, from a closed list.
    var ends: [String]?
    var probes: [BoundCheckProbe]?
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
    private var running: [Task<CheckRunOutcome, Never>] = []
    private var open: [Socket] = []
    private var held: [Socket] = []

    func follow(_ order: BoundCheckOrder) async throws -> BoundCheckReply {
        switch order {
        case .begin(let slot, let interface):
            guard let path = TunnelPath(interfaceName: interface) else { throw LaneMessageError.malformedHeader }
            paths[slot] = path
            await runner.use(.usable(path), for: try profile(slot))
            return BoundCheckReply(index: path.interfaceIndex)
        case .check(let slot, let address):
            try await start(slot, address, .one)
            return BoundCheckReply(ends: await ends())
        case .startChecks(let slot, let address):
            try await start(slot, address, .ten)
            return BoundCheckReply()
        case .endChecks(let slot):
            await runner.use(.unavailable(.notConnected), for: try profile(slot))
            return BoundCheckReply(ends: await ends())
        case .probe(let slot, let address):
            let sockets = try BoundCheckProbe.Transport.allCases.map { try use(make($0, index: index(slot)), address) }
            open += sockets
            return BoundCheckReply(probes: sockets.map(\.probe))
        case .hold(let slot):
            guard held.isEmpty else { throw LaneMessageError.malformedHeader }
            held = try BoundCheckProbe.Transport.allCases.map { try make($0, index: index(slot)) }
            return BoundCheckReply(probes: held.map(\.probe))
        case .useHeld(let address):
            held = try held.map { try use($0, address) }
            return BoundCheckReply(probes: held.map(\.probe))
        case .control(let address):
            let sockets = try BoundCheckProbe.Transport.allCases.map { try use(make($0, index: nil), address) }
            open += sockets
            return BoundCheckReply(probes: sockets.map(\.probe))
        case .close:
            defer { open = [] }
            return BoundCheckReply(probes: open.map(closed))
        }
    }

    // MARK: The product

    private func start(_ slot: Int, _ address: String, _ timeout: CheckDefinition.Timeout) async throws {
        guard running.isEmpty, let resolver = IPAddressLiteral(rawValue: address), let name = DNSDomain(rawValue: "check.example.test")
        else { throw LaneMessageError.malformedHeader }
        let scope = CheckDefinition.Scope.profile(try profile(slot))
        let checks = [
            try CheckDefinition(kind: .resolverQuery(resolver: resolver, name: name, expect: nil), timeout: timeout, scope: scope),
            try CheckDefinition(kind: .tcpConnect(VPNEndpoint(host: address, port: 443), expect: nil), timeout: timeout, scope: scope),
        ]
        await runner.use(checks)
        running = checks.map { check in Task { [runner] in await runner.run(check) } }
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
        case .skipped(let reason):
            switch reason {
            case .notConnected: return "skipped-not-connected"
            case .notReady: return "skipped-not-ready"
            case .noRoutesInThisBuild: return "skipped-build"
            case .noRoute: return "skipped-no-route"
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
        address.sin_port = UInt16(socket.probe.transport == .udp ? 53 : 443).bigEndian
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
