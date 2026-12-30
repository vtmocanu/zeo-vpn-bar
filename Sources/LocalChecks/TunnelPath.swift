import Darwin
import Dispatch
import struct Foundation.UUID
import VPNCore

/// One VPN's tunnel for as long as it can be used without a break. After any
/// break, also one the engine repaired itself, there is a new one.
public struct TunnelPath: Hashable, Sendable {
    public struct Period: Hashable, Sendable {
        private let id = UUID()
        public init() {}
    }

    public let period: Period
    public let interfaceName: String
    /// The system's number for the interface when the period began. It gives a
    /// name again to another interface, so both have to fit.
    public let interfaceIndex: UInt32

    /// Nil when there is no such interface.
    public init?(period: Period = Period(), interfaceName: String) {
        let index = if_nametoindex(interfaceName)
        guard index != 0 else { return nil }
        self.period = period
        self.interfaceName = interfaceName
        interfaceIndex = index
    }

    var isPresent: Bool { if_nametoindex(interfaceName) == interfaceIndex }
}

/// Why a VPN's check did not run. It is never a failure.
public enum CheckSkip: Hashable, Sendable {
    case notConnected
    /// Connecting, reconnecting or disconnecting, or its routes are not there.
    case notReady
    /// This build of the app sends no traffic through a VPN.
    case noRoutesInThisBuild
    /// The system took nothing for this address through the tunnel.
    case noRoute
    /// Not yet known to stay inside the tunnel.
    case ipv6
}

public enum TunnelState: Hashable, Sendable {
    case usable(TunnelPath)
    case unavailable(CheckSkip)
}

/// The tunnels as they are now, for the runner and for the moment before each
/// socket is used.
final class TunnelStates: @unchecked Sendable {
    /// Only on `queue`, which is the lock. Nothing else runs there.
    private var states: [ProfileID: TunnelState] = [:]
    private let queue = DispatchQueue(label: "zeo.checks.tunnels")

    subscript(profile: ProfileID) -> TunnelState {
        get { queue.sync { states[profile] ?? .unavailable(.notConnected) } }
        set { queue.sync { states[profile] = newValue } }
    }

    func path(for profile: ProfileID) -> TunnelPath? {
        if case .usable(let path) = self[profile] { return path }
        return nil
    }

    /// Does `use` if the period of `path` still lasts. The period cannot end
    /// before `use` has returned, so `use` must not wait for anything.
    func whileCurrent(_ path: TunnelPath, of profile: ProfileID, _ use: () -> Void) -> Bool {
        queue.sync {
            guard states[profile] == .usable(path) else { return false }
            use()
            return true
        }
    }
}

/// Ties a socket to one tunnel before anything is sent over it.
struct TunnelBinding: Sendable {
    let path: TunnelPath
    /// Does what it is given while the period of `path` lasts and cannot end;
    /// false, and nothing done, when it is over.
    let whileCurrent: @Sendable (_ use: () -> Void) -> Bool

    /// Only inside ``whileCurrent``.
    func bind(_ descriptor: Int32, family: Int32) -> Bool {
        // Only IPv4 is known to stay inside the tunnel.
        guard family == AF_INET, path.isPresent else { return false }
        var index = path.interfaceIndex
        return setsockopt(descriptor, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size)) == 0
    }
}

/// Sockets that use one VPN's tunnel or nothing.
struct TunnelSockets: CheckSockets {
    let binding: TunnelBinding
    /// 53, except for a test's own responder.
    var resolverPort: UInt16 = 53

    func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome {
        await SocketOperation.run(interrupted: { .interrupted }) {
            ConnectAttempt(operation: $0, address: address, port: port, tunnel: binding)
        }
    }

    func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation {
        await SocketOperation.run(interrupted: { .timedOut }) {
            ResolverQuery(operation: $0, question: question, resolver: resolver, port: resolverPort, tunnel: binding)
        }
    }
}
