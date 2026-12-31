import Darwin
import Dispatch
import struct Foundation.UUID
import VPNCore

/// One VPN's tunnel for as long as it can be used without a break. After any
/// break, also one the engine repaired itself, there is a new one, and also
/// when other local networks are left out: a result holds for one set of them.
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
    /// The ranges of this Mac's local networks that the VPN leaves out. A
    /// socket bound to the tunnel can still reach an address there through a
    /// wider route of the VPN, which other programs do not use for it.
    public var localNetworks: Set<IPPrefix> = []

    /// Nil when there is no such interface.
    public init?(period: Period = Period(), interfaceName: String) {
        let index = if_nametoindex(interfaceName)
        guard index != 0 else { return nil }
        self.period = period
        self.interfaceName = interfaceName
        interfaceIndex = index
    }

    func leavesOut(_ address: IPAddressLiteral) -> Bool { localNetworks.contains { $0.contains(address) } }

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
    /// An address it needs is in a local network that the VPN leaves out.
    case localNetwork
    /// Other programs' traffic to an address it needs would not go through this
    /// tunnel. The other VPN is named only when the way is surely its tunnel.
    case routedElsewhere(ProfileID?)
    /// The system did not say which way other programs' traffic would take.
    case routeUnknown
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
    private struct Entry {
        var state = TunnelState.unavailable(.notConnected)
        /// How often the tunnel broke, as seen where that is known first.
        var breaks: UInt64 = 0
    }

    /// Only on `queue`, which is the lock. Nothing else runs there.
    private var entries: [ProfileID: Entry] = [:]
    private let queue = DispatchQueue(label: "zeo.checks.tunnels")

    subscript(profile: ProfileID) -> TunnelState {
        queue.sync { entries[profile]?.state ?? .unavailable(.notConnected) }
    }

    /// A usable state holds only if it was read after the last break.
    func set(_ state: TunnelState, for profile: ProfileID, breaks: UInt64 = 0) {
        queue.sync {
            var entry = entries[profile] ?? Entry()
            entry.state = state
            if case .usable = state, breaks != entry.breaks { entry.state = .unavailable(.notReady) }
            entries[profile] = entry
        }
    }

    func breaks(of profile: ProfileID) -> UInt64 { queue.sync { entries[profile]?.breaks ?? 0 } }

    /// Returns the new number of breaks, and whether a period ended.
    func endPeriod(of profile: ProfileID) -> (breaks: UInt64, wasUsable: Bool) {
        queue.sync {
            var entry = entries[profile] ?? Entry()
            entry.breaks += 1
            var wasUsable = false
            if case .usable = entry.state { (wasUsable, entry.state) = (true, .unavailable(.notReady)) }
            entries[profile] = entry
            return (entry.breaks, wasUsable)
        }
    }

    func path(for profile: ProfileID) -> TunnelPath? {
        if case .usable(let path) = self[profile] { return path }
        return nil
    }

    /// The only other VPN whose usable tunnel this interface is.
    func owner(ofInterface index: UInt32, besides profile: ProfileID) -> ProfileID? {
        let owners = queue.sync {
            entries.filter { id, entry in
                guard id != profile, case .usable(let path) = entry.state else { return false }
                return path.interfaceIndex == index && path.isPresent
            }
        }
        return owners.count == 1 ? owners.first?.key : nil
    }

    /// Does `use` if the period of `path` still lasts. The period cannot end
    /// before `use` has returned, so `use` must not wait for anything.
    func whileCurrent(_ path: TunnelPath, of profile: ProfileID, _ use: () -> Void) -> Bool {
        queue.sync {
            guard entries[profile]?.state == .usable(path) else { return false }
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
    /// For tests: a socket that was bound has just been used for the first
    /// time, whether the system sent anything or not. It is still open.
    var didUse: (@Sendable (_ descriptor: Int32) -> Void)?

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
