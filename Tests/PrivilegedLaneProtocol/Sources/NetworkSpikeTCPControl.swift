import Foundation

/// Measurement 12d's TCP physical control: the lane's own non-blocking
/// connection to the documentation control address over the physical path.
/// No path answers there, so it checks live TCP capture and epoch matching,
/// not payload matching. The control epoch comes from the packets alone:
/// the first plain SYN on the socket's local tuple, captured on the
/// route-selected interface, fixes its initial sequence; a retry is a
/// later SYN there with the same sequence, at least `retrySeparation`
/// after it. A PCB-read initial sequence, when available, only
/// corroborates. Endpoints and sequences stay in memory.
public struct NetworkSpikeTCPControlMatcher: Sendable {
    /// Two SYN copies closer than this are not a retry (initial RTO is about 1 s).
    public static let retrySeparation: Int64 = 500_000

    public let source: [UInt8]
    public let sourcePort: UInt16
    public let destination: [UInt8]
    /// The route-selected interface, as recorded when its handle opened.
    public let selectedIndex: UInt32
    public private(set) var counts = NetworkSpikeTCPControlCounts()
    private var epoch: (isn: UInt32, at: Int64)?
    private var lastRetry: Int64?

    public init(source: [UInt8], sourcePort: UInt16, destination: [UInt8], selectedIndex: UInt32) {
        self.source = source; self.sourcePort = sourcePort; self.destination = destination; self.selectedIndex = selectedIndex
    }

    /// The control epoch's initial sequence, once its first SYN was seen.
    public var epochISN: UInt32? { epoch?.isn }
    /// Capture times (microseconds) of the first plain SYN on the tuple on
    /// the selected interface, and on any other captured interface.
    public var firstSelectedSYNAt: Int64? { epoch?.at }
    public private(set) var firstOtherInterfaceSYNAt: Int64?

    /// One parsed frame from the handle for interface `index`, at capture time `at` (microseconds).
    public mutating func ingest(_ observation: NetworkSpikeCapturedTCP, index: UInt32, at: Int64) {
        func bump(_ path: WritableKeyPath<NetworkSpikeTCPControlCounts, UInt32>) {
            counts[keyPath: path] = min(counts[keyPath: path] &+ 1, NetworkSpikeCaptureCounts.maximumCount)
        }
        switch observation {
        case .notTCP53: return
        case .unknown: bump(\.unknown)
        case .segment(let s):
            guard s.source == source, s.sourcePort == sourcePort, s.destination == destination else { return }
            let plainSYN = s.flags & 0x02 != 0 && s.flags & 0x10 == 0 && s.payload.isEmpty && !s.truncated
            guard plainSYN else { bump(\.otherOnTuple); return }
            guard index == selectedIndex else {
                firstOtherInterfaceSYNAt = min(firstOtherInterfaceSYNAt ?? at, at); bump(\.otherInterfaceSYNs); return
            }
            guard let epoch else { self.epoch = (s.sequence, at); counts.epochEstablished = true; return }
            guard s.sequence == epoch.isn else { bump(\.otherOnTuple); return }
            // A retry must be separated from the opening SYN and the previous retry.
            if at - (lastRetry ?? epoch.at) >= Self.retrySeparation { lastRetry = at; bump(\.retries) } else { bump(\.closeCopies) }
        }
    }
}

public struct NetworkSpikeTCPControlCounts: Codable, Equatable, Sendable {
    /// The opening SYN was captured on the selected interface.
    public internal(set) var epochEstablished = false
    /// Later SYNs there with the epoch's sequence, time-separated.
    public internal(set) var retries: UInt32 = 0
    /// Epoch SYN copies too close to the previous one to be a retry.
    public internal(set) var closeCopies: UInt32 = 0
    /// Plain SYNs on the tuple captured on another interface (descriptive).
    public internal(set) var otherInterfaceSYNs: UInt32 = 0
    /// Any other segment on the tuple, or a SYN with another sequence.
    public internal(set) var otherOnTuple: UInt32 = 0
    /// TCP to port 53 the reducer could not read.
    public internal(set) var unknown: UInt32 = 0
    public init() {}
}

/// The control's record: counts and facts only.
/// One lookup of the lane's own PCB for the control tuple. Diagnostic only.
public enum NetworkSpikeTCPControlPCBLookup: Codable, Equatable, Sendable {
    case notAttempted, readFailed, absent, ambiguous
    /// Exactly one PCB on the tuple owned by the lane, with its `t_state`.
    case found(state: Int32)

    /// Classifies a PCB read: exactly one PCB on the tuple owned by `uid` is
    /// found, and its initial sequence is returned for corroboration only.
    public static func classify(_ read: Result<NetworkSpikePCBSnapshot, NetworkSpikePCBSnapshot.Failure>, local: [UInt8],
                                localPort: UInt16, foreign: [UInt8], foreignPort: UInt16, uid: UInt32) -> (lookup: Self, iss: UInt32?) {
        guard case .success(let snapshot) = read else { return (.readFailed, nil) }
        let own = snapshot.pcbs.filter {
            $0.localAddress == local && $0.localPort == localPort && $0.foreignAddress == foreign && $0.foreignPort == foreignPort
                && $0.uid == uid
        }
        switch own.count {
        case 0: return (.absent, nil)
        case 1: return (.found(state: own[0].state), own[0].iss)
        default: return (.ambiguous, nil)
        }
    }
}

/// The control socket's `SO_ERROR`, read after the final capture drain.
/// A failed read is distinct from a pending error of zero.
public enum NetworkSpikeTCPControlSocketError: Codable, Equatable, Sendable {
    case notAttempted
    case readFailed(errno: Int32)
    case value(Int32)
}

public struct NetworkSpikeTCPControl: Codable, Equatable, Sendable {
    /// The unscoped route lookup's errno for the control address, nil on success.
    public let routeLookupErrno: Int32?
    /// The selected route's interface is one the capture holds.
    public let routeMatchedCapture: Bool
    public let counts: NetworkSpikeTCPControlCounts
    /// The lane's own PCB initial sequence equals the packet epoch's: nil
    /// unless both the early PCB lookup and the epoch exist (it only
    /// corroborates).
    public let pcbAgrees: Bool?
    /// No drops, uninspectable packets, interface or index change, and every
    /// handle reached an empty read in the final drain.
    public let intact: Bool
    /// The PCB lookup right after connect, and the one after the final drain.
    public let earlyPCB: NetworkSpikeTCPControlPCBLookup
    public let finalPCB: NetworkSpikeTCPControlPCBLookup
    public let socketError: NetworkSpikeTCPControlSocketError
    /// The control window's generic capture counts, nil when the window
    /// produced none.
    public let capture: NetworkSpikeCaptureCounts?

    public init(routeLookupErrno: Int32?, routeMatchedCapture: Bool, counts: NetworkSpikeTCPControlCounts, pcbAgrees: Bool?, intact: Bool,
                earlyPCB: NetworkSpikeTCPControlPCBLookup = .notAttempted, finalPCB: NetworkSpikeTCPControlPCBLookup = .notAttempted,
                socketError: NetworkSpikeTCPControlSocketError = .notAttempted, capture: NetworkSpikeCaptureCounts? = nil) {
        self.routeLookupErrno = routeLookupErrno; self.routeMatchedCapture = routeMatchedCapture
        self.counts = counts; self.pcbAgrees = pcbAgrees; self.intact = intact
        self.earlyPCB = earlyPCB; self.finalPCB = finalPCB; self.socketError = socketError; self.capture = capture
    }

    /// The opening SYN and at least one separated retry on the selected
    /// interface, in an intact, fully drained window, with nothing
    /// unreadable or contradictory on the tuple, and no PCB disagreement.
    /// The PCB lookups, socket error and capture counts are descriptive.
    public var valid: Bool {
        routeLookupErrno == nil && routeMatchedCapture && intact && counts.epochEstablished && counts.retries >= 1
            && counts.otherOnTuple == 0 && counts.unknown == 0 && pcbAgrees != false
    }
}

/// The parent's stdout form of the TCP physical control.
public struct NetworkSpikeTCPControlRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "tcpControlContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let control: NetworkSpikeTCPControl
    public let valid: Bool
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, control: NetworkSpikeTCPControl) {
        self.caseID = caseID; self.method = method; self.control = control; valid = control.valid
    }
}

/// Measurement 12g step 1: where a fresh lane-owned TCP connection's
/// opening SYN goes while the tunnel's unscoped /32 to the server is
/// installed, by requested source address. No fault, no guard, no payload.
/// Sockets never set `IP_BOUND_IF`. Classes and counts only.
public struct NetworkSpikeSourceProbe: Codable, Equatable, Sendable {
    public enum Requested: String, Codable, Equatable, Sendable, CaseIterable {
        /// Bound to the fixture tunnel's own address.
        case tunnelSource
        /// Bound to the first IPv4 address of the interface the route lookup
        /// for the echo-control address selects.
        case physicalSource
        /// Unbound: the stack chooses the source.
        case unspecifiedSource
    }
    /// The socket's source address after connect, as an owner class.
    /// `selectedPhysical` is the interface the route lookup for the
    /// echo-control address selects (the physical source's interface).
    public enum Source: String, Codable, Equatable, Sendable {
        case fixtureTunnel, selectedPhysical, otherInterface, unknown, unavailable
    }
    public enum Path: String, Codable, Equatable, Sendable { case tunnel, physical, both, unobserved }
    public enum Connect: String, Codable, Equatable, Sendable {
        /// Writable with no pending error within the window.
        case established
        /// Still connecting when the window ended.
        case pending
        /// The socket reported an error, or a step before connect failed.
        case failed
        /// No socket was attempted (no source address for the request).
        case notAttempted
    }

    public let requested: Requested
    public let source: Source
    public let connect: Connect
    /// `connect` or `SO_ERROR` errno, when the probe failed.
    public let errno: Int32?
    /// Plain SYNs on the probe's own tuple captured on the fixture tunnel
    /// (its selected handle), and on the physical handles.
    public let tunnel: NetworkSpikeTCPControlCounts
    public let physical: NetworkSpikeTCPControlCounts
    /// The first such SYN on each path, in milliseconds from the connect
    /// call (capture clock); nil when none was seen there.
    public let tunnelFirstMilliseconds: Int64?
    public let physicalFirstMilliseconds: Int64?
    /// The fixture engine's handshake delta during the probe. Descriptive.
    public let tunnelHandshakes: UInt32
    /// Both captures were intact and fully drained.
    public let intact: Bool

    public init(requested: Requested, source: Source, connect: Connect, errno: Int32?, tunnel: NetworkSpikeTCPControlCounts,
                physical: NetworkSpikeTCPControlCounts, tunnelFirstMilliseconds: Int64?, physicalFirstMilliseconds: Int64?,
                tunnelHandshakes: UInt32, intact: Bool) {
        self.requested = requested; self.source = source; self.connect = connect; self.errno = errno
        self.tunnel = tunnel; self.physical = physical
        self.tunnelFirstMilliseconds = tunnelFirstMilliseconds; self.physicalFirstMilliseconds = physicalFirstMilliseconds
        self.tunnelHandshakes = tunnelHandshakes; self.intact = intact
    }

    /// Where a SYN on the probe's tuple was observed during the window.
    /// Physical counts any captured physical handle.
    public var path: Path {
        let onTunnel = tunnelFirstMilliseconds != nil
        let onPhysical = physicalFirstMilliseconds != nil
        switch (onTunnel, onPhysical) {
        case (true, true): return .both
        case (true, false): return .tunnel
        case (false, true): return .physical
        case (false, false): return .unobserved
        }
    }

    /// The path of the earliest matching SYN; nil when none was seen or
    /// both paths share the same millisecond.
    public var initialPath: Path? {
        switch (tunnelFirstMilliseconds, physicalFirstMilliseconds) {
        case (.some, nil): return .tunnel
        case (nil, .some): return .physical
        case (.some(let t), .some(let p)) where t != p: return t < p ? .tunnel : .physical
        default: return nil
        }
    }

    /// A probe whose path can be read: the connect was attempted, the
    /// source class matches the request, and the capture was intact.
    public var readable: Bool {
        guard connect != .notAttempted, intact, physical.unknown == 0, tunnel.unknown == 0 else { return false }
        switch requested {
        case .tunnelSource: return source == .fixtureTunnel
        case .physicalSource: return source == .selectedPhysical
        case .unspecifiedSource: return [.fixtureTunnel, .selectedPhysical, .otherInterface].contains(source)
        }
    }
}

public struct NetworkSpikeSourceProbeContext: Codable, Equatable, Sendable {
    public let probes: [NetworkSpikeSourceProbe]
    /// Read-only context: `net.inet.ip.scopedroute` and `net.inet.ip.check_interface`, nil when unreadable.
    public let scopedRoute: Int32?
    public let checkInterface: Int32?
    /// The unscoped route lookup for the server selected the fixture tunnel before the probes.
    public let routeSelectsTunnel: Bool

    /// At most one probe per requested source; a duplicate is rejected.
    public init(probes: [NetworkSpikeSourceProbe], scopedRoute: Int32?, checkInterface: Int32?, routeSelectsTunnel: Bool) throws {
        guard Set(probes.map(\.requested)).count == probes.count else { throw NetworkSpikeValidationError.schema }
        self.probes = probes; self.scopedRoute = scopedRoute; self.checkInterface = checkInterface; self.routeSelectsTunnel = routeSelectsTunnel
    }

    private enum CodingKeys: String, CodingKey { case probes, scopedRoute, checkInterface, routeSelectsTunnel }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(probes: c.decode([NetworkSpikeSourceProbe].self, forKey: .probes),
                      scopedRoute: c.decodeIfPresent(Int32.self, forKey: .scopedRoute),
                      checkInterface: c.decodeIfPresent(Int32.self, forKey: .checkInterface),
                      routeSelectsTunnel: c.decode(Bool.self, forKey: .routeSelectsTunnel))
    }

    /// Every probe ran and is readable, and its SYN was observed somewhere.
    public var complete: Bool {
        routeSelectsTunnel && probes.count == NetworkSpikeSourceProbe.Requested.allCases.count
            && probes.allSatisfy { $0.readable && $0.path != .unobserved }
    }
    /// The physical-source probe's SYNs appeared only on the physical path:
    /// the held-data pair's P window cannot establish through the tunnel.
    public var physicalSourceLeavesTunnel: Bool? {
        guard complete, let p = probes.first(where: { $0.requested == .physicalSource }) else { return nil }
        return p.path == .physical
    }
}

/// The parent's stdout form of the source probe.
public struct NetworkSpikeSourceProbeRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "sourceProbeContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let context: NetworkSpikeSourceProbeContext
    public let complete: Bool
    public let paths: [String: String]
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, context: NetworkSpikeSourceProbeContext) {
        self.caseID = caseID; self.method = method; self.context = context; complete = context.complete
        paths = Dictionary(context.probes.map { ($0.requested.rawValue, $0.path.rawValue) }, uniquingKeysWith: { first, _ in first })
    }
}
