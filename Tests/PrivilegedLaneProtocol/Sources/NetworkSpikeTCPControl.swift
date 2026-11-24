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
            guard index == selectedIndex else { bump(\.otherInterfaceSYNs); return }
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
