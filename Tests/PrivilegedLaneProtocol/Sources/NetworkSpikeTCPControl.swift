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
public struct NetworkSpikeTCPControl: Codable, Equatable, Sendable {
    /// The unscoped route lookup's errno for the control address, nil on success.
    public let routeLookupErrno: Int32?
    /// The selected route's interface is one the capture holds.
    public let routeMatchedCapture: Bool
    public let counts: NetworkSpikeTCPControlCounts
    /// The lane's own PCB initial sequence equals the packet epoch's: nil
    /// when the PCB read was unavailable (it only corroborates).
    public let pcbAgrees: Bool?
    /// No drops, uninspectable packets, interface or index change, and every
    /// handle reached an empty read in the final drain.
    public let intact: Bool

    public init(routeLookupErrno: Int32?, routeMatchedCapture: Bool, counts: NetworkSpikeTCPControlCounts, pcbAgrees: Bool?, intact: Bool) {
        self.routeLookupErrno = routeLookupErrno; self.routeMatchedCapture = routeMatchedCapture
        self.counts = counts; self.pcbAgrees = pcbAgrees; self.intact = intact
    }

    /// The opening SYN and at least one separated retry on the selected
    /// interface, in an intact, fully drained window, with nothing
    /// unreadable or contradictory on the tuple, and no PCB disagreement.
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
