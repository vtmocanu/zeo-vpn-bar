import Foundation

/// Measurements 12d and 12e: physical segments of the current held flow, and new
/// connection attempts to the server, by class and fault phase. Produced by
/// `NetworkSpikeTCPFaultReducer` only for a tuple that resolved completely,
/// so a conflicting, truncated or unassignable segment never reaches it (the
/// tuple is terminal instead, which is a capture quality failure).
/// Descriptive counts and millisecond offsets only; no address, port or
/// sequence.
public struct NetworkSpikeHeldPhysicalCounts: Codable, Equatable, Sendable {
    /// How often, and the first and last capture-clock offsets in
    /// milliseconds from confirmed path loss (`NetworkSpikeFaultClock.after`;
    /// negative before it). Offsets are absent without chronology.
    public struct Seen: Codable, Equatable, Sendable {
        public internal(set) var count: UInt32 = 0
        public internal(set) var firstMilliseconds: Int64?
        public internal(set) var lastMilliseconds: Int64?
        public init() {}

        mutating func note(_ offset: Int64?) throws {
            guard count < NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
            count += 1
            guard let offset else { return }
            firstMilliseconds = min(firstMilliseconds ?? offset, offset)
            lastMilliseconds = max(lastMilliseconds ?? offset, offset)
        }
    }

    /// One fault phase.
    public struct Phase: Codable, Equatable, Sendable {
        /// Held-flow data whose overlap with the held frame matches it byte for
        /// byte (the 12c matcher): a held-frame retransmission.
        public internal(set) var heldFrameRetransmit = Seen()
        /// Held-flow data that does not overlap the held frame.
        public internal(set) var heldOtherData = Seen()
        /// Held-flow segments with the ACK flag and no payload, SYN, FIN or RST.
        public internal(set) var heldACKOnly = Seen()
        public internal(set) var heldFIN = Seen()
        public internal(set) var heldRST = Seen()
        /// A SYN carrying the held epoch's initial sequence. For a held SYN
        /// (measurement 12e) only on the route-selected interface, when the
        /// window names one.
        public internal(set) var heldSYNRetry = Seen()
        /// A held SYN's retries on another captured interface.
        public internal(set) var heldSYNRetryElsewhere = Seen()
        /// The earliest captured SYN of an epoch no anchor names: one per
        /// new connection, in the phase it was first seen.
        public internal(set) var newSYN = Seen()
        /// Later SYNs of such an epoch (same tuple and initial sequence).
        public internal(set) var newSYNRetry = Seen()
        public init() {}

        /// Held-frame bytes on the physical path.
        public var heldFrameExposure: Bool { heldFrameRetransmit.count != 0 }
    }

    public internal(set) var pre = Phase()
    public internal(set) var transition = Phase()
    public internal(set) var post = Phase()
    public internal(set) var beyond = Phase()
    public internal(set) var untimed = Phase()
    public init() {}
}
