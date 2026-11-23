import Foundation

/// One fault lookup's arming lifecycle for the utun responder. Pure, so its
/// ordering rules are testable without root; the responder keeps it under
/// its lock and applies the returned hold to its TCP engine.
///
/// Each generation moves forward only: pending (the hold waits until the
/// truncated UDP answer for the generation's nonce has been written), armed
/// (the engine may trigger), latched (one trigger from the armed engine and
/// hold kind), then closed once the trigger is taken or the lookup ends. A
/// closed generation accepts no further offer and yields no trigger.
public struct NetworkSpikeFaultArming: Sendable {
    /// Carried by a truncated UDP reply from the computing step to its write.
    public struct ReplyTag: Equatable, Sendable {
        public let generation: UInt64
        public let nonce: NetworkSpikeNonce
    }

    private enum State: Sendable {
        case idle
        case pending(NetworkSpikeTCPHold, NetworkSpikeNonce)
        case armed(NetworkSpikeTCPHold)
        case latched(NetworkSpikeTCPAnchor)
        case closed
    }

    public private(set) var generation: UInt64 = 0
    private var engine: UInt64 = 0
    private var state = State.idle

    public init() {}

    public var isPending: Bool { if case .pending = state { return true }; return false }

    /// Starts a generation for `engine`, which must exceed every earlier
    /// generation, and drops any earlier state. The caller installs the nonce
    /// and disarms its engine in the same locked step.
    public mutating func begin(nonce: NetworkSpikeNonce, hold: NetworkSpikeTCPHold, generation: UInt64, engine: UInt64) throws {
        guard generation > self.generation else { throw NetworkSpikeValidationError.schema }
        self.generation = generation
        self.engine = engine
        state = .pending(hold, nonce)
    }

    /// The tag for a reply computed by `fixture`, the engine's own server:
    /// only its truncated answer to the pending nonce qualifies.
    public func tag(for result: NetworkSpikeTunnelDNSResult, fixture: NetworkSpikeTunnelDNS) -> ReplyTag? {
        guard case .pending(_, let nonce) = state, fixture.mode == .truncated, fixture.nonce == nonce,
              case .udpQuery(_, let response) = result, response != nil else { return nil }
        return ReplyTag(generation: generation, nonce: nonce)
    }

    /// After the tagged reply was fully written: the hold to arm, at most
    /// once, and only while the same generation and nonce are still current.
    public mutating func written(_ tag: ReplyTag, currentNonce: NetworkSpikeNonce) -> (hold: NetworkSpikeTCPHold, generation: UInt64)? {
        guard case .pending(let hold, let nonce) = state, tag.generation == generation, tag.nonce == nonce,
              currentNonce == nonce else { return nil }
        state = .armed(hold)
        return (hold, generation)
    }

    /// Latches the first trigger of the armed generation, engine and hold kind.
    public mutating func offer(_ anchor: NetworkSpikeTCPAnchor) {
        guard case .armed(let hold) = state, anchor.generation == generation, anchor.engine == engine, anchor.hold == hold else { return }
        state = .latched(anchor)
    }

    /// The latched trigger, once, for the current generation only.
    public mutating func take(generation: UInt64) -> NetworkSpikeTCPAnchor? {
        guard generation == self.generation, case .latched(let anchor) = state else { return nil }
        state = .closed
        return anchor
    }

    /// Ends the generation: a pending hold never arms, and no trigger, latched
    /// or later, can be taken. The caller disarms its engine too.
    public mutating func end() { state = .closed }
}
