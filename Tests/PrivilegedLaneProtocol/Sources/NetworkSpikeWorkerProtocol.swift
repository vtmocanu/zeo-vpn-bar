import Foundation

public enum NetworkSpikeWorkerMessage: Codable, Equatable, Sendable {
    case hello(NetworkSpikeNonce)
    case baselineRequest
    case baseline(NetworkSpikeBaseline)
    case willMutate(sequence: UInt32, resource: NetworkSpikeResource)
    case grant(sequence: UInt32)
    case applied(sequence: UInt32, resource: NetworkSpikeResource)
    case acknowledged(sequence: UInt32)
    case finish
    case finished

    public func frame() throws -> LaneMessage {
        try LaneMessage(kind: .setup, body: JSONEncoder().encode(self))
    }
    public static func decode(_ frame: LaneMessage) throws -> Self {
        guard frame.kind == .setup, frame.body.count <= LaneMessageKind.setup.maximumBytes else {
            throw LaneMessageError.unknownKind
        }
        return try JSONDecoder().decode(Self.self, from: frame.body)
    }
}

public enum NetworkSpikeSupervisorPhase: Equatable, Sendable {
    case awaitingHello, ready, awaitingApplied(UInt32), finished
}

/// One serial parent/worker conversation. The worker cannot get a mutation
/// grant before its intent is durable, or continue before its applied outcome
/// is durable. EOF during an outstanding grant leaves an ambiguous intent.
public struct NetworkSpikeSupervisorProtocol {
    public private(set) var phase: NetworkSpikeSupervisorPhase = .awaitingHello
    public private(set) var ledger: NetworkSpikeMutationLedger
    public private(set) var lastBaseline: NetworkSpikeBaseline?

    public init(manifest: NetworkSpikeManifest) { ledger = .init(manifest) }

    public mutating func receive(
        _ message: NetworkSpikeWorkerMessage, save: (NetworkSpikeManifest) throws -> Void
    ) throws -> NetworkSpikeWorkerMessage? {
        switch (phase, message) {
        case (.awaitingHello, .hello(let nonce)):
            guard nonce == ledger.manifest.nonce else { throw NetworkSpikeOwnershipError.targetChanged }
            phase = .ready
            return nil
        case (.ready, .baseline(let baseline)):
            lastBaseline = baseline
            return nil
        case (.ready, .willMutate(let sequence, let resource)):
            guard sequence == UInt32(ledger.manifest.entries.count + 1) else { throw NetworkSpikeOwnershipError.sequence }
            _ = try ledger.prepare(resource, save: save)
            phase = .awaitingApplied(sequence)
            return .grant(sequence: sequence)
        case (.awaitingApplied(let expected), .applied(let sequence, let resource)):
            guard sequence == expected else { throw NetworkSpikeOwnershipError.sequence }
            try ledger.applied(sequence: sequence, resource: resource, save: save)
            phase = .ready
            return .acknowledged(sequence: sequence)
        case (.ready, .finished):
            phase = .finished
            return nil
        default: throw NetworkSpikeOwnershipError.transition
        }
    }
}
