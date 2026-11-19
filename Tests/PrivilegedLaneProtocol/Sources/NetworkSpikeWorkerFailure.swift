import Foundation

/// Diagnostic context only, never authority to mutate or clean up a resource.
public enum NetworkSpikeWorkerStage: String, Codable, Sendable {
    case dispatch, baseline, caseSetup, caseOperation, caseCleanup
    case tunnelSelect, tunnelOpen, tunnelConfigure, routeAdd, descriptorDuplicate, responderStart
    case detachClose, detachObserve
}

public enum NetworkSpikeWorkerErrorID: String, Codable, Sendable {
    case unexpected, protocolViolation, worker, baseline, cleanup, interrupted, identity
    case tunnelUnitsExhausted, tunnelBusy, tunnelName, tunnelSystem, posix
    case channelTruncated, channelIO, channelInvalid, encoding, decoding
    case lookupClientRefused, lookupClientFailed
}

public struct NetworkSpikeWorkerFailure: Error, Codable, Equatable, Sendable {
    public let stage: NetworkSpikeWorkerStage
    public let errorID: NetworkSpikeWorkerErrorID
    public let errnoCode: Int32?

    public init(stage: NetworkSpikeWorkerStage, errorID: NetworkSpikeWorkerErrorID, errnoCode: Int32? = nil) {
        self.stage = stage; self.errorID = errorID
        // Darwin errno values are small positive integers. Never forward an
        // arbitrary error domain/code or a stale ambient errno.
        self.errnoCode = errnoCode.flatMap { (1...106).contains($0) ? $0 : nil }
    }

    private enum CodingKeys: String, CodingKey { case stage, errorID, errnoCode }
    public init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        let code = try values.decodeIfPresent(Int32.self, forKey: .errnoCode)
        guard code == nil || (1...106).contains(code!) else {
            throw DecodingError.dataCorruptedError(forKey: .errnoCode, in: values, debugDescription: "invalid errno")
        }
        self.init(stage: try values.decode(NetworkSpikeWorkerStage.self, forKey: .stage),
                  errorID: try values.decode(NetworkSpikeWorkerErrorID.self, forKey: .errorID), errnoCode: code)
    }
}

/// Per-entry cleanup diagnostics for a case whose cleanup kept a resource.
/// Allowlisted: resource kind, fixture prefix, phase, outcome and, for an
/// unavailable observation, a Darwin errno; never interface names, units,
/// indexes, digests, nonces or store keys.
public struct NetworkSpikeCleanupReport: Encodable, Equatable, Sendable {
    public enum ResourceKind: String, Encodable, Sendable { case tunnel, fakeEthernet, route, store }
    public struct Entry: Encodable, Equatable, Sendable {
        public let sequence: UInt32
        public let resource: ResourceKind
        public let prefix: NetworkSpikeRoutePrefix?
        public let phase: NetworkSpikeMutationPhase
        public let outcome: NetworkSpikeCleanupOutcome
        public let errnoCode: Int32?
    }
    public let schemaVersion = 1
    public let scope = "cleanupResults"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let entries: [Entry]

    /// `manifest` is the one cleanup started from, so phases are those observed.
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod,
                manifest: NetworkSpikeManifest, results: [NetworkSpikeCleanupResult],
                unavailableErrno: (NetworkSpikeResource) -> Int32? = { _ in nil }) {
        self.caseID = caseID; self.method = method
        entries = results.compactMap { result in
            guard let entry = manifest.entries.first(where: { $0.sequence == result.sequence }) else { return nil }
            let kind: ResourceKind, prefix: NetworkSpikeRoutePrefix?
            switch entry.resource {
            case .interface(let value):
                switch value.kind { case .tunnel: kind = .tunnel; case .fakeEthernet: kind = .fakeEthernet }
                prefix = nil
            case .route(let value): kind = .route; prefix = value.prefix
            case .store: kind = .store; prefix = nil
            }
            // Same Darwin errno bound as NetworkSpikeWorkerFailure.
            let code = result.outcome == .preservedUnavailable
                ? unavailableErrno(entry.resource).flatMap { (1...106).contains($0) ? $0 : nil } : nil
            return Entry(sequence: result.sequence, resource: kind, prefix: prefix, phase: entry.phase,
                         outcome: result.outcome, errnoCode: code)
        }
    }
}
