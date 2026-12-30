import Foundation

public enum NetworkSpikeWorkerMessage: Codable, Equatable, Sendable {
    case hello(NetworkSpikeNonce)
    case runCase(NetworkSpikeCaseRequest)
    case record(NetworkSpikeRecord)
    case caseFinished
    case willRemove(sequence: UInt32, resource: NetworkSpikeResource)
    case removed(sequence: UInt32, resource: NetworkSpikeResource)
    case baselineRequest
    case baseline(NetworkSpikeBaseline)
    case willMutate(sequence: UInt32, resource: NetworkSpikeResource)
    case willReplace(sequence: UInt32, previous: UInt32, resource: NetworkSpikeResource)
    case willConfigure(sequence: UInt32, resource: NetworkSpikeResource)
    case configured(sequence: UInt32, resource: NetworkSpikeResource)
    case pair(firstSequence: UInt32, secondSequence: UInt32, first: NetworkSpikeInterfaceIdentity, second: NetworkSpikeInterfaceIdentity)
    case paired
    case grant(sequence: UInt32)
    case applied(sequence: UInt32, resource: NetworkSpikeResource)
    case acknowledged(sequence: UInt32)
    case finish
    case finished
    case failed(NetworkSpikeWorkerFailure)
    case routeContext(NetworkSpikeRouteContext)
    case lanContext(NetworkSpikeLANContext)
    case serverCoverContext(NetworkSpikeServerCoverContext)
    case guardContext(NetworkSpikeGuardContext)
    /// Measurement 12i: one dscacheutil fault lookup's question timeline. Diagnostics only.
    case queryTimeline(NetworkSpikeQueryTimeline)
    case faultContext(NetworkSpikeFaultContext)
    case heldFlowContext(NetworkSpikeHeldFlowContext)
    /// Measurement 12d: one phase's retry evidence, and the TCP physical control. Diagnostics only.
    case retryContext(NetworkSpikeRetryContext)
    case tcpControlContext(NetworkSpikeTCPControl)
    /// Measurement 12g step 1: the source-address SYN-path probe. Diagnostics only.
    case sourceProbeContext(NetworkSpikeSourceProbeContext)
    /// Measurement 13 stage 2: one phase's evidence. Diagnostics only.
    case neighbourContext(NetworkSpikeNeighbourPhase)
    /// Measurement 14: each variant's grading facts. Diagnostics only.
    case replacementContext(NetworkSpikeReplacementFacts)
    case readinessFailureContext(NetworkSpikeReadinessFailureFacts)
    /// Measurement 14 per-lookup diagnostics, in frame-sized chunks. Diagnostics only.
    case replacementDiagnostics(NetworkSpikeReplacementDiagnostics)
    /// Measurement 15 grading facts and per-probe packet times, in frame-sized chunks. Diagnostics only.
    case markerContext(NetworkSpikeMarkerContext)
    /// Measurement 16 grading facts, poll trace and per-probe packet times, in frame-sized chunks. Diagnostics only.
    case boundaryContext(NetworkSpikeBoundaryContext)
    /// A route of a retired tunnel, for the supervisor to verify purged and settle.
    case settlePurged(sequence: UInt32, resource: NetworkSpikeResource)
    /// The supervisor could not verify the purge; the entry stays as it was.
    case settlementRefused(sequence: UInt32)
    /// Measurement 13 stage 2: ask the supervisor to release the /31 guard
    /// itself, while the worker is alive. Answered by `acknowledged` only
    /// after verified absence and a durable `removed`.
    case releaseGuard(sequence: UInt32, resource: NetworkSpikeResource)
    /// The release did not complete; the case must stop for guarded cleanup.
    case releaseRefused(sequence: UInt32, result: NetworkSpikeGuardRelease)
    /// Measurement 7b: the kernel refused a granted route add. The supervisor
    /// verifies no owned row itself before settling the intent; otherwise it
    /// answers `settlementRefused` and the intent stays for guarded cleanup.
    case notApplied(sequence: UInt32, resource: NetworkSpikeResource)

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
    case awaitingHello, ready, awaitingApplied(UInt32), awaitingConfigured(UInt32), awaitingPair, awaitingRemoval(UInt32), finished
}

/// One serial parent/worker conversation. The worker cannot get a mutation
/// grant before its intent is durable, or continue before its applied outcome
/// is durable. EOF during an outstanding grant leaves an ambiguous intent.
public struct NetworkSpikeSupervisorProtocol {
    public private(set) var phase: NetworkSpikeSupervisorPhase = .awaitingHello
    public private(set) var ledger: NetworkSpikeMutationLedger
    public private(set) var shuttingDown = false
    /// Root-side verification that a route's tunnel is gone and the route is
    /// absent. Fail closed by default.
    private let verifyPurged: (NetworkSpikeRouteIdentity) -> Bool
    /// Root-side verification that a refused route add left no owned row.
    /// Fail closed by default.
    /// The supervisor's own key check for a refused add, for the authorized case.
    private let verifyNotApplied: (NetworkSpikeRouteIdentity, NetworkSpikeCase) -> Bool
    /// Root-side guard observation and deletion for a live release. Without
    /// them every release is refused.
    private let releaseObserve: ((NetworkSpikeResource) -> NetworkSpikeResourceState)?
    private let releaseRemove: ((NetworkSpikeResource) -> Bool)?
    /// Set by the supervisor for the guard-neighbour case only. It admits a
    /// live guard release and refuses every DNS publication for the whole case.
    public private(set) var guardReleaseAuthorized = false
    /// Set by the supervisor for a measurement 7b or 7c case only. Without it
    /// a refused-add settlement is a protocol violation, whatever the verifier
    /// says, and with it only the case's own collision routes settle.
    public private(set) var refusedAddCase: NetworkSpikeCase?
    public var refusedAddAuthorized: Bool { refusedAddCase != nil }

    public mutating func beginShutdown() { shuttingDown = true }
    public mutating func authorizeGuardRelease() { guardReleaseAuthorized = true }
    /// Authorizes refused-add settlement for `caseID`'s own collision routes;
    /// a case without a collision plan authorizes nothing.
    public mutating func authorizeRefusedAdd(for caseID: NetworkSpikeCase) {
        refusedAddCase = NetworkSpikeLANCollisionPlan(caseID) == nil ? nil : caseID
    }

    public init(manifest: NetworkSpikeManifest, verifyPurged: @escaping (NetworkSpikeRouteIdentity) -> Bool = { _ in false },
                releaseObserve: ((NetworkSpikeResource) -> NetworkSpikeResourceState)? = nil,
                releaseRemove: ((NetworkSpikeResource) -> Bool)? = nil,
                verifyNotApplied: @escaping (NetworkSpikeRouteIdentity, NetworkSpikeCase) -> Bool = { _, _ in false }) {
        ledger = .init(manifest); self.verifyPurged = verifyPurged; self.verifyNotApplied = verifyNotApplied
        self.releaseObserve = releaseObserve; self.releaseRemove = releaseRemove
    }

    public mutating func receive(
        _ message: NetworkSpikeWorkerMessage, save: (NetworkSpikeManifest) throws -> Void
    ) throws -> NetworkSpikeWorkerMessage? {
        if shuttingDown {
            switch message {
            case .willMutate, .willReplace, .willConfigure, .willRemove, .pair, .settlePurged, .releaseGuard:
                return .finish
            default: break
            }
        }
        switch (phase, message) {
        case (.ready, .failed), (.awaitingApplied, .failed), (.awaitingConfigured, .failed),
             (.awaitingRemoval, .failed), (.awaitingPair, .failed):
            // Failure is not an applied/removal acknowledgement. Leave every
            // outstanding intent and phase intact for guarded cleanup.
            return nil
        case (.awaitingHello, .hello(let nonce)):
            guard nonce == ledger.manifest.nonce else { throw NetworkSpikeOwnershipError.targetChanged }
            phase = .ready
            return nil
        case (.ready, .baseline):
            return nil
        case (.ready, .settlePurged(let sequence, let resource)):
            guard case .route(let route) = resource, let entry = ledger.manifest.entries.first(where: { $0.sequence == sequence }),
                  entry.phase == .applied, entry.resource == resource else { throw NetworkSpikeOwnershipError.transition }
            // Verified by the supervisor itself; a present, changed or unreadable
            // route leaves the entry intact.
            guard verifyPurged(route) else { return .settlementRefused(sequence: sequence) }
            try ledger.settlePurged(sequence: sequence, resource: resource, save: save)
            return .acknowledged(sequence: sequence)
        case (.ready, .record), (.ready, .caseFinished), (.ready, .routeContext), (.ready, .lanContext), (.ready, .serverCoverContext), (.ready, .guardContext), (.ready, .queryTimeline),
             (.ready, .faultContext), (.ready, .heldFlowContext), (.ready, .neighbourContext),
             (.ready, .retryContext), (.ready, .tcpControlContext), (.ready, .sourceProbeContext), (.ready, .replacementContext), (.ready, .readinessFailureContext),
             (.ready, .replacementDiagnostics), (.ready, .markerContext), (.ready, .boundaryContext):
            return nil
        case (.ready, .willRemove(let sequence, let resource)):
            guard let entry = ledger.manifest.entries.first(where: { $0.sequence == sequence }), entry.resource == resource else {
                throw NetworkSpikeOwnershipError.targetChanged
            }
            // A guard is released only by supervisor cleanup after the worker
            // is reaped, behind the DNS-absence dependency.
            if case .guardRoute = resource { throw NetworkSpikeOwnershipError.transition }
            try ledger.prepareRemoval(sequence: sequence, save: save)
            phase = .awaitingRemoval(sequence)
            return .grant(sequence: sequence)
        case (.awaitingRemoval(let expected), .removed(let sequence, let resource)):
            guard sequence == expected, ledger.manifest.entries.first(where: { $0.sequence == sequence })?.resource == resource else {
                throw NetworkSpikeOwnershipError.targetChanged
            }
            try ledger.removed(sequence: sequence, state: .absent, save: save)
            phase = .ready
            return .acknowledged(sequence: sequence)
        case (.ready, .releaseGuard(let sequence, let resource)):
            guard guardReleaseAuthorized else { throw NetworkSpikeOwnershipError.transition }
            guard let releaseObserve, let releaseRemove else { return .releaseRefused(sequence: sequence, result: .refusedState) }
            let result = try ledger.releaseGuard(sequence: sequence, resource: resource, observe: releaseObserve, remove: releaseRemove, save: save)
            return result == .released ? .acknowledged(sequence: sequence) : .releaseRefused(sequence: sequence, result: result)
        case (.ready, .willMutate(let sequence, let resource)):
            guard sequence == UInt32(ledger.manifest.entries.count + 1) else { throw NetworkSpikeOwnershipError.sequence }
            if guardReleaseAuthorized, case .store = resource { throw NetworkSpikeOwnershipError.transition }
            _ = try ledger.prepare(resource, save: save)
            phase = .awaitingApplied(sequence)
            return .grant(sequence: sequence)
        case (.ready, .willReplace(let sequence, let previous, let resource)):
            guard sequence == UInt32(ledger.manifest.entries.count + 1) else { throw NetworkSpikeOwnershipError.sequence }
            if guardReleaseAuthorized, case .store = resource { throw NetworkSpikeOwnershipError.transition }
            _ = try ledger.prepareReplacement(previous: previous, resource: resource, save: save)
            phase = .awaitingApplied(sequence)
            return .grant(sequence: sequence)
        case (.ready, .willConfigure(let sequence, let resource)):
            try ledger.authorizeInterfaceConfiguration(sequence: sequence, resource: resource, save: save)
            phase = .awaitingConfigured(sequence)
            return .grant(sequence: sequence)
        case (.awaitingConfigured(let expected), .configured(let sequence, let resource)):
            guard sequence == expected else { throw NetworkSpikeOwnershipError.sequence }
            try ledger.authorizeInterfaceConfiguration(sequence: sequence, resource: resource, save: save)
            phase = .ready
            return .acknowledged(sequence: sequence)
        case (.ready, .pair(let firstSequence, let secondSequence, let first, let second)):
            guard first.kind == .fakeEthernet, second.kind == .fakeEthernet, first.unit != second.unit else {
                throw NetworkSpikeOwnershipError.transition
            }
            try ledger.authorizeInterfaceConfiguration(sequence: firstSequence, resource: .interface(first), save: save)
            try ledger.authorizeInterfaceConfiguration(sequence: secondSequence, resource: .interface(second), save: save)
            phase = .awaitingPair
            return nil
        case (.awaitingPair, .paired):
            phase = .ready
            return .paired
        case (.awaitingApplied(let expected), .notApplied(let sequence, let resource)):
            guard let caseID = refusedAddCase, sequence == expected, case .route(let route) = resource,
                  NetworkSpikeLANCollisionPlan.admits(route, for: caseID),
                  let entry = ledger.manifest.entries.first(where: { $0.sequence == sequence }), entry.phase == .intent,
                  entry.resource == resource else { throw NetworkSpikeOwnershipError.transition }
            // Verified by the supervisor itself; a present, ambiguous or
            // unreadable key leaves the intent for guarded cleanup.
            guard verifyNotApplied(route, caseID) else { return .settlementRefused(sequence: sequence) }
            try ledger.notApplied(sequence: sequence, resource: resource, save: save)
            phase = .ready
            return .acknowledged(sequence: sequence)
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
