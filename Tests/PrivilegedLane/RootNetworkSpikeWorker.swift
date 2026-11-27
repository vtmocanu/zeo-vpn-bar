#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
@testable import ZeoVPNHelperCore

/// Fixed-root child channel. The parent owns no worker tunnel descriptor.
/// All measurement operations will use mutate(), which waits for durable
/// parent permission and a durable applied acknowledgement before continuing.
final class RootNetworkSpikeWorkerChannel {
    let nonce: NetworkSpikeNonce
    private var sequence: UInt32 = 0
    /// Applied routes not yet removed or settled, by manifest sequence.
    private var liveRoutes: [UInt32: NetworkSpikeRouteIdentity] = [:]
    init() throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        guard getgid() == 0, getegid() == 0, CommandLine.arguments.count == 2,
              zeovpn_lane_root_parent(3) == 0 else { throw GuardFailure.invokingIdentity }
        let installed = try RootInstalledProducts()
        guard let parent = POSIXEngineProcesses().inspect(getppid()), parent.realUID == 0, parent.effectiveUID == 0,
              parent.executablePath == installed.directory + "/ZeoVPNPrivilegedLane" else { throw GuardFailure.invokingIdentity }
        try LaneMessage.configureSocket(3, timeoutSeconds: 30)
        guard case .hello(let nonce) = try Self.permission(deadline: .now.advanced(by: .seconds(15))) else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
        self.nonce = nonce
        try NetworkSpikeWorkerMessage.hello(nonce).frame().write(to: 3)
    }

    private static func permission(deadline: ContinuousClock.Instant) throws -> NetworkSpikeWorkerMessage {
        let message = try read(deadline: deadline)
        if message == .finish { throw RootRunFailure.interrupted }
        return message
    }
    @discardableResult
    func mutate(_ resource: NetworkSpikeResource, replacing previous: UInt32? = nil,
                operation: () throws -> NetworkSpikeResource) throws -> UInt32 {
        guard sequence < NetworkSpikeManifest.maximumEntries else { throw RootNetworkSpikeFailure.protocolViolation }
        let next = sequence + 1
        let intent = previous.map { NetworkSpikeWorkerMessage.willReplace(sequence: next, previous: $0, resource: resource) }
            ?? .willMutate(sequence: next, resource: resource)
        try intent.frame().write(to: 3)
        guard try Self.permission(deadline: .now.advanced(by: .seconds(15))) == .grant(sequence: next) else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
        let applied = try operation()
        guard resource.sameTarget(as: applied) else { throw RootNetworkSpikeFailure.protocolViolation }
        try NetworkSpikeWorkerMessage.applied(sequence: next, resource: applied).frame().write(to: 3)
        guard try Self.permission(deadline: .now.advanced(by: .seconds(15))) == .acknowledged(sequence: next) else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
        sequence = next
        if case .route(let route) = applied { liveRoutes[next] = route }
        return next
    }

    /// Measurement 7b: a route add the kernel itself may refuse. `operation`
    /// returns nil only for the kernel's own refusal; the supervisor then
    /// verifies that no owned row exists before settling the intent. A nil
    /// result means the route was not applied; any throw stops the case with
    /// the intent left for guarded cleanup.
    func mutateRouteAllowingRefusal(_ resource: NetworkSpikeResource, operation: () throws -> NetworkSpikeResource?) throws -> UInt32? {
        guard case .route = resource, sequence < NetworkSpikeManifest.maximumEntries else { throw RootNetworkSpikeFailure.protocolViolation }
        let next = sequence + 1
        try NetworkSpikeWorkerMessage.willMutate(sequence: next, resource: resource).frame().write(to: 3)
        guard try Self.permission(deadline: .now.advanced(by: .seconds(15))) == .grant(sequence: next) else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
        guard let applied = try operation() else {
            try NetworkSpikeWorkerMessage.notApplied(sequence: next, resource: resource).frame().write(to: 3)
            guard try Self.permission(deadline: .now.advanced(by: .seconds(15))) == .acknowledged(sequence: next) else {
                throw RootNetworkSpikeFailure.protocolViolation
            }
            sequence = next
            return nil
        }
        guard applied == resource else { throw RootNetworkSpikeFailure.protocolViolation }
        try NetworkSpikeWorkerMessage.applied(sequence: next, resource: applied).frame().write(to: 3)
        guard try Self.permission(deadline: .now.advanced(by: .seconds(15))) == .acknowledged(sequence: next) else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
        sequence = next
        if case .route(let route) = applied { liveRoutes[next] = route }
        return next
    }

    /// Settles every live route of a retired tunnel: the supervisor verifies
    /// the tunnel gone and each route absent before recording it removed. Any
    /// refusal stops the case with the entry intact.
    func settlePurged(interface: NetworkSpikeInterfaceIdentity) throws {
        for (sequence, route) in liveRoutes.sorted(by: { $0.key < $1.key }) where route.interface == interface {
            try NetworkSpikeWorkerMessage.settlePurged(sequence: sequence, resource: .route(route)).frame().write(to: 3)
            guard try Self.permission(deadline: .now.advanced(by: .seconds(15))) == .acknowledged(sequence: sequence) else {
                throw RootNetworkSpikeFailure.protocolViolation
            }
            liveRoutes[sequence] = nil
        }
    }

    /// Measurement 13 stage 2: the supervisor releases the /31 guard itself.
    /// Only `released` lets the case continue; the caller stops on any other
    /// result and leaves the entry for guarded cleanup.
    func releaseGuard(sequence: UInt32, identity: NetworkSpikeGuardIdentity) throws -> NetworkSpikeGuardRelease {
        try NetworkSpikeWorkerMessage.releaseGuard(sequence: sequence, resource: .guardRoute(identity)).frame().write(to: 3)
        switch try Self.permission(deadline: .now.advanced(by: .seconds(15))) {
        case .acknowledged(let acknowledged) where acknowledged == sequence: return .released
        case .releaseRefused(let refused, let result) where refused == sequence && result != .released: return result
        default: throw RootNetworkSpikeFailure.protocolViolation
        }
    }

    /// Diagnostics only; needs no grant and changes no ledger state.
    func note(_ phase: NetworkSpikeNeighbourPhase) throws {
        try NetworkSpikeWorkerMessage.neighbourContext(phase).frame().write(to: 3)
    }
    /// Diagnostics only; needs no grant and changes no ledger state.
    func note(_ context: NetworkSpikeRouteContext) throws {
        try NetworkSpikeWorkerMessage.routeContext(context).frame().write(to: 3)
    }

    /// Diagnostics only; needs no grant and changes no ledger state.
    func note(_ context: NetworkSpikeLANContext) throws {
        try NetworkSpikeWorkerMessage.lanContext(context).frame().write(to: 3)
    }

    /// Diagnostics only; needs no grant and changes no ledger state.
    func note(_ context: NetworkSpikeServerCoverContext) throws {
        try NetworkSpikeWorkerMessage.serverCoverContext(context).frame().write(to: 3)
    }

    /// Diagnostics only; needs no grant and changes no ledger state.
    func note(_ context: NetworkSpikeGuardContext) throws {
        try NetworkSpikeWorkerMessage.guardContext(context).frame().write(to: 3)
    }

    /// Diagnostics only; needs no grant and changes no ledger state.
    func note(_ timeline: NetworkSpikeQueryTimeline) throws {
        try NetworkSpikeWorkerMessage.queryTimeline(timeline).frame().write(to: 3)
    }

    /// Diagnostics only; needs no grant and changes no ledger state.
    func note(_ context: NetworkSpikeFaultContext) throws {
        try NetworkSpikeWorkerMessage.faultContext(context).frame().write(to: 3)
    }

    /// Diagnostics only; needs no grant and changes no ledger state.
    func note(_ context: NetworkSpikeHeldFlowContext) throws {
        try NetworkSpikeWorkerMessage.heldFlowContext(context).frame().write(to: 3)
    }

    /// Diagnostics only; needs no grant and changes no ledger state.
    func note(_ context: NetworkSpikeRetryContext) throws {
        try NetworkSpikeWorkerMessage.retryContext(context).frame().write(to: 3)
    }

    /// Diagnostics only; needs no grant and changes no ledger state.
    func note(_ control: NetworkSpikeTCPControl) throws {
        try NetworkSpikeWorkerMessage.tcpControlContext(control).frame().write(to: 3)
    }

    /// Diagnostics only; needs no grant and changes no ledger state.
    func note(_ context: NetworkSpikeSourceProbeContext) throws {
        try NetworkSpikeWorkerMessage.sourceProbeContext(context).frame().write(to: 3)
    }

    /// Measurement 14 grading facts; diagnostics only, no grant, no ledger state.
    /// Diagnostics only; needs no grant and changes no ledger state.
    func note(_ context: NetworkSpikeMarkerContext) throws {
        try NetworkSpikeWorkerMessage.markerContext(context).frame().write(to: 3)
    }
    func note(_ context: NetworkSpikeBoundaryContext) throws {
        try NetworkSpikeWorkerMessage.boundaryContext(context).frame().write(to: 3)
    }
    func note(_ facts: NetworkSpikeReplacementFacts) throws {
        try NetworkSpikeWorkerMessage.replacementContext(facts).frame().write(to: 3)
    }
    func note(_ facts: NetworkSpikeReadinessFailureFacts) throws {
        try NetworkSpikeWorkerMessage.readinessFailureContext(facts).frame().write(to: 3)
    }
    func note(_ diagnostics: NetworkSpikeReplacementDiagnostics) throws {
        try NetworkSpikeWorkerMessage.replacementDiagnostics(diagnostics).frame().write(to: 3)
    }

    func configure(sequence: UInt32, resource: NetworkSpikeResource, operation: () throws -> Void) throws {
        try NetworkSpikeWorkerMessage.willConfigure(sequence: sequence, resource: resource).frame().write(to: 3)
        guard try Self.permission(deadline: .now.advanced(by: .seconds(15))) == .grant(sequence: sequence) else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
        try operation()
        try NetworkSpikeWorkerMessage.configured(sequence: sequence, resource: resource).frame().write(to: 3)
        guard try Self.permission(deadline: .now.advanced(by: .seconds(15))) == .acknowledged(sequence: sequence) else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
    }

    func remove(sequence: UInt32, resource: NetworkSpikeResource, operation: () throws -> Void) throws {
        try NetworkSpikeWorkerMessage.willRemove(sequence: sequence, resource: resource).frame().write(to: 3)
        guard try Self.permission(deadline: .now.advanced(by: .seconds(15))) == .grant(sequence: sequence) else { throw RootNetworkSpikeFailure.protocolViolation }
        try operation()
        try NetworkSpikeWorkerMessage.removed(sequence: sequence, resource: resource).frame().write(to: 3)
        guard try Self.permission(deadline: .now.advanced(by: .seconds(15))) == .acknowledged(sequence: sequence) else { throw RootNetworkSpikeFailure.protocolViolation }
        liveRoutes[sequence] = nil
    }

    static func read(deadline: ContinuousClock.Instant) throws -> NetworkSpikeWorkerMessage {
        try NetworkSpikeWorkerMessage.decode(LaneMessage.read(from: 3, deadline: deadline))
    }
}

func runRootNetworkSpikeWorker() throws {
    let channel = try RootNetworkSpikeWorkerChannel()
    let deadline = ContinuousClock.now.advanced(by: .seconds(600))
    var stage: NetworkSpikeWorkerStage = .dispatch
    do {
        while true {
            stage = .dispatch
            switch try RootNetworkSpikeWorkerChannel.read(deadline: deadline) {
            case .runCase(let request):
                stage = .caseOperation
                do { try rootNetworkSpikeCase(request, channel: channel) }
                catch RootRunFailure.interrupted {
                    try NetworkSpikeWorkerMessage.finished.frame().write(to: 3)
                    _ = shutdown(3, SHUT_WR); return
                }
                try NetworkSpikeWorkerMessage.caseFinished.frame().write(to: 3)
            case .baselineRequest:
                stage = .baseline
                let baseline = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
                try NetworkSpikeWorkerMessage.baseline(baseline).frame().write(to: 3)
            case .finish:
                try NetworkSpikeWorkerMessage.finished.frame().write(to: 3)
                guard shutdown(3, SHUT_WR) == 0 else { throw RootNetworkSpikeFailure.worker }
                return
            default: throw RootNetworkSpikeFailure.protocolViolation
            }
        }
    } catch {
        // One bounded best-effort frame on the existing timed socket. A broken
        // channel must not replace the original failure or bypass child exit.
        networkSpikeSendWorkerFailure(error, stage: stage, to: 3)
        throw error
    }
}
#endif
