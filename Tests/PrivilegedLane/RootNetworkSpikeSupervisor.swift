#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

/// Serial case supervision, with ownership retained through baseline restoration.
final class RootNetworkSpikeSupervisor {
    private let lock: RootLaneLock
    private let file: RootNetworkSpikeManifestFile
    private let child: LaneChild
    private let descriptor: Int32
    private var state: NetworkSpikeSupervisorProtocol
    private var closed = false
    private var shutdownProtocolFailed = false
    private var peerTool: LaneChild?
    private(set) var workerOutcome: LaneChildOutcome?
    private(set) var workerFailure: NetworkSpikeWorkerFailure?
    var departedCleanly: Bool {
        closed && !shutdownProtocolFailed && state.phase == .finished && workerOutcome?.exitStatus == 0 && workerOutcome?.forced == false
    }

    init(nonce: NetworkSpikeNonce, source: String, invocation: RootLaneLock? = nil) throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        let lock = try invocation ?? RootLaneLock()
        let baseline = try RootNetworkSpikeBaseline.capture(nonce: nonce)
        guard baseline.ownedStoreKeyCount == 0 else { throw RootNetworkSpikeFailure.baseline }
        let manifest = try NetworkSpikeManifest(nonce: nonce, baseline: baseline)
        let file = try RootNetworkSpikeManifestFile(nonce: nonce, create: true)
        try file.save(manifest)
        let executable = try LaneFiles.openExecutable(source, invokingUID: 0)
        Darwin.close(executable)
        // A live guard release is admitted only once the run authorizes it for
        // its case; the supervisor, never the worker, observes and deletes.
        // Created before the worker is spawned, so a failure here leaves no child.
        let release = try RootNetworkSpikeCleanupAdapter(nonce: nonce)
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw RootNetworkSpikeFailure.worker }
        do {
            try pair.forEach { try LaneMessage.configureSocket($0, timeoutSeconds: 30) }
            let pid = source.withCString { zeovpn_lane_spawn_root_network_spike($0, pair[1]) }
            guard pid > 0 else { throw RootNetworkSpikeFailure.worker }
            let child = LaneChild(pid: pid)
            Darwin.close(pair[1]); pair[1] = -1
            var state = NetworkSpikeSupervisorProtocol(manifest: manifest, verifyPurged: { route in
                RootNetworkSpikeFeth.observe(route.interface) == .absent && RootNetworkSpikeRoutes.observe(route) == .absent
            }, releaseObserve: release.observe, releaseRemove: { resource in
                guard case .guardRoute = resource else { return false }
                return release.remove(resource)
            }, verifyNotApplied: { route, caseID in RootNetworkSpikeRoutes.keyHoldsNoTunnelRow(route, caseID: caseID) })
            do {
                try NetworkSpikeWorkerMessage.hello(nonce).frame().write(to: pair[0])
                let reply = try NetworkSpikeWorkerMessage.decode(LaneMessage.read(from: pair[0], deadline: .now.advanced(by: .seconds(15))))
                _ = try state.receive(reply, save: file.save)
                guard state.phase == .ready else { throw RootNetworkSpikeFailure.protocolViolation }
            } catch { _ = try? child.stop(); throw error }
            self.lock = lock; self.file = file; self.child = child; descriptor = pair[0]; self.state = state
        } catch {
            pair.forEach { if $0 >= 0 { Darwin.close($0) } }
            throw error
        }
    }

    deinit {
        if let peerTool { _ = try? peerTool.stop(grace: .seconds(2)) }
        if !closed { _ = try? child.stop() }
        Darwin.close(descriptor)
    }

    func receive(seconds: Int = 30) throws -> NetworkSpikeWorkerMessage {
        guard !closed else { throw RootNetworkSpikeFailure.worker }
        let message = try NetworkSpikeWorkerMessage.decode(LaneMessage.read(from: descriptor, deadline: .now.advanced(by: .seconds(seconds))))
        if let reply = try state.receive(message, save: file.save) { try reply.frame().write(to: descriptor) }
        if case .failed(let failure) = message {
            workerFailure = failure
            throw failure
        }
        if case .pair(_, _, let first, let second) = message, !state.shuttingDown {
            try RootNetworkSpikeFeth.performPair(first: first, second: second, retain: { peerTool = $0 })
            guard let reply = try state.receive(.paired, save: file.save) else { throw RootNetworkSpikeFailure.protocolViolation }
            try reply.frame().write(to: descriptor)
        }
        return message
    }

    /// Measurement 14: the worker's facts, graded by the session only after cleanup.
    private(set) var replacementFacts: NetworkSpikeReplacementFacts?
    /// Measurement 15: the case's chunks, reassembled in strict order.
    private var markerAssembly = NetworkSpikeMarkerAssembly()
    /// Set by the first chunk: the case may then finish only with a complete assembly.
    private var markerStarted = false
    var markerResult: NetworkSpikeMarkerAssembly.Result? { markerAssembly.result }
    /// Measurement 16: the case's chunks, reassembled in strict order.
    private var boundaryAssembly = NetworkSpikeBoundaryAssembly()
    private var boundaryStarted = false
    var boundaryResult: NetworkSpikeBoundaryAssembly.Result? { boundaryAssembly.result }
    private(set) var readinessFailureFacts: NetworkSpikeReadinessFailureFacts?

    func run(_ request: NetworkSpikeCaseRequest, cancellation: LaneCancellation, report: (NetworkSpikeRecord) throws -> Void) throws {
        guard state.phase == .ready else { throw RootNetworkSpikeFailure.protocolViolation }
        // Measurement 13 stage 2 only: a live guard release, and no DNS publication for the whole case.
        if request.caseID == .guardNeighbour { state.authorizeGuardRelease() }
        // Measurements 7b and 7c only: a kernel-refused add of the case's own
        // collision route may be settled after the supervisor's own check.
        if NetworkSpikeLANCollisionPlan(request.caseID) != nil { state.authorizeRefusedAdd(for: request.caseID) }
        try NetworkSpikeWorkerMessage.runCase(request).frame().write(to: descriptor)
        var nextProgress = ContinuousClock.now.advanced(by: .seconds(5))
        while true {
            while true {
                if cancellation.isRequested { throw RootRunFailure.interrupted }
                if ContinuousClock.now >= nextProgress {
                    networkSpikeProgress(.waitingForCase, caseID: request.caseID, method: request.method)
                    nextProgress = ContinuousClock.now.advanced(by: .seconds(5))
                }
                var input = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
                let ready = poll(&input, 1, 100)
                if ready < 0 && errno == EINTR { continue }
                guard ready >= 0 else { throw RootNetworkSpikeFailure.worker }
                if ready > 0 { break }
                if try child.poll() != nil { throw RootNetworkSpikeFailure.worker }
            }
            let message = try receive(seconds: 2)
            if case .record(let record) = message {
                guard record.caseID == request.caseID else { throw RootNetworkSpikeFailure.protocolViolation }
                try report(record)
            } else if case .routeContext(let context) = message {
                networkSpikeReportRouteContext(.init(caseID: request.caseID, method: request.method, context: context))
            } else if case .lanContext(let context) = message {
                guard request.caseID.measurement == .equalLANPrefix else { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportLANContext(.init(caseID: request.caseID, method: request.method, context: context))
            } else if case .serverCoverContext(let context) = message {
                guard [.resolverConfinement, .guardConfinement, .guardTCP, .guardCoexistence].contains(request.caseID.measurement) else { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportServerCoverContext(.init(caseID: request.caseID, method: request.method, context: context))
            } else if case .guardContext(let context) = message {
                guard [.guardConfinement, .guardTCP, .guardCoexistence].contains(request.caseID.measurement) else { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportGuardContext(.init(caseID: request.caseID, method: request.method, context: context))
            } else if case .queryTimeline(let timeline) = message {
                guard request.caseID.measurement == .guardConfinement, request.method == .dscacheutil else { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportQueryTimeline(.init(caseID: request.caseID, method: request.method, timeline: timeline))
            } else if case .faultContext(let context) = message {
                guard request.caseID.measurement == .guardTCP, !request.caseID.isHealthyHold else { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportFaultContext(.init(caseID: request.caseID, method: request.method, context: context))
            } else if case .neighbourContext(let phase) = message {
                guard request.caseID == .guardNeighbour else { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportNeighbourContext(.init(caseID: request.caseID, method: request.method, phase: phase))
            } else if case .heldFlowContext(let context) = message {
                guard request.caseID.isHealthyHold else { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportHeldFlowContext(.init(caseID: request.caseID, method: request.method, context: context))
            } else if case .retryContext(let context) = message {
                guard request.caseID == .guardTCPStreamRetry || request.caseID.isCalibratedRetry else { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportRetryContext(.init(caseID: request.caseID, method: request.method, context: context))
            } else if case .tcpControlContext(let control) = message {
                guard request.caseID == .guardTCPStreamRetry else { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportTCPControl(.init(caseID: request.caseID, method: request.method, control: control))
            } else if case .sourceProbeContext(let context) = message {
                guard request.caseID == .tcpSourceProbe else { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportSourceProbe(.init(caseID: request.caseID, method: request.method, context: context))
            } else if case .replacementContext(let facts) = message {
                guard request.caseID == .replacementChangedServer, replacementFacts == nil else { throw RootNetworkSpikeFailure.protocolViolation }
                replacementFacts = facts
                networkSpikeReportReplacementContext(.init(caseID: request.caseID, method: request.method, facts: facts))
            } else if case .readinessFailureContext(let facts) = message {
                guard request.caseID == .replacementReadinessFails, readinessFailureFacts == nil else { throw RootNetworkSpikeFailure.protocolViolation }
                readinessFailureFacts = facts
                networkSpikeReportReadinessFailureContext(.init(caseID: request.caseID, method: request.method, facts: facts))
            } else if case .replacementDiagnostics(let diagnostics) = message {
                guard request.caseID.measurement == .guardReplacement else { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportReplacementDiagnostics(.init(caseID: request.caseID, method: request.method, diagnostics: diagnostics))
            } else if case .markerContext(let context) = message {
                guard request.caseID.measurement == .publicationMarker else { throw RootNetworkSpikeFailure.protocolViolation }
                markerStarted = true
                do { try markerAssembly.accept(context) } catch { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportMarkerContext(.init(caseID: request.caseID, method: request.method, context: context))
            } else if case .boundaryContext(let context) = message {
                guard [.configuredBoundary, .readinessBoundary].contains(request.caseID.measurement) else { throw RootNetworkSpikeFailure.protocolViolation }
                boundaryStarted = true
                do { try boundaryAssembly.accept(context) } catch { throw RootNetworkSpikeFailure.protocolViolation }
                networkSpikeReportBoundaryContext(.init(caseID: request.caseID, method: request.method, context: context))
            } else if message == .caseFinished {
                // A started but incomplete marker or boundary context fails the case; a preflight refusal sends none.
                guard !markerStarted || markerAssembly.result != nil else { throw RootNetworkSpikeFailure.protocolViolation }
                guard !boundaryStarted || boundaryAssembly.result != nil else { throw RootNetworkSpikeFailure.protocolViolation }
                return
            }
        }
    }

    func verifyBaseline() throws {
        guard state.phase == .ready else { throw RootNetworkSpikeFailure.protocolViolation }
        try NetworkSpikeWorkerMessage.baselineRequest.frame().write(to: descriptor)
        guard case .baseline(let current) = try receive(), current == state.ledger.manifest.baseline else {
            throw RootNetworkSpikeFailure.baseline
        }
    }

    func verifyRestored() throws {
        guard closed else { throw RootNetworkSpikeFailure.worker }
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        repeat {
            if try RootNetworkSpikeBaseline.capture(nonce: file.nonce) == state.ledger.manifest.baseline { return }
            Thread.sleep(forTimeInterval: 0.1)
        } while ContinuousClock.now < deadline
        throw RootNetworkSpikeFailure.baseline
    }

    func stop() throws {
        state.beginShutdown()
        if let peerTool {
            _ = try peerTool.stop(grace: .seconds(2))
            guard try peerTool.poll() != nil else { throw RootNetworkSpikeFailure.worker }
            self.peerTool = nil
        }
        if closed { return }
        if let outcome = try child.poll() {
            workerOutcome = outcome; closed = true; return
        }
        if workerFailure != nil {
            // The failure frame precedes the worker's ordinary exit. Give that
            // exit a bounded chance to be reaped without replacing it by SIGTERM.
            let deadline = ContinuousClock.now.advanced(by: .seconds(1))
            while ContinuousClock.now < deadline {
                if let outcome = try child.poll() {
                    workerOutcome = outcome; closed = true; return
                }
                Thread.sleep(forTimeInterval: 0.01)
            }
        }
        // Let a bounded in-flight syscall finish and persist its outcome
        // before asking the child to exit on a cooperative interruption.
        if case .awaitingApplied = state.phase { _ = try? receive() }
        if case .awaitingConfigured = state.phase { _ = try? receive() }
        if case .awaitingRemoval = state.phase { _ = try? receive() }
        do {
            try NetworkSpikeWorkerMessage.finish.frame().write(to: descriptor)
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while ContinuousClock.now < deadline {
                var input = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
                let ready = poll(&input, 1, 50)
                if ready < 0 && errno == EINTR { continue }
                guard ready >= 0 else { throw RootNetworkSpikeFailure.worker }
                if ready > 0 {
                    if input.revents & Int16(POLLHUP) != 0 && input.revents & Int16(POLLIN) == 0 { break }
                    do {
                        _ = try receive(seconds: 1)
                        if state.phase == .finished {
                            // The worker may exit right after `finished`; no
                            // socket option can be set on its closed channel.
                            try LaneMessage.requireEnd(from: descriptor, deadline: .now.advanced(by: .seconds(1))); break
                        }
                    }
                    catch { shutdownProtocolFailed = true; break }
                }
                if try child.poll() != nil { break }
            }
        } catch { shutdownProtocolFailed = true }
        if shutdownProtocolFailed {
            let deadline = ContinuousClock.now.advanced(by: .milliseconds(250))
            while try child.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
        }
        if state.phase == .finished && !shutdownProtocolFailed {
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while try child.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
        }
        let outcome = try child.stop()
        guard try child.poll() != nil else { throw RootNetworkSpikeFailure.worker }
        closed = true
        workerOutcome = outcome
    }

    /// Reload the durable manifest even if an earlier save threw after rename.
    /// A still-running worker prevents any cleanup callback from being called.
    /// The report carries each result's pre-cleanup manifest phase.
    func cleanup(observe: (NetworkSpikeResource) -> NetworkSpikeResourceState,
                 remove: (NetworkSpikeResource) -> Bool) throws -> [NetworkSpikeCleanupResult] {
        try stop()
        let manifest = try file.load()
        var ledger = NetworkSpikeMutationLedger(manifest)
        let results = ledger.cleanup(observe: observe, remove: remove, save: file.save)
        lastCleanupManifest = manifest
        return results
    }
    private(set) var lastCleanupManifest: NetworkSpikeManifest?
}
#endif
