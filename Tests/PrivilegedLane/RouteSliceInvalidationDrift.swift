#if DEBUG && ZEOVPN_ROUTE_SLICE
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import VPNCore
@testable import ZeoVPNHelperCore

/// Measurement 18c's fault and what the watch learned, shared between the
/// journey's thread and the prober's stop rule.
final class RouteSliceDriftFault: @unchecked Sendable {
    private let lock = NSLock()
    private var fault: ClosedRange<Int64>?
    private var changedEnd: Int64?

    func set(_ interval: ClosedRange<Int64>) { lock.withLock { if fault == nil { fault = interval } } }
    func changed(at end: Int64) { lock.withLock { if changedEnd == nil { changedEnd = end } } }
    var interval: ClosedRange<Int64>? { lock.withLock { fault } }

    /// Probing ends a tail after the first non-configured sample, or at the deadline.
    func stopAt() -> Int64? {
        lock.withLock {
            guard let fault else { return nil }
            let (deadline, overflow) = fault.lowerBound.addingReportingOverflow(NetworkSpikeInvalidationDrift.deadline)
            let limit = overflow ? Int64.max : deadline
            guard let changedEnd else { return limit }
            let (tail, tailOverflow) = changedEnd.addingReportingOverflow(NetworkSpikeInvalidationDrift.tail)
            return min(limit, tailOverflow ? .max : tail)
        }
    }

    static func selfTest() throws {
        struct Failed: Error {}
        let fault = RouteSliceDriftFault()
        guard fault.stopAt() == nil else { throw Failed() }
        fault.set(1_000...2_000)
        fault.set(5_000...6_000)
        guard fault.interval == 1_000...2_000, fault.stopAt() == 1_000 + NetworkSpikeInvalidationDrift.deadline else { throw Failed() }
        fault.changed(at: 3_000)
        fault.changed(at: 9_000)
        guard fault.stopAt() == 3_000 + NetworkSpikeInvalidationDrift.tail else { throw Failed() }
        let late = RouteSliceDriftFault()
        late.set(0...1)
        late.changed(at: NetworkSpikeInvalidationDrift.deadline)
        guard late.stopAt() == NetworkSpikeInvalidationDrift.deadline else { throw Failed() }
    }
}

/// `invalidation-drift-<api>`, measurement 18c: an observation. The case
/// connects with the fixture's DNS as the readiness case does, waits for C,
/// then removes exactly the publication's own key (D3c's readback-drift
/// fault, its exact-key checks first), probes from just after the fault and
/// watches the status samples until the first non-configured one plus a
/// tail, or the deadline. Its report gives the latency bracket and where the
/// probes' physical questions fall; neither sets a verdict. Cleanup and
/// D3c's teardown checks still fail the run.
func rootRouteSliceInvalidationDrift(method: NetworkSpikeMethod, identity: InvokingIdentity, policy: RouteSliceQuiescence.Policy)
    throws -> RouteSliceReadinessBatch.Case {
    guard RouteSliceReadinessEntry.enabled else { throw GuardFailure.executableUnsafe }
    let evidence = try RootDNSEvidence()
    let protected = try evidence.requireBaseline()
    let observation = RouteSliceReadinessObservation()
    let fault = RouteSliceDriftFault()
    let owner = try RouteSliceReadinessProber.freshNonce()
    let egressCase = RouteSliceReadinessEgressCase(method: method, identity: identity, owner: owner, policy: policy,
                                                   caseName: "invalidation-drift-" + method.rawValue)
    let prober = RouteSliceReadinessProber(method: method, identity: identity, owner: owner, follow: .until { fault.stopAt() },
                                           register: { nonce in
                                               guard let egress = egressCase.egress else { throw RootNetworkSpikeFailure.worker }
                                               try egress.track(nonce)
                                           })
    let caseName = "invalidation-drift-" + method.rawValue
    var journey = RootRouteSliceJourney(caseName: caseName, passReason: nil, splitIncludes: [RootDNSFixture.include],
        afterUp: { interface, root, pid, uid in
            observation.up(at: RelayExchange.now(), interface: interface)
            egressCase.tunnelIndex = if_nametoindex(interface)
            var boundary: Int64?
            let configuredBy = RelayExchange.now() + 30_000_000
            while boundary == nil, RelayExchange.now() < configuredBy {
                boundary = observation.configuredAt()
                if boundary == nil { Thread.sleep(forTimeInterval: 0.01) }
            }
            guard boundary != nil else { observation.freeze(at: RelayExchange.now()); observation.refuse("not-configured"); return }
            // D3c's exact-key checks, then the removal of only that key.
            let publication = try RootDNSEvidence.publication(root, interface: interface, pid: pid, uid: uid)
            try evidence.requireOnlyKey(publication)
            guard try RootDNSEvidence.guardObservation(publication.guardRoute) == .matching else { throw rootDNSFailure(.guardMismatch) }
            try RootDNSEvidence.requireTunnelRoute(interface)
            guard try RootDNSEvidence.publication(root, interface: interface, pid: pid, uid: uid) == publication else {
                throw rootDNSFailure(.publication)
            }
            let before = RelayExchange.now()
            try evidence.removeOnly(publication)
            let removed = before...RelayExchange.now()
            fault.set(removed)
            prober.start()
            // The watch: the first non-configured sample after the fault,
            // then probing runs its tail; or the deadline.
            while let stop = fault.stopAt(), RelayExchange.now() < stop {
                if case .success(let samples) = observation.samples(),
                   let end = NetworkSpikeInvalidationDrift.latency(samples: samples, fault: removed).end {
                    fault.changed(at: end)
                }
                Thread.sleep(forTimeInterval: 0.01)
            }
            guard prober.join() else { observation.freeze(at: RelayExchange.now()); observation.refuse("prober-stuck"); return }
            observation.freeze(at: RelayExchange.now())
        },
        afterTeardown: { root in
            egressCase.end()
            try evidence.requireAbsent(.residue)
            try RootRouteSliceEvidence.requireEngineFree(root)
            guard RootRouteSliceEvidence.protected(try RootRouteSliceEvidence.routes()) == protected else {
                throw RouteSliceCaseFailure.foreignChanged
            }
        })
    journey.fixtureDNS = true
    journey.receipts = observation.receipts
    journey.gradeReceiptFaults = true
    journey.statusSampling = true
    journey.observeExchange = { observation.log.observe($0) }
    let prepare: () throws -> Void = {
        if let reason = egressCase.begin() {
            report(caseName, "inconclusive", reason)
            throw RouteSliceMultiFailure.inconclusive
        }
    }

    // Observational: reports and never throws; `salvage` marks a failed journey.
    let observe: (_ salvage: Bool) -> Void = { salvage in
        var incomplete: [String] = salvage ? ["journey-failed"] : []
        if let refusal = observation.state.refusal { incomplete.append(refusal) }
        let probing = prober.result
        if let step = probing.failure { incomplete.append("prober-failed-" + step) }
        if probing.capped != false { incomplete.append("probing-capped") }
        guard let removed = fault.interval else {
            report(caseName, "drift-inconclusive", (incomplete + ["no-fault"]).joined(separator: "+"))
            return
        }
        // A status refusal leaves timing unknown; the capture still counts.
        var samples: [NetworkSpikeProductionReadiness.StatusSample]?
        switch observation.samples() {
        case .success(let value): samples = value
        case .failure(let refusal): incomplete.append("status-" + refusal.rawValue)
        }
        let egress = egressCase.evidence(probes: probing.lookups.map(\.nonce.label))
        if let failure = egress.failure { incomplete.append("egress-" + failure) }
        if !egress.egress.covered { incomplete.append("egress-uncovered") }
        if !(egress.controls.unmatched && egress.controls.unpublished) { incomplete.append("controls") }
        let observed = NetworkSpikeInvalidationDrift.observe(samples: samples, fault: removed,
                                                             probes: probing.lookups.map {
                                                                 .init(packets: egress.packets[$0.nonce.label] ?? [],
                                                                       untimed: egress.untimed[$0.nonce.label] ?? 0)
                                                             },
                                                             clockVerified: egress.clockVerified)
        let latency: String
        switch observed.latency {
        case .bracket(let range): latency = "latency-\(range.lowerBound)-\(range.upperBound)us"
        case .overlapsFault: latency = "latency-overlaps-fault"
        case .unobserved: latency = "latency-unobserved"
        case .unknown(let reason): latency = "latency-unknown-" + reason.rawValue
        }
        // The state shown by the very reply the latency used.
        let state = observed.changed.flatMap { observation.record(for: $0) }
            .map { "first-" + ($0.reply?.dns.map { "\($0)" } ?? "refused") } ?? "first-none"
        report(caseName, "observed", ([latency, state, "probes-\(probing.lookups.count)"] + incomplete).joined(separator: "+"))
        // The pauses in the samples from the fault on, for diagnosis only.
        if let samples {
            let pauses = NetworkSpikeProductionReadiness.Pauses(samples.filter { $0.end >= removed.lowerBound })
            report(caseName, "coverage", "longest-pause-\(pauses.longest)+pauses-over-limit-\(pauses.overLimit)+skipped-ticks-"
                   + (probing.skippedTicks.map(String.init) ?? "unknown"))
        }
        let packets = observed.packets
        if packets.total > 0 {
            report(caseName, "drift-exposed", "probes-\(observed.exposedProbes)+inside-\(packets.inside)+crossing-\(packets.crossing)"
                   + "+after-\(packets.after)+before-\(packets.before)+untimed-\(packets.untimed)")
        }
    }
    return .init(prepare: prepare, journey: journey, stop: { let probes = prober.finish(); return egressCase.finish() && probes },
                 grade: { observe(false) }, salvage: { observe(true); return false })
}
#endif
