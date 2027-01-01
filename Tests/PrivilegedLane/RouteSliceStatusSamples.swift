#if DEBUG
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import PrivilegedLaneProtocol
import VPNCore

/// Measurement 18: the timed `engine.status` exchanges of one production-
/// readiness case, and their reduction to the grader's status samples,
/// pinned to one lease, attempt, interface and DNS plan.
final class RouteSliceStatusSampleLog: @unchecked Sendable {
    struct Record: Equatable {
        let leaseID: LeaseID
        let attemptID: AttemptID
        let forwardedAt: Int64
        let repliedAt: Int64
        /// Nil when the helper answered with a failure.
        let reply: Reply?
    }
    struct Reply: Equatable {
        let up: Bool
        let interface: String?
        let dns: EngineNetworkReport.DNSState?
        let plan: EngineNetworkReport.DNSPlan?
    }

    private let lock = NSLock()
    private var records: [Record] = []
    /// Set when an exchange could not be typed; the case cannot grade.
    private var unreadable = false

    func observe(_ exchange: RelayExchange) {
        guard exchange.operation == .engineStatus else { return }
        guard let leaseID = exchange.leaseID, let attemptID = exchange.attemptID,
              let response = try? WireEnvelopeCodec.decodeResponseFrame(exchange.reply),
              response.operation == .engineStatus, response.requestID == exchange.requestID else {
            lock.withLock { unreadable = true }
            return
        }
        var reply: Reply?
        if case .success(let result) = response.body {
            guard let status = try? ResultPayloadDecoders.decodeEngineStatus(
                result, routeSlice: true, openVPN: PrivilegedIPCWireContract.hasOpenVPN(response.protocolVersion)) else {
                lock.withLock { unreadable = true }
                return
            }
            reply = Reply(up: status.engineState == .up, interface: status.interfaceName?.rawValue,
                          dns: status.network?.dns, plan: status.network?.dnsPlan)
        }
        let record = Record(leaseID: leaseID, attemptID: attemptID, forwardedAt: exchange.forwardedAt,
                            repliedAt: exchange.repliedAt, reply: reply)
        lock.withLock { records.append(record) }
    }

    var snapshot: (records: [Record], unreadable: Bool) { lock.withLock { (records, unreadable) } }

    enum Refusal: String, Error, Equatable {
        case unreadable, empty, otherAttempt, refused, notUp, otherInterface, planChanged, overlapping
    }

    /// The grader's samples for `leaseID` and `attemptID` on `interface`.
    /// Any exchange for another lease or attempt (a reconnect), a refused
    /// reply, a report that is not up on the interface, a change of DNS plan
    /// once configured, or overlapping exchanges refuses the whole case.
    static func samples(_ records: [Record], unreadable: Bool, leaseID: LeaseID, attemptID: AttemptID,
                        interface: String) -> Result<[NetworkSpikeProductionReadiness.StatusSample], Refusal> {
        guard !unreadable else { return .failure(.unreadable) }
        guard !records.isEmpty else { return .failure(.empty) }
        var samples: [NetworkSpikeProductionReadiness.StatusSample] = []
        var plan: EngineNetworkReport.DNSPlan?
        var previousEnd: Int64?
        for record in records {
            guard record.leaseID == leaseID, record.attemptID == attemptID else { return .failure(.otherAttempt) }
            guard let reply = record.reply else { return .failure(.refused) }
            guard reply.up else { return .failure(.notUp) }
            guard reply.interface == interface else { return .failure(.otherInterface) }
            guard record.forwardedAt <= record.repliedAt, previousEnd.map({ $0 <= record.forwardedAt }) ?? true else {
                return .failure(.overlapping)
            }
            previousEnd = record.repliedAt
            let configured = reply.dns == .configured
            if configured {
                guard let current = reply.plan, plan.map({ $0 == current }) ?? true else { return .failure(.planChanged) }
                plan = current
            }
            samples.append(.init(start: record.forwardedAt, end: record.repliedAt, configured: configured))
        }
        return .success(samples)
    }

    /// The up observation window: exchanges from the first up reply on
    /// `interface` through those replied by `frozenAt` (the observation's
    /// end, before disconnect; nil while it is still live). Earlier startup
    /// replies and later teardown replies are outside it; everything in
    /// between is kept, so a drop inside the window still refuses.
    static func observationWindow(_ records: [Record], interface: String, frozenAt: Int64?) -> [Record]? {
        let kept = frozenAt.map { end in records.filter { $0.repliedAt <= end } } ?? records
        guard let first = kept.firstIndex(where: { $0.reply?.up == true && $0.reply?.interface == interface }) else { return nil }
        return Array(kept[first...])
    }

    static func selfTest() throws {
        struct Failed: Error {}
        let lease = LeaseID(rawValue: "cccccccc-cccc-4ccc-8ccc-cccccccccccc")!
        let other = LeaseID(rawValue: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")!
        let attempt = AttemptID(rawValue: "dddddddd-dddd-4ddd-8ddd-dddddddddddd")!
        let plan = try EngineNetworkReport.DNSPlan(servers: [IPAddressLiteral(rawValue: "192.0.2.53")!], matchDomainCount: 1,
                                                   skippedServers: [])
        let otherPlan = try EngineNetworkReport.DNSPlan(servers: [IPAddressLiteral(rawValue: "192.0.2.54")!],
                                                        matchDomainCount: 1, skippedServers: [])
        func record(_ at: Int64, lease: LeaseID = lease, dns: EngineNetworkReport.DNSState? = .publicationHeld,
                    plan chosen: EngineNetworkReport.DNSPlan? = nil, up: Bool = true, interface: String = "utun9",
                    refused: Bool = false) -> Record {
            Record(leaseID: lease, attemptID: attempt, forwardedAt: at, repliedAt: at + 2_000,
                   reply: refused ? nil : Reply(up: up, interface: interface, dns: dns,
                                                plan: chosen ?? (dns == .configured ? plan : nil)))
        }
        func grade(_ records: [Record], unreadable: Bool = false) -> Result<[NetworkSpikeProductionReadiness.StatusSample], Refusal> {
            samples(records, unreadable: unreadable, leaseID: lease, attemptID: attempt, interface: "utun9")
        }
        let good = [record(0), record(10_000), record(20_000, dns: .configured), record(30_000, dns: .configured)]
        guard case .success(let pinned) = grade(good), pinned.map(\.configured) == [false, false, true, true],
              pinned[2].start == 20_000, pinned[2].end == 22_000 else { throw Failed() }
        let refusals: [([Record], Bool, Refusal)] = [
            (good, true, .unreadable),
            ([], false, .empty),
            (good + [record(40_000, lease: other)], false, .otherAttempt),
            (good + [record(40_000, refused: true)], false, .refused),
            (good + [record(40_000, up: false)], false, .notUp),
            (good + [record(40_000, interface: "utun10")], false, .otherInterface),
            (good + [record(40_000, dns: .configured, plan: otherPlan)], false, .planChanged),
            (good + [record(31_000)], false, .overlapping),
        ]
        for (records, unreadable, refusal) in refusals {
            guard case .failure(refusal) = grade(records, unreadable: unreadable) else { throw Failed() }
        }
        // The window drops startup and teardown replies only.
        let startup = record(-10_000, up: false, interface: "")
        let teardown = record(50_000, up: false)
        func windowed(_ records: [Record], frozenAt: Int64?) -> Result<[NetworkSpikeProductionReadiness.StatusSample], Refusal>? {
            observationWindow(records, interface: "utun9", frozenAt: frozenAt).map { grade($0) }
        }
        guard case .success(let kept)? = windowed([startup] + good + [teardown], frozenAt: 40_000), kept.count == good.count,
              case .failure(.notUp)? = windowed([startup] + good + [teardown], frozenAt: nil),
              case .failure(.notUp)? = windowed([startup] + good + [record(35_000, up: false), teardown], frozenAt: 40_000),
              case .failure(.notUp)? = windowed(good + [record(40_000, up: false)], frozenAt: 42_000),
              windowed([startup], frozenAt: nil) == nil,
              windowed(good, frozenAt: 1_000) == nil else { throw Failed() }
    }
}
#endif
