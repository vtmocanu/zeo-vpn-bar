#if ZEOVPN_ROUTE_SLICE
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
import VPNRuntime
@testable import OpenConnectEngine

// Route slice S6b: the session carries the helper's route report to the
// runtime, as events and as a snapshot read without waiting.

private func report(installed: Int, retained: Int = 1, failure: EngineNetworkReport.Failure? = nil) throws -> EngineNetworkReport {
    try EngineNetworkReport(installedRouteCount: installed, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: retained,
                            skipped: [], skippedOverflow: 0, dnsServersNotApplied: 1, dnsDomainsNotApplied: 0, failure: failure)
}

private func upStatus(_ network: EngineNetworkReport?) throws -> EngineStatusResult {
    let metadata = try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: IPAddressLiteral(rawValue: "192.0.2.2")!, netmask: IPAddressLiteral(rawValue: "255.255.255.255")!),
        ipv6: nil, mtu: 1_400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [],
        ipv4SplitInclude: [], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
        gatewayAddress: IPAddressLiteral(rawValue: "192.0.2.1")!, overflow: [])
    return try EngineStatusResult(engineState: .up, interfaceName: TunnelInterfaceName(rawValue: "utun256"), metadata: metadata,
                                  exitReason: nil, diagnostics: [], network: network)
}

private func saysStarting(_ outcome: EngineCallOutcome<DNSApproveResult>) -> Bool { if case .success(.starting) = outcome { true } else { false } }

private func index(_ events: [EngineEventKind], _ match: (EngineEventKind) -> Bool) -> Int? { events.firstIndex(where: match) }

@Suite("Route slice: session route report", .serialized, .timeLimit(.minutes(1)))
struct RouteSliceSessionTests {
    @Test("an up status reports before tunnelUp, once per distinct report")
    func reportBeforeUp() async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        let first = try report(installed: 2)
        await service.setStatus(try upStatus(first))
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        do {
            try #require(await eventually { world.recorder.kinds.contains { if case .tunnelUp = $0 { true } else { false } } })
            let events = world.recorder.kinds
            let reported = try #require(index(events) { $0 == .networkReported(first) })
            let up = try #require(index(events) { if case .tunnelUp = $0 { true } else { false } })
            #expect(reported < up)
            let calls = await service.statusCalls
            #expect(await eventually { await service.statusCalls >= calls + 2 })
            #expect(world.recorder.kinds.filter { $0 == .networkReported(first) }.count == 1)
            // A changed report (a DNS-only reconnect, for example) is emitted again.
            let changed = try EngineNetworkReport(installedRouteCount: 2, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: 1,
                                                  skipped: [], skippedOverflow: 0, dnsServersNotApplied: 2, dnsDomainsNotApplied: 0, failure: nil)
            await service.setStatus(try upStatus(changed))
            #expect(await eventually { world.recorder.kinds.contains(.networkReported(changed)) })
            #expect(world.session.networkSnapshot == EngineNetworkSnapshot(engineStartSent: true, report: changed))
            try await world.close()
        } catch {
            try await world.close()
            throw error
        }
    }

    @Test("a status that was asked for between two yeses to the same proposal counts for the first one only")
    func lateStatusOfTheFirstYes() async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        let one = NamesAnswerID(), two = NamesAnswerID(), digest = try #require(DNSProposalDigest(rawValue: String(repeating: "a", count: 64)))
        await service.setStatus(try upStatus(try report(installed: 2)))
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        do {
            try #require(await eventually { world.recorder.kinds.contains { if case .tunnelUp = $0 { true } else { false } } })
            // One status from before the first yes, then one from after it.
            await service.holdNextStatus()
            try #require(await eventually { await service.isHoldingStatus })
            #expect(saysStarting(await world.session.approveNames(digest, answer: one)))
            await service.holdNextStatus()
            await service.releaseStatus()
            try #require(await eventually { await service.isHoldingStatus })
            #expect(!world.recorder.kinds.contains(.namesAnswerReported(one)))
            #expect(saysStarting(await world.session.approveNames(digest, answer: two)))
            await service.holdNextStatus()
            await service.releaseStatus()
            // The third one is held, so nothing newer can be told meanwhile.
            try #require(await eventually { await service.isHoldingStatus })
            try #require(await eventually { world.recorder.kinds.contains(.namesAnswerReported(one)) })
            #expect(!world.recorder.kinds.contains(.namesAnswerReported(two)))
            await service.releaseStatus()
            #expect(await eventually { world.recorder.kinds.contains(.namesAnswerReported(two)) })
            try await world.close()
        } catch {
            await service.releaseStatus()
            try await world.close()
            throw error
        }
    }

    @Test("only a status that was asked for after the answer to a yes counts as newer than it, also when nothing in it changed")
    func namesAnswer() async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        let before = try report(installed: 2), one = NamesAnswerID(), two = NamesAnswerID(), digest = try #require(DNSProposalDigest(rawValue: String(repeating: "a", count: 64)))
        await service.setStatus(try upStatus(before))
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        do {
            try #require(await eventually { world.recorder.kinds.contains { if case .tunnelUp = $0 { true } else { false } } })
            await service.holdNextStatus()
            try #require(await eventually { await service.isHoldingStatus })
            #expect(saysStarting(await world.session.approveNames(digest, answer: one)))
            let after = try report(installed: 3)
            await service.setStatus(try upStatus(after))
            await service.releaseStatus()
            try #require(await eventually { world.recorder.kinds.contains(.namesAnswerReported(one)) })
            let events = world.recorder.kinds
            let changed = try #require(index(events) { $0 == .networkReported(after) })
            #expect(try #require(index(events) { $0 == .namesAnswerReported(one) }) > changed)
            // The same proposal once more, and the report stays as it is.
            #expect(saysStarting(await world.session.approveNames(digest, answer: two)))
            #expect(await eventually { world.recorder.kinds.contains(.namesAnswerReported(two)) })
            #expect(world.recorder.kinds.filter { $0 == .namesAnswerReported(one) }.count == 1)
            #expect(world.recorder.kinds.filter { $0 == .networkReported(after) }.count == 1)
            try await world.close()
        } catch {
            await service.releaseStatus()
            try await world.close()
            throw error
        }
    }

    @Test("an exit reports its final facts before the failure, which names the route failure")
    func reportBeforeFailure() async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        let final = try report(installed: 0, retained: 0, failure: .changed)
        await service.setStatus(try EngineStatusResult(engineState: .exited, interfaceName: nil, metadata: nil, exitReason: .networkApplyFailed,
                                                       diagnostics: [], network: final))
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.failed(.networkApplyFailed)) })
        let events = world.recorder.kinds
        let reported = try #require(index(events) { $0 == .networkReported(final) })
        let failed = try #require(index(events) { $0 == .failed(.networkApplyFailed) })
        #expect(reported < failed)
        #expect(world.session.networkSnapshot.report == final)
        try await world.close()
    }

    @Test("a user stop records the final report from the stop's status reads, without an event")
    func userStop() async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        let live = try report(installed: 2)
        await service.setStatus(try upStatus(live))
        let final = try report(installed: 2, retained: 0)
        await service.setStoppedNetwork(final)
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.networkReported(live)) })
        await world.session.stop()
        #expect(world.session.networkSnapshot == EngineNetworkSnapshot(engineStartSent: true, report: final))
        try await world.close()
    }

    @Test("a helper that reports stopping on its own ends the poll; the stop's status reads supply the final report")
    func helperStopping() async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        let live = try report(installed: 2)
        await service.setStatus(try upStatus(live))
        let final = try report(installed: 2, retained: 0)
        await service.setStoppedNetwork(final)
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains { if case .tunnelUp = $0 { true } else { false } } })
        // up → stopping: the poll emits helperStopped and returns.
        await service.setStatus(try EngineStatusResult(engineState: .stopping, interfaceName: nil, metadata: nil, exitReason: nil,
                                                       diagnostics: [], network: live))
        #expect(await eventually { world.recorder.kinds.contains(.failed(.helperStopped)) })
        #expect(world.session.networkSnapshot.report == live)
        // The runtime then stops the session: stopping → exited, read by stopEngine.
        await world.session.stop()
        #expect(world.session.networkSnapshot == EngineNetworkSnapshot(engineStartSent: true, report: final))
        try await world.close()
    }

    @Test("a busy refusal at start keeps its own reason")
    func busyRefusal() async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        await service.failStart(.protocolError(.routeSliceBusy))
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.failed(.routeSliceBusy)) })
        try await world.close()
    }

    @Test("a start whose reply failed still counts as sent, with no report inferred")
    func startSent() async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        await service.failStart(.unavailable)
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.failed(.helperStopped)) })
        #expect(world.session.networkSnapshot == EngineNetworkSnapshot(engineStartSent: true, report: nil))
        try await world.close()
    }
}
#endif
