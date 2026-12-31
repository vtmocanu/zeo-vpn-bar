import Foundation
import PrivilegedIPC
import Testing
import VPNCore
import VPNRuntime
@testable import OpenConnectEngine

@Suite("OpenConnect session: helper status, mappings and stop", .serialized, .timeLimit(.minutes(1)))
struct TunnelStatusTests {
    @Test(arguments: EngineExitReason.allCases)
    func everyWireExitEndsTheSessionWithItsFrozenReason(_ reason: EngineExitReason) async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        await service.setStatus(try EngineStatusResult(engineState: .exited, interfaceName: nil, metadata: nil, exitReason: reason, diagnostics: []))
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        let expected = try #require(EngineFailureReason(rawValue: reason.rawValue))
        #expect(await eventually { world.recorder.kinds.contains(.failed(expected)) })
        try await world.close()
    }

    @Test func nullExitWithoutOurStopIsEngineExited() async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        await service.setStatus(try EngineStatusResult(engineState: .exited, interfaceName: nil, metadata: nil, exitReason: nil, diagnostics: []))
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.failed(.engineExited)) })
        try await world.close()
    }

    @Test func requestedStopWaitsForExitedAndNullReasonEmitsNoFailure() async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.tunnelUp(interfaceName: .init(rawValue: "utun256")!)) })
        await service.delayStop(statusCalls: 3)
        let before = await service.statusCalls
        await world.session.stop()
        #expect(await service.statusCalls >= before + 4)
        #expect(await service.stops == 1)
        #expect(!world.recorder.kinds.contains { if case .failed = $0 { true } else { false } })
        try await world.close()
        #expect(await service.stops == 1)
    }

    @Test func stopDuringAnInFlightHelperStartCompensatesExactlyOnce() async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        await service.pauseStart()
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        let start = Task { await world.start() }
        defer { Task { await service.resumeStart(); await world.session.stop() } }
        try #require(await eventually { await service.starts == 1 })
        let stop = Task { await world.session.stop() }
        try #require(await eventually { await world.session.cancellationRequested })
        await service.resumeStart()
        await start.value
        await stop.value
        #expect(await service.starts == 1)
        #expect(await service.stops == 1)
        #expect(!world.recorder.kinds.contains { if case .tunnelUp = $0 { true } else { false } })
        try await world.close()
    }

    @Test func metadataPrecedesTheFirstTunnelUpFromAnUpStatus() async throws {
        let fixture = try DriverFixture.shared.get()
        let world = try await SessionWorld.make(launcher: fixture.scripted)
        await world.start()
        do {
            try #require(await eventually { world.recorder.kinds.contains { if case .tunnelUp = $0 { true } else { false } } })
            let events = world.recorder.kinds
            let up = try #require(events.firstIndex { if case .tunnelUp = $0 { true } else { false } })
            let metadata = try #require(events.firstIndex { if case .metadataReceived = $0 { true } else { false } })
            #expect(metadata < up)
            #expect(events.filter { if case .tunnelUp = $0 { true } else { false } }.count == 1)
            try await world.close()
        } catch {
            try await world.close()
            throw error
        }
    }

    @Test func duplicateStatusIsQuietAndReconnectRecoveryPublishesMetadataAgain() async throws {
        let fixture = try DriverFixture.shared.get()
        let world = try await SessionWorld.make(launcher: fixture.scripted)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains { if case .metadataReceived = $0 { true } else { false } } })
        let initial = try #require(world.recorder.kinds.compactMap { if case .metadataReceived(let m) = $0 { m } else { nil } }.first)
        #expect(await eventually { await world.service.statusCalls >= 3 })
        #expect(world.recorder.kinds.filter { if case .metadataReceived = $0 { true } else { false } }.count == 1)
        let line = EngineDiagnosticLine(rawValue: "helper diagnostic")!
        await world.service.setStatus(try EngineStatusResult(engineState: .reconnecting, interfaceName: .init(rawValue: "utun256"), metadata: initial, exitReason: nil, diagnostics: [line]))
        #expect(await eventually { world.recorder.kinds.contains(.reconnecting) })
        let atReconnect = await world.service.statusCalls
        #expect(await eventually { await world.service.statusCalls >= atReconnect + 2 })
        #expect(world.recorder.kinds.filter { $0 == .reconnecting }.count == 1)
        #expect(world.recorder.kinds.filter { if case .diagnosticsUpdated(let d) = $0 { d.lines == [line] } else { false } }.count == 1)
        await world.service.setStatus(try EngineStatusResult(engineState: .up, interfaceName: .init(rawValue: "utun256"), metadata: initial, exitReason: nil, diagnostics: [line]))
        #expect(await eventually { world.recorder.kinds.filter { if case .metadataReceived = $0 { true } else { false } }.count == 2 })
        #expect(world.recorder.kinds.filter { if case .tunnelUp = $0 { true } else { false } }.count == 1)
        try await world.close()
    }

    @Test(arguments: [
        (HelperFailure.unavailable, EngineFailureReason.helperStopped),
        (.malformedResponse, .engineCrashed), (.requestIDMismatch, .engineCrashed),
        (.protocolError(.internalFailure), .launchFailed),
    ])
    func helperStartFailureCannotBecomeAConnectedTunnel(_ failure: HelperFailure, _ expected: EngineFailureReason) async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        await service.failStart(failure)
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.failed(expected)) })
        #expect(!world.recorder.kinds.contains { if case .tunnelUp = $0 { true } else { false } })
        try await world.close()
    }

    @Test(arguments: [
        (HelperFailure.unavailable, EngineFailureReason.helperStopped),
        (.malformedResponse, .engineCrashed), (.requestIDMismatch, .engineCrashed),
        (.protocolError(.internalFailure), .helperStopped),
    ])
    func statusErrorsEndTheAttemptWithClosedReasons(_ failure: HelperFailure, _ expected: EngineFailureReason) async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        await service.failStatus(failure)
        let world = try await SessionWorld.make(launcher: fixture.scripted, service: service)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.failed(expected)) })
        try await world.close()
    }

    @Test func helperDiagnosticsKeepTheCombinedRingAtSixteenLines() async throws {
        let fixture = try DriverFixture.shared.get()
        let service = EngineRecorder()
        let world = try await SessionWorld.make(launcher: fixture.scripted, group: "diagnostic-burst", service: service)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains { if case .metadataReceived = $0 { true } else { false } } })
        let metadata = try #require(world.recorder.kinds.compactMap { if case .metadataReceived(let m) = $0 { m } else { nil } }.first)
        let lines = (1...16).map { EngineDiagnosticLine(rawValue: "tunnel diagnostic \($0)")! }
        await service.setStatus(try EngineStatusResult(engineState: .up, interfaceName: .init(rawValue: "utun256"), metadata: metadata, exitReason: nil, diagnostics: lines))
        #expect(await eventually { world.recorder.kinds.contains { if case .diagnosticsUpdated(let d) = $0 { d.lines == lines && d.helperWindow == lines } else { false } } })
        #expect(world.recorder.kinds.allSatisfy { if case .diagnosticsUpdated(let d) = $0 { d.lines.count <= 16 } else { true } })
        // The count alone is news; at its highest value it is no count.
        for (sent, seen) in [(20, 20), (21, 21), (EngineWireLimits.diagnosticsMaximumCount, nil)] as [(UInt64, UInt64?)] {
            await service.setStatus(try EngineStatusResult(engineState: .up, interfaceName: .init(rawValue: "utun256"), metadata: metadata,
                                                           exitReason: nil, diagnostics: lines, diagnosticsAppended: sent))
            #expect(await eventually {
                if case .diagnosticsUpdated(let d)? = world.recorder.kinds.last(where: { if case .diagnosticsUpdated = $0 { true } else { false } }) {
                    d.helperAppended == seen && d.helperWindow == lines
                } else { false }
            })
        }
        try await world.close()
    }
}
