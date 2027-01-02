import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

@Suite("What keeps the helper from ending after an update")
struct HelperNothingToLoseTests {
    private func hasNoRecord(_ fixture: EngineFixture, _ lease: CreatedLease) -> Bool {
        do { return try fixture.journalEngine(lease) == nil } catch { return false }
    }

    @Test("a helper without leases has nothing to lose, also when it is paused")
    func idle() throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        #expect(coordinator.hasNothingToLose())
        #expect(try beginResult(coordinator).outcome == .complete)
        #expect(!coordinator.hasNothingToLose(), "the connection that removes the helper is still there")
        coordinator.connectionEnded(fixtureConnection)
        // The pause is in the journal.
        #expect(coordinator.hasNothingToLose())
    }

    @Test("a lease counts while its connection lives")
    func ownedLease() throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        _ = try createLease(coordinator, profileA, operationID(1))
        #expect(!coordinator.hasNothingToLose())
        coordinator.connectionEnded(fixtureConnection)
        #expect(coordinator.hasNothingToLose())
    }

    @Test("a removal that is not finished counts")
    func unfinishedRemoval() throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        let lease = try createLease(coordinator, profileA, operationID(1))
        sandbox.fileSystem.inject(.removeDirectory)
        #expect(errorCode(send(coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) != nil)
        coordinator.connectionEnded(fixtureConnection)
        #expect(!coordinator.hasNothingToLose())
        #expect(try recoverOutcome(send(coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .removed)
        #expect(coordinator.hasNothingToLose())
    }

    @Test("a journal that cannot be trusted counts")
    func degraded() throws {
        let sandbox = try LeaseStoreSandbox()
        try sandbox.prepareRoot()
        try sandbox.writeJournal("{")
        #expect(!sandbox.coordinator().hasNothingToLose())
    }

    @Test("an engine that has exited does not count, although its lease is still there")
    func exitedEngine() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        #expect(!fixture.supervisor.isIdle)
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(await eventually { fixture.supervisor.isIdle })
        #expect(!fixture.coordinator.hasNothingToLose(), "its app is still connected")
        fixture.coordinator.connectionEnded(fixtureConnection)
        #expect(fixture.coordinator.hasNothingToLose())
    }

    /// The app is gone, so the lease has no owner, but the engine still stops.
    @Test("an engine that still stops after its app is gone counts until its record is cleared")
    func stoppingEngine() async throws {
        // The test ends the runner; the kill must not come first.
        let fixture = try EngineFixture(stopTimeout: .seconds(600))
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        runner.obeysStop = false
        fixture.supervisor.stopEngines(startedBy: fixtureConnection)
        fixture.coordinator.connectionEnded(fixtureConnection)
        #expect(!fixture.coordinator.hasNothingToLose())
        // The last thing written is the journal without the engine. Nothing may
        // say idle while it is still to be written.
        let early = Locked(0)
        runner.end(.exited(0))
        #expect(await eventually {
            guard fixture.coordinator.hasNothingToLose() else { return false }
            if !hasNoRecord(fixture, lease) { early.update { $0 += 1 } }
            return true
        })
        #expect(early.value == 0)
    }

    @Test("an engine whose cleanup could not be recorded counts until a later one is")
    func keptRecord() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        fixture.sandbox.fileSystem.inject(.rename, times: .max)
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { !fixture.supervisor.hasActiveEngines })
        fixture.coordinator.connectionEnded(fixtureConnection)
        #expect(try fixture.journalEngine(lease) != nil, "control")
        #expect(!fixture.coordinator.hasNothingToLose())
        fixture.sandbox.fileSystem.clearFaults()
        // The first answer is the failure to try again, while the kept record
        // is being cleared. Any other refusal is a fault.
        #expect(await eventually {
            let body = send(fixture.coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))
            return errorCode(body) != .internalFailure && (try? recoverOutcome(body)) == .removed
        })
        fixture.coordinator.connectionEnded(fixtureConnection)
        #expect(await eventually { fixture.coordinator.hasNothingToLose() })
    }

    @Test("a start counts before its first journal record")
    func startBeforeItsRecord() throws {
        let probe = Locked<(() -> Void)?>(nil)
        let fixture = try EngineFixture(configure: { $0.leaseClaimProbe = { probe.value?() } })
        let lease = try fixture.lease(profileA, 1)
        // No owner, so only the engine itself can count.
        fixture.coordinator.connectionEnded(fixtureConnection)
        #expect(fixture.coordinator.hasNothingToLose())
        var seen: [Bool] = []
        probe.set {
            seen.append(fixture.supervisor.isIdle)
            seen.append(fixture.coordinator.hasNothingToLose())
            #expect(hasNoRecord(fixture, lease), "control: no record yet")
        }
        _ = try fixture.start(lease, profileA, attempt(1))
        #expect(seen == [false, false])
        probe.set(nil)
        fixture.supervisor.stopEngines(startedBy: fixtureConnection)
    }
}
