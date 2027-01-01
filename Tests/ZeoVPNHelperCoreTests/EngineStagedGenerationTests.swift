import Darwin
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// The staged runner generation an engine holds is released at its teardown,
// or once a journal record its teardown could not clear is. Doubles only.

@Suite("Helper: staged runner generations held by engines")
struct EngineStagedGenerationTests {
    /// Each engine holds the generation it was handed from staging until
    /// its teardown, whether it came up or was refused.
    @Test
    func anEngineHoldsItsGenerationUntilTeardown() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        #expect(fixture.harness.staging.heldGenerations == 1)
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.harness.staging.heldGenerations == 0)

        let refused = try fixture.lease(profileB, 2)
        fixture.harness.directory.lock.withLock {
            fixture.harness.directory.answers = Dictionary(uniqueKeysWithValues: LeaseJournalSnapshot.engineIdentities.map { ($0, .recordExists) })
        }
        _ = try fixture.start(refused, profileB, attempt(2))
        #expect(await eventually { fixture.state(refused, profileB, attempt(2)) == .exited })
        #expect(fixture.exitReason(refused, profileB, attempt(2)) == .some(.identityUnavailable))
        #expect(fixture.harness.staging.heldGenerations == 0)
    }

    /// A teardown whose journal clear fails keeps holding the generation;
    /// the later recovery that clears the record releases it.
    @Test
    func aGenerationStaysHeldUntilAFailedJournalClearIsRecovered() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        fixture.sandbox.fileSystem.inject(.rename, times: .max)
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(try fixture.journalEngine(lease) != nil)
        #expect(fixture.harness.staging.heldGenerations == 1)

        fixture.sandbox.fileSystem.clearFaults()
        // Removal answers a retryable failure while the journaled engine is
        // being torn down, then removes the lease.
        #expect(await eventually {
            let body = send(fixture.coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))
            guard case .success = body else { return false }
            return (try? removeOutcome(body)) == .removed
        })
        #expect(fixture.harness.staging.heldGenerations == 0)
    }

    /// A helper start with nothing journaled removes unheld generations at
    /// once.
    @Test
    func aCleanHelperStartRemovesUnheldGenerations() throws {
        let fixture = try EngineFixture()
        #expect(fixture.harness.staging.prunes == 1)
        #expect(fixture.harness.openVPNStaging.prunes == 1)
    }
}
