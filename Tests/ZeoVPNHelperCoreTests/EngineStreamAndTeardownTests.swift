import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// The runner's event stream, the teardown's sweep and quarantine, and the
// helper-initiated stops (lease removal, recovery, unregister, connection
// invalidation), as the desktop user with doubles for the root-only seams.

private func diagnostics(_ fixture: EngineFixture, _ lease: CreatedLease, _ profile: ProfileID, _ attemptID: AttemptID) -> [String] {
    guard case .success(let status) = fixture.status(lease, profile, attemptID) else { return [] }
    return status.diagnostics.map(\.rawValue)
}

@Suite("Helper: the tunnel runner's event stream")
struct EngineEventStreamTests {
    @Test
    func anAddressAnotherEngineHoldsIsInvalidMetadata() async throws {
        let fixture = try EngineFixture()
        let leaseA = try fixture.lease(profileA, 1)
        let leaseB = try fixture.lease(profileB, 2)
        _ = try await fixture.startUp(leaseA, profileA, attempt(1), address: "198.51.100.10")
        _ = try fixture.start(leaseB, profileB, attempt(2))
        let runner = try #require(await fixture.launchedRunner(1))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(ipv4: "198.51.100.10")))
        #expect(await eventually { fixture.state(leaseB, profileB, attempt(2)) == .exited })
        #expect(fixture.exitReason(leaseB, profileB, attempt(2)) == .some(.invalidMetadata))
        #expect(runner.exit == .signaled(SIGKILL))
        #expect(fixture.harness.interfaces.openedInterfaces[1].applied == nil, "nothing was applied")
        #expect(fixture.state(leaseA, profileA, attempt(1)) == .up)
    }

    @Test
    func anAddressOnAnotherInterfaceIsInvalidMetadata() async throws {
        let fixture = try EngineFixture()
        fixture.harness.addresses.lock.withLock {
            fixture.harness.addresses.addresses = [IPAddressLiteral(rawValue: "198.51.100.10")!]
        }
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(ipv4: "198.51.100.10")))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.invalidMetadata))
    }

    /// The gateway chooses the tunnel's address. With one of these it would
    /// receive traffic meant for a device of the user's own network.
    @Test(arguments: ["198.51.100.10", "2001:db8:7::10"])
    func anAddressOfADNSServerOrRouterIsInvalidMetadata(reserved: String) async throws {
        let fixture = try EngineFixture()
        fixture.harness.services.lock.withLock {
            fixture.harness.services.addressSet = [IPAddressLiteral(rawValue: reserved)!]
        }
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(ipv4: "198.51.100.10", ipv6: "2001:db8:7::10")))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.invalidMetadata))
        #expect(fixture.harness.interfaces.openedInterfaces.first?.applied == nil, "nothing was applied")
    }

    /// Only the addresses themselves are refused, not their network.
    @Test
    func anAddressBesideADNSServerIsApplied() async throws {
        let fixture = try EngineFixture()
        fixture.harness.services.lock.withLock {
            fixture.harness.services.addressSet = [IPAddressLiteral(rawValue: "198.51.100.1")!]
        }
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1), address: "198.51.100.10")
        #expect(fixture.state(lease, profileA, attempt(1)) == .up)
    }

    @Test(arguments: NetworkServiceAddresses.Unreadable.allCases)
    func unreadableNetworkSettingsEndTheEngineAndSayWhich(failure: NetworkServiceAddresses.Unreadable) async throws {
        let fixture = try EngineFixture()
        fixture.harness.services.lock.withLock { fixture.harness.services.failure = failure }
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata()))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.interfaceUnavailable))
        #expect(fixture.harness.interfaces.openedInterfaces.first?.applied == nil)
        #expect(diagnostics(fixture, lease, profileA, attempt(1)).contains(failure.diagnostic))
    }

    /// A12 item 8: A passes nothing yet (its interface-table read is held);
    /// B checks, reserves and comes up with the same address; A then finds
    /// B's reservation and ends. The address is applied once.
    @Test
    func twoEnginesNeverBothApplyOneAddress() async throws {
        let fixture = try EngineFixture()
        let gate = Gate()
        fixture.harness.addresses.lock.withLock { fixture.harness.addresses.firstReadGate = gate }
        let leaseA = try fixture.lease(profileA, 1)
        let leaseB = try fixture.lease(profileB, 2)
        _ = try fixture.start(leaseA, profileA, attempt(1))
        let runnerA = try #require(await fixture.launchedRunner(0))
        _ = await eventually { runnerA.sentCommands.contains("tunnelStart") }
        runnerA.push(.tlsConnected)
        runnerA.push(.up(try metadata(ipv4: "198.51.100.10")))
        #expect(await eventually { gate.hasWaiter })

        _ = try await fixture.startUp(leaseB, profileB, attempt(2), address: "198.51.100.10")
        gate.release()
        #expect(await eventually { fixture.state(leaseA, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(leaseA, profileA, attempt(1)) == .some(.invalidMetadata))
        let applied = fixture.harness.interfaces.openedInterfaces.compactMap { $0.applied?.ipv4 }
        #expect(applied == [IPAddressLiteral(rawValue: "198.51.100.10")!])
        #expect(fixture.state(leaseB, profileB, attempt(2)) == .up)
    }

    /// A12 item 8: a torn-down engine releases its addresses for the next.
    @Test
    func anExitedEnginesAddressIsFreeAgain() async throws {
        let fixture = try EngineFixture()
        let first = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(first, profileA, attempt(1), address: "198.51.100.10")
        _ = fixture.stop(first, profileA, attempt(1))
        #expect(await eventually { fixture.state(first, profileA, attempt(1)) == .exited })
        let second = try fixture.lease(profileB, 2)
        _ = try await fixture.startUp(second, profileB, attempt(2), address: "198.51.100.10")
        #expect(fixture.state(second, profileB, attempt(2)) == .up)
    }

    /// A12 item 11: an unreadable interface table fails the check.
    @Test
    func anUnreadableInterfaceTableEndsTheEngine() async throws {
        let fixture = try EngineFixture()
        fixture.harness.addresses.lock.withLock { fixture.harness.addresses.addresses = nil }
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata()))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.interfaceUnavailable))
        #expect(fixture.harness.interfaces.openedInterfaces.first?.applied == nil)
    }

    @Test
    func aFailedAddressApplicationIsInterfaceUnavailable() async throws {
        let fixture = try EngineFixture()
        let gate = Gate()
        fixture.harness.staging.lock.withLock { fixture.harness.staging.gate = gate }
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        gate.release()
        let runner = try #require(await fixture.launchedRunner())
        let interface = try #require(fixture.harness.interfaces.openedInterfaces.first)
        interface.applyFails = true
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata()))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.interfaceUnavailable))
    }

    @Test
    func aReconnectKeepingTheAddressReportsNewMetadata() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        runner.push(.reconnecting)
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .reconnecting })
        let changedDNS = try metadata(dns: ["198.51.100.54"])
        runner.push(.metadata(changedDNS))
        #expect(await eventually {
            guard case .success(let status) = fixture.status(lease, profileA, attempt(1)) else { return false }
            return status.engineState == .up && status.metadata == changedDNS
        })
        // Reported, not applied again.
        #expect(fixture.harness.interfaces.openedInterfaces.first?.applied?.ipv4 == IPAddressLiteral(rawValue: "198.51.100.10"))
    }

    @Test
    func aReconnectWithAnotherAddressIsIPChangedOnReconnect() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        runner.push(.reconnecting)
        runner.push(.metadata(try metadata(ipv4: "198.51.100.99")))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.ipChangedOnReconnect))
        #expect(runner.exit == .signaled(SIGKILL))
    }

    /// Sixteen reconnect cycles within the window are allowed; the
    /// seventeenth, with no clock advance, is a violation.
    @Test
    func aSeventeenthReconnectInTheWindowIsEngineCrashed() async throws {
        let clock = TestClock()
        let fixture = try EngineFixture(clock: clock)
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        for _ in 0..<16 {
            runner.push(.reconnecting)
            runner.push(.metadata(try metadata()))
        }
        runner.push(.diagnostic(EngineDiagnosticLine(rawValue: "marker")!))
        #expect(await eventually { diagnostics(fixture, lease, profileA, attempt(1)).contains("marker") })
        #expect(fixture.state(lease, profileA, attempt(1)) == .up)
        runner.push(.reconnecting)
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.engineCrashed))
    }

    @Test
    func reconnectsOutsideTheWindowDoNotCount() async throws {
        let clock = TestClock()
        let fixture = try EngineFixture(clock: clock)
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        for cycle in 0..<20 {
            runner.push(.reconnecting)
            runner.push(.metadata(try metadata()))
            runner.push(.diagnostic(EngineDiagnosticLine(rawValue: "cycle \(cycle)")!))
            #expect(await eventually { diagnostics(fixture, lease, profileA, attempt(1)).contains("cycle \(cycle)") })
            clock.advance(by: .seconds(60))
        }
        #expect(fixture.state(lease, profileA, attempt(1)) == .up)
    }

    @Test(arguments: [
        [TunnelRunnerEvent.reconnecting],
        [.metadata(try! metadata())],
        [.tlsConnected, .tlsConnected],
        [.tlsConnected, .up(try! metadata()), .up(try! metadata())],
        [.tlsConnected, .up(try! metadata()), .metadata(try! metadata())],
        [.tlsConnected, .requestedReconnect(deadline: 17)],
        // Nobody asked for one.
        [.tlsConnected, .up(try! metadata()), .requestedReconnect(deadline: 17)],
    ])
    func anOutOfOrderFrameIsEngineCrashed(events: [TunnelRunnerEvent]) async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        for event in events { runner.push(event) }
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.engineCrashed))
        #expect(runner.exit == .signaled(SIGKILL))
    }

    @Test
    func anUpBeforeTLSConnectedIsEngineCrashed() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        let runner = try #require(await fixture.launchedRunner())
        runner.push(.up(try metadata()))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.engineCrashed))
        #expect(fixture.harness.interfaces.openedInterfaces.first?.applied == nil)
    }

    @Test
    func anUndecodableFrameIsEngineCrashedAndTheUIDIsSwept() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        runner.pushViolation()
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.engineCrashed))
        #expect(runner.exit == .signaled(SIGKILL))
        #expect(fixture.harness.processes.sweptUIDs == [34_000])
    }

    /// The ring keeps the last 16 lines.
    @Test
    func diagnosticsKeepTheLastSixteen() async throws {
        let clock = TestClock()
        let fixture = try EngineFixture(clock: clock)
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        for line in 0..<20 {
            clock.advance(by: .seconds(1))
            runner.push(.diagnostic(EngineDiagnosticLine(rawValue: "line \(line)")!))
            #expect(await eventually { diagnostics(fixture, lease, profileA, attempt(1)).last == "line \(line)" })
        }
        let kept = diagnostics(fixture, lease, profileA, attempt(1))
        #expect(kept == (4..<20).map { "line \($0)" })
        #expect(fixture.state(lease, profileA, attempt(1)) == .up)
    }

    /// A burst above the diagnostic rate is dropped, never treated as a
    /// violation.
    @Test
    func aBurstBeyondTheDiagnosticBudgetKeepsOnlyTheBudget() async throws {
        let clock = TestClock()
        let fixture = try EngineFixture(clock: clock)
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        for line in 0..<40 {
            runner.push(.diagnostic(EngineDiagnosticLine(rawValue: "burst \(line)")!))
        }
        runner.push(.reconnecting)
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .reconnecting })
        // The first 16 fit the burst; the rest were dropped.
        #expect(diagnostics(fixture, lease, profileA, attempt(1)) == (0..<16).map { "burst \($0)" })
    }
}

@Suite("Helper: engine teardown, sweep and quarantine")
struct EngineTeardownTests {
    @Test
    func aUIDWithSurvivorsIsQuarantinedUntilASweepFindsItEmpty() async throws {
        let fixture = try EngineFixture()
        let first = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(first, profileA, attempt(1))
        fixture.harness.processes.stubbornSurvivors = true
        fixture.harness.processes.setSurvivors([7_001], for: 34_000)
        fixture.harness.processes.setInspected(InspectedProcess(
            effectiveUID: 34_000,
            realUID: 34_000,
            identity: EngineProcessIdentity(processID: 7_001, startSeconds: 1, startMicroseconds: 0),
            executablePath: nil
        ))
        _ = fixture.stop(first, profileA, attempt(1))
        #expect(await eventually { fixture.state(first, profileA, attempt(1)) == .exited })
        #expect(fixture.harness.processes.killedFromHelper.contains(7_001), "the fallback kill ran")
        #if ZEOVPN_ROUTE_SLICE
        // Route-slice builds keep the unproven engine record and refuse new
        // engines instead of quarantining the UID and clearing the record.
        #expect(try fixture.journalEngine(first) != nil)
        #expect(try journalSnapshot(fixture.sandbox).quarantinedIdentities.isEmpty)
        #expect(fixture.coordinator.currentHealth().mode == .quiescing)
        #else
        #expect(try journalSnapshot(fixture.sandbox).quarantinedIdentities == [34_000])
        #expect(try fixture.journalEngine(first) == nil)

        // While survivors remain, the UID is not reused.
        let second = try fixture.lease(profileB, 2)
        _ = try await fixture.startUp(second, profileB, attempt(2), address: "198.51.100.11")
        #expect(fixture.harness.processes.launches.last?.uid == 34_001)
        #expect(try journalSnapshot(fixture.sandbox).quarantinedIdentities == [34_000], "a failed sweep keeps the quarantine")
        _ = fixture.stop(second, profileB, attempt(2))
        #expect(await eventually { fixture.state(second, profileB, attempt(2)) == .exited })

        // Once a sweep finds it empty, the quarantine is released.
        fixture.harness.processes.stubbornSurvivors = false
        fixture.harness.processes.setSurvivors([], for: 34_000)
        let third = try fixture.lease(profileA, 3)
        _ = try await fixture.startUp(third, profileA, attempt(3), address: "198.51.100.12")
        #expect(try journalSnapshot(fixture.sandbox).quarantinedIdentities.isEmpty)
        #expect(fixture.harness.processes.launches.last?.uid == 34_000)
        #endif
    }

    @Test
    func theFallbackSignalsOnlyProcessesStillUnderTheUID() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        fixture.harness.processes.stubbornSurvivors = true
        fixture.harness.processes.setSurvivors([7_001, 7_002], for: 34_000)
        let identity = EngineProcessIdentity(processID: 7_002, startSeconds: 1, startMicroseconds: 0)
        // 7002 changed UID between the listing and the re-read.
        fixture.harness.processes.setInspected(InspectedProcess(effectiveUID: 501, realUID: 501, identity: identity, executablePath: nil))
        fixture.harness.processes.setInspected(InspectedProcess(
            effectiveUID: 34_000,
            realUID: 34_000,
            identity: EngineProcessIdentity(processID: 7_001, startSeconds: 1, startMicroseconds: 0),
            executablePath: nil
        ))
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.harness.processes.killedFromHelper == [7_001])
    }
}

@Suite("Helper: helper-initiated engine stops")
struct EngineHelperStopTests {
    /// Removal with a live engine starts the stop and answers a retryable
    /// failure; once the engine is gone the retry removes the lease.
    @Test
    func leaseRemovalStopsTheEngineAndAsksForARetry() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1), address: "198.51.100.10")
        let body = send(fixture.coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))
        guard case .failure(let error) = body else {
            Issue.record("expected a retryable failure")
            return
        }
        #expect(error.code == .internalFailure)
        #expect(error.retryable)
        #expect(await eventually { fixture.coordinator.engineSupervisor.hasActiveEngines == false })
        #expect(fixture.exitReasonAfterRemoval(lease) == .helperStopped)
        #expect(try removeOutcome(send(fixture.coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .removed)
        #expect(!fixture.sandbox.leaseDirectoryExists(lease.leaseID))
    }

    @Test
    func recoveryStopsTheEngineAndAsksForARetry() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        #expect(errorCode(send(fixture.coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .internalFailure)
        #expect(await eventually { fixture.coordinator.engineSupervisor.hasActiveEngines == false })
        #expect(try recoverOutcome(send(fixture.coordinator, .leaseRecover, recoverPayload(profileA, operationID(1)))) == .removed)
    }

    @Test
    func unregisterIsPartialUntilTheEngineIsGone() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        let first = try beginResult(fixture.coordinator)
        #expect(first.outcome == .partial)
        #expect(first.leases == [LeaseCleanupResult(leaseID: lease.leaseID, outcome: .failed(.cleanupFailed))])
        #expect(await eventually { fixture.coordinator.engineSupervisor.hasActiveEngines == false })
        let second = try beginResult(fixture.coordinator)
        #expect(second.outcome == .complete)
        #expect(second.leases == [LeaseCleanupResult(leaseID: lease.leaseID, outcome: .removed)])
    }

    /// While quiescing, a lease that still exists (its engine is still
    /// stopping) accepts no new engine.
    @Test
    func aQuiescingHelperStartsNoEngine() async throws {
        let fixture = try EngineFixture(stopTimeout: .seconds(2))
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        runner.obeysStop = false
        _ = try beginResult(fixture.coordinator)
        #expect(fixture.state(lease, profileA, attempt(1)) == .stopping)
        #expect(failureCode(try fixture.start(lease, profileA, attempt(2))) == .quiescing)
    }

    @Test
    func connectionInvalidationStopsOnlyThatConnectionsEngines() async throws {
        let fixture = try EngineFixture()
        let mine = try fixture.lease(profileA, 1)
        let theirs = try fixture.lease(profileB, 2)
        let otherConnection = EngineConnectionToken()
        _ = try await fixture.startUp(mine, profileA, attempt(1), address: "198.51.100.10")
        guard case .success = try fixture.start(theirs, profileB, attempt(2), connection: otherConnection) else {
            Issue.record("start refused")
            return
        }
        let runner = try #require(await fixture.launchedRunner(1))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(ipv4: "198.51.100.11")))
        _ = await eventually { fixture.state(theirs, profileB, attempt(2)) == .up }

        fixture.supervisor.stopEngines(startedBy: fixture.connection)
        #expect(await eventually { fixture.state(mine, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(mine, profileA, attempt(1)) == .some(.helperStopped))
        #expect(fixture.state(theirs, profileB, attempt(2)) == .up)
    }
}

extension EngineFixture {
    /// The outcome recorded for a lease's engine, read before the lease is
    /// removed.
    func exitReasonAfterRemoval(_ lease: CreatedLease) -> EngineExitReason? {
        var reason: EngineExitReason?
        lease.capabilityBytes.withUnsafeBytes { capability in
            if case .success(let status) = supervisor.status(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(1), capability: capability) {
                reason = status.exitReason
            }
        }
        return reason
    }
}
