import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Edges of the supervisor's decisions that the lifecycle, stream and
// teardown suites leave open, with the same doubles.

private func metadata(ipv4: String, ipv6: String) throws -> EngineNetworkMetadata {
    try EngineNetworkMetadata(
        ipv4: IPv4Assignment(
            address: IPAddressLiteral(rawValue: ipv4)!,
            netmask: IPAddressLiteral(rawValue: "255.255.255.0")!
        ),
        ipv6: IPv6Assignment(address: IPAddressLiteral(rawValue: ipv6)!, prefixLength: 64),
        mtu: 1_400,
        dnsServers: [],
        defaultDomain: nil,
        splitDNSDomains: [],
        ipv4SplitInclude: [],
        ipv4SplitExclude: [],
        ipv6SplitInclude: [],
        ipv6SplitExclude: [],
        gatewayAddress: fixtureGateway,
        overflow: false
    )
}

private func diagnosticLines(_ fixture: EngineFixture, _ lease: CreatedLease) -> [String] {
    guard case .success(let status) = fixture.status(lease, profileA, attempt(1)) else { return [] }
    return status.diagnostics.map(\.rawValue)
}

@Suite("Helper: engine stream edges")
struct EngineStreamEdgeTests {
    /// The IPv4 address is kept and the IPv6 address changes: still a
    /// changed address.
    @Test
    func aReconnectChangingOnlyTheIPv6AddressIsIPChangedOnReconnect() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(ipv4: "198.51.100.10", ipv6: "2001:db8::10")))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .up })
        runner.push(.reconnecting)
        runner.push(.metadata(try metadata(ipv4: "198.51.100.10", ipv6: "2001:db8::99")))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.ipChangedOnReconnect))
    }

    /// Sixteen cycles, then exactly one window later a seventeenth: the
    /// first sixteen have left the window, so it is allowed.
    @Test
    func aReconnectExactlyOneWindowLaterIsAllowed() async throws {
        let clock = TestClock()
        let fixture = try EngineFixture(clock: clock)
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        for _ in 0..<16 {
            runner.push(.reconnecting)
            runner.push(.metadata(try metadata()))
        }
        runner.push(.diagnostic(EngineDiagnosticLine(rawValue: "sixteen")!))
        #expect(await eventually { diagnosticLines(fixture, lease).contains("sixteen") })
        clock.advance(by: .seconds(EngineRunnerProtocolContract.reconnectWindowSeconds))
        runner.push(.reconnecting)
        runner.push(.metadata(try metadata()))
        runner.push(.diagnostic(EngineDiagnosticLine(rawValue: "seventeen")!))
        #expect(await eventually { diagnosticLines(fixture, lease).contains("seventeen") })
        #expect(fixture.state(lease, profileA, attempt(1)) == .up)
    }
}

extension EngineStreamEdgeTests {
    /// A frame violation kills the runner at once rather than leaving it to
    /// the reap timeout, which here is far longer than the wait: an engine
    /// whose stream merely ended would still be waiting.
    @Test(.timeLimit(.minutes(1)))
    func aFrameViolationKillsTheRunnerWithoutWaitingForTheReapTimeout() async throws {
        let sandbox = try LeaseStoreSandbox()
        let harness = EngineHarness()
        var environment = harness.environment()
        environment.reapTimeout = .seconds(40)
        let coordinator = LeaseCoordinator(
            root: sandbox.root,
            expectedOwnerUID: getuid(),
            random: sandbox.random,
            fileSystem: sandbox.fileSystem,
            engineEnvironment: environment
        )
        let lease = try createLease(coordinator, profileA, operationID(1))
        let supervisor = coordinator.engineSupervisor
        guard case .success = supervisor.start(try startRequest(lease, profile: profileA, attempt: attempt(1)), connection: EngineConnectionToken()) else {
            Issue.record("start refused")
            return
        }
        #expect(await eventually { harness.processes.launches.count == 1 })
        let runner = try #require(harness.channels.runners.first)
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.pushViolation()
        #expect(await eventually(timeout: .seconds(10)) { runner.exit == .signaled(SIGKILL) })
        func state() -> EngineStatusResult? {
            lease.capabilityBytes.withUnsafeBytes {
                if case .success(let status) = supervisor.status(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(1), capability: $0) {
                    return status
                }
                return nil
            }
        }
        #expect(await eventually(timeout: .seconds(10)) { state()?.engineState == .exited })
        #expect(state()?.exitReason == .engineCrashed)
    }
}

@Suite("Helper: engine launch and sweep edges")
struct EngineLaunchAndSweepEdgeTests {
    /// A launched runner that cannot be identified for journal phase 2 is
    /// killed before it receives anything.
    @Test
    func anUnidentifiableRunnerIsKilledBeforeItsStart() async throws {
        let fixture = try EngineFixture()
        fixture.harness.processes.uninspectableLaunches = true
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.launchFailed))
        let runner = try #require(await fixture.launchedRunner())
        #expect(runner.exit == .signaled(SIGKILL))
        #expect(runner.sentCommands.isEmpty)
    }

    /// A stop that arrives while the launch returns ends the runner at once;
    /// it never receives its start.
    @Test
    func aStopDuringTheLaunchKillsTheRunnerBeforeItsStart() async throws {
        let fixture = try EngineFixture(stopTimeout: .seconds(30))
        let gate = Gate()
        fixture.harness.processes.launchGate = gate
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        #expect(await eventually { gate.hasWaiter })
        _ = fixture.stop(lease, profileA, attempt(1))
        gate.release()
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        let runner = try #require(await fixture.launchedRunner())
        #expect(runner.exit == .signaled(SIGKILL))
        #expect(runner.sentCommands.isEmpty)
    }

    /// A18 item 16: a stop after the launch and before `tunnelStart` (here
    /// while journal phase 2 inspects the runner) ends the runner; it never
    /// receives the cookie or passphrase.
    @Test
    func aStopAfterTheLaunchAndBeforeTheStartSendsNoSecrets() async throws {
        let fixture = try EngineFixture(stopTimeout: .seconds(30))
        let gate = Gate()
        fixture.harness.processes.inspectGate = gate
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1), identity: true)
        #expect(await eventually { gate.hasWaiter })
        _ = fixture.stop(lease, profileA, attempt(1))
        gate.release()
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        let runner = try #require(await fixture.launchedRunner())
        #expect(runner.sentCommands.isEmpty)
        #expect(runner.receivedCookie == nil)
        #expect(runner.receivedPassphrase == nil)
        #expect(runner.exit == .signaled(SIGKILL))
    }

    /// A18 item 17: a listed process whose start time differs when re-read
    /// just before the signal is a reused process ID and is not signalled.
    @Test
    func theFallbackSkipsAProcessWhoseStartTimeChanged() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        fixture.harness.processes.stubbornSurvivors = true
        fixture.harness.processes.setSurvivors([7_004, 7_005], for: 34_000)
        let listed = InspectedProcess(
            effectiveUID: 34_000, realUID: 34_000,
            identity: EngineProcessIdentity(processID: 7_004, startSeconds: 1, startMicroseconds: 0), executablePath: nil
        )
        let reused = InspectedProcess(
            effectiveUID: 34_000, realUID: 34_000,
            identity: EngineProcessIdentity(processID: 7_004, startSeconds: 2, startMicroseconds: 0), executablePath: nil
        )
        fixture.harness.processes.queueInspections([listed, reused], for: 7_004)
        fixture.harness.processes.setInspected(InspectedProcess(
            effectiveUID: 34_000, realUID: 34_000,
            identity: EngineProcessIdentity(processID: 7_005, startSeconds: 1, startMicroseconds: 0), executablePath: nil
        ))
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.harness.processes.killedFromHelper == [7_005])
    }

    /// A process still under the engine UID only by its real UID is
    /// signalled by the fallback.
    @Test
    func theFallbackSignalsAProcessUnderTheUIDByItsRealUID() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        fixture.harness.processes.stubbornSurvivors = true
        fixture.harness.processes.setSurvivors([7_003], for: 34_000)
        fixture.harness.processes.setInspected(InspectedProcess(
            effectiveUID: 0,
            realUID: 34_000,
            identity: EngineProcessIdentity(processID: 7_003, startSeconds: 1, startMicroseconds: 0),
            executablePath: nil
        ))
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.harness.processes.killedFromHelper == [7_003])
    }

    /// A process listing that fails proves nothing: the UID is quarantined
    /// after the teardown.
    @Test
    func aFailedListingAfterTheSweepQuarantinesTheUID() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        fixture.harness.processes.listingFailure = true
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #if ZEOVPN_ROUTE_SLICE
        // Route-slice builds keep the unproven engine record instead.
        #expect(try journalSnapshot(fixture.sandbox).leases.first?.engine?.engineUID == 34_000)
        #expect(fixture.coordinator.currentHealth().mode == .quiescing)
        #else
        #expect(try journalSnapshot(fixture.sandbox).quarantinedIdentities == [34_000])
        #endif
    }

    /// A number whose process listing fails is never allocated.
    @Test
    func aFailedListingAllocatesNoIdentity() async throws {
        let fixture = try EngineFixture()
        fixture.harness.processes.listingFailure = true
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.identityUnavailable))
        #expect(fixture.harness.processes.launches.isEmpty)
    }

    @Test
    func anInterfaceReportingAnotherNameIsInterfaceUnavailable() async throws {
        let fixture = try EngineFixture()
        fixture.harness.interfaces.misnamedUnits = [256: "utun300"]
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.interfaceUnavailable))
        #expect(fixture.harness.processes.launches.isEmpty)
        #expect(fixture.harness.interfaces.openedInterfaces.allSatisfy { $0.isClosed })
    }
}

@Suite("Helper: engine ledger checks under the coordinator lock")
struct EngineLedgerEdgeTests {
    private func intent(_ lease: CreatedLease, unit: Int, uid: UInt32) -> EngineIntent {
        EngineIntent(leaseID: lease.leaseID, attemptID: attempt(1), interfaceUnit: unit, uid: uid, gid: uid)
    }

    /// The ledger re-checks under its lock whatever the supervisor chose.
    @Test
    func aReservationOfAHeldUnitOrAQuarantinedIdentityIsRefused() async throws {
        let fixture = try EngineFixture()
        let first = try fixture.lease(profileA, 1)
        let second = try fixture.lease(profileB, 2)
        #expect(fixture.coordinator.reserveEngine(intent(first, unit: 256, uid: 34_000)) == .reserved)
        #expect(fixture.coordinator.reserveEngine(intent(second, unit: 256, uid: 34_001)) == .unitTaken)
        #expect(fixture.coordinator.reserveEngine(intent(second, unit: 257, uid: 34_000)) == .identityTaken)
        #expect(fixture.coordinator.quarantine(34_005))
        #expect(fixture.coordinator.reserveEngine(intent(second, unit: 257, uid: 34_005)) == .identityTaken)
        #expect(fixture.coordinator.reserveEngine(intent(second, unit: 257, uid: 34_001)) == .reserved)
    }

    /// `client.p12` is written only for the lease's journaled identity.
    @Test
    func theIdentityFileIsWrittenOnlyForTheJournaledIdentity() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        #expect(fixture.coordinator.reserveEngine(intent(lease, unit: 256, uid: 34_000)) == .reserved)
        let bytes: [UInt8] = [1, 2, 3]
        #expect(throws: LeaseFileSystemError.self) {
            try bytes.withUnsafeBytes {
                try fixture.coordinator.writeEngineIdentityFile(leaseID: lease.leaseID, bytes: $0, uid: 34_001, gid: 34_001)
            }
        }
        let descriptor = try bytes.withUnsafeBytes {
            try fixture.coordinator.writeEngineIdentityFile(leaseID: lease.leaseID, bytes: $0, uid: 34_000, gid: 34_000)
        }
        close(descriptor)
    }
}
