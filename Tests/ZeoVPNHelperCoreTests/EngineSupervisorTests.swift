import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// The engine supervisor as the desktop user, over a real lease coordinator
// and journal with doubles for every privileged seam. What these tests
// cannot show (a real control socket, the identity drop, signals, the
// sweep's effect) is proven only in the privileged lane.

struct EngineFixture {
    let sandbox: LeaseStoreSandbox
    let harness: EngineHarness
    let coordinator: LeaseCoordinator
    var supervisor: EngineSupervisor { coordinator.engineSupervisor }
    let connection = fixtureConnection

    init(stopTimeout: Duration = .milliseconds(200), clock: TestClock? = nil, networkApplyTimeout: Duration = .seconds(10),
         repointsEnabled: Bool? = false, publicationProbe: (@Sendable () -> Void)? = nil,
         configure: ((inout EngineEnvironment) -> Void)? = nil) throws {
        sandbox = try LeaseStoreSandbox()
        harness = EngineHarness()
        var now: (@Sendable () -> ContinuousClock.Instant)?
        if let clock {
            now = { clock.now }
        }
        var environment = harness.environment(stopTimeout: stopTimeout, now: now)
        environment.networkApplyTimeout = networkApplyTimeout
        // Nil keeps the production default.
        if let repointsEnabled { environment.networkRepointsEnabled = repointsEnabled }
        environment.routePublicationProbe = publicationProbe
        configure?(&environment)
        coordinator = LeaseCoordinator(
            root: sandbox.root,
            expectedOwnerUID: getuid(),
            random: sandbox.random,
            fileSystem: sandbox.fileSystem,
            engineEnvironment: environment
        )
    }

    func lease(_ profile: ProfileID, _ n: Int) throws -> CreatedLease {
        try createLease(coordinator, profile, operationID(n))
    }

    func start(
        _ lease: CreatedLease,
        _ profile: ProfileID,
        _ attemptID: AttemptID,
        identity: Bool = false,
        connection: EngineConnectionToken? = nil,
        gateway: IPAddressLiteral = fixtureGateway
    ) throws -> EngineServiceAnswer<EngineStartResult> {
        supervisor.start(
            try startRequest(lease, profile: profile, attempt: attemptID, withIdentity: identity, gateway: gateway),
            connection: connection ?? self.connection
        )
    }

    func status(_ lease: CreatedLease, _ profile: ProfileID, _ attemptID: AttemptID) -> EngineServiceAnswer<EngineStatusResult> {
        lease.capabilityBytes.withUnsafeBytes {
            supervisor.status(profileID: profile, leaseID: lease.leaseID, attemptID: attemptID, capability: $0)
        }
    }

    func stop(_ lease: CreatedLease, _ profile: ProfileID, _ attemptID: AttemptID) -> EngineServiceAnswer<EngineStopResult> {
        lease.capabilityBytes.withUnsafeBytes {
            supervisor.stop(profileID: profile, leaseID: lease.leaseID, attemptID: attemptID, capability: $0)
        }
    }

    func state(_ lease: CreatedLease, _ profile: ProfileID, _ attemptID: AttemptID) -> EngineState? {
        guard case .success(let status) = status(lease, profile, attemptID) else { return nil }
        return status.engineState
    }

    func exitReason(_ lease: CreatedLease, _ profile: ProfileID, _ attemptID: AttemptID) -> EngineExitReason?? {
        guard case .success(let status) = status(lease, profile, attemptID), status.engineState == .exited else { return nil }
        return .some(status.exitReason)
    }

    /// Waits until the runner for the nth launch exists and returns it.
    func launchedRunner(_ index: Int = 0) async -> FakeRunner? {
        guard await eventually({ harness.processes.launches.count > index }) else { return nil }
        return harness.channels.runners[index]
    }

    /// Starts an engine and brings it up.
    func startUp(_ lease: CreatedLease, _ profile: ProfileID, _ attemptID: AttemptID, address: String = "198.51.100.10") async throws -> FakeRunner {
        // The new runner's index, read before `start` can register it.
        let index = harness.processes.launches.count
        guard case .success = try start(lease, profile, attemptID) else {
            Issue.record("start refused")
            throw LeaseTestError.unexpectedBody
        }
        let runner = try #require(await launchedRunner(index))
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(ipv4: address)))
        _ = await eventually { state(lease, profile, attemptID) == .up }
        return runner
    }

    func journalEngine(_ lease: CreatedLease) throws -> LeaseJournalSnapshot.Engine? {
        try journalSnapshot(sandbox).leases.first { $0.leaseID == lease.leaseID }?.engine
    }
}

func failureCode<Value>(_ answer: EngineServiceAnswer<Value>) -> PrivilegedIPCErrorCode? {
    if case .failure(let code) = answer { return code }
    return nil
}

@Suite("Helper: engine supervisor start, status and stop")
struct EngineSupervisorLifecycleTests {
    @Test
    func anEngineStartsComesUpAndReportsItsInterfaceAndMetadata() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))

        guard case .success(let status) = fixture.status(lease, profileA, attempt(1)) else {
            Issue.record("status refused")
            return
        }
        #expect(status.engineState == .up)
        #expect(status.interfaceName?.rawValue == "utun256")
        #expect(status.metadata == (try metadata()))
        #expect(status.exitReason == nil)

        // The runner got its start with a copy of the cookie, and nothing else.
        #expect(runner.sentCommands == ["tunnelStart"])
        #expect(runner.receivedCookie == fixtureCookie)
        #expect(runner.receivedPassphrase == nil)
        let launch = try #require(fixture.harness.processes.launches.first)
        #expect(launch.executablePath == fixture.harness.staging.stagedRunnerLocation)
        #expect(launch.uid == 34_000 && launch.gid == 34_000)
        #expect(launch.identityDescriptor == nil)

        // The host address is applied as a host address with the MTU.
        let interface = try #require(fixture.harness.interfaces.openedInterfaces.first)
        #expect(interface.applied?.ipv4 == IPAddressLiteral(rawValue: "198.51.100.10"))
        #expect(interface.applied?.mtu == 1_400)

        // Both journal phases are recorded.
        let record = try #require(try fixture.journalEngine(lease))
        #expect(record.attemptID == attempt(1))
        #expect(record.interfaceUnit == 256)
        #expect(record.engineUID == 34_000)
        #expect(record.process != nil)
    }

    @Test
    func startAnswersStartingWithoutWaiting() async throws {
        let fixture = try EngineFixture()
        let gate = Gate()
        fixture.harness.staging.lock.withLock { fixture.harness.staging.gate = gate }
        defer { gate.release() }
        let lease = try fixture.lease(profileA, 1)
        guard case .success(let result) = try fixture.start(lease, profileA, attempt(1)) else {
            Issue.record("start refused")
            return
        }
        #expect(result.engineState == .starting)
        _ = await eventually { gate.hasWaiter }
        // Staging is blocked; status still answers at once.
        #expect(fixture.state(lease, profileA, attempt(1)) == .starting)
        #expect(fixture.harness.processes.launches.isEmpty)
    }

    @Test
    func aSecondStartOnTheLeaseOrTheProfileIsAConflict() async throws {
        let fixture = try EngineFixture()
        let first = try fixture.lease(profileA, 1)
        let second = try fixture.lease(profileA, 2)
        _ = try await fixture.startUp(first, profileA, attempt(1))
        #expect(failureCode(try fixture.start(first, profileA, attempt(2))) == .conflict)
        #expect(failureCode(try fixture.start(second, profileA, attempt(3))) == .conflict)
    }

    /// Two leases may use the same attempt ID; each gets its own unit and
    /// identity.
    @Test
    func twoLeasesMayUseTheSameAttemptID() async throws {
        let fixture = try EngineFixture()
        let leaseA = try fixture.lease(profileA, 1)
        let leaseB = try fixture.lease(profileB, 2)
        _ = try await fixture.startUp(leaseA, profileA, attempt(1), address: "198.51.100.10")
        _ = try await fixture.startUp(leaseB, profileB, attempt(1), address: "198.51.100.11")
        #expect(Set(fixture.harness.processes.launches.map(\.uid)) == [34_000, 34_001])
        #expect(Set(fixture.harness.interfaces.openedInterfaces.map(\.name.rawValue)) == ["utun256", "utun257"])
    }

    /// A's tuple with B's attempt answers `notFound`, exactly like an unknown
    /// attempt, and B keeps running.
    @Test
    func anotherLeasesAttemptIsNotFound() async throws {
        let fixture = try EngineFixture()
        let leaseA = try fixture.lease(profileA, 1)
        let leaseB = try fixture.lease(profileB, 2)
        _ = try await fixture.startUp(leaseA, profileA, attempt(1), address: "198.51.100.10")
        let runnerB = try await fixture.startUp(leaseB, profileB, attempt(2), address: "198.51.100.11")
        #expect(failureCode(fixture.stop(leaseA, profileA, attempt(2))) == .notFound)
        #expect(failureCode(fixture.status(leaseA, profileA, attempt(2))) == .notFound)
        #expect(failureCode(fixture.status(leaseA, profileA, attempt(99))) == .notFound)
        #expect(fixture.state(leaseB, profileB, attempt(2)) == .up)
        #expect(runnerB.sentCommands == ["tunnelStart"])
    }

    @Test
    func aWrongTupleIsNotFound() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        #expect(failureCode(fixture.status(lease, profileB, attempt(1))) == .notFound)
        let forged = CreatedLease(leaseID: lease.leaseID, capabilityBytes: [UInt8](repeating: 9, count: 32))
        #expect(failureCode(fixture.status(forged, profileA, attempt(1))) == .notFound)
        #expect(failureCode(fixture.stop(forged, profileA, attempt(1))) == .notFound)
        #expect(failureCode(try fixture.start(forged, profileA, attempt(2))) == .notFound)
        #expect(fixture.state(lease, profileA, attempt(1)) == .up)
    }

    @Test
    func stopAnswersStoppingAndTearsEverythingDown() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        guard case .success(let result) = fixture.stop(lease, profileA, attempt(1)) else {
            Issue.record("stop refused")
            return
        }
        #expect(result.engineState == .stopping || result.engineState == .exited)
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(nil))
        #expect(runner.sentCommands == ["tunnelStart", "stop"])
        #expect(runner.exit == .exited(0))

        let interface = try #require(fixture.harness.interfaces.openedInterfaces.first)
        #expect(interface.addressesRemoved)
        #expect(interface.isClosed)
        #expect(fixture.harness.processes.sweptUIDs == [34_000])
        #expect(try fixture.journalEngine(lease) == nil)
        #expect(try journalSnapshot(fixture.sandbox).quarantinedIdentities.isEmpty)
        // A stop of an exited engine answers exited.
        guard case .success(let again) = fixture.stop(lease, profileA, attempt(1)) else {
            Issue.record("second stop refused")
            return
        }
        #expect(again.engineState == .exited)
    }

    @Test
    func aRunnerIgnoringStopIsKilledAfterTheTimeout() async throws {
        let fixture = try EngineFixture(stopTimeout: .milliseconds(100))
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        runner.obeysStop = false
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(runner.exit == .signaled(SIGKILL))
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(nil))
    }

    /// Stopped while the interface is being created (after journal phase
    /// 1): the start is abandoned, nothing is launched, the interface is
    /// closed and the journal cleared.
    @Test
    func aStopBetweenTheIntentAndTheLaunchAbandonsTheStart() async throws {
        let fixture = try EngineFixture()
        let gate = Gate()
        fixture.harness.interfaces.gate = gate
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        _ = await eventually { gate.hasWaiter }
        #expect(try fixture.journalEngine(lease) != nil, "phase 1 is journaled before the interface")
        _ = fixture.stop(lease, profileA, attempt(1))
        gate.release()
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.harness.processes.launches.isEmpty)
        #expect(fixture.harness.interfaces.openedInterfaces.allSatisfy { $0.isClosed })
        #expect(try fixture.journalEngine(lease) == nil)
    }
}

@Suite("Helper: engine start failures")
struct EngineStartFailureTests {
    @Test
    func aStagingFailureIsRunnerUntrustedAndReservesNothing() async throws {
        let fixture = try EngineFixture()
        fixture.harness.staging.lock.withLock { fixture.harness.staging.failure = true }
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.runnerUntrusted))
        #expect(fixture.harness.interfaces.attemptedUnits.isEmpty)
        #expect(try fixture.journalEngine(lease) == nil)
    }

    /// A number with a user or group record, a lookup error, or a process
    /// already running under it is skipped.
    @Test
    func identityReservationSkipsRecordsErrorsAndRunningProcesses() async throws {
        let fixture = try EngineFixture()
        fixture.harness.directory.lock.withLock {
            fixture.harness.directory.answers = [34_000: .recordExists, 34_001: .lookupFailed]
        }
        fixture.harness.processes.setSurvivors([4_000], for: 34_002)
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        #expect(fixture.harness.processes.launches.first?.uid == 34_003)
    }

    @Test
    func exhaustedIdentitiesAreIdentityUnavailable() async throws {
        let fixture = try EngineFixture()
        fixture.harness.directory.lock.withLock {
            for uid in UInt32(34_000)...34_127 { fixture.harness.directory.answers[uid] = .recordExists }
        }
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.identityUnavailable))
        #expect(fixture.harness.interfaces.attemptedUnits.isEmpty)
    }

    @Test
    func aBusyUnitIsRejournaledBeforeTheNextConnect() async throws {
        let fixture = try EngineFixture()
        fixture.harness.interfaces.busyUnits = [256, 257]
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        #expect(fixture.harness.interfaces.attemptedUnits == [256, 257, 258])
        #expect(try fixture.journalEngine(lease)?.interfaceUnit == 258)
    }

    @Test
    func noFreeUnitIsInterfaceUnavailable() async throws {
        let fixture = try EngineFixture()
        fixture.harness.interfaces.busyUnits = Set(256...1_023)
        fixture.sandbox.fileSystem.skipFlushes()
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        // Every EBUSY retry is one journal write, so this walks 768 writes.
        #expect(await eventually(timeout: .seconds(30)) { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.interfaceUnavailable))
        #expect(try fixture.journalEngine(lease) == nil)
    }

    /// A socket pair that cannot be made or configured ends the start with
    /// `launchFailed` before anything is launched.
    @Test
    func aChannelErrorIsLaunchFailed() async throws {
        let fixture = try EngineFixture()
        fixture.harness.channels.failure = true
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.launchFailed))
        #expect(fixture.harness.processes.launches.isEmpty)
        #expect(fixture.harness.interfaces.openedInterfaces.allSatisfy { $0.isClosed })
        #expect(try fixture.journalEngine(lease) == nil)
    }

    @Test
    func aLaunchErrorIsLaunchFailed() async throws {
        let fixture = try EngineFixture()
        fixture.harness.processes.launchFailure = true
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.launchFailed))
        #expect(fixture.harness.interfaces.openedInterfaces.allSatisfy { $0.isClosed })
        #expect(try fixture.journalEngine(lease) == nil)
    }

    @Test
    func aChildEndingWithAShimStatusIsLaunchFailed() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1))
        let runner = try #require(await fixture.launchedRunner())
        runner.end(.exited(206))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.launchFailed))
    }

    @Test
    func aRunnerExitingWithoutAnExitFrameIsEngineCrashed() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        runner.end(.exited(0))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.engineCrashed))
    }

    @Test(arguments: TunnelExitCode.allCases)
    func aRunnerExitCodeMapsToTheSameReason(exitCode: TunnelExitCode) async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        runner.push(.exited(exitCode))
        runner.end(.exited(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(EngineExitReason(rawValue: exitCode.rawValue)))
    }

    /// It has said how it ended, but its process goes on: what it said stays the
    /// reason.
    @Test
    func aRunnerThatHangsAfterItsLastEventIsKilled() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        runner.push(.exited(.sessionRejected))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(runner.exit == .signaled(SIGKILL))
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.sessionRejected))
    }
}

@Suite("Helper: engine client identity file")
struct EngineIdentityFileTests {
    @Test
    func theIdentityFileIsEngineOwnedReadOnlyAndUnlinkedOnTLSConnected() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1), identity: true)
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        #expect(runner.receivedPassphrase == fixturePassphrase)
        #expect(fixture.harness.processes.launches.first?.identityDescriptor != nil)

        let path = fixture.sandbox.leasesPath + "/" + lease.leaseID.rawValue + "/client.p12"
        var info = stat()
        #expect(lstat(path, &info) == 0)
        #expect(info.st_mode & 0o7777 == 0o400)
        #expect(info.st_mode & S_IFMT == S_IFREG)
        #expect(fixture.sandbox.fileSystem.requestedOwners.map(\.uid) == [34_000])
        #expect(fixture.sandbox.fileSystem.requestedOwners.map(\.gid) == [34_000])

        runner.push(.tlsConnected)
        #expect(await eventually { lstat(path, &info) != 0 && errno == ENOENT })
    }

    @Test
    func aFailedIdentityWriteIsIdentityFileFailed() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        fixture.sandbox.fileSystem.inject(.changeOwner)
        _ = try fixture.start(lease, profileA, attempt(1), identity: true)
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == .some(.identityFileFailed))
        #expect(fixture.harness.processes.launches.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: fixture.sandbox.leasesPath + "/" + lease.leaseID.rawValue + "/client.p12"))
    }

    @Test
    func teardownUnlinksTheFileAndLeaseRemovalFindsAnEmptyDirectory() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try fixture.start(lease, profileA, attempt(1), identity: true)
        let runner = try #require(await fixture.launchedRunner())
        _ = await eventually { runner.sentCommands.contains("tunnelStart") }
        _ = fixture.stop(lease, profileA, attempt(1))
        #expect(await eventually { fixture.state(lease, profileA, attempt(1)) == .exited })
        #expect(!FileManager.default.fileExists(atPath: fixture.sandbox.leasesPath + "/" + lease.leaseID.rawValue + "/client.p12"))
        #expect(try removeOutcome(send(fixture.coordinator, .leaseRemove, removePayload(profileA, lease.leaseID, lease.capabilityBytes))) == .removed)
    }
}

@Suite("Helper: engine start handoff")
struct EngineStartHandoffTests {
    @Test
    func theHandoffBuildsTheTunnelStartFromCopiesAndDropsOnce() async throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        let lease = try createLease(coordinator, profileA, operationID(1))
        let handoff = EngineStartHandoff(try startRequest(lease, profile: profileA, attempt: attempt(1), withIdentity: true))
        #expect(handoff.isHeld)
        #expect(handoff.hasClientIdentity)
        #expect(handoff.withPKCS12Bytes { [UInt8]($0) } == fixturePKCS12)
        switch try handoff.makeTunnelStart() {
        case .some(.tunnelStart(let start)):
            let cookie: [UInt8] = start.withCookieBytes { Array($0) }
            let passphrase: [UInt8]? = start.withCertificatePassphraseBytes { Array($0) }
            #expect(cookie == fixtureCookie)
            #expect(passphrase == fixturePassphrase)
            let hasIdentity = start.hasClientIdentity
            let gateway = start.gatewayAddress
            #expect(hasIdentity)
            #expect(gateway == fixtureGateway)
        case .some(.stop):
            Issue.record("expected tunnelStart")
        case .some(.reconnect):
            Issue.record("expected tunnelStart")
        case .some(.openVPNStart):
            Issue.record("expected tunnelStart")
        case .none:
            Issue.record("expected tunnelStart")
        }
        handoff.drop()
        #expect(!handoff.isHeld)
        #expect(!handoff.hasClientIdentity)
        let rebuilt: Bool = switch try handoff.makeTunnelStart() {
        case .some: true
        case .none: false
        }
        #expect(!rebuilt)
        #expect(handoff.withPKCS12Bytes { _ in true } == nil)
    }
}
