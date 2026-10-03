import CredentialStore
import CredentialStoreTestSupport
import Darwin
import Foundation
import PrivilegedIPC
import ProfileStore
import RunnerTrust
import Testing
import VPNCore
@testable import OpenConnectEngine
@testable import VPNRuntime

actor LeaseRecorder: HelperLeaseService {
    private(set) var calls = 0
    func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
        calls += 1
        return .created(leaseID: LeaseID(), capability: try! LeaseCapability(copying: Array(repeating: 0x5a, count: 32)))
    }
    func leaseRemove(profileID: ProfileID, leaseID: LeaseID, capability: borrowing LeaseCapability) async -> LeaseReleaseOutcome {
        calls += 1; return .removed
    }
    func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome {
        calls += 1; return .alreadyAbsent
    }
}

private final class SpawnLog: @unchecked Sendable {
    private let lock = NSLock()
    private var log: [pid_t] = []
    func record(_ pid: pid_t) { lock.withLock { log.append(pid) } }
    var pids: [pid_t] { lock.withLock { log } }
}

private struct RuntimeWorld: Sendable {
    let coordinator: RuntimeCoordinator
    let profile: VPNProfile
    let lease: LeaseRecorder
    let engine: EngineRecorder
    let backend: InMemoryCredentialBackend
    let spawns: SpawnLog
    let directory: URL

    static func make(group: String, complete: Bool = true, timeouts: RuntimeTimeouts = .default,
                     clock: any Clock<Duration> = ContinuousClock(), detailsObserver: RuntimeDetailsObserver? = nil) async throws -> RuntimeWorld {
        let fixture = try DriverFixture.shared.get()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-auth-runtime-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let paths = ProfileStorePaths(baseDirectory: directory)
        let store = ProfileStore(paths: paths)
        try await store.load()
        let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil,
            authGroup: OpenConnectAuthGroup(rawValue: group), username: nil,
            serverPins: [ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!], clientIdentityID: nil)
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
            backendExtension: complete ? .openConnect(settings) : nil)
        try await store.upsert(profile)
        let lease = LeaseRecorder()
        let engine = EngineRecorder()
        let backend = InMemoryCredentialBackend()
        let credentials = CredentialStore(backend: backend)
        if complete {
            try await credentials.save(profileID: profile.id,
                descriptor: CredentialSlotDescriptor(id: OpenConnectAdapter.loginPassword, kind: .password, persistencePolicy: .allowed, label: "Password"),
                secret: SecretBytes(copying: Array("fixture-password".utf8)))
        }
        let spawns = SpawnLog()
        let launcher = AuthRunnerLauncher(executable: fixture.scriptURL, verifier: RunnerVerifier(identity: fixture.identity), didSpawn: { spawns.record($0) })
        let adapter = OpenConnectAdapter(profileStore: store, paths: paths, launcher: launcher)
        let coordinator = RuntimeCoordinator(profileStore: store, credentialStore: credentials, helper: lease,
            engineService: engine, adapters: EngineAdapterRegistry(adapters: [adapter]), clock: clock, timeouts: timeouts,
            detailsObserver: detailsObserver)
        return RuntimeWorld(coordinator: coordinator, profile: profile, lease: lease, engine: engine,
            backend: backend, spawns: spawns, directory: directory)
    }

    func close() async throws {
        await coordinator.disconnect(profileID: profile.id)
        try FileManager.default.removeItem(at: directory)
    }

    func assertChildrenReaped() {
        #expect(!spawns.pids.isEmpty)
        for pid in spawns.pids {
            var status: Int32 = 0
            #expect(waitpid(pid, &status, WNOHANG) == -1)
            #expect(errno == ECHILD)
        }
    }
}

@Suite("OpenConnect runtime: readiness, cancel and automated timeout", .serialized, .timeLimit(.minutes(1)))
struct RuntimeAuthLifecycleTests {
    private final class DiagnosticLog: @unchecked Sendable {
        private let lock = NSLock()
        private var lines: [[EngineDiagnosticLine]] = []
        func record(_ details: RuntimeConnectionDetails) { lock.withLock { lines.append(details.diagnostics) } }
        var nonempty: [[EngineDiagnosticLine]] { lock.withLock { lines.filter { !$0.isEmpty } } }
    }

    @Test func invalidCookiePublishesExactlyOneFixedLineThenClearsDetails() async throws {
        let log = DiagnosticLog()
        let world = try await RuntimeWorld.make(group: "bad-cookie", detailsObserver: { _, details in log.record(details) })
        _ = try await world.coordinator.connect(profileID: world.profile.id)
        #expect(await eventually { await world.coordinator.state(of: world.profile.id) == .failed(.invalidAuthResult) })
        #expect(log.nonempty == [[EngineDiagnosticLine(rawValue: "auth result rejected: invalidCookie")!]])
        #expect(await world.coordinator.connectionDetails(profileID: world.profile.id) == .empty)
        try await world.close()
    }
    @Test func missingSettingsIsRefusedBeforeKeychainHelperOrLaunch() async throws {
        let world = try await RuntimeWorld.make(group: "success", complete: false)
        #expect(try await world.coordinator.readiness(profileID: world.profile.id) == .incomplete)
        await #expect(throws: RuntimeError.profileIncomplete) {
            try await world.coordinator.connect(profileID: world.profile.id)
        }
        #expect(world.backend.operations.isEmpty)
        #expect(await world.lease.calls == 0)
        #expect(world.spawns.pids.isEmpty)
        #expect(await world.coordinator.state(of: world.profile.id) == .disconnected)
        try await world.close()
    }

    @Test(arguments: ["challenge", "challenge-silent"])
    func cancelAtAChallengeEndsAsUserCancelledAndReapsTheChild(_ group: String) async throws {
        let world = try await RuntimeWorld.make(group: group)
        let start = Task { try await world.coordinator.connect(profileID: world.profile.id) }
        #expect(await eventually { if case .waitingForAuthentication = await world.coordinator.state(of: world.profile.id) { true } else { false } })
        guard case .waitingForAuthentication(let attempt, .engineChallenge(let form)) = await world.coordinator.state(of: world.profile.id) else {
            Issue.record("expected a current challenge"); throw CancellationError()
        }
        let begin = ContinuousClock.now
        try await world.coordinator.cancelChallenge(profileID: world.profile.id, attemptID: attempt, promptID: form.promptID)
        _ = try await start.value
        #expect(await world.coordinator.state(of: world.profile.id) == .failed(.userCancelled))
        #expect(begin.duration(to: .now) < .seconds(30))
        if group == "challenge-silent" { #expect(begin.duration(to: .now) >= .seconds(2)) }
        #expect(await world.engine.starts == 0)
        world.assertChildrenReaped()
        try await world.close()
    }

    @Test func automatedTimeoutKillsASilentAuthRunnerWithoutStartingTheEngine() async throws {
        let clock = EngineTestClock()
        let world = try await RuntimeWorld.make(group: "never-answer", clock: clock)
        let start = Task { try await world.coordinator.connect(profileID: world.profile.id) }
        #expect(await eventually { clock.pending == 1 && world.spawns.pids.count == 1 })
        let begin = ContinuousClock.now
        clock.advance(.seconds(60))
        _ = try await start.value
        #expect(await eventually { await world.coordinator.state(of: world.profile.id) == .failed(.timedOut(.connecting)) })
        #expect(begin.duration(to: .now) < .seconds(30))
        #expect(await world.engine.starts == 0)
        world.assertChildrenReaped()
        try await world.close()
    }

    @Test func aRealUserWaitPausesTheDeadlineAndAnAnswerRestartsIt() async throws {
        let clock = EngineTestClock()
        let world = try await RuntimeWorld.make(group: "challenge-silent", clock: clock)
        let start = Task { try await world.coordinator.connect(profileID: world.profile.id) }
        #expect(await eventually { if case .waitingForAuthentication = await world.coordinator.state(of: world.profile.id) { true } else { false } })
        guard case .waitingForAuthentication(let attempt, .engineChallenge(let form)) = await world.coordinator.state(of: world.profile.id) else {
            Issue.record("expected challenge"); throw CancellationError()
        }
        #expect(await eventually { clock.pending == 0 })
        clock.advance(.seconds(600))
        #expect(await world.coordinator.state(of: world.profile.id) == .waitingForAuthentication(attempt, .engineChallenge(form)))
        var answer = ChallengeResponse(promptID: form.promptID)
        try answer.setText(SecretBytes(copying: Array("fixture-code".utf8)), for: form.fields[0].name)
        try await world.coordinator.submitChallengeResponse(profileID: world.profile.id, attemptID: attempt, promptID: form.promptID, response: answer)
        #expect(await eventually { clock.pending == 1 })
        clock.advance(.seconds(60))
        _ = try await start.value
        #expect(await eventually { await world.coordinator.state(of: world.profile.id) == .failed(.timedOut(.connecting)) })
        #expect(await world.engine.starts == 0)
        world.assertChildrenReaped()
        try await world.close()
    }
}
