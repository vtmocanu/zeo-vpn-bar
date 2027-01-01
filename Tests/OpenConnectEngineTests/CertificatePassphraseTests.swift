import Darwin
import Foundation
import OpenConnectRunnerTestSupport
import PrivilegedIPC
import RunnerTrust
import TestFolders
import Testing
import VPNCore
@testable import OpenConnectEngine
@testable import ProfileStore
@testable import VPNRuntime

/// The app's own check of a client certificate before the sign-in (PRD #3).
@Suite("OpenConnect adapter: a wrong certificate passphrase", .serialized, .timeLimit(.minutes(2)))
struct CertificatePassphraseTests {
    private struct Answer: ClientIdentityValidating {
        let error: ClientIdentityError
        func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? { throw error }
    }

    private final class SpawnLog: @unchecked Sendable {
        private let lock = NSLock()
        private var ids: [pid_t] = []
        var processIDs: [pid_t] { lock.withLock { ids } }
        func add(_ id: pid_t) { lock.withLock { ids.append(id) } }
        /// Reaped too, so not even a process that has ended is left.
        var allGone: Bool { !processIDs.isEmpty && processIDs.allSatisfy { kill($0, 0) == -1 && errno == ESRCH } }
    }

    private static func directory() throws -> URL {
        let url = TestFolders.run.appendingPathComponent("zeo-certificate-passphrase-\(UUID())")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    /// A check that never answers.
    private static func hanging(in directory: URL, _ log: SpawnLog) throws -> ClientIdentityCheckLauncher {
        let script = directory.appendingPathComponent("child")
        try Data("#!/bin/sh\nexec /bin/sleep 600\n".utf8).write(to: script)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script.path)
        return ClientIdentityCheckLauncher(executable: script, timeout: .seconds(60)) { log.add($0) }
    }

    /// A profile with an imported certificate whose passphrase is
    /// "fixture-pass".
    private static func world(
        in directory: URL, passphrase: String = "fixture-pass", launcher: AuthRunnerLauncher,
        check: any ClientIdentityValidating = SystemClientIdentityValidator(), limit: Duration = .seconds(60)
    ) async throws -> SessionWorld {
        let paths = ProfileStorePaths(baseDirectory: directory)
        let source = directory.appendingPathComponent("source.p12")
        try ImportedIdentityFixture.bytes.write(to: source)
        let importing = ProfileStore(paths: paths)
        try await importing.load()
        let identity = try await importing.importClientIdentity(from: source, passphrase: SecretBytes(copying: Array("fixture-pass".utf8))).id
        let store = ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter(), identityValidator: check)
        try await store.load()

        let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
            serverPins: [ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!], clientIdentityID: identity)
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)], backendExtension: .openConnect(settings))
        let service = EngineRecorder()
        await service.expectIdentity(Array(ImportedIdentityFixture.bytes))
        let attempt = AttemptID()
        let lease = EngineLeaseHandle(profileID: profile.id, leaseID: LeaseID(), attemptID: attempt,
            capability: try LeaseCapability(copying: Array(repeating: 0x5a, count: 32)), service: service)
        let session = OpenConnectSession(profile: profile, attemptID: attempt, lease: lease, profileStore: store,
            paths: paths, launcher: launcher, certificateCheckLimit: limit)
        let secrets = AttemptSecrets()
        secrets.store(SecretBytes(copying: Array("fixture-password".utf8)), for: OpenConnectAdapter.loginPassword)
        secrets.store(SecretBytes(copying: Array(passphrase.utf8)), for: OpenConnectAdapter.certificatePassphrase)
        let recorder = EventRecorder()
        let consumer = Task { for await event in session.events { recorder.record(event) } }
        return SessionWorld(session: session, binding: CredentialBinding(profile: profile), service: service, secrets: secrets, recorder: recorder, consumer: consumer, directory: directory)
    }

    /// Any start of the runner would end the attempt with another failure.
    private static func noRunner(in directory: URL) throws -> AuthRunnerLauncher {
        AuthRunnerLauncher(executable: directory.appendingPathComponent("no-runner"), verifier: RunnerVerifier(identity: try DriverFixture.shared.get().identity))
    }

    @Test func aWrongPassphraseEndsBeforeTheRunnerStarts() async throws {
        let directory = try Self.directory()
        let world = try await Self.world(in: directory, passphrase: "not-the-pass", launcher: Self.noRunner(in: directory))
        await world.start()
        #expect(await eventually { world.recorder.kinds == [.failed(.certificatePassphrase)] })
        #expect(await world.service.starts == 0)
        #expect(await world.session.diagnosticSnapshot.isEmpty)
        try await world.close()
    }

    /// The control for the test above: with the right one the runner is started.
    @Test func theRightPassphraseGoesOnToTheRunner() async throws {
        let world = try await Self.world(in: Self.directory(), launcher: DriverFixture.shared.get().scripted)
        await world.start()
        #expect(await eventually { world.recorder.kinds.contains(.authenticated) })
        #expect(await world.service.starts == 1)
        #expect(await world.service.identityMatches)
        try await world.close()
    }

    /// Only a definite answer ends the attempt, so a certificate that works
    /// today cannot stop working because of the check.
    @Test(arguments: [
        ClientIdentityError.checkDidNotFinish, .notPKCS12, .noIdentity, .unsupportedProtection, .iterationCountTooHigh,
        .passphraseNotUTF8, .validationFailed(status: -1),
    ])
    func anyOtherAnswerChangesNothing(_ error: ClientIdentityError) async throws {
        let world = try await Self.world(in: Self.directory(), launcher: DriverFixture.shared.get().scripted, check: Answer(error: error))
        await world.start()
        #expect(await world.service.starts == 1)
        #expect(await world.service.identityMatches)
        try await world.close()
    }

    /// The limit leaves a busy Mac the time to start the check's program first.
    @Test func aCheckThatIsTooSlowIsEndedAndChangesNothing() async throws {
        let directory = try Self.directory(), log = SpawnLog()
        let world = try await Self.world(in: directory, launcher: DriverFixture.shared.get().scripted,
                                         check: Self.hanging(in: directory, log), limit: .seconds(3))
        await world.start()
        #expect(log.allGone)
        #expect(await world.service.starts == 1)
        try await world.close()
    }

    @Test func aDisconnectEndsTheCheckAndNothingStartsAfterIt() async throws {
        let directory = try Self.directory(), log = SpawnLog()
        let world = try await Self.world(in: directory, launcher: DriverFixture.shared.get().scripted, check: Self.hanging(in: directory, log))
        let start = Task { await world.start() }
        try #require(await eventually { !log.processIDs.isEmpty })
        let stopping = ContinuousClock.now
        await world.session.stop()
        #expect(log.allGone, "gone when the stop returns")
        #expect(ContinuousClock.now - stopping < .seconds(20), "by the disconnect, not by the check's limit of 60 s")
        await start.value
        #expect(await world.service.starts == 0)
        #expect(world.recorder.kinds.isEmpty)
        try await world.close()
    }
}
