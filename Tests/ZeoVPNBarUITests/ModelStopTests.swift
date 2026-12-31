import CredentialStore
import CredentialStoreTestSupport
import Foundation
@testable import LocalChecks
@testable import ProfileStore
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #95: a model that is not shown any more ends all it does, before its
/// folder is removed.
@Suite("Stopping a model", .timeLimit(.minutes(1)))
@MainActor
struct ModelStopTests {
    /// Never answers unless its run is cancelled.
    private final class SilentTransport: CheckTransport, @unchecked Sendable {
        func ask(for site: WebsiteAddress, at address: IPAddressLiteral) async -> AttemptOutcome { .failed }

        private let lock = NSLock()
        private var counts = (begun: 0, ended: 0)
        var begun: Int { lock.withLock { counts.begun } }
        var ended: Int { lock.withLock { counts.ended } }

        func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome {
            lock.withLock { counts.begun += 1 }
            try? await Task.sleep(for: .seconds(3600))
            lock.withLock { counts.ended += 1 }
            return .refused
        }

        func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation { .noAddress }
        func lookUp(_ name: String) -> any HostLookup { SystemHostLookup(name) }
    }

    /// Time does not pass, so that a run cannot reach its limit on a busy Mac.
    private struct StoppedClock: Clock {
        let now = ContinuousClock.now
        let minimumResolution = Duration.nanoseconds(1)
        func sleep(until deadline: ContinuousClock.Instant, tolerance: Duration?) async throws { try await Task.sleep(for: .seconds(3600)) }
    }

    @Test("an attempt that waits for the user ends, and no new one can start")
    func attempts() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA), b = try UIFixtures.profile(UIFixtures.nameB)
        let h = try await UIHarness.make(profiles: [a, b])
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        await h.model.stop()
        #expect(h.state(a.id)?.attemptID == nil, "the end was seen before stop returned")
        await h.model.connect(b.id)
        #expect(await h.model.coordinator.state(of: b.id) == .disconnected)
    }

    @Test("every caller waits for the same end, and nothing is written after it")
    func callersAndFiles() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        let first = Task { await h.model.stop() }
        #expect(await eventually { h.model.isStopped })
        await h.model.stop()
        #expect(h.state(a.id)?.attemptID == nil, "the second caller waited too")
        await first.value
        try FileManager.default.removeItem(at: h.base)
        await h.model.deleteProfile(a.id)
        #expect(await h.model.setAppPreference(.notifyWhenEnded, to: false) != nil)
        await #expect(throws: ProfileStoreError.notLoaded) { try await h.model.profileStore.load() }
        await #expect(throws: ProfileStoreError.notLoaded) { try await h.model.profileStore.upsert(a) }
        let check = try ChecksModelTests.check(1)
        #expect(await h.model.checks?.save(check) == .notSaved)
        #expect(!FileManager.default.fileExists(atPath: h.base.path))
    }

    @Test("a deletion that waits in the middle of its steps writes nothing after the end")
    func deletion() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        try await h.model.profileStore.recordLeaseIntent(profileID: a.id, operation: #require(OperationReference(rawValue: UUID().uuidString.lowercased())))
        let (answers, answer) = AsyncStream.makeStream(of: Void.self)
        h.helper.whileRecovering { for await _ in answers { return } }
        let deletion = Task { await h.model.deleteProfile(a.id) }
        #expect(await eventually { h.helper.calls.contains { if case .recover(a.id, _) = $0 { true } else { false } } })
        await h.model.stop()
        try FileManager.default.removeItem(at: h.base)
        answer.yield()
        await deletion.value
        #expect(!FileManager.default.fileExists(atPath: h.base.path))
    }

    @Test("no late action reaches the helper or the login item")
    func lateActions() async throws {
        let rig = try await RemovalRig.make(), item = FakeLoginItem(.off)
        var dependencies = rig.model.dependencies
        dependencies.loginItem = item
        let model = AppModel(dependencies: dependencies).ignoringUnresponsiveHelper()
        await model.start()
        #expect(model.helperStatus.actions.contains(.removeHelper))
        await model.stop()
        let (reads, calls) = (rig.harness.status.observeCount, rig.helper.calls)
        for action in [HelperAction.installHelper, .removeHelper, .removeAnyway, .resumeHelper, .checkAgain, .openSystemSettings] {
            await model.performHelperAction(action)
        }
        #expect(await model.installHelper() == .failed)
        _ = await model.removeHelper(ledgerPolicy: .proceedWithOutstanding)
        _ = await model.resumeHelper()
        await model.refreshHelperStatus()
        await model.readFreshHelperStatus()
        await model.setOpensAtLogin(true)
        model.openLoginItemSettings()
        #expect(rig.harness.status.observeCount == reads && rig.harness.status.registerCount == 0)
        #expect(rig.harness.status.openSettingsCount == 0 && rig.helper.calls == calls && item.log.isEmpty)
        #expect(model.helperRefresh == nil && model.helperUnresponsiveCheck == nil && model.helperRegistration == nil)
    }

    @Test("a removal of the helper that is under way is waited for")
    func removalUnderWay() async throws {
        let rig = try await RemovalRig.make()
        let (answers, answer) = AsyncStream.makeStream(of: Void.self)
        var isInService = false, hasEnded = false
        rig.helper.duringService = {
            isInService = true
            for await _ in answers { return }
        }
        let removal = Task { await rig.model.removeHelper(ledgerPolicy: .requireEmpty) }
        #expect(await eventually { isInService })
        let stop = Task {
            await rig.model.stop()
            hasEnded = true
        }
        #expect(await eventually { rig.model.isStopped })
        for _ in 0..<200 { await Task.yield() }
        #expect(!hasEnded)
        answer.yield()
        await stop.value
        #expect(await removal.value == .removed)
        #expect(rig.model.helperRefresh == nil && rig.model.helperUnresponsiveCheck == nil)
    }

    /// Deletes only when it is told to.
    private final class SlowBackend: CredentialBackend, @unchecked Sendable {
        private let backend = InMemoryCredentialBackend(), lock = NSLock(), gate = DispatchSemaphore(value: 0)
        private var begun = false
        var hasBegun: Bool { lock.withLock { begun } }
        func open() { gate.signal() }
        func exists(_ key: CredentialItemKey) throws -> Bool { try backend.exists(key) }
        func match(_ key: CredentialItemKey, _ binding: CredentialBinding) throws -> CredentialBindingMatch? { try backend.match(key, binding) }
        func copy(_ key: CredentialItemKey, for binding: CredentialBinding) throws -> CredentialReadOutcome { try backend.copy(key, for: binding) }
        func add(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
            try backend.add(key, secret: secret, binding: binding)
        }
        func update(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
            try backend.update(key, secret: secret, binding: binding)
        }
        func slots(forProfile profileID: ProfileID) throws -> [CredentialSlotID] { try backend.slots(forProfile: profileID) }
        func delete(_ key: CredentialItemKey) throws -> Bool {
            lock.withLock { begun = true }
            // Also ends if the test failed before it opened this.
            _ = gate.wait(timeout: .now() + 20)
            return try backend.delete(key)
        }
        func deleteAll(forProfile profileID: ProfileID) throws -> Int { try backend.deleteAll(forProfile: profileID) }
    }

    @Test("a password that is being forgotten is waited for, and a later request does nothing", .offCooperativePool)
    func forgetting() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA), backend = SlowBackend()
        let base = try await UIHarness.make(profiles: [a], start: false).model.dependencies
        let model = AppModel(dependencies: AppDependencies(
            profileStore: base.profileStore, credentialStore: CredentialStore(backend: backend), helperLeaseService: base.helperLeaseService,
            helperStatusSource: base.helperStatusSource, adapters: base.adapters, clock: base.clock, timeouts: base.timeouts
        ))
        await model.start()
        let slot = FakeEngineAdapter.loginPassword
        let forget = Task { await model.forget(a.id, slot) }
        #expect(await eventually { backend.hasBegun })
        var hasEnded = false
        let stop = Task {
            await model.stop()
            hasEnded = true
        }
        #expect(await eventually { model.isStopped })
        for _ in 0..<200 { await Task.yield() }
        #expect(!hasEnded)
        backend.open()
        await stop.value
        await forget.value
        #expect(model.forgetting.isEmpty)
        // Would wait for the gate if it reached the backend.
        let before = ContinuousClock.now
        await model.forget(a.id, slot)
        #expect(before.duration(to: .now) < .seconds(10))
    }

    @Test("a check that runs is cancelled and has ended, and the schedule is over")
    func checks() async throws {
        let transport = SilentTransport(), time = Timeline()
        let model = ChecksModel(store: CheckStore(paths: ProfileStorePaths(baseDirectory: UIFixtures.makeBase())),
                                runner: CheckRunner(transport: transport, clock: StoppedClock()))
        model.now = { time.now }
        model.sleep = { try await time.wait(until: $0) }
        await model.start()
        let scheduled = try ChecksModelTests.check(1, every: .five), other = try ChecksModelTests.check(2)
        await model.save(scheduled)
        await model.save(other)
        let byHand = Task { await model.run(other) }
        #expect(await eventually { transport.begun == 1 && time.count > 0 })
        time.advance(minutes: 5)
        #expect(await eventually { transport.begun == 2 })
        await model.stop()
        #expect(transport.ended == 2)
        await byHand.value
        #expect(model.running.isEmpty && model.lastRuns.isEmpty)
        let waits = time.count
        time.advance(minutes: 60)
        await model.run(other)
        for _ in 0..<50 { await Task.yield() }
        #expect(transport.begun == 2 && time.count == waits)
    }

    @Test("the model hears no notice about the date any more")
    func dates() async throws {
        let h = try await UIHarness.make(start: false)
        let notices = NotificationCenter()
        h.model.certificateNotices = notices
        var reads = 0
        h.model.certificateDate = { reads += 1; return Date(timeIntervalSince1970: 0) }
        await h.model.start()
        notices.post(name: .NSCalendarDayChanged, object: nil)
        let before = reads
        #expect(await eventually { reads > before })
        await h.model.stop()
        let after = reads
        notices.post(name: .NSCalendarDayChanged, object: nil)
        for _ in 0..<50 { await Task.yield() }
        #expect(reads == after && h.model.certificateTimer?.isCancelled != false)
    }
}
