import AppControl
import Foundation
import HelperClient
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// The helper-removal doubles and rig, shared by the removal UI tests and the
/// `zeovpn helper` tests (PRD #17).
/// A scripted helper lifecycle and service seam. Begin moves the helper to
/// quiescing; the service call flips registration to not registered.
final class UIRemovalHelper: HelperLifecycleCalls, HelperServiceUnregistering, @unchecked Sendable {
    private let lock = NSLock()
    private let status: FixedHelperStatusSource
    private var log: [String] = []
    private var beginReply: Result<BeginUnregisterResult, PrivilegedHelperClientError> = .success(
        try! BeginUnregisterResult(outcome: .complete, leases: [])
    )
    private var cancelReply: Result<CancelUnregisterResult, PrivilegedHelperClientError> = .success(
        CancelUnregisterResult(outcome: .active)
    )
    private var quiescing = false
    /// Runs inside begin, on the main actor, before the reply.
    var duringBegin: (@MainActor () async -> Void)?
    /// Runs inside the service call, on the main actor.
    var duringService: (@MainActor () async -> Void)?

    init(status: FixedHelperStatusSource) {
        self.status = status
    }

    var calls: [String] { lock.withLock { log } }
    func replyToBegin(_ reply: Result<BeginUnregisterResult, PrivilegedHelperClientError>) { lock.withLock { beginReply = reply } }
    func replyToCancel(_ reply: Result<CancelUnregisterResult, PrivilegedHelperClientError>) { lock.withLock { cancelReply = reply } }

    func negotiate() async throws -> NegotiateResult {
        try NegotiateResult(selectedProtocolVersion: 1, supportedProtocolVersions: SupportedProtocolVersions([1]))
    }

    func health() async throws -> HealthResult {
        let mode: HelperMode = lock.withLock {
            log.append("health")
            return quiescing ? .quiescing : .active
        }
        return try HealthResult(mode: mode, buildVersion: HelperBuildVersion(rawValue: "0.0.1")!, activeLeaseCount: 0)
    }

    func beginUnregister(operationID: OperationID) async throws -> BeginUnregisterResult {
        if let duringBegin { await duringBegin() }
        let reply = lock.withLock {
            log.append("begin")
            quiescing = true
            return beginReply
        }
        status.set(HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 0)))
        return try reply.get()
    }

    func cancelUnregister(operationID: OperationID) async throws -> CancelUnregisterResult {
        let reply = lock.withLock {
            log.append("cancel")
            return cancelReply
        }
        let result = try reply.get()
        lock.withLock { quiescing = false }
        status.set(FixedHelperStatusSource.ready)
        return result
    }

    func unregisterService(after result: BeginUnregisterResult, health: HealthResult) async throws {
        lock.withLock { log.append("service") }
        if let duringService { await duringService() }
        status.set(HelperObservation(registration: .notRegistered, probe: nil))
    }
}

/// A model over the UI harness's stores and doubles, with a real removal actor.
@MainActor
struct RemovalRig {
    let harness: UIHarness
    let helper: UIRemovalHelper
    let model: AppModel

    static func make(
        profiles: [VPNProfile] = [],
        removal: ((UIRemovalHelper) -> any HelperRemovalSource)? = nil,
        statusSource: ((FixedHelperStatusSource) -> any HelperStatusSource)? = nil,
        beforeLoad: ((URL) async throws -> Void)? = nil
    ) async throws -> RemovalRig {
        let harness = try await UIHarness.make(profiles: profiles, beforeLoad: beforeLoad, start: false)
        let helper = UIRemovalHelper(status: harness.status)
        var dependencies = harness.model.dependencies
        dependencies.helperRemoval = removal?(helper) ?? HelperRemoval(lifecycle: helper, service: helper)
        if let statusSource {
            dependencies = AppDependencies(
                profileStore: dependencies.profileStore, credentialStore: dependencies.credentialStore,
                helperLeaseService: dependencies.helperLeaseService, helperStatusSource: statusSource(harness.status),
                adapters: dependencies.adapters, clock: dependencies.clock, timeouts: dependencies.timeouts,
                helperRemoval: dependencies.helperRemoval, engineService: dependencies.engineService
            )
        }
        let model = AppModel(dependencies: dependencies).ignoringUnresponsiveHelper()
        await model.start()
        return RemovalRig(harness: harness, helper: helper, model: model)
    }

    func connect(_ profile: VPNProfile) async throws {
        for slot in FakeEngineAdapter.allSlots {
            try await harness.saveCredential(UIFixtures.loginSentinel, profileID: profile.id, slot: slot)
        }
        await model.connect(profile.id)
        #expect(await eventually { model.runtimeStates[profile.id]?.attemptID != nil })
        let attemptID = try #require(model.runtimeStates[profile.id]?.attemptID)
        #expect(await eventually { harness.engine.session(attemptID) != nil })
        harness.engine.send(.authenticated, to: attemptID)
        harness.engine.send(.connected, to: attemptID)
        #expect(await eventually { model.runtimeStates[profile.id]?.isConnected ?? false })
    }

    /// Connects then disconnects with the lease release failing, leaving one
    /// lease intent in the ledger.
    func leaveLeaseIntent(_ profile: VPNProfile) async throws {
        try await connect(profile)
        harness.helper.replyToRemove(.failed(.unavailable))
        harness.helper.replyToRecover(.failed(.unavailable))
        await model.disconnect(profile.id)
        #expect(await eventually {
            if case .cleanupPending = model.runtimeStates[profile.id] { return true }
            return false
        })
        #expect(try await model.profileStore.leaseIntents().map(\.profileID) == [profile.id])
    }
}

/// A removal source that answers each remove with the next scripted outcome.
final class ScriptedRemovalOutcomes: HelperRemovalSource, @unchecked Sendable {
    private let lock = NSLock()
    private var outcomes: [HelperRemovalOutcome]

    init(_ outcomes: [HelperRemovalOutcome]) {
        self.outcomes = outcomes
    }

    func remove(ledgerPolicy: HelperRemovalLedgerPolicy, hooks: HelperRemovalHooks) async -> HelperRemovalOutcome {
        lock.withLock { outcomes.count > 1 ? outcomes.removeFirst() : outcomes[0] }
    }

    func resume() async -> HelperResumeOutcome {
        .resumed
    }
}


/// Holds the next status read until released, answering with the
/// observation current when the read began: a stale read in flight.
final class HeldStatusSource: HelperStatusSource, @unchecked Sendable {
    private let lock = NSLock()
    private let base: FixedHelperStatusSource
    private var holding = false
    private var waiter: CheckedContinuation<Void, Never>?
    private var held = false
    private var releasedEarly = false

    init(base: FixedHelperStatusSource) {
        self.base = base
    }

    /// Makes the next read wait for ``release()``.
    func holdNext() { lock.withLock { holding = true } }

    /// Whether a read is waiting.
    var isHolding: Bool { lock.withLock { held } }

    func release() {
        let waiting: CheckedContinuation<Void, Never>? = lock.withLock {
            held = false
            defer { waiter = nil }
            if waiter == nil { releasedEarly = true }
            return waiter
        }
        waiting?.resume()
    }

    /// When set, every read reports this instead of the base, whatever the
    /// removal doubles write there.
    var override: HelperObservation? {
        get { lock.withLock { overriding } }
        set { lock.withLock { overriding = newValue } }
    }
    private var overriding: HelperObservation?

    func observe() async -> HelperObservation {
        let read = await base.observe()
        let snapshot = override ?? read
        let hold: Bool = lock.withLock {
            defer { holding = false }
            return holding
        }
        guard hold else { return snapshot }
        await withCheckedContinuation { continuation in
            let resumeNow: Bool = lock.withLock {
                if releasedEarly {
                    releasedEarly = false
                    return true
                }
                waiter = continuation
                held = true
                return false
            }
            if resumeNow { continuation.resume() }
        }
        return snapshot
    }

    /// What the next read reports once a registration returns, as macOS
    /// would after the submit.
    var afterRegister: HelperObservation? {
        get { lock.withLock { nextAfterRegister } }
        set { lock.withLock { nextAfterRegister = newValue } }
    }
    private var nextAfterRegister: HelperObservation?
    private var registerGate: CheckedContinuation<Void, Never>?
    private var holdingRegister = false
    private var registerWaiting = false

    /// Makes registrations wait for ``releaseRegister()``.
    func holdRegister() { lock.withLock { holdingRegister = true } }
    var isRegisterWaiting: Bool { lock.withLock { registerWaiting } }
    func releaseRegister() {
        let gate: CheckedContinuation<Void, Never>? = lock.withLock {
            holdingRegister = false
            registerWaiting = false
            defer { registerGate = nil }
            return registerGate
        }
        gate?.resume()
    }

    func register() async -> HelperRegistrationResult {
        if lock.withLock({ holdingRegister }) {
            await withCheckedContinuation { continuation in
                let resumeNow: Bool = lock.withLock {
                    guard holdingRegister else { return true }
                    registerGate = continuation
                    registerWaiting = true
                    return false
                }
                if resumeNow { continuation.resume() }
            }
        }
        let result = await base.register()
        if let next = afterRegister { base.set(next) }
        return result
    }
    @MainActor func openSystemSettings() { base.openSystemSettings() }
}

/// Runs a blocking call (a socket read, a follow queue wait) on its own
/// thread, so tests running in parallel never park the shared concurrency
/// pool's threads and starve each other.
func onOwnThread<T: Sendable>(_ body: @escaping @Sendable () -> T) async -> T {
    await withCheckedContinuation { continuation in
        Thread.detachNewThread { continuation.resume(returning: body()) }
    }
}

/// Every frame of an answer, its stream read on its own thread until it ends.
func controlFrames(_ answer: ControlAnswer) async -> [ControlResponse] {
    let initial = answer.frames
    guard let queue = answer.follow else { return initial }
    return await onOwnThread {
        var frames = initial
        while true {
            switch queue.next(timeout: 30) {
            case .frame(let frame): frames.append(frame)
            case .event: continue
            case .timedOut, .finished: return frames
            }
        }
    }
}
