#if DEBUG
import Foundation
import PrivilegedIPC
import ProfileStore
import VPNCore
@testable import VPNRuntime

/// Measurement 18: the auth agent's 10 ms `engine.status` sampling for the
/// production-readiness batch only. It polls through the revocable lease
/// handle the runtime gives the session, never a copy of the capability, so
/// a released lease ends the sampling without any I/O.

/// Every lease handle the runtime hands a session, in order. More than one
/// means a reconnect: the batch then refuses to grade.
final class SessionLeaseRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var handles: [EngineLeaseHandle] = []
    func record(_ handle: EngineLeaseHandle) { lock.withLock { handles.append(handle) } }
    var handleCount: Int { lock.withLock { handles.count } }
    /// The only handle, or nil when there is none or more than one.
    var onlyHandle: EngineLeaseHandle? { lock.withLock { handles.count == 1 ? handles[0] : nil } }
}

/// An adapter that forwards everything and records each session's lease handle.
struct LeaseRecordingAdapter: EngineAdapter {
    let inner: any EngineAdapter
    let recorder: SessionLeaseRecorder
    var backend: VPNBackend { inner.backend }
    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] { inner.credentialSlots(for: profile) }
    func readiness(for profile: VPNProfile) async -> EngineProfileReadiness { await inner.readiness(for: profile) }
    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        recorder.record(lease)
        return inner.makeSession(profile: profile, attemptID: attemptID, lease: lease)
    }
}

enum AgentStatusSampler {
    static let interval: Duration = .milliseconds(10)

    enum Ending: Equatable { case released, stopped, cancelled, refused }

    /// `run` at high priority, with timer coalescing off while it samples: a
    /// pause over 50 ms between samples makes the whole case inconclusive.
    static func start(_ handle: EngineLeaseHandle, stopped: @escaping @Sendable () -> Bool) -> Task<(ending: Ending, sent: Int), Never> {
        Task(priority: .high) {
            let activity = ProcessInfo.processInfo.beginActivity(options: [.userInitiatedAllowingIdleSystemSleep, .latencyCritical],
                                                                 reason: "status sampling")
            defer { ProcessInfo.processInfo.endActivity(activity) }
            return await run(handle, stopped: stopped)
        }
    }

    /// Polls `engine.status` through `handle` every `interval`. Before each
    /// request it stops on `stopped` or task cancellation; it stops after a
    /// released lease or a refused reply. `sent` counts requests that went
    /// to the service.
    static func run(_ handle: EngineLeaseHandle, stopped: @Sendable () -> Bool) async -> (ending: Ending, sent: Int) {
        var sent = 0
        while true {
            if stopped() { return (.stopped, sent) }
            if Task.isCancelled { return (.cancelled, sent) }
            switch await handle.status() {
            case .leaseReleased: return (.released, sent)
            case .failed: return (.refused, sent + 1)
            case .success: sent += 1
            }
            do { try await Task.sleep(for: interval) } catch { return (.cancelled, sent) }
        }
    }

    /// Revocation, cancellation and a refused reply each stop all IPC; a stop
    /// request before the first poll sends nothing.
    static func selfTest() async throws {
        final class CountingService: HelperEngineService, @unchecked Sendable {
            private let lock = NSLock()
            private var count = 0
            private let refuse: Bool
            private var lowest: TaskPriority?
            /// The lowest priority any request ran at.
            var priority: TaskPriority? { lock.withLock { lowest } }
            init(refuse: Bool = false) { self.refuse = refuse }
            var calls: Int { lock.withLock { count } }
            func engineStart(_ request: consuming EngineStartRequest) async -> EngineCallOutcome<EngineStartResult> { .failed(.unavailable) }
            func engineStatus(_ request: consuming EngineStatusRequest) async -> EngineCallOutcome<EngineStatusResult> {
                let current = Task.currentPriority
                lock.withLock { count += 1; lowest = min(lowest ?? current, current) }
                if refuse { return .failed(.unavailable) }
                guard let result = try? EngineStatusResult(engineState: .starting, interfaceName: nil, metadata: nil,
                                                           exitReason: nil, diagnostics: []) else { return .failed(.unavailable) }
                return .success(result)
            }
            func engineStop(_ request: consuming EngineStopRequest) async -> EngineCallOutcome<EngineStopResult> { .failed(.unavailable) }
        }
        struct Failed: Error {}
        func handle(_ service: CountingService) throws -> EngineLeaseHandle {
            EngineLeaseHandle(
                profileID: ProfileID(rawValue: "00000000-0000-4000-8000-000000000009")!,
                leaseID: LeaseID(rawValue: "cccccccc-cccc-4ccc-8ccc-cccccccccccc")!,
                attemptID: AttemptID(rawValue: "dddddddd-dddd-4ddd-8ddd-dddddddddddd")!,
                capability: try LeaseCapability(copying: [UInt8](repeating: 7, count: LeaseCapability.byteCount)),
                service: service)
        }
        func waitFor(_ service: CountingService, calls: Int) async throws {
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            while service.calls < calls {
                guard ContinuousClock.now < deadline else { throw Failed() }
                try await Task.sleep(for: .milliseconds(5))
            }
        }
        // Revocation.
        let revoked = CountingService()
        let revokedHandle = try handle(revoked)
        // Each loop is capped, so a regression fails here instead of hanging.
        let first = start(revokedHandle, stopped: { revoked.calls > 200 })
        try await waitFor(revoked, calls: 3)
        _ = revokedHandle.revoke()
        let byRevocation = await first.value
        try await Task.sleep(for: .milliseconds(50))
        guard byRevocation.ending == .released, byRevocation.sent == revoked.calls, revokedHandle.isRevoked,
              let priority = revoked.priority, priority >= .high else { throw Failed() }
        // Cancellation while the handle stays valid.
        let cancelled = CountingService()
        let validHandle = try handle(cancelled)
        let second = Task { await run(validHandle, stopped: { cancelled.calls > 200 }) }
        try await waitFor(cancelled, calls: 3)
        second.cancel()
        let byCancellation = await second.value
        try await Task.sleep(for: .milliseconds(50))
        guard byCancellation.ending == .cancelled, byCancellation.sent == cancelled.calls, !validHandle.isRevoked else {
            throw Failed()
        }
        // A refused reply ends the loop after that one request.
        let refusing = CountingService(refuse: true)
        let byRefusal = await run(try handle(refusing), stopped: { refusing.calls > 5 })
        try await Task.sleep(for: .milliseconds(50))
        guard byRefusal == (.refused, 1), refusing.calls == 1 else { throw Failed() }
        // Stopped before the first poll.
        let idle = CountingService()
        guard await run(try handle(idle), stopped: { true }) == (.stopped, 0), idle.calls == 0 else { throw Failed() }
    }
}
#endif
