import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import HelperClient

// MARK: Doubles

private let removalLease = LeaseID(rawValue: "0000beef-0000-4000-8000-0000000000a1")!
private let otherRemovalLease = LeaseID(rawValue: "0000beef-0000-4000-8000-0000000000a2")!

private func healthResult(_ mode: HelperMode, _ count: UInt16) -> HealthResult {
    try! HealthResult(mode: mode, buildVersion: HelperBuildVersion(rawValue: "0.0.1")!, activeLeaseCount: count)
}

private let completeBegin = try! BeginUnregisterResult(outcome: .complete, leases: [])

private func partialBegin(_ codes: LeaseCleanupErrorCode...) -> BeginUnregisterResult {
    let ids = [removalLease, otherRemovalLease]
    return try! BeginUnregisterResult(
        outcome: .partial,
        leases: codes.enumerated().map { LeaseCleanupResult(leaseID: ids[$0.offset], outcome: .failed($0.element)) }
    )
}

private func envelope(_ code: PrivilegedIPCErrorCode) -> PrivilegedHelperClientError {
    .protocolError(PrivilegedIPCErrorPayload(code: code, retryable: true))
}

/// A scripted helper and app side that record one shared call log.
private final class RemovalScript: HelperLifecycleCalls, HelperServiceUnregistering, @unchecked Sendable {
    enum Reply<Value> {
        case value(Value)
        case error(any Error)
    }

    private let lock = NSLock()
    private var log: [String] = []
    private var beginOperations: [OperationID] = []
    private var cancelOperations: [OperationID] = []
    private var serviceEvidence: [(BeginUnregisterResult, HealthResult)] = []
    /// Replies consumed in order; the last one repeats.
    private var begins: [Reply<BeginUnregisterResult>] = [.value(completeBegin)]
    private var healths: [Reply<HealthResult>] = [.value(healthResult(.quiescing, 0))]
    private var cancels: [Reply<CancelUnregisterResult>] = [.value(CancelUnregisterResult(outcome: .active))]
    private var negotiateReply: Reply<Void> = .value(())
    private var serviceError: (any Error)?
    private var ledger: HelperRemovalLedger = .empty

    func scriptBegin(_ replies: Reply<BeginUnregisterResult>...) { lock.withLock { begins = replies } }
    func scriptHealth(_ replies: Reply<HealthResult>...) { lock.withLock { healths = replies } }
    func scriptCancel(_ replies: Reply<CancelUnregisterResult>...) { lock.withLock { cancels = replies } }
    func scriptNegotiate(_ reply: Reply<Void>) { lock.withLock { negotiateReply = reply } }
    func scriptService(_ error: (any Error)?) { lock.withLock { serviceError = error } }
    func scriptLedger(_ value: HelperRemovalLedger) { lock.withLock { ledger = value } }

    var calls: [String] { lock.withLock { log } }
    var beginIDs: [OperationID] { lock.withLock { beginOperations } }
    var cancelIDs: [OperationID] { lock.withLock { cancelOperations } }
    var evidence: [(BeginUnregisterResult, HealthResult)] { lock.withLock { serviceEvidence } }
    func record(_ call: String) { lock.withLock { log.append(call) } }

    private func next<Value>(_ queue: inout [Reply<Value>]) throws -> Value {
        let reply = queue.count > 1 ? queue.removeFirst() : queue[0]
        switch reply {
        case .value(let value): return value
        case .error(let error): throw error
        }
    }

    func negotiate() async throws -> NegotiateResult {
        let reply: Reply<Void> = lock.withLock {
            log.append("negotiate")
            return negotiateReply
        }
        if case .error(let error) = reply { throw error }
        return try NegotiateResult(selectedProtocolVersion: 1, supportedProtocolVersions: SupportedProtocolVersions([1]))
    }

    func health() async throws -> HealthResult {
        try lock.withLock {
            log.append("health")
            return try next(&healths)
        }
    }

    func beginUnregister(operationID: OperationID) async throws -> BeginUnregisterResult {
        try lock.withLock {
            log.append("begin")
            beginOperations.append(operationID)
            return try next(&begins)
        }
    }

    func cancelUnregister(operationID: OperationID) async throws -> CancelUnregisterResult {
        try lock.withLock {
            log.append("cancel")
            cancelOperations.append(operationID)
            return try next(&cancels)
        }
    }

    func unregisterService(after result: BeginUnregisterResult, health: HealthResult) async throws {
        let error: (any Error)? = lock.withLock {
            log.append("service")
            serviceEvidence.append((result, health))
            return serviceError
        }
        if let error { throw error }
    }

    var hooks: HelperRemovalHooks {
        HelperRemovalHooks(
            drainLedger: { [self] in
                lock.withLock {
                    log.append("drain")
                    return ledger
                }
            },
            afterServiceCall: { [self] in record("statusRead") }
        )
    }

    func removal() -> HelperRemoval {
        HelperRemoval(lifecycle: self, service: self)
    }
}

private func remove(
    _ removal: HelperRemoval,
    _ script: RemovalScript,
    _ policy: HelperRemovalLedgerPolicy = .requireEmpty
) async -> HelperRemovalOutcome {
    await removal.remove(ledgerPolicy: policy, hooks: script.hooks)
}

// MARK: Sequence and gate

@Suite("Helper removal sequence and gate")
struct HelperRemovalSequenceTests {
    @Test("the client is a lifecycle conformer")
    func clientConforms() throws {
        let client = try PrivilegedHelperClient(transport: RejectingTransport())
        let calls: any HelperLifecycleCalls = client
        _ = calls
    }

    @Test("begin, drain, then a fresh health read, then the service call, then the status read")
    func order() async {
        let script = RemovalScript()
        script.scriptHealth(.value(healthResult(.quiescing, 0)))
        let outcome = await remove(script.removal(), script)
        #expect(outcome == .removed)
        #expect(script.calls == ["begin", "drain", "health", "service", "statusRead"])
        let evidence = script.evidence
        #expect(evidence.count == 1)
        #expect(evidence.first?.0 == completeBegin)
        #expect(evidence.first?.1 == healthResult(.quiescing, 0))
    }

    @Test("the service receives the health read after the drain, never an earlier one")
    func healthIsReadAfterTheDrain() async {
        let script = RemovalScript()
        // Health shows leases until the drain runs; a removal that read health
        // before the drain would be refused.
        script.scriptHealth(.value(healthResult(.quiescing, 3)))
        let hooks = HelperRemovalHooks(
            drainLedger: {
                script.record("drain")
                script.scriptHealth(.value(healthResult(.quiescing, 0)))
                return .empty
            },
            afterServiceCall: {}
        )
        let removal = script.removal()
        #expect(await removal.remove(ledgerPolicy: .requireEmpty, hooks: hooks) == .removed)
        #expect(script.evidence.map(\.1) == [healthResult(.quiescing, 0)])

        // A second removal reads health again rather than reusing the first.
        script.scriptHealth(.value(healthResult(.quiescing, 5)))
        #expect(await remove(removal, script) == .gateRefused)
        #expect(script.calls.filter { $0 == "health" }.count == 2)
        #expect(script.evidence.count == 1)
    }

    @Test("begin is never skipped, even when the helper already looks paused and empty")
    func beginIsNeverSkipped() async {
        let script = RemovalScript()
        let removal = script.removal()
        for _ in 0..<2 {
            #expect(await remove(removal, script) == .removed)
        }
        #expect(script.calls.filter { $0 == "begin" }.count == 2)
        #expect(script.calls.first == "begin")
    }

    @Test("each removal and each resume uses a fresh operation ID")
    func freshOperationIDs() async {
        let script = RemovalScript()
        let removal = script.removal()
        _ = await remove(removal, script)
        _ = await remove(removal, script)
        _ = await removal.resume()
        _ = await removal.resume()
        #expect(Set(script.beginIDs).count == 2)
        #expect(Set(script.cancelIDs).count == 2)
    }

    @Test("the gate refuses unless fresh health shows a paused helper with zero leases",
          arguments: [(HelperMode.active, UInt16(0)), (.quiescing, 1), (.active, 3)])
    func gateRefuses(mode: HelperMode, count: UInt16) async {
        let script = RemovalScript()
        script.scriptHealth(.value(healthResult(mode, count)))
        #expect(await remove(script.removal(), script) == .gateRefused)
        #expect(!script.calls.contains("service"))
        #expect(!script.calls.contains("statusRead"))
    }

    @Test("a health read that fails never reaches the service")
    func healthFailure() async {
        let script = RemovalScript()
        script.scriptHealth(.error(PrivilegedHelperClientError.helperUnavailableOrUntrusted))
        #expect(await remove(script.removal(), script) == .helperUnreachable(.unavailable))
        script.scriptHealth(.error(envelope(.internalFailure)))
        #expect(await remove(script.removal(), script) == .gateRefused)
        #expect(!script.calls.contains("service"))
    }

    @Test("a partial begin or a begin error never reaches the drain, health, or service")
    func incompleteBeginStops() async {
        for reply: RemovalScript.Reply<BeginUnregisterResult> in [
            .value(partialBegin(.cleanupFailed)),
            .error(envelope(.internalFailure)),
            .error(envelope(.quiescing)),
            .error(PrivilegedHelperClientError.malformedResponse),
        ] {
            let script = RemovalScript()
            script.scriptBegin(reply)
            _ = await remove(script.removal(), script)
            #expect(script.calls == ["begin"])
        }
    }

    @Test("an outstanding ledger stops removal before health unless the user confirmed")
    func ledgerPolicy() async {
        let script = RemovalScript()
        script.scriptLedger(.outstanding)
        #expect(await remove(script.removal(), script) == .ledgerOutstanding)
        #expect(script.calls == ["begin", "drain"])

        let confirmed = RemovalScript()
        confirmed.scriptLedger(.outstanding)
        #expect(await remove(confirmed.removal(), confirmed, .proceedWithOutstanding) == .removed)
        #expect(confirmed.calls == ["begin", "drain", "health", "service", "statusRead"])
    }

    @Test("a confirmed removal with an outstanding ledger still runs the helper-side gate")
    func overrideKeepsTheGate() async {
        let script = RemovalScript()
        script.scriptLedger(.outstanding)
        script.scriptHealth(.value(healthResult(.quiescing, 2)))
        #expect(await remove(script.removal(), script, .proceedWithOutstanding) == .gateRefused)
        #expect(!script.calls.contains("service"))
    }

    @Test("a service refusal is a gate refusal; any other service error is reported; the status read runs either way")
    func serviceErrors() async {
        let refused = RemovalScript()
        refused.scriptService(HelperUnregistrationError.cleanupIncomplete)
        #expect(await remove(refused.removal(), refused) == .gateRefused)
        #expect(refused.calls.suffix(2) == ["service", "statusRead"])

        let failed = RemovalScript()
        failed.scriptService(NSError(domain: "service.domain", code: 1))
        #expect(await remove(failed.removal(), failed) == .serviceUnregisterFailed)
        #expect(failed.calls.suffix(2) == ["service", "statusRead"])
    }

    @Test("a second removal and a resume are refused inside the critical section")
    func criticalSection() async {
        let script = RemovalScript()
        let removal = script.removal()
        let inner = InnerResults()
        let hooks = HelperRemovalHooks(
            drainLedger: {
                await inner.set(
                    remove: await removal.remove(ledgerPolicy: .requireEmpty, hooks: script.hooks),
                    resume: await removal.resume()
                )
                return .empty
            },
            afterServiceCall: {
                await inner.setLate(
                    remove: await removal.remove(ledgerPolicy: .requireEmpty, hooks: script.hooks),
                    resume: await removal.resume()
                )
            }
        )
        #expect(await removal.remove(ledgerPolicy: .requireEmpty, hooks: hooks) == .removed)
        #expect(await inner.values == [.busy, .busy])
        #expect(await inner.resumes == [.busy, .busy])
        #expect(script.calls.filter { $0 == "begin" }.count == 1)
        #expect(!script.calls.contains("cancel"))
        // The section ends with the removal.
        #expect(await removal.resume() == .resumed)
    }

    @Test("a removal is refused while a resume is in progress")
    func resumeHoldsTheSection() async {
        let gate = SlowLifecycle()
        let removal = HelperRemoval(lifecycle: gate, service: RemovalScript())
        async let resumed = removal.resume()
        await gate.waitUntilCancelStarted()
        #expect(await removal.remove(ledgerPolicy: .requireEmpty, hooks: RemovalScript().hooks) == .busy)
        gate.release()
        #expect(await resumed == .resumed)
        #expect(gate.beginCount == 0)
    }
}

// MARK: Renegotiation

@Suite("Helper removal renegotiation")
struct HelperRemovalRenegotiationTests {
    @Test("notNegotiated renegotiates once and retries with the same operation ID")
    func renegotiatesOnce() async {
        let script = RemovalScript()
        script.scriptBegin(.error(envelope(.notNegotiated)), .value(completeBegin))
        #expect(await remove(script.removal(), script) == .removed)
        #expect(script.calls.prefix(3) == ["begin", "negotiate", "begin"])
        #expect(script.beginIDs.count == 2)
        #expect(Set(script.beginIDs).count == 1)
    }

    @Test("a second notNegotiated is the helper's refusal, not another renegotiation")
    func onlyOnce() async {
        let script = RemovalScript()
        script.scriptBegin(.error(envelope(.notNegotiated)))
        let outcome = await remove(script.removal(), script)
        #expect(outcome == .helperRefused(.notNegotiated, attemptsRemaining: 2))
        #expect(script.calls == ["begin", "negotiate", "begin"])
    }

    @Test("a refused renegotiation carries its own code and is not counted",
          arguments: [PrivilegedIPCErrorCode.noCommonProtocolVersion, .protocolVersionMismatch, .internalFailure])
    func negotiateRefusalNotCounted(code: PrivilegedIPCErrorCode) async {
        let script = RemovalScript()
        script.scriptBegin(.error(envelope(.notNegotiated)))
        script.scriptNegotiate(.error(envelope(code)))
        let removal = script.removal()
        for _ in 0..<(HelperRemoval.retryCap + 1) {
            #expect(await remove(removal, script) == .helperRefused(code, attemptsRemaining: HelperRemoval.retryCap))
        }
        #expect(await removal.attention == nil)
        #expect(script.calls.filter { $0 == "begin" }.count == HelperRemoval.retryCap + 1)
        script.scriptCancel(.error(envelope(.notNegotiated)))
        #expect(await removal.resume() == .helperRefused(code))
    }

    @Test("a negotiate transport failure stays a transport failure and is not counted")
    func negotiateTransport() async {
        let script = RemovalScript()
        script.scriptBegin(.error(envelope(.notNegotiated)))
        script.scriptNegotiate(.error(PrivilegedHelperClientError.helperUnavailableOrUntrusted))
        let removal = script.removal()
        for _ in 0..<(HelperRemoval.retryCap + 1) {
            #expect(await remove(removal, script) == .helperUnreachable(.unavailable))
        }
        #expect(await removal.attention == nil)
    }

    @Test("cancel renegotiates too")
    func cancelRenegotiates() async {
        let script = RemovalScript()
        script.scriptCancel(.error(envelope(.notNegotiated)), .value(CancelUnregisterResult(outcome: .alreadyActive)))
        let removal = script.removal()
        #expect(await removal.resume() == .resumed)
        #expect(script.calls == ["cancel", "negotiate", "cancel"])
    }

    @Test("a health read that needs renegotiation is a helper restart after begin: refused, never renegotiated")
    func healthNeverRenegotiates() async {
        let script = RemovalScript()
        script.scriptHealth(.error(envelope(.notNegotiated)), .value(healthResult(.quiescing, 0)))
        let removal = script.removal()
        #expect(await remove(removal, script) == .gateRefused)
        #expect(script.calls == ["begin", "drain", "health"])
        #expect(script.evidence.isEmpty)
        // Choosing Remove again starts a new removal, which runs begin afresh
        // before the next health read.
        #expect(await remove(removal, script) == .removed)
        #expect(script.calls.suffix(5) == ["begin", "drain", "health", "service", "statusRead"])
    }
}

// MARK: Retry cap

@Suite("Helper removal retry cap")
struct HelperRemovalRetryCapTests {
    @Test("three failed begins in a row need attention; the fourth never reaches the helper")
    func capAtThree() async {
        let script = RemovalScript()
        script.scriptBegin(.value(partialBegin(.cleanupFailed)))
        let removal = script.removal()
        #expect(await remove(removal, script) == .cleanupIncomplete(failedLeaseCount: 1, attemptsRemaining: 2))
        #expect(await remove(removal, script) == .cleanupIncomplete(failedLeaseCount: 1, attemptsRemaining: 1))
        #expect(await remove(removal, script) == .needsAttention(.retryLimitReached))
        #expect(await remove(removal, script) == .needsAttention(.retryLimitReached))
        #expect(await remove(removal, script, .proceedWithOutstanding) == .needsAttention(.retryLimitReached))
        #expect(script.calls.filter { $0 == "begin" }.count == 3)
        #expect(await removal.attention == .retryLimitReached)
    }

    @Test("error envelopes count toward the cap", arguments: [PrivilegedIPCErrorCode.internalFailure, .quiescing])
    func envelopesCount(code: PrivilegedIPCErrorCode) async {
        let script = RemovalScript()
        script.scriptBegin(.error(envelope(code)))
        let removal = script.removal()
        #expect(await remove(removal, script) == .helperRefused(code, attemptsRemaining: 2))
        #expect(await remove(removal, script) == .helperRefused(code, attemptsRemaining: 1))
        #expect(await remove(removal, script) == .needsAttention(.retryLimitReached))
    }

    @Test("a refusal because another copy is using the helper never counts")
    func inUseElsewhereDoesNotCount() async {
        let script = RemovalScript()
        script.scriptBegin(.error(envelope(.conflict)))
        let removal = script.removal()
        for _ in 0..<(HelperRemoval.retryCap * 2) {
            #expect(await remove(removal, script) == .inUseElsewhere)
        }
        #expect(await removal.attention == nil)
        #expect(!script.calls.contains("service"))
        script.scriptBegin(.value(partialBegin(.cleanupFailed)))
        #expect(await remove(removal, script) == .cleanupIncomplete(failedLeaseCount: 1, attemptsRemaining: 2))
    }

    @Test("a resume refused because another copy is removing the helper says so and keeps the count")
    func resumeOwnedElsewhere() async {
        let script = RemovalScript()
        script.scriptBegin(.value(partialBegin(.cleanupFailed)))
        script.scriptCancel(.error(envelope(.conflict)))
        let removal = script.removal()
        #expect(await remove(removal, script) == .cleanupIncomplete(failedLeaseCount: 1, attemptsRemaining: 2))
        #expect(await removal.resume() == .removalOwnedElsewhere)
        #expect(await remove(removal, script) == .cleanupIncomplete(failedLeaseCount: 1, attemptsRemaining: 1))
    }

    @Test("transport, malformed, and mismatched replies never count", arguments: [
        (PrivilegedHelperClientError.helperUnavailableOrUntrusted, HelperRemovalTransportFailure.unavailable),
        (.malformedResponse, .malformedResponse),
        (.requestIDMismatch, .requestIDMismatch),
    ])
    func transportDoesNotCount(error: PrivilegedHelperClientError, failure: HelperRemovalTransportFailure) async {
        let script = RemovalScript()
        script.scriptBegin(.error(error))
        let removal = script.removal()
        for _ in 0..<(HelperRemoval.retryCap * 2) {
            #expect(await remove(removal, script) == .helperUnreachable(failure))
        }
        script.scriptBegin(.value(partialBegin(.cleanupFailed)))
        #expect(await remove(removal, script) == .cleanupIncomplete(failedLeaseCount: 1, attemptsRemaining: 2))
    }

    @Test("a partial with only permanent failures needs attention without spending the cap",
          arguments: [LeaseCleanupErrorCode.journalInvalid, .ownershipMismatch])
    func permanentSkipsTheCap(code: LeaseCleanupErrorCode) async {
        let script = RemovalScript()
        let removal = script.removal()
        script.scriptBegin(.value(partialBegin(.cleanupFailed)))
        _ = await remove(removal, script)
        _ = await remove(removal, script)
        // Two attempts spent; a third counted failure would hit the cap.
        script.scriptBegin(.value(partialBegin(code, .ownershipMismatch)))
        #expect(await remove(removal, script) == .needsAttention(.permanentCleanupFailure))
        #expect(await removal.attention == .permanentCleanupFailure)
        #expect(await remove(removal, script) == .needsAttention(.permanentCleanupFailure))
        #expect(script.calls.filter { $0 == "begin" }.count == 3)
    }

    @Test("a permanent partial on a fresh removal needs attention at once")
    func permanentFirst() async {
        let script = RemovalScript()
        script.scriptBegin(.value(partialBegin(.journalInvalid)))
        let removal = script.removal()
        #expect(await remove(removal, script) == .needsAttention(.permanentCleanupFailure))
        #expect(!script.calls.contains("drain"))
    }

    @Test("a partial mixing a retryable failure with a permanent one counts normally")
    func mixedCounts() async {
        let script = RemovalScript()
        script.scriptBegin(.value(partialBegin(.cleanupFailed, .journalInvalid)))
        let removal = script.removal()
        #expect(await remove(removal, script) == .cleanupIncomplete(failedLeaseCount: 2, attemptsRemaining: 2))
    }

    @Test("a complete begin resets the count")
    func completeResets() async {
        let script = RemovalScript()
        let removal = script.removal()
        script.scriptBegin(.value(partialBegin(.cleanupFailed)))
        _ = await remove(removal, script)
        _ = await remove(removal, script)
        script.scriptBegin(.value(completeBegin))
        script.scriptLedger(.outstanding)
        #expect(await remove(removal, script) == .ledgerOutstanding)
        script.scriptBegin(.value(partialBegin(.cleanupFailed)))
        #expect(await remove(removal, script) == .cleanupIncomplete(failedLeaseCount: 1, attemptsRemaining: 2))
    }

    @Test("a resume answered active or alreadyActive clears attention and resets the count",
          arguments: [CancelUnregisterOutcome.active, .alreadyActive])
    func resumeResets(outcome: CancelUnregisterOutcome) async {
        let script = RemovalScript()
        script.scriptBegin(.error(envelope(.internalFailure)))
        let removal = script.removal()
        for _ in 0..<HelperRemoval.retryCap { _ = await remove(removal, script) }
        #expect(await removal.attention == .retryLimitReached)
        script.scriptCancel(.value(CancelUnregisterResult(outcome: outcome)))
        #expect(await removal.resume() == .resumed)
        #expect(await removal.attention == nil)
        #expect(await remove(removal, script) == .helperRefused(.internalFailure, attemptsRemaining: 2))
    }

    @Test("a resume that fails leaves attention in place")
    func failedResumeKeepsAttention() async {
        let script = RemovalScript()
        script.scriptBegin(.value(partialBegin(.journalInvalid)))
        let removal = script.removal()
        _ = await remove(removal, script)
        script.scriptCancel(.error(envelope(.quiescing)))
        #expect(await removal.resume() == .needsManualRecovery)
        script.scriptCancel(.error(PrivilegedHelperClientError.helperUnavailableOrUntrusted))
        #expect(await removal.resume() == .helperUnreachable(.unavailable))
        script.scriptCancel(.error(envelope(.internalFailure)))
        #expect(await removal.resume() == .helperRefused(.internalFailure))
        #expect(await removal.attention == .permanentCleanupFailure)
    }

    @Test("the cap is per instance: a new removal (a relaunch) starts from zero")
    func relaunchResets() async {
        let script = RemovalScript()
        script.scriptBegin(.value(partialBegin(.cleanupFailed)))
        let first = script.removal()
        for _ in 0..<HelperRemoval.retryCap { _ = await remove(first, script) }
        #expect(await first.attention == .retryLimitReached)
        let relaunched = script.removal()
        #expect(await relaunched.attention == nil)
        #expect(await remove(relaunched, script) == .cleanupIncomplete(failedLeaseCount: 1, attemptsRemaining: 2))
    }
}

// MARK: Support

private struct RejectingTransport: PrivilegedIPCTransport {
    func send(_ request: Data) async throws -> Data {
        throw PrivilegedHelperClientError.helperUnavailableOrUntrusted
    }
}

private actor InnerResults {
    private(set) var values: [HelperRemovalOutcome] = []
    private(set) var resumes: [HelperResumeOutcome] = []

    func set(remove: HelperRemovalOutcome, resume: HelperResumeOutcome) {
        values.append(remove)
        resumes.append(resume)
    }

    func setLate(remove: HelperRemovalOutcome, resume: HelperResumeOutcome) {
        set(remove: remove, resume: resume)
    }
}

/// A lifecycle whose cancel blocks until released, to hold a resume open.
private final class SlowLifecycle: HelperLifecycleCalls, @unchecked Sendable {
    private let lock = NSLock()
    private var started = false
    private var continuation: CheckedContinuation<Void, Never>?
    private var begins = 0

    var beginCount: Int { lock.withLock { begins } }

    func waitUntilCancelStarted() async {
        while !lock.withLock({ started }) {
            await Task.yield()
        }
    }

    func release() {
        let waiting = lock.withLock { () -> CheckedContinuation<Void, Never>? in
            defer { continuation = nil }
            return continuation
        }
        waiting?.resume()
    }

    func negotiate() async throws -> NegotiateResult {
        try NegotiateResult(selectedProtocolVersion: 1, supportedProtocolVersions: SupportedProtocolVersions([1]))
    }

    func health() async throws -> HealthResult { healthResult(.quiescing, 0) }

    func beginUnregister(operationID: OperationID) async throws -> BeginUnregisterResult {
        lock.withLock { begins += 1 }
        return completeBegin
    }

    func cancelUnregister(operationID: OperationID) async throws -> CancelUnregisterResult {
        await withCheckedContinuation { next in
            lock.withLock {
                continuation = next
                started = true
            }
        }
        return CancelUnregisterResult(outcome: .active)
    }
}
