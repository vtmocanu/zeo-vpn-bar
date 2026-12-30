import Foundation
import PrivilegedIPC

/// The helper calls that removal needs. `PrivilegedHelperClient` conforms.
public protocol HelperLifecycleCalls: Sendable {
    @discardableResult
    func negotiate() async throws -> NegotiateResult
    func health() async throws -> HealthResult
    func beginUnregister(operationID: OperationID) async throws -> BeginUnregisterResult
    func cancelUnregister(operationID: OperationID) async throws -> CancelUnregisterResult
}

extension PrivilegedHelperClient: HelperLifecycleCalls {}

/// Unregisters the helper's service. The live conformer runs the platform-side
/// gate (`HelperRegistration.unregister(after:health:)`) again before the
/// platform call; a conformer that refuses throws
/// `HelperUnregistrationError.cleanupIncomplete`.
public protocol HelperServiceUnregistering: Sendable {
    func unregisterService(after result: BeginUnregisterResult, health: HealthResult) async throws
}

#if ZEOVPN_LIVE_XPC
/// The live service seam: the gated `SMAppService` unregister. Internal, so
/// no other module can pair it with a lifecycle of its own.
struct LiveHelperServiceUnregistering: HelperServiceUnregistering {
    func unregisterService(after result: BeginUnregisterResult, health: HealthResult) async throws {
        try HelperRegistration.unregister(after: result, health: health)
    }
}

extension HelperRemoval {
    /// The only public way to reach the live service seam: paired with the
    /// real helper client, so every result the gate sees came from the helper.
    public static func live(client: PrivilegedHelperClient) -> HelperRemoval {
        HelperRemoval(lifecycle: client, service: LiveHelperServiceUnregistering())
    }
}
#endif

/// What the app's lease-intent ledger held after its cleanup drain.
public enum HelperRemovalLedger: Equatable, Sendable {
    case empty
    /// Intents are left, or the ledger could not be read.
    case outstanding
}

/// Whether an outstanding app ledger stops removal.
public enum HelperRemovalLedgerPolicy: Equatable, Sendable {
    case requireEmpty
    /// The user confirmed removal with the ledger outstanding. This skips only
    /// the ledger check; the helper-side gate still applies.
    case proceedWithOutstanding
}

/// The app-side steps removal runs inside its critical section.
public struct HelperRemovalHooks: Sendable {
    /// Runs after a complete begin-unregister: drain the app's cleanup and
    /// report what the lease-intent ledger holds afterwards.
    public var drainLedger: @Sendable () async -> HelperRemovalLedger
    /// Runs after the service call, whatever its result, before the critical
    /// section ends: read the registration status again.
    public var afterServiceCall: @Sendable () async -> Void

    public init(
        drainLedger: @escaping @Sendable () async -> HelperRemovalLedger,
        afterServiceCall: @escaping @Sendable () async -> Void
    ) {
        self.drainLedger = drainLedger
        self.afterServiceCall = afterServiceCall
    }
}

/// A failure before any semantic reply. It never counts against the retry cap.
public enum HelperRemovalTransportFailure: Equatable, Sendable {
    case unavailable
    case malformedResponse
    case requestIDMismatch
}

/// Why removal is refused until the user resumes the helper.
public enum HelperRemovalAttention: Equatable, Sendable {
    /// Begin-unregister failed `HelperRemoval.retryCap` times in a row.
    case retryLimitReached
    /// Cleanup failed only with codes a retry cannot fix (`journalInvalid`,
    /// `ownershipMismatch`).
    case permanentCleanupFailure
}

public enum HelperRemovalOutcome: Equatable, Sendable {
    /// The service unregister call returned without error.
    case removed
    /// Another removal or resume is in progress.
    case busy
    /// Removal is refused, or just became refused, until the helper is resumed.
    case needsAttention(HelperRemovalAttention)
    /// Begin-unregister reported a partial cleanup; the helper stays paused.
    case cleanupIncomplete(failedLeaseCount: Int, attemptsRemaining: Int)
    /// Begin-unregister returned an error envelope (counted), or the
    /// renegotiation before its retry was refused (not counted, carrying the
    /// negotiate code). The helper may be paused.
    case helperRefused(PrivilegedIPCErrorCode, attemptsRemaining: Int)
    /// Another live connection uses a VPN or already prepared the removal, so
    /// the helper refused and changed nothing. Not counted.
    case inUseElsewhere
    /// The helper finished, but the app still holds lease intents. The helper
    /// stays paused; the service was not touched.
    case ledgerOutstanding
    /// A call failed before a semantic reply.
    case helperUnreachable(HelperRemovalTransportFailure)
    /// The health read after cleanup did not show a paused helper with zero
    /// leases, or it failed with an error envelope. The service was not touched.
    case gateRefused
    /// The service unregister call threw.
    case serviceUnregisterFailed
}

public enum HelperResumeOutcome: Equatable, Sendable {
    /// The helper answered `active` or `alreadyActive`.
    case resumed
    /// A removal or another resume is in progress.
    case busy
    /// The helper refused with `quiescing`: it is degraded and cannot leave
    /// quiescing mode without manual recovery.
    case needsManualRecovery
    case helperRefused(PrivilegedIPCErrorCode)
    /// Another live connection prepared the removal; only it can resume.
    case removalOwnedElsewhere
    case helperUnreachable(HelperRemovalTransportFailure)
}

/// Owns the helper-removal sequence and its retry cap.
///
/// One removal runs begin-unregister, the app's ledger drain, a fresh health
/// read, the unregister gate, the service call, and the app's status read, in
/// that order and as one critical section: a second removal or a resume is
/// refused until it ends. Begin is never skipped, the health read always
/// follows the drain, and no evidence is accepted from the caller or reused
/// from an earlier removal. The begin result never leaves this actor except to
/// the service seam.
///
/// The cap counts begin-unregister calls in a row that got a semantic reply
/// other than `complete`; `conflict` is not counted, because the helper changed
/// nothing. It lives in memory only and resets on `complete`, on
/// a successful resume, and with the process.
public actor HelperRemoval {
    public static let retryCap = 3

    private let lifecycle: any HelperLifecycleCalls
    private let service: any HelperServiceUnregistering
    private var busy = false
    private var consecutiveFailures = 0
    private var attentionReason: HelperRemovalAttention?

    public init(lifecycle: any HelperLifecycleCalls, service: any HelperServiceUnregistering) {
        self.lifecycle = lifecycle
        self.service = service
    }

    /// Set while removal is refused until a resume.
    public var attention: HelperRemovalAttention? { attentionReason }

    public func remove(ledgerPolicy: HelperRemovalLedgerPolicy, hooks: HelperRemovalHooks) async -> HelperRemovalOutcome {
        guard !busy else { return .busy }
        if let attentionReason { return .needsAttention(attentionReason) }
        busy = true
        defer { busy = false }

        let operationID = OperationID()
        let result: BeginUnregisterResult
        do {
            result = try await renegotiatingOnce { try await $0.beginUnregister(operationID: operationID) }
        } catch let failure as CallFailure {
            switch failure {
            case .transport(let transport):
                return .helperUnreachable(transport)
            case .envelope(.conflict):
                return .inUseElsewhere
            case .envelope(let code):
                return countFailure() ?? .helperRefused(code, attemptsRemaining: attemptsRemaining)
            case .negotiationRefused(let code):
                // Begin never reached the helper, so nothing is counted.
                return .helperRefused(code, attemptsRemaining: attemptsRemaining)
            }
        } catch {
            return .helperUnreachable(.unavailable)
        }

        switch result.outcome {
        case .partial:
            let failed = result.leases.compactMap { lease -> LeaseCleanupErrorCode? in
                if case .failed(let code) = lease.outcome { return code }
                return nil
            }
            if failed.allSatisfy({ $0 == .journalInvalid || $0 == .ownershipMismatch }) {
                attentionReason = .permanentCleanupFailure
                return .needsAttention(.permanentCleanupFailure)
            }
            return countFailure() ?? .cleanupIncomplete(failedLeaseCount: failed.count, attemptsRemaining: attemptsRemaining)
        case .complete:
            consecutiveFailures = 0
        }

        let ledger = await hooks.drainLedger()
        if ledger == .outstanding, ledgerPolicy == .requireEmpty {
            return .ledgerOutstanding
        }

        // Read only now, after the drain, right before the service call. No
        // renegotiation: `notNegotiated` here means the helper restarted after
        // begin, so the begin result no longer describes it. The helper stays
        // paused; choosing Remove Helper again runs begin afresh.
        let health: HealthResult
        do {
            health = try await lifecycle.health()
        } catch {
            if case .transport(let transport) = Self.classify(error) { return .helperUnreachable(transport) }
            return .gateRefused
        }
        guard HelperUnregistration.permitsServiceUnregistration(result: result, health: health) else {
            return .gateRefused
        }

        let outcome: HelperRemovalOutcome
        do {
            try await service.unregisterService(after: result, health: health)
            outcome = .removed
        } catch HelperUnregistrationError.cleanupIncomplete {
            outcome = .gateRefused
        } catch {
            outcome = .serviceUnregisterFailed
        }
        await hooks.afterServiceCall()
        return outcome
    }

    /// Asks the helper to leave quiescing mode. A reply of `active` or
    /// `alreadyActive` resets the retry cap.
    public func resume() async -> HelperResumeOutcome {
        guard !busy else { return .busy }
        busy = true
        defer { busy = false }

        let operationID = OperationID()
        do {
            _ = try await renegotiatingOnce { try await $0.cancelUnregister(operationID: operationID) }
        } catch CallFailure.transport(let transport) {
            return .helperUnreachable(transport)
        } catch CallFailure.envelope(.quiescing) {
            return .needsManualRecovery
        } catch CallFailure.envelope(.conflict) {
            return .removalOwnedElsewhere
        } catch CallFailure.envelope(let code), CallFailure.negotiationRefused(let code) {
            return .helperRefused(code)
        } catch {
            return .helperUnreachable(.unavailable)
        }
        consecutiveFailures = 0
        attentionReason = nil
        return .resumed
    }

    // MARK: Helpers

    private var attemptsRemaining: Int { max(0, Self.retryCap - consecutiveFailures) }

    /// Counts one failed begin; returns the needs-attention outcome once the
    /// cap is reached.
    private func countFailure() -> HelperRemovalOutcome? {
        consecutiveFailures += 1
        guard consecutiveFailures >= Self.retryCap else { return nil }
        attentionReason = .retryLimitReached
        return .needsAttention(.retryLimitReached)
    }

    private enum CallFailure: Error {
        case transport(HelperRemovalTransportFailure)
        /// The helper refused the call itself.
        case envelope(PrivilegedIPCErrorCode)
        /// The renegotiation before a retry was refused; the call itself was
        /// not retried.
        case negotiationRefused(PrivilegedIPCErrorCode)
    }

    /// Runs `call`; on `notNegotiated`, negotiates once and runs it once more.
    private func renegotiatingOnce<Result: Sendable>(
        _ call: (any HelperLifecycleCalls) async throws -> Result
    ) async throws -> Result {
        do {
            return try await call(lifecycle)
        } catch PrivilegedHelperClientError.protocolError(let payload) where payload.code == .notNegotiated {
            do {
                try await lifecycle.negotiate()
            } catch {
                // A transport failure stays one; a refusal keeps its own code
                // and is not the helper's answer to the original call.
                let failure = Self.classify(error)
                if case .envelope(let code) = failure { throw CallFailure.negotiationRefused(code) }
                throw failure
            }
            do {
                return try await call(lifecycle)
            } catch {
                throw Self.classify(error)
            }
        } catch {
            throw Self.classify(error)
        }
    }

    private static func classify(_ error: any Error) -> CallFailure {
        guard let error = error as? PrivilegedHelperClientError else { return .transport(.unavailable) }
        switch error {
        case .helperUnavailableOrUntrusted: return .transport(.unavailable)
        case .malformedResponse: return .transport(.malformedResponse)
        case .requestIDMismatch: return .transport(.requestIDMismatch)
        case .protocolError(let payload): return .envelope(payload.code)
        }
    }
}
