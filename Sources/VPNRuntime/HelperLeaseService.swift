import HelperClient
import PrivilegedIPC
import VPNCore

/// Why a helper lease request did not produce a semantic result. Closed values
/// only; no transport text or `Error` value is retained.
public enum HelperFailure: Equatable, Sendable {
    /// The transport failed before a valid reply: the helper is missing,
    /// untrusted, or unreachable.
    case unavailable
    /// The reply was not a well-formed response, so a lost reply is possible.
    case malformedResponse
    /// The reply did not echo the request ID, so a lost reply is possible.
    case requestIDMismatch
    /// The helper answered with a bounded error envelope.
    case protocolError(PrivilegedIPCErrorCode)

    /// Whether the request may have been applied without a usable reply, so the
    /// runtime must recover by operation ID before trusting any other outcome.
    var mayHaveBeenApplied: Bool {
        switch self {
        case .unavailable, .malformedResponse, .requestIDMismatch: return true
        case .protocolError: return false
        }
    }
}

/// The runtime-owned outcome of a lease create. Move-only because `created`
/// carries the only copy of the capability.
public enum LeaseCreateOutcome: ~Copyable, Sendable {
    case created(leaseID: LeaseID, capability: LeaseCapability)
    /// The helper already applied this operation ID; the capability is lost.
    case alreadyCreated(leaseID: LeaseID)
    case failed(HelperFailure)
}

/// The runtime-owned outcome of a lease remove or recover.
public enum LeaseReleaseOutcome: Equatable, Sendable {
    case removed
    case alreadyAbsent
    case failed(HelperFailure)

    var isConfirmedGone: Bool {
        switch self {
        case .removed, .alreadyAbsent: return true
        case .failed: return false
        }
    }
}

/// The helper lease operations the runtime needs, returning runtime-owned
/// outcomes instead of throwing. ``PrivilegedHelperClient`` conforms below; tests
/// inject a scripted stub.
public protocol HelperLeaseService: Sendable {
    func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome
    func leaseRemove(
        profileID: ProfileID,
        leaseID: LeaseID,
        capability: borrowing LeaseCapability
    ) async -> LeaseReleaseOutcome
    func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome
}

extension PrivilegedHelperClient: HelperLeaseService {
    public func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
        var renegotiated = false
        while true {
            do {
                switch try await createLease(profileID: profileID, operationID: operationID) {
                case .created(let leaseID, let capability):
                    return .created(leaseID: leaseID, capability: capability)
                case .alreadyCreated(let leaseID):
                    return .alreadyCreated(leaseID: leaseID)
                }
            } catch {
                let failure = Self.failure(error)
                if !renegotiated, await renegotiateIfNeeded(failure) {
                    renegotiated = true
                    continue
                }
                return .failed(failure)
            }
        }
    }

    public func leaseRemove(
        profileID: ProfileID,
        leaseID: LeaseID,
        capability: borrowing LeaseCapability
    ) async -> LeaseReleaseOutcome {
        var renegotiated = false
        while true {
            do {
                let result = try await removeLease(profileID: profileID, leaseID: leaseID, capability: capability)
                return Self.outcome(result.outcome)
            } catch {
                let failure = Self.failure(error)
                if !renegotiated, await renegotiateIfNeeded(failure) {
                    renegotiated = true
                    continue
                }
                return .failed(failure)
            }
        }
    }

    public func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome {
        var renegotiated = false
        while true {
            do {
                let result = try await recoverLease(profileID: profileID, operationID: operationID)
                return Self.outcome(result.outcome)
            } catch {
                let failure = Self.failure(error)
                if !renegotiated, await renegotiateIfNeeded(failure) {
                    renegotiated = true
                    continue
                }
                return .failed(failure)
            }
        }
    }

    /// `notNegotiated` means the helper restarted or never negotiated: negotiate
    /// once, then the caller retries the request once.
    private func renegotiateIfNeeded(_ failure: HelperFailure) async -> Bool {
        guard failure == .protocolError(.notNegotiated) else { return false }
        do {
            try await negotiate()
            return true
        } catch {
            return false
        }
    }

    private static func outcome(_ outcome: LeaseRemovalOutcome) -> LeaseReleaseOutcome {
        switch outcome {
        case .removed: return .removed
        case .alreadyAbsent: return .alreadyAbsent
        }
    }

    /// Maps the client's typed errors by case; anything else is treated as a
    /// transport failure, never as success.
    private static func failure(_ error: any Error) -> HelperFailure {
        guard let error = error as? PrivilegedHelperClientError else { return .unavailable }
        switch error {
        case .helperUnavailableOrUntrusted: return .unavailable
        case .malformedResponse: return .malformedResponse
        case .requestIDMismatch: return .requestIDMismatch
        case .protocolError(let payload): return .protocolError(payload.code)
        }
    }
}
