import Foundation
import PrivilegedIPC
import VPNCore

/// Decodes a success-result tree back into a frozen typed result (client side).
///
/// A malformed or inconsistent result is rejected as `ResponseDecodeError`,
/// never coerced. These mirror `PayloadEncoders` one-for-one, so an
/// encode/decode round trip is total for every operation.
public enum ResultPayloadDecoders {
    private static func requireExactKeys(_ value: JSONValue, _ operation: PrivilegedIPCOperation) throws {
        guard let keys = operation.successResultKeys, value.objectKeys == Set(keys) else {
            throw ResponseDecodeError.malformed
        }
    }

    public static func decodeNegotiate(_ value: JSONValue) throws -> NegotiateResult {
        try requireExactKeys(value, .negotiate)
        guard let selected = value.member("selectedProtocolVersion").flatMap(CodecScalars.uint16(from:)),
              case .array(let rawVersions)? = value.member("supportedProtocolVersions") else {
            throw ResponseDecodeError.malformed
        }
        let versions = try decodeVersions(rawVersions)
        do {
            return try NegotiateResult(selectedProtocolVersion: selected, supportedProtocolVersions: versions)
        } catch {
            throw ResponseDecodeError.malformed
        }
    }

    public static func decodeHealth(_ value: JSONValue) throws -> HealthResult {
        try requireExactKeys(value, .health)
        guard let activeLeaseCount = value.member("activeLeaseCount").flatMap(CodecScalars.uint16(from:)),
              let buildToken = value.member("buildVersion").flatMap(CodecScalars.string(from:)),
              let buildVersion = HelperBuildVersion(rawValue: buildToken),
              let modeToken = value.member("mode").flatMap(CodecScalars.string(from:)),
              let mode = HelperMode(rawValue: modeToken) else {
            throw ResponseDecodeError.malformed
        }
        do {
            return try HealthResult(mode: mode, buildVersion: buildVersion, activeLeaseCount: activeLeaseCount)
        } catch {
            throw ResponseDecodeError.malformed
        }
    }

    public static func decodeLeaseCreate(_ value: JSONValue) throws -> LeaseCreateResult {
        try requireExactKeys(value, .leaseCreate)
        guard let leaseID = value.member("leaseID").flatMap(CodecScalars.leaseID(from:)),
              let outcome = value.member("outcome").flatMap(CodecScalars.string(from:)),
              let capabilityValue = value.member("capability") else {
            throw ResponseDecodeError.malformed
        }
        switch outcome {
        case "created":
            guard let encoded = CodecScalars.string(from: capabilityValue) else {
                throw ResponseDecodeError.malformed
            }
            let bytes: [UInt8]
            do {
                bytes = try Base64URLCodec.decode(encoded, expectedByteCount: LeaseCapability.byteCount)
            } catch {
                throw ResponseDecodeError.malformed
            }
            do {
                return .created(leaseID: leaseID, capability: try LeaseCapability(copying: bytes))
            } catch {
                throw ResponseDecodeError.malformed
            }
        case "alreadyCreated":
            guard case .null = capabilityValue else { throw ResponseDecodeError.malformed }
            return .alreadyCreated(leaseID: leaseID)
        default:
            throw ResponseDecodeError.malformed
        }
    }

    public static func decodeLeaseQuery(_ value: JSONValue) throws -> LeaseQueryResult {
        try requireExactKeys(value, .leaseQuery)
        guard let stateToken = value.member("state").flatMap(CodecScalars.string(from:)),
              let state = LeaseState(rawValue: stateToken) else {
            throw ResponseDecodeError.malformed
        }
        return LeaseQueryResult(state: state)
    }

    public static func decodeLeaseRemove(_ value: JSONValue) throws -> LeaseRemoveResult {
        try requireExactKeys(value, .leaseRemove)
        return LeaseRemoveResult(outcome: try removalOutcome(value))
    }

    public static func decodeLeaseRecover(_ value: JSONValue) throws -> LeaseRecoverResult {
        try requireExactKeys(value, .leaseRecover)
        return LeaseRecoverResult(outcome: try removalOutcome(value))
    }

    public static func decodeBeginUnregister(_ value: JSONValue) throws -> BeginUnregisterResult {
        try requireExactKeys(value, .lifecycleBeginUnregister)
        guard let outcomeToken = value.member("outcome").flatMap(CodecScalars.string(from:)),
              let outcome = BeginUnregisterOutcome(rawValue: outcomeToken),
              case .array(let rawLeases)? = value.member("leases") else {
            throw ResponseDecodeError.malformed
        }
        let leases = try rawLeases.map(decodeCleanupResult)
        do {
            return try BeginUnregisterResult(outcome: outcome, leases: leases)
        } catch {
            throw ResponseDecodeError.malformed
        }
    }

    public static func decodeCancelUnregister(_ value: JSONValue) throws -> CancelUnregisterResult {
        try requireExactKeys(value, .lifecycleCancelUnregister)
        guard let outcomeToken = value.member("outcome").flatMap(CodecScalars.string(from:)),
              let outcome = CancelUnregisterOutcome(rawValue: outcomeToken) else {
            throw ResponseDecodeError.malformed
        }
        return CancelUnregisterResult(outcome: outcome)
    }

    /// Stub, failing closed: always throws `internalFailure`.
    public static func decodeEngineStart(_ value: JSONValue) throws -> EngineStartResult {
        throw CodecSemanticError(.internalFailure)
    }

    /// Stub, failing closed: always throws `internalFailure`.
    public static func decodeEngineStatus(_ value: JSONValue) throws -> EngineStatusResult {
        throw CodecSemanticError(.internalFailure)
    }

    /// Stub, failing closed: always throws `internalFailure`.
    public static func decodeEngineStop(_ value: JSONValue) throws -> EngineStopResult {
        throw CodecSemanticError(.internalFailure)
    }

    // MARK: Helpers

    private static func removalOutcome(_ value: JSONValue) throws -> LeaseRemovalOutcome {
        guard let token = value.member("outcome").flatMap(CodecScalars.string(from:)),
              let outcome = LeaseRemovalOutcome(rawValue: token) else {
            throw ResponseDecodeError.malformed
        }
        return outcome
    }

    private static func decodeVersions(_ raw: [JSONValue]) throws -> SupportedProtocolVersions {
        var versions: [UInt16] = []
        versions.reserveCapacity(raw.count)
        for value in raw {
            guard let version = CodecScalars.uint16(from: value) else {
                throw ResponseDecodeError.malformed
            }
            versions.append(version)
        }
        do {
            return try SupportedProtocolVersions(versions)
        } catch {
            throw ResponseDecodeError.malformed
        }
    }

    private static func decodeCleanupResult(_ value: JSONValue) throws -> LeaseCleanupResult {
        guard value.objectKeys == Set(PrivilegedIPCWireContract.lifecycleLeaseResultKeys),
              let leaseID = value.member("leaseID").flatMap(CodecScalars.leaseID(from:)),
              let outcomeToken = value.member("outcome").flatMap(CodecScalars.string(from:)),
              let errorCodeValue = value.member("errorCode") else {
            throw ResponseDecodeError.malformed
        }
        switch outcomeToken {
        case "removed":
            guard case .null = errorCodeValue else { throw ResponseDecodeError.malformed }
            return LeaseCleanupResult(leaseID: leaseID, outcome: .removed)
        case "alreadyAbsent":
            guard case .null = errorCodeValue else { throw ResponseDecodeError.malformed }
            return LeaseCleanupResult(leaseID: leaseID, outcome: .alreadyAbsent)
        case "failed":
            guard let codeToken = CodecScalars.string(from: errorCodeValue),
                  let code = LeaseCleanupErrorCode(rawValue: codeToken) else {
                throw ResponseDecodeError.malformed
            }
            return LeaseCleanupResult(leaseID: leaseID, outcome: .failed(code))
        default:
            throw ResponseDecodeError.malformed
        }
    }
}
