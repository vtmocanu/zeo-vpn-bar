import Foundation
import PrivilegedIPC
import VPNCore

/// Builds canonical payload trees for requests (client side) and success results
/// (helper side). The wire outcome vocabulary for `lease.create` is frozen here
/// because the frozen result enum in `PrivilegedIPC` carries no raw value: a
/// created lease reports `"created"` with its capability, and an idempotent
/// replay reports `"alreadyCreated"` with a null capability.
public enum PayloadEncoders {
    // MARK: Request payloads

    public static func negotiateRequestPayload(
        _ request: NegotiateRequest
    ) -> JSONValue {
        .object([
            "supportedProtocolVersions": versionsArray(request.supportedProtocolVersions),
        ])
    }

    public static func healthRequestPayload() -> JSONValue {
        .object([:])
    }

    public static func leaseCreateRequestPayload(_ request: LeaseCreateRequest) -> JSONValue {
        .object([
            "operationID": .string(request.operationID.rawValue),
            "profileID": .string(request.profileID.rawValue),
        ])
    }

    public static func leaseRecoverRequestPayload(_ request: LeaseRecoverRequest) -> JSONValue {
        .object([
            "operationID": .string(request.operationID.rawValue),
            "profileID": .string(request.profileID.rawValue),
        ])
    }

    public static func leaseQueryRequestPayload(_ request: borrowing LeaseQueryRequest) -> JSONValue {
        let capability = request.withCapabilityBytes { buffer in
            Base64URLCodec.encode([UInt8](buffer))
        }
        return .object([
            "capability": .string(capability),
            "leaseID": .string(request.leaseID.rawValue),
            "profileID": .string(request.profileID.rawValue),
        ])
    }

    public static func leaseRemoveRequestPayload(_ request: borrowing LeaseRemoveRequest) -> JSONValue {
        let capability = request.withCapabilityBytes { buffer in
            Base64URLCodec.encode([UInt8](buffer))
        }
        return .object([
            "capability": .string(capability),
            "leaseID": .string(request.leaseID.rawValue),
            "profileID": .string(request.profileID.rawValue),
        ])
    }

    public static func beginUnregisterRequestPayload(_ request: BeginUnregisterRequest) -> JSONValue {
        .object(["operationID": .string(request.operationID.rawValue)])
    }

    public static func cancelUnregisterRequestPayload(_ request: CancelUnregisterRequest) -> JSONValue {
        .object(["operationID": .string(request.operationID.rawValue)])
    }

    // MARK: Success results

    public static func negotiateResultPayload(_ result: NegotiateResult) -> JSONValue {
        .object([
            "selectedProtocolVersion": CodecScalars.numberToken(result.selectedProtocolVersion),
            "supportedProtocolVersions": versionsArray(result.supportedProtocolVersions),
        ])
    }

    public static func healthResultPayload(_ result: HealthResult) -> JSONValue {
        .object([
            "activeLeaseCount": CodecScalars.numberToken(result.activeLeaseCount),
            "buildVersion": .string(result.buildVersion.rawValue),
            "mode": .string(result.mode.rawValue),
        ])
    }

    public static func leaseCreateResultPayload(_ result: consuming LeaseCreateResult) -> JSONValue {
        switch consume result {
        case .created(let leaseID, let capability):
            let encoded = capability.withUnsafeBytes { buffer in
                Base64URLCodec.encode([UInt8](buffer))
            }
            return .object([
                "capability": .string(encoded),
                "leaseID": .string(leaseID.rawValue),
                "outcome": .string("created"),
            ])
        case .alreadyCreated(let leaseID):
            return .object([
                "capability": .null,
                "leaseID": .string(leaseID.rawValue),
                "outcome": .string("alreadyCreated"),
            ])
        }
    }

    public static func leaseQueryResultPayload(_ result: LeaseQueryResult) -> JSONValue {
        .object(["state": .string(result.state.rawValue)])
    }

    public static func leaseRemoveResultPayload(_ result: LeaseRemoveResult) -> JSONValue {
        .object(["outcome": .string(result.outcome.rawValue)])
    }

    public static func leaseRecoverResultPayload(_ result: LeaseRecoverResult) -> JSONValue {
        .object(["outcome": .string(result.outcome.rawValue)])
    }

    public static func beginUnregisterResultPayload(_ result: BeginUnregisterResult) -> JSONValue {
        .object([
            "leases": .array(result.leases.map(cleanupResultPayload)),
            "outcome": .string(result.outcome.rawValue),
        ])
    }

    public static func cancelUnregisterResultPayload(_ result: CancelUnregisterResult) -> JSONValue {
        .object(["outcome": .string(result.outcome.rawValue)])
    }

    public static func engineStartResultPayload(_ result: EngineStartResult) -> JSONValue {
        .object(["engineState": .string(result.engineState.rawValue)])
    }

    public static func engineStartOpenVPNResultPayload(_ result: EngineStartOpenVPNResult) -> JSONValue {
        .object(["engineState": .string(result.engineState.rawValue), "number": .string(Base64URLCodec.encode(result.number))])
    }

    /// On a route-slice session the result also carries `network` (an object
    /// or null) and `diagnosticsAppended` (a number or null); on any other
    /// session it never does. The same holds for `cleanupComplete` and a
    /// session with OpenVPN.
    public static func engineStatusResultPayload(
        _ result: EngineStatusResult, routeSlice: Bool = false, openVPN: Bool = false
    ) -> JSONValue {
        var members: [String: JSONValue] = [
            "diagnostics": .array(result.diagnostics.map { .string($0.rawValue) }),
            "engineState": .string(result.engineState.rawValue),
            "exitReason": result.exitReason.map { .string($0.rawValue) } ?? .null,
            "interfaceName": result.interfaceName.map { .string($0.rawValue) } ?? .null,
            "metadata": result.metadata.map { EngineMetadataCodec.payload($0, overflow: routeSlice || openVPN ? .kinds : .aggregate) } ?? .null,
        ]
        if routeSlice {
            members["network"] = result.network.map(EngineNetworkReportCodec.payload) ?? .null
            members["diagnosticsAppended"] = result.diagnosticsAppended.map(CodecScalars.numberToken) ?? .null
        }
        if openVPN { members["cleanupComplete"] = .bool(result.cleanupComplete) }
        return .object(members)
    }

    public static func engineStopResultPayload(_ result: EngineStopResult) -> JSONValue {
        .object(["engineState": .string(result.engineState.rawValue)])
    }

    public static func engineReconnectResultPayload(_ result: EngineReconnectResult) -> JSONValue {
        .object(["outcome": .string(result.rawValue)])
    }

    // MARK: Helpers

    private static func cleanupResultPayload(_ result: LeaseCleanupResult) -> JSONValue {
        let outcome: String
        let errorCode: JSONValue
        switch result.outcome {
        case .removed:
            outcome = "removed"
            errorCode = .null
        case .alreadyAbsent:
            outcome = "alreadyAbsent"
            errorCode = .null
        case .failed(let code):
            outcome = "failed"
            errorCode = .string(code.rawValue)
        }
        return .object([
            "errorCode": errorCode,
            "leaseID": .string(result.leaseID.rawValue),
            "outcome": .string(outcome),
        ])
    }

    private static func versionsArray(_ versions: SupportedProtocolVersions) -> JSONValue {
        .array(versions.values.map(CodecScalars.numberToken))
    }
}
