import Foundation
import PrivilegedIPC
import VPNCore

/// Decodes a success-result tree back into a frozen typed result (client side).
///
/// A malformed or inconsistent result is rejected as `ResponseDecodeError`,
/// never coerced. These mirror `PayloadEncoders` one-for-one, so an
/// encode/decode round trip is total for every operation.
public enum ResultPayloadDecoders {
    static func requireExactKeys(_ value: JSONValue, _ operation: PrivilegedIPCOperation) throws {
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

    public static func decodeEngineStart(_ value: JSONValue) throws -> EngineStartResult {
        try requireExactKeys(value, .engineStart)
        do {
            return try EngineStartResult(engineState: try engineState(value))
        } catch {
            throw ResponseDecodeError.malformed
        }
    }

    public static func decodeEngineStartOpenVPN(_ value: JSONValue) throws -> EngineStartOpenVPNResult {
        try requireExactKeys(value, .engineStartOpenVPN)
        guard let encoded = value.member("number").flatMap(CodecScalars.string(from:)) else { throw ResponseDecodeError.malformed }
        do {
            return try EngineStartOpenVPNResult(
                engineState: try engineState(value),
                number: Base64URLCodec.decode(encoded, expectedByteCount: EngineWireLimits.openVPNNumberBytes))
        } catch {
            throw ResponseDecodeError.malformed
        }
    }

    /// A route-slice session requires `network` (object or null) and
    /// `diagnosticsAppended` (number or null); any other session refuses them,
    /// null included. A session with OpenVPN is a route-slice session that also
    /// requires `cleanupComplete`.
    public static func decodeEngineStatus(
        _ value: JSONValue, routeSlice: Bool = false, openVPN: Bool = false
    ) throws -> EngineStatusResult {
        let version = openVPN ? PrivilegedIPCWireContract.openVPNProtocolVersion
            : routeSlice ? PrivilegedIPCWireContract.routeSliceProtocolVersion : 2
        guard let keys = PrivilegedIPCOperation.engineStatus.successResultKeys(protocolVersion: version), value.objectKeys == Set(keys) else {
            throw ResponseDecodeError.malformed
        }
        var network: EngineNetworkReport?
        if routeSlice || openVPN, let raw = value.member("network"), raw != .null {
            guard let report = EngineNetworkReportCodec.decode(raw) else { throw ResponseDecodeError.malformed }
            network = report
        }
        var appended: UInt64?
        if routeSlice || openVPN, let raw = value.member("diagnosticsAppended"), raw != .null {
            guard let count = CodecScalars.uint64(from: raw) else { throw ResponseDecodeError.malformed }
            appended = count
        }
        var cleanupComplete = false
        if openVPN {
            guard case .bool(let flag)? = value.member("cleanupComplete") else { throw ResponseDecodeError.malformed }
            cleanupComplete = flag
        }
        let state = try engineState(value)
        guard let interfaceValue = value.member("interfaceName"),
              let interfaceName = nullable(interfaceValue, { CodecScalars.string(from: $0).flatMap(TunnelInterfaceName.init(rawValue:)) }),
              let reasonValue = value.member("exitReason"),
              let exitReason = nullable(reasonValue, { CodecScalars.string(from: $0).flatMap(EngineExitReason.init(rawValue:)) }),
              let metadataValue = value.member("metadata"),
              let metadata = nullable(metadataValue, { EngineMetadataCodec.decode($0, overflow: routeSlice || openVPN ? .kinds : .aggregate) }),
              case .array(let rawDiagnostics)? = value.member("diagnostics"),
              rawDiagnostics.count <= EngineWireLimits.diagnosticsMaximumLines
        else {
            throw ResponseDecodeError.malformed
        }
        var diagnostics: [EngineDiagnosticLine] = []
        diagnostics.reserveCapacity(rawDiagnostics.count)
        for raw in rawDiagnostics {
            guard let line = CodecScalars.string(from: raw).flatMap(EngineDiagnosticLine.init(rawValue:)) else {
                throw ResponseDecodeError.malformed
            }
            diagnostics.append(line)
        }
        do {
            return try EngineStatusResult(
                engineState: state,
                interfaceName: interfaceName,
                metadata: metadata,
                exitReason: exitReason,
                diagnostics: diagnostics,
                diagnosticsAppended: appended,
                network: network,
                cleanupComplete: cleanupComplete
            )
        } catch {
            throw ResponseDecodeError.malformed
        }
    }

    public static func decodeEngineStop(_ value: JSONValue) throws -> EngineStopResult {
        try requireExactKeys(value, .engineStop)
        do {
            return try EngineStopResult(engineState: try engineState(value))
        } catch {
            throw ResponseDecodeError.malformed
        }
    }

    public static func decodeEngineReconnect(_ value: JSONValue) throws -> EngineReconnectResult {
        try requireExactKeys(value, .engineReconnect)
        guard let token = value.member("outcome").flatMap(CodecScalars.string(from:)),
              let result = EngineReconnectResult(rawValue: token) else { throw ResponseDecodeError.malformed }
        return result
    }

    // MARK: Helpers

    private static func engineState(_ value: JSONValue) throws -> EngineState {
        guard let token = value.member("engineState").flatMap(CodecScalars.string(from:)),
              let state = EngineState(rawValue: token) else {
            throw ResponseDecodeError.malformed
        }
        return state
    }

    /// `.some(nil)` for JSON null, `.some(value)` for a valid value, nil when
    /// invalid.
    private static func nullable<Element>(_ value: JSONValue, _ element: (JSONValue) -> Element?) -> Element?? {
        if case .null = value { return .some(nil) }
        guard let decoded = element(value) else { return nil }
        return .some(decoded)
    }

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
