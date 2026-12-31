import Foundation
import PrivilegedIPC
import VPNCore

/// Maps a bounded, already-parsed payload tree into a frozen typed request.
///
/// Shape and JSON-type problems raise `invalidRequest`; a value outside its
/// allowed domain (bad UUID, out-of-range version, non-canonical capability)
/// raises `invalidArgument`. Each decoder first enforces the operation's exact
/// frozen key set, so unknown or missing members are rejected before any field
/// is read.
public enum RequestPayloadDecoders {
    static func requireExactKeys(
        _ payload: JSONValue,
        _ operation: PrivilegedIPCOperation
    ) throws {
        guard let keys = operation.requestPayloadKeys else {
            throw CodecSemanticError(.invalidRequest)
        }
        guard let actual = payload.objectKeys, actual == Set(keys) else {
            throw CodecSemanticError(.invalidRequest)
        }
    }

    public static func decodeNegotiate(_ payload: JSONValue) throws -> NegotiateRequest {
        try requireExactKeys(payload, .negotiate)
        guard case .array(let rawVersions)? = payload.member("supportedProtocolVersions") else {
            throw CodecSemanticError(.invalidRequest)
        }
        var versions: [UInt16] = []
        versions.reserveCapacity(rawVersions.count)
        for raw in rawVersions {
            guard let version = CodecScalars.uint16(from: raw) else {
                throw CodecSemanticError(.invalidArgument)
            }
            versions.append(version)
        }
        do {
            return NegotiateRequest(supportedProtocolVersions: try SupportedProtocolVersions(versions))
        } catch {
            throw CodecSemanticError(.invalidArgument)
        }
    }

    public static func decodeHealth(_ payload: JSONValue) throws -> HealthRequest {
        try requireExactKeys(payload, .health)
        return HealthRequest()
    }

    public static func decodeLeaseCreate(_ payload: JSONValue) throws -> LeaseCreateRequest {
        try requireExactKeys(payload, .leaseCreate)
        let profileID = try requireProfileID(payload)
        let operationID = try requireOperationID(payload)
        return LeaseCreateRequest(profileID: profileID, operationID: operationID)
    }

    public static func decodeLeaseRecover(_ payload: JSONValue) throws -> LeaseRecoverRequest {
        try requireExactKeys(payload, .leaseRecover)
        let profileID = try requireProfileID(payload)
        let operationID = try requireOperationID(payload)
        return LeaseRecoverRequest(profileID: profileID, operationID: operationID)
    }

    public static func decodeLeaseQuery(_ payload: JSONValue) throws -> LeaseQueryRequest {
        try requireExactKeys(payload, .leaseQuery)
        let profileID = try requireProfileID(payload)
        let leaseID = try requireLeaseID(payload)
        let capability = try requireCapability(payload)
        return LeaseQueryRequest(profileID: profileID, leaseID: leaseID, capability: capability)
    }

    public static func decodeLeaseRemove(_ payload: JSONValue) throws -> LeaseRemoveRequest {
        try requireExactKeys(payload, .leaseRemove)
        let profileID = try requireProfileID(payload)
        let leaseID = try requireLeaseID(payload)
        let capability = try requireCapability(payload)
        return LeaseRemoveRequest(profileID: profileID, leaseID: leaseID, capability: capability)
    }

    public static func decodeBeginUnregister(_ payload: JSONValue) throws -> BeginUnregisterRequest {
        try requireExactKeys(payload, .lifecycleBeginUnregister)
        return BeginUnregisterRequest(operationID: try requireOperationID(payload))
    }

    public static func decodeCancelUnregister(_ payload: JSONValue) throws -> CancelUnregisterRequest {
        try requireExactKeys(payload, .lifecycleCancelUnregister)
        return CancelUnregisterRequest(operationID: try requireOperationID(payload))
    }

    /// Decodes the lease tuple and attempt of an `engine.status`, with the same
    /// field rules as the lease operations.
    public static func decodeEngineStatus(_ payload: JSONValue) throws -> EngineStatusRequest {
        try requireExactKeys(payload, .engineStatus)
        let profileID = try requireProfileID(payload)
        let leaseID = try requireLeaseID(payload)
        let attemptID = try requireAttemptID(payload)
        let capability = try requireCapability(payload)
        return EngineStatusRequest(profileID: profileID, leaseID: leaseID, capability: capability, attemptID: attemptID)
    }

    /// Decodes the lease tuple and attempt of an `engine.stop`, with the same
    /// field rules as the lease operations.
    public static func decodeEngineStop(_ payload: JSONValue) throws -> EngineStopRequest {
        try requireExactKeys(payload, .engineStop)
        let profileID = try requireProfileID(payload)
        let leaseID = try requireLeaseID(payload)
        let attemptID = try requireAttemptID(payload)
        let capability = try requireCapability(payload)
        return EngineStopRequest(profileID: profileID, leaseID: leaseID, capability: capability, attemptID: attemptID)
    }

    /// Decodes the lease tuple and attempt of an `engine.reconnect`, with the
    /// same field rules as the lease operations.
    public static func decodeEngineReconnect(_ payload: JSONValue) throws -> EngineReconnectRequest {
        try requireExactKeys(payload, .engineReconnect)
        let profileID = try requireProfileID(payload)
        let leaseID = try requireLeaseID(payload)
        let attemptID = try requireAttemptID(payload)
        let capability = try requireCapability(payload)
        return EngineReconnectRequest(profileID: profileID, leaseID: leaseID, capability: capability, attemptID: attemptID)
    }

    /// Decodes an `engine.startOpenVPN`: first the key set and the JSON types
    /// (`invalidRequest`), then every value (`invalidArgument`). The host must
    /// be in the form that ``VPNEndpoint`` writes, because the runner compares
    /// it.
    public static func decodeEngineStartOpenVPN(_ payload: JSONValue) throws -> EngineStartOpenVPNRequest {
        try requireExactKeys(payload, .engineStartOpenVPN)
        func text(_ key: String) throws -> String {
            guard let value = payload.member(key).flatMap(CodecScalars.string(from:)) else { throw CodecSemanticError(.invalidRequest) }
            return value
        }
        let host = try text("host"), transportText = try text("transport")
        let gatewayText = try text("gatewayAddress"), digestText = try text("trustDigest")
        func texts(_ key: String) throws -> [String] {
            guard case .array(let elements)? = payload.member(key) else { throw CodecSemanticError(.invalidRequest) }
            return try elements.map { element in
                guard let text = CodecScalars.string(from: element) else { throw CodecSemanticError(.invalidRequest) }
                return text
            }
        }
        func all<T>(_ texts: [String], _ read: (String) -> T?) throws -> [T] {
            try texts.map { text in
                guard let value = read(text) else { throw CodecSemanticError(.invalidArgument) }
                return value
            }
        }
        guard case .number? = payload.member("port") else { throw CodecSemanticError(.invalidRequest) }
        // Null: the profile's list is not known.
        let gatewaysValue: JSONValue?
        switch payload.member("gateways") {
        case .null?: gatewaysValue = nil
        case .object(let members)?: gatewaysValue = .object(members)
        default: throw CodecSemanticError(.invalidRequest)
        }
        let excludedTexts = try texts("excludedRoutes"), includedTexts = try texts("includedRoutes")
        let nameTexts = try texts("extraDomains"), serverTexts = try texts("dnsServers")
        guard case .bool(let usesNames)? = payload.member("usesGatewayNames"), case .bool(let usesRoutes)? = payload.member("usesGatewayRoutes")
        else { throw CodecSemanticError(.invalidRequest) }

        let profileID = try requireProfileID(payload)
        let leaseID = try requireLeaseID(payload)
        let attemptID = try requireAttemptID(payload)
        let capability = try requireCapability(payload)
        guard let port = payload.member("port").flatMap(CodecScalars.uint16(from:)),
              let server = try? VPNEndpoint(host: host, port: Int(port)), server.host == host,
              let transport = OpenVPN.Transport(rawValue: transportText),
              let gateway = IPAddressLiteral(rawValue: gatewayText),
              let digest = OpenVPNTrustDigest(rawValue: digestText)
        else { throw CodecSemanticError(.invalidArgument) }
        let excluded = try all(excludedTexts, IPPrefix.init(rawValue:)), included = try all(includedTexts, IPPrefix.init(rawValue:))
        let names = try all(nameTexts, DNSDomain.init(rawValue:)), servers = try all(serverTexts, IPAddressLiteral.init(rawValue:))
        let gateways = gatewaysValue.flatMap(ProfileGatewaysCodec.decode)
        guard gatewaysValue == nil || gateways != nil else { throw CodecSemanticError(.invalidArgument) }
        do {
            return try EngineStartOpenVPNRequest(
                profileID: profileID, leaseID: leaseID, capability: capability, attemptID: attemptID, server: server,
                transport: transport, gatewayAddress: gateway, trustDigest: digest, excludedRoutes: excluded,
                includedRoutes: included, extraDomains: names, dnsServers: servers, gateways: gateways,
                usesGatewayNames: usesNames, usesGatewayRoutes: usesRoutes)
        } catch { throw CodecSemanticError(.invalidArgument) }
    }

    // MARK: Field helpers

    static func requireProfileID(_ payload: JSONValue) throws -> ProfileID {
        guard let value = payload.member("profileID") else {
            throw CodecSemanticError(.invalidRequest)
        }
        guard let profileID = CodecScalars.profileID(from: value) else {
            throw CodecSemanticError(.invalidArgument)
        }
        return profileID
    }

    private static func requireOperationID(_ payload: JSONValue) throws -> OperationID {
        guard let value = payload.member("operationID") else {
            throw CodecSemanticError(.invalidRequest)
        }
        guard let operationID = CodecScalars.operationID(from: value) else {
            throw CodecSemanticError(.invalidArgument)
        }
        return operationID
    }

    static func requireLeaseID(_ payload: JSONValue) throws -> LeaseID {
        guard let value = payload.member("leaseID") else {
            throw CodecSemanticError(.invalidRequest)
        }
        guard let leaseID = CodecScalars.leaseID(from: value) else {
            throw CodecSemanticError(.invalidArgument)
        }
        return leaseID
    }

    static func requireAttemptID(_ payload: JSONValue) throws -> AttemptID {
        guard let value = payload.member("attemptID") else {
            throw CodecSemanticError(.invalidRequest)
        }
        guard let attemptID = CodecScalars.attemptID(from: value) else {
            throw CodecSemanticError(.invalidArgument)
        }
        return attemptID
    }

    static func requireCapability(_ payload: JSONValue) throws -> LeaseCapability {
        guard let value = payload.member("capability") else {
            throw CodecSemanticError(.invalidRequest)
        }
        guard let encoded = CodecScalars.string(from: value) else {
            throw CodecSemanticError(.invalidRequest)
        }
        let bytes: [UInt8]
        do {
            bytes = try Base64URLCodec.decode(encoded, expectedByteCount: LeaseCapability.byteCount)
        } catch {
            throw CodecSemanticError(.invalidArgument)
        }
        do {
            return try LeaseCapability(copying: bytes)
        } catch {
            throw CodecSemanticError(.invalidArgument)
        }
    }
}
