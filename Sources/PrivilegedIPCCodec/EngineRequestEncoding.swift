import Foundation
import PrivilegedIPC
import VPNCore

extension WireEnvelopeCodec {
    /// Encodes an `engine.start` request frame into one ``SecretBytes`` of
    /// exactly its size. The capability, cookie, passphrase and PKCS#12 are
    /// written from the request's own storage; none becomes a `String` or
    /// passes through a growable buffer. Throws `internalFailure` if the
    /// frame would not fit the wire cap, which a valid request cannot reach,
    /// and `invalidArgument` for ranges left out or added, added names, own DNS servers or a gateway switch that is off on a session that cannot
    /// carry them: they are never dropped in silence.
    public static func encodeEngineStartRequest(
        requestID: RequestID,
        protocolVersion: UInt16,
        request: borrowing EngineStartRequest
    ) throws -> SecretBytes {
        let fields = EngineStartPlainFields(request)
        guard (fields.excludedRoutes + fields.includedRoutes).isEmpty && fields.extraDomains.isEmpty && fields.dnsServers.isEmpty && request.usesGatewayNames && request.usesGatewayRoutes
            || PrivilegedIPCWireContract.isRouteSlice(protocolVersion) else {
            throw CodecSemanticError(.invalidArgument)
        }
        var frame: SecretBytes?
        try request.withCapabilityBytes { capability in
            try request.withCookieBytes { cookie in
                let sentIdentity = try request.withClientIdentity { identity in
                    try identity.withPassphraseBytes { passphrase in
                        try identity.withPKCS12Bytes { pkcs12 in
                            frame = try encodeFrame(engineStartDocument(
                                requestID: requestID,
                                protocolVersion: protocolVersion,
                                fields: fields,
                                capability: capability,
                                cookie: cookie,
                                identity: (passphrase, pkcs12)
                            ))
                        }
                    }
                }
                if sentIdentity == nil {
                    frame = try encodeFrame(engineStartDocument(
                        requestID: requestID,
                        protocolVersion: protocolVersion,
                        fields: fields,
                        capability: capability,
                        cookie: cookie,
                        identity: nil
                    ))
                }
            }
        }
        guard let frame = frame.take() else { throw CodecSemanticError(.internalFailure) }
        return frame
    }

    /// Encodes an `engine.startOpenVPN` request frame into wipeable storage.
    /// Throws `invalidArgument` for a session that does not have it.
    public static func encodeEngineStartOpenVPNRequest(
        requestID: RequestID,
        protocolVersion: UInt16,
        request: borrowing EngineStartOpenVPNRequest
    ) throws -> SecretBytes {
        guard PrivilegedIPCWireContract.hasOpenVPN(protocolVersion) else { throw CodecSemanticError(.invalidArgument) }
        var frame: SecretBytes?
        let (profileID, leaseID, attemptID) = (request.profileID, request.leaseID, request.attemptID)
        let (server, transport, gateway) = (request.server, request.transport, request.gatewayAddress)
        let digest = request.trustDigest
        let (usesNames, usesRoutes) = (request.usesGatewayNames, request.usesGatewayRoutes)
        let gateways = request.gateways.map(ProfileGatewaysCodec.payload) ?? .null
        func texts(_ values: [String]) -> JSONValue { .array(values.map { .string($0) }) }
        let excluded = texts(request.excludedRoutes.map(\.rawValue)), included = texts(request.includedRoutes.map(\.rawValue))
        let names = texts(request.extraDomains.map(\.rawValue)), servers = texts(request.dnsServers.map(\.rawValue))
        try request.withCapabilityBytes { capability in
            frame = try encodeFrame(envelope(.engineStartOpenVPN, requestID: requestID, protocolVersion: protocolVersion, payload: [
                ("attemptID", .json(.string(attemptID.rawValue))),
                ("capability", .base64URL(capability)),
                ("dnsServers", .json(servers)),
                ("excludedRoutes", .json(excluded)),
                ("extraDomains", .json(names)),
                ("gatewayAddress", .json(.string(gateway.rawValue))),
                ("gateways", .json(gateways)),
                ("host", .json(.string(server.host))),
                ("includedRoutes", .json(included)),
                ("leaseID", .json(.string(leaseID.rawValue))),
                ("port", .json(CodecScalars.numberToken(server.port))),
                ("profileID", .json(.string(profileID.rawValue))),
                ("transport", .json(.string(transport.rawValue))),
                ("trustDigest", .json(.string(digest.rawValue))),
                ("usesGatewayNames", .json(.bool(usesNames))),
                ("usesGatewayRoutes", .json(.bool(usesRoutes))),
            ]))
        }
        guard let frame = frame.take() else { throw CodecSemanticError(.internalFailure) }
        return frame
    }

    /// Encodes an `engine.status` request frame into wipeable storage.
    public static func encodeEngineStatusRequest(
        requestID: RequestID,
        protocolVersion: UInt16,
        request: borrowing EngineStatusRequest
    ) throws -> SecretBytes {
        var frame: SecretBytes?
        let (profileID, leaseID, attemptID) = (request.profileID, request.leaseID, request.attemptID)
        try request.withCapabilityBytes { capability in
            frame = try encodeFrame(tupleDocument(
                operation: .engineStatus, requestID: requestID, protocolVersion: protocolVersion,
                profileID: profileID, leaseID: leaseID, attemptID: attemptID, capability: capability
            ))
        }
        guard let frame = frame.take() else { throw CodecSemanticError(.internalFailure) }
        return frame
    }

    /// Encodes an `engine.stop` request frame into wipeable storage.
    public static func encodeEngineStopRequest(
        requestID: RequestID,
        protocolVersion: UInt16,
        request: borrowing EngineStopRequest
    ) throws -> SecretBytes {
        var frame: SecretBytes?
        let (profileID, leaseID, attemptID) = (request.profileID, request.leaseID, request.attemptID)
        try request.withCapabilityBytes { capability in
            frame = try encodeFrame(tupleDocument(
                operation: .engineStop, requestID: requestID, protocolVersion: protocolVersion,
                profileID: profileID, leaseID: leaseID, attemptID: attemptID, capability: capability
            ))
        }
        guard let frame = frame.take() else { throw CodecSemanticError(.internalFailure) }
        return frame
    }

    /// Encodes an `engine.reconnect` request frame into wipeable storage.
    public static func encodeEngineReconnectRequest(
        requestID: RequestID,
        protocolVersion: UInt16,
        request: borrowing EngineReconnectRequest
    ) throws -> SecretBytes {
        var frame: SecretBytes?
        let (profileID, leaseID, attemptID) = (request.profileID, request.leaseID, request.attemptID)
        try request.withCapabilityBytes { capability in
            frame = try encodeFrame(tupleDocument(
                operation: .engineReconnect, requestID: requestID, protocolVersion: protocolVersion,
                profileID: profileID, leaseID: leaseID, attemptID: attemptID, capability: capability
            ))
        }
        guard let frame = frame.take() else { throw CodecSemanticError(.internalFailure) }
        return frame
    }

    /// Encodes an `engine.internet` request frame into wipeable storage.
    public static func encodeEngineInternetRequest(
        requestID: RequestID,
        protocolVersion: UInt16,
        request: borrowing EngineInternetRequest
    ) throws -> SecretBytes {
        var frame: SecretBytes?
        let (profileID, leaseID, attemptID, action, number) = (request.profileID, request.leaseID, request.attemptID, request.action, request.number)
        let (testAddress, preparation) = (request.testAddress, request.preparation)
        try request.withCapabilityBytes { capability in
            frame = try encodeFrame(envelope(.engineInternet, requestID: requestID, protocolVersion: protocolVersion, payload: [
                ("action", .json(.string(action.rawValue))),
                ("attemptID", .json(.string(attemptID.rawValue))),
                ("capability", .base64URL(capability)),
                ("leaseID", .json(.string(leaseID.rawValue))),
                ("number", .json(CodecScalars.numberToken(number.rawValue))),
                ("preparation", .json(CodecScalars.numberToken(preparation?.rawValue ?? 0))),
                ("profileID", .json(.string(profileID.rawValue))),
                ("testAddress", .json(testAddress.map { .string($0.rawValue) } ?? .null)),
            ]))
        }
        guard let frame = frame.take() else { throw CodecSemanticError(.internalFailure) }
        return frame
    }

    /// Encodes a `dns.approve` request frame into wipeable storage.
    public static func encodeDNSApproveRequest(
        requestID: RequestID,
        protocolVersion: UInt16,
        request: borrowing DNSApproveRequest
    ) throws -> SecretBytes {
        var frame: SecretBytes?
        let (profileID, leaseID, attemptID, digest) = (request.profileID, request.leaseID, request.attemptID, request.digest)
        try request.withCapabilityBytes { capability in
            frame = try encodeFrame(envelope(.dnsApprove, requestID: requestID, protocolVersion: protocolVersion, payload: [
                ("attemptID", .json(.string(attemptID.rawValue))),
                ("capability", .base64URL(capability)),
                ("digest", .json(.string(digest.rawValue))),
                ("leaseID", .json(.string(leaseID.rawValue))),
                ("profileID", .json(.string(profileID.rawValue))),
                ("questionVersion", .json(CodecScalars.numberToken(DNSApproveRequest.questionVersion))),
            ]))
        }
        guard let frame = frame.take() else { throw CodecSemanticError(.internalFailure) }
        return frame
    }

    // MARK: Documents

    /// The copyable members of an `engine.start`.
    struct EngineStartPlainFields {
        let profileID: ProfileID
        let leaseID: LeaseID
        let attemptID: AttemptID
        let engineProtocol: OpenConnectProtocol
        let connectURL: EngineConnectURL
        let gatewayAddress: IPAddressLiteral
        let serverPin: ServerPin
        let excludedRoutes: [IPPrefix]
        let includedRoutes: [IPPrefix]
        let extraDomains: [DNSDomain]
        let dnsServers: [IPAddressLiteral]
        let gateways: ProfileGateways?
        let usesGatewayNames: Bool
        let usesGatewayRoutes: Bool

        init(_ request: borrowing EngineStartRequest) {
            profileID = request.profileID
            leaseID = request.leaseID
            attemptID = request.attemptID
            engineProtocol = request.engineProtocol
            connectURL = request.connectURL
            gatewayAddress = request.gatewayAddress
            serverPin = request.serverPin
            excludedRoutes = request.excludedRoutes
            includedRoutes = request.includedRoutes
            extraDomains = request.extraDomains
            dnsServers = request.dnsServers
            gateways = request.gateways
            usesGatewayNames = request.usesGatewayNames
            usesGatewayRoutes = request.usesGatewayRoutes
        }
    }

    static func engineStartDocument(
        requestID: RequestID,
        protocolVersion: UInt16,
        fields: EngineStartPlainFields,
        capability: UnsafeRawBufferPointer,
        cookie: UnsafeRawBufferPointer,
        identity: (passphrase: UnsafeRawBufferPointer, pkcs12: UnsafeRawBufferPointer)?
    ) -> SecretJSON.Value {
        // Only a route-slice session has these members, and there always.
        func member(_ key: String, _ texts: [String]) -> [(key: String, value: SecretJSON.Value)] {
            PrivilegedIPCWireContract.isRouteSlice(protocolVersion) ? [(key, .json(.array(texts.map { .string($0) })))] : []
        }
        let flags: [(key: String, value: SecretJSON.Value)] = PrivilegedIPCWireContract.isRouteSlice(protocolVersion)
            ? [("usesGatewayNames", .json(.bool(fields.usesGatewayNames))), ("usesGatewayRoutes", .json(.bool(fields.usesGatewayRoutes)))] : []
        let payload: [(key: String, value: SecretJSON.Value)] = [
            ("attemptID", .json(.string(fields.attemptID.rawValue))),
            ("capability", .base64URL(capability)),
            ("certificatePassphrase", identity.map { .base64URL($0.passphrase) } ?? .json(.null)),
            ("connectURL", .json(.string(fields.connectURL.rawValue))),
            ("cookie", .raw(cookie)),
        ] + member("dnsServers", fields.dnsServers.map(\.rawValue)) + member("excludedRoutes", fields.excludedRoutes.map(\.rawValue))
            + member("extraDomains", fields.extraDomains.map(\.rawValue)) + [
            ("gatewayAddress", .json(.string(fields.gatewayAddress.rawValue))),
        ] + (PrivilegedIPCWireContract.isRouteSlice(protocolVersion) ? [("gateways", .json(fields.gateways.map(ProfileGatewaysCodec.payload) ?? .null))] : [])
            + member("includedRoutes", fields.includedRoutes.map(\.rawValue)) + [
            ("leaseID", .json(.string(fields.leaseID.rawValue))),
            ("pkcs12Chunks", identity.map { .chunks($0.pkcs12) } ?? .json(.null)),
            ("profileID", .json(.string(fields.profileID.rawValue))),
            ("protocol", .json(.string(fields.engineProtocol.rawValue))),
            ("serverPin", .json(.string(fields.serverPin.rawValue))),
        ] + flags
        return envelope(.engineStart, requestID: requestID, protocolVersion: protocolVersion, payload: payload)
    }

    private static func tupleDocument(
        operation: PrivilegedIPCOperation,
        requestID: RequestID,
        protocolVersion: UInt16,
        profileID: ProfileID,
        leaseID: LeaseID,
        attemptID: AttemptID,
        capability: UnsafeRawBufferPointer
    ) -> SecretJSON.Value {
        envelope(operation, requestID: requestID, protocolVersion: protocolVersion, payload: [
            ("attemptID", .json(.string(attemptID.rawValue))),
            ("capability", .base64URL(capability)),
            ("leaseID", .json(.string(leaseID.rawValue))),
            ("profileID", .json(.string(profileID.rawValue))),
        ])
    }

    private static func envelope(
        _ operation: PrivilegedIPCOperation,
        requestID: RequestID,
        protocolVersion: UInt16,
        payload: [(key: String, value: SecretJSON.Value)]
    ) -> SecretJSON.Value {
        .object([
            ("operation", .json(.string(operation.rawValue))),
            ("payload", .object(payload)),
            ("protocolVersion", .json(CodecScalars.numberToken(protocolVersion))),
            ("requestID", .json(.string(requestID.rawValue))),
            ("wireEnvelopeVersion", .json(CodecScalars.numberToken(PrivilegedIPCWireContract.wireEnvelopeVersion))),
        ])
    }

    private static func encodeFrame(_ document: SecretJSON.Value) throws -> SecretBytes {
        do {
            return try SecretJSON.encode(document, maximumBytes: PrivilegedIPCWireContract.maximumFrameBytes)
        } catch {
            throw CodecSemanticError(.internalFailure)
        }
    }
}
