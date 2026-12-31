import Foundation
import PrivilegedIPC
import VPNCore

/// How a secret path appeared in a frame.
package enum SecretPresence: Equatable, Sendable {
    case absent
    case string
    case array
    case null
    case wrongType
}

/// The secret paths of a request frame: the `cookie`, `certificatePassphrase`
/// and `pkcs12Chunks` members of the top-level `payload` object, whatever the
/// operation. Each value is checked against its grammar as it arrives and
/// kept only in fixed-capacity move-only storage. A refused cookie or
/// passphrase is never stored; a refused chunk only poisons the PKCS#12
/// accumulator, whose bytes, like every other secret here, are wiped when the
/// sink is dropped as `decodeRequest` returns.
struct RequestSecrets: ~Copyable, SecretPathSink {
    private static let rootTag = 0
    private static let payloadTag = 1
    private static let cookieSlot = 0
    private static let passphraseSlot = 1
    private static let pkcs12Slot = 2

    private(set) var cookiePresence = SecretPresence.absent
    private(set) var passphrasePresence = SecretPresence.absent
    private(set) var pkcs12Presence = SecretPresence.absent
    /// Set only when the cookie met its grammar.
    var cookie: SecretBytes?
    /// Set only when the passphrase was canonical and within its cap.
    var passphrase: SecretBytes?
    var pkcs12: SecretChunkAccumulator?
    /// A `pkcs12Chunks` element that was not a string (a JSON-type error).
    private(set) var pkcs12ElementWrongType = false

    static let rootRole = ValueRole.container(rootTag)

    func anyPresent() -> Bool {
        cookiePresence != .absent || passphrasePresence != .absent || pkcs12Presence != .absent
    }

    /// The secret keys the frame carried, for its key-set check.
    func presentKeys() -> Set<String> {
        var keys: Set<String> = []
        if cookiePresence != .absent { keys.insert("cookie") }
        if passphrasePresence != .absent { keys.insert("certificatePassphrase") }
        if pkcs12Presence != .absent { keys.insert("pkcs12Chunks") }
        return keys
    }

    func role(ofMember key: String, inContainer tag: Int) -> ValueRole {
        switch (tag, key) {
        case (Self.rootTag, "payload"): .container(Self.payloadTag)
        case (Self.payloadTag, "cookie"): .secret(slot: Self.cookieSlot, shape: .string)
        case (Self.payloadTag, "certificatePassphrase"): .secret(slot: Self.passphraseSlot, shape: .string)
        case (Self.payloadTag, "pkcs12Chunks"): .secret(slot: Self.pkcs12Slot, shape: .chunks)
        default: .plain
        }
    }

    func role(ofElement index: Int, inContainer tag: Int) -> ValueRole { .plain }

    mutating func secretString(slot: Int, element: Int?, text: UnsafeRawBufferPointer?) {
        switch slot {
        case Self.cookieSlot:
            // A duplicate key fails the whole parse; keep the first value.
            guard cookiePresence == .absent else { return }
            cookiePresence = .string
            if let text { cookie = Self.cookieBytes(text) }
        case Self.passphraseSlot:
            guard passphrasePresence == .absent else { return }
            passphrasePresence = .string
            if let text { passphrase = Self.passphraseBytes(text) }
        default:
            guard pkcs12 != nil else { return }
            if let text {
                pkcs12!.append(chunk: text)
            } else {
                pkcs12!.poison(.invalidCharacter)
            }
        }
    }

    mutating func secretNull(slot: Int) {
        record(.null, slot: slot)
    }

    mutating func secretArray(slot: Int) {
        guard slot == Self.pkcs12Slot, pkcs12Presence == .absent else { return }
        pkcs12Presence = .array
        pkcs12 = try? SecretChunkAccumulator(maximumBytes: EngineWireLimits.pkcs12MaximumBytes)
    }

    mutating func secretWrongType(slot: Int, element: Int?) {
        if element != nil {
            if pkcs12 != nil { pkcs12ElementWrongType = true }
            return
        }
        record(.wrongType, slot: slot)
    }

    private mutating func record(_ presence: SecretPresence, slot: Int) {
        switch slot {
        case Self.cookieSlot where cookiePresence == .absent: cookiePresence = presence
        case Self.passphraseSlot where passphrasePresence == .absent: passphrasePresence = presence
        case Self.pkcs12Slot where pkcs12Presence == .absent: pkcs12Presence = presence
        default: break
        }
    }

    /// 1...4,096 bytes of 0x21...0x7E other than `"` and `\`, copied from the
    /// frame in place; nil when the grammar fails. Escapes never reach here.
    private static func cookieBytes(_ text: UnsafeRawBufferPointer) -> SecretBytes? {
        guard (1...EngineWireLimits.cookieMaximumBytes).contains(text.count),
              text.allSatisfy({ (0x21...0x7E).contains($0) && $0 != 0x22 && $0 != 0x5C }),
              var builder = try? SecretBytesBuilder(capacity: text.count)
        else {
            return nil
        }
        guard (try? builder.append(contentsOf: text)) != nil else { return nil }
        return builder.finish()
    }

    /// Canonical unpadded base64url of 1...1,024 bytes, decoded straight into
    /// a builder of that cap; nil when refused.
    private static func passphraseBytes(_ text: UnsafeRawBufferPointer) -> SecretBytes? {
        guard var builder = try? SecretBytesBuilder(capacity: EngineWireLimits.certificatePassphraseMaximumBytes) else {
            return nil
        }
        do {
            try SecretBase64URL.decode(text, into: &builder)
        } catch {
            return nil
        }
        return builder.finish()
    }
}

extension WireEnvelopeCodec {
    /// Decodes an untrusted request frame in place (PRD #3 "Helper
    /// operations", M1 brief A1.4).
    ///
    /// The frame's secret paths go straight into move-only storage and never
    /// into the returned tree. Envelope errors are transport errors. After the
    /// header: an unknown operation carrying a secret path is refused as
    /// `unknownOperation`; a known operation other than `engine.start`
    /// carrying one is refused as `invalidRequest`; an `engine.start` with a
    /// key-set or JSON-type error is `invalidRequest`, with a grammar or
    /// domain error `invalidArgument`, and otherwise decodes fully. Every
    /// secret is local to this call except the one handed out in
    /// `.engineStart`.
    public static func decodeRequest(_ data: Data) -> RequestFrameDecodeResult {
        guard data.count <= PrivilegedIPCWireContract.maximumFrameBytes else {
            return .transportError(.invalidFrame)
        }
        var secrets = RequestSecrets()
        let root: JSONValue
        do {
            root = try data.withUnsafeBytes { bytes in
                try InPlaceJSONParser.parse(bytes, rootRole: RequestSecrets.rootRole, sink: &secrets).value
            } ?? .null
        } catch {
            return .transportError(.invalidFrame)
        }

        let frame: DecodedRequestFrame
        switch decodeRequestHeader(root) {
        case .transportError(let code):
            return .transportError(code)
        case .decoded(let decoded):
            frame = decoded
        }

        func refused(_ code: PrivilegedIPCErrorCode) -> RequestFrameDecodeResult {
            .refused(
                RefusedRequestFrame(
                    requestID: frame.requestID,
                    protocolVersion: frame.protocolVersion,
                    operation: frame.operation,
                    code: code
                )
            )
        }

        switch frame.operation {
        case .unknown:
            return secrets.anyPresent() ? refused(.unknownOperation) : .generic(frame)
        case .known(let operation) where operation != .engineStart:
            return secrets.anyPresent() ? refused(.invalidRequest) : .generic(frame)
        case .known:
            do {
                let request = try decodeEngineStart(frame.payload, protocolVersion: frame.protocolVersion, secrets: secrets)
                return .engineStart(
                    EngineStartFrame(requestID: frame.requestID, protocolVersion: frame.protocolVersion, request: request)
                )
            } catch let error as CodecSemanticError {
                return refused(error.code)
            } catch {
                return refused(.invalidArgument)
            }
        }
    }

    /// Builds the `engine.start` request: first the key set and JSON types
    /// (`invalidRequest`), then every grammar and domain rule
    /// (`invalidArgument`).
    private static func decodeEngineStart(
        _ payload: JSONValue,
        protocolVersion: UInt16,
        secrets: consuming RequestSecrets
    ) throws -> EngineStartRequest {
        guard case .object(let members) = payload,
              let expected = PrivilegedIPCOperation.engineStart.requestPayloadKeys(protocolVersion: protocolVersion),
              Set(members.keys).union(secrets.presentKeys()) == Set(expected)
        else {
            throw CodecSemanticError(.invalidRequest)
        }
        func text(_ key: String) throws -> String {
            guard let value = members[key].flatMap(CodecScalars.string(from:)) else {
                throw CodecSemanticError(.invalidRequest)
            }
            return value
        }
        let profileText = try text("profileID")
        let leaseText = try text("leaseID")
        let attemptText = try text("attemptID")
        let capabilityText = try text("capability")
        let protocolText = try text("protocol")
        let urlText = try text("connectURL")
        let gatewayText = try text("gatewayAddress")
        let pinText = try text("serverPin")
        /// Empty when the session has no such member.
        func texts(_ key: String) throws -> [String] {
            guard let value = members[key] else { return [] }
            guard case .array(let elements) = value else { throw CodecSemanticError(.invalidRequest) }
            return try elements.map { element in
                guard let text = CodecScalars.string(from: element) else { throw CodecSemanticError(.invalidRequest) }
                return text
            }
        }
        let excludedTexts = try texts("excludedRoutes"), includedTexts = try texts("includedRoutes"), extraTexts = try texts("extraDomains")
        let serverTexts = try texts("dnsServers")
        /// On when the session has no such member.
        func flag(_ key: String) throws -> Bool {
            guard let value = members[key] else { return true }
            guard case .bool(let flag) = value else { throw CodecSemanticError(.invalidRequest) }
            return flag
        }
        let usesGatewayNames = try flag("usesGatewayNames"), usesGatewayRoutes = try flag("usesGatewayRoutes")
        // Null, as absent, when the app names none.
        let gateways: ProfileGateways?
        switch members["gateways"] {
        case nil, .null?: gateways = nil
        case let value?:
            guard let decoded = ProfileGatewaysCodec.decode(value) else { throw CodecSemanticError(.invalidArgument) }
            gateways = decoded
        }
        guard secrets.cookiePresence == .string,
              secrets.passphrasePresence == .string || secrets.passphrasePresence == .null,
              secrets.pkcs12Presence == .array || secrets.pkcs12Presence == .null,
              !secrets.pkcs12ElementWrongType
        else {
            throw CodecSemanticError(.invalidRequest)
        }

        guard let profileID = ProfileID(rawValue: profileText),
              let leaseID = LeaseID(rawValue: leaseText),
              let attemptID = AttemptID(rawValue: attemptText),
              let engineProtocol = OpenConnectProtocol(rawValue: protocolText),
              let connectURL = EngineConnectURL(rawValue: urlText),
              let gatewayAddress = IPAddressLiteral(rawValue: gatewayText),
              let serverPin = ServerPin(rawValue: pinText),
              (secrets.passphrasePresence == .null) == (secrets.pkcs12Presence == .null)
        else {
            throw CodecSemanticError(.invalidArgument)
        }
        let excludedRoutes = excludedTexts.compactMap(IPPrefix.init(rawValue:))
        let includedRoutes = includedTexts.compactMap(IPPrefix.init(rawValue:))
        let extraDomains = extraTexts.compactMap(DNSDomain.init(rawValue:))
        let dnsServers = serverTexts.compactMap(IPAddressLiteral.init(rawValue:))
        guard excludedRoutes.count == excludedTexts.count, includedRoutes.count == includedTexts.count,
              extraDomains.count == extraTexts.count, dnsServers.count == serverTexts.count else { throw CodecSemanticError(.invalidArgument) }
        let capability: LeaseCapability
        do {
            capability = try LeaseCapability(
                copying: Base64URLCodec.decode(capabilityText, expectedByteCount: LeaseCapability.byteCount)
            )
        } catch {
            throw CodecSemanticError(.invalidArgument)
        }
        guard let cookie = secrets.cookie.take() else { throw CodecSemanticError(.invalidArgument) }

        var identity: EngineClientIdentity?
        if secrets.passphrasePresence == .string {
            guard let passphrase = secrets.passphrase.take(), let accumulator = secrets.pkcs12.take() else {
                throw CodecSemanticError(.invalidArgument)
            }
            switch accumulator.finish() {
            case .failure:
                throw CodecSemanticError(.invalidArgument)
            case .success(let pkcs12):
                do {
                    identity = try EngineClientIdentity(passphrase: passphrase, pkcs12: pkcs12)
                } catch {
                    throw CodecSemanticError(.invalidArgument)
                }
            }
        }
        do {
            return try EngineStartRequest(
                profileID: profileID,
                leaseID: leaseID,
                capability: capability,
                attemptID: attemptID,
                engineProtocol: engineProtocol,
                connectURL: connectURL,
                gatewayAddress: gatewayAddress,
                serverPin: serverPin,
                cookie: cookie,
                clientIdentity: identity.take(),
                excludedRoutes: excludedRoutes,
                includedRoutes: includedRoutes,
                extraDomains: extraDomains,
                dnsServers: dnsServers,
                gateways: gateways,
                usesGatewayNames: usesGatewayNames,
                usesGatewayRoutes: usesGatewayRoutes
            )
        } catch {
            throw CodecSemanticError(.invalidArgument)
        }
    }
}
