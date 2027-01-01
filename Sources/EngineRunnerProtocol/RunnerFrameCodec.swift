import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import VPNCore

/// Encodes and decodes runner frame bodies (the JSON without the length
/// prefix). Secret members are written and parsed in place as SecretChunks,
/// never through a `String` or a growable buffer.
///
/// Each encoder refuses a frame above its stream's cap (and a `form` above
/// 512 nodes) with `limitExceeded`. Each decoder, for its stream: a frame of 0
/// bytes or above the cap is `frameLengthInvalid`; a parser limit is
/// `limitExceeded`; any other strict-JSON error or a wrong envelope is
/// `malformedFrame`; a `frameVersion` other than 4 is
/// `unsupportedFrameVersion`; a type not sent on this stream is
/// `unknownFrameType`; a body with the wrong keys, types or values is
/// `invalidBody`; and a secret that is not canonical SecretChunks within its
/// cap is `secretEncodingInvalid`.
public enum RunnerFrameCodec {
    public static func encode(_ request: borrowing AuthRunnerRequest) throws -> SecretBytes {
        switch request {
        case .authStart(let start):
            return try encodeAuthStart(start)
        case .serverKeyLook(let endpoint):
            return try frame("serverKeyLook", [
                ("host", .json(.string(endpoint.host))),
                ("port", .json(.number(String(endpoint.port)))),
            ], stream: .appToAuth)
        case .formResponse(let response):
            return try encodeFormResponse(response)
        case .cancel:
            return try frame("cancel", [], stream: .appToAuth)
        }
    }

    public static func decodeAuthRequest(_ frame: UnsafeRawBufferPointer) throws -> AuthRunnerRequest {
        var decoded = try RunnerEnvelope.decode(frame, stream: .appToAuth, types: ["authStart", "serverKeyLook", "formResponse", "cancel"])
        switch decoded.type {
        case "authStart":
            return .authStart(try decodeAuthStart(&decoded))
        case "serverKeyLook":
            try decoded.requireKeys(["host", "port"])
            return .serverKeyLook(try decoded.body.value("host") { (host: JSONValue) in
                endpoint(host: host, port: decoded.body.members["port"])
            })
        case "formResponse":
            return .formResponse(try decodeFormResponse(&decoded))
        default:
            try decoded.requireKeys([])
            return .cancel
        }
    }

    public static func encode(_ event: borrowing AuthRunnerEvent) throws -> SecretBytes {
        switch event {
        case .form(let form):
            return try encodeForm(form)
        case .diagnostic(let line):
            return try frame("diagnostic", [("line", .json(.string(line.rawValue)))], stream: .authToApp)
        case .succeeded(let success):
            let fields = (success.connectURL, success.gatewayAddress, success.matchedPin)
            var body: SecretBytes?
            try success.withCookieBytes { cookie in
                body = try frame("succeeded", [
                    ("connectURL", .json(.string(fields.0.rawValue))),
                    ("cookie", .chunks(cookie)),
                    ("gatewayAddress", .json(.string(fields.1.rawValue))),
                    ("matchedPin", .json(.string(fields.2.rawValue))),
                ], stream: .authToApp)
            }
            return try unwrap(body.take())
        case .serverKey(let sighting):
            return try frame("serverKey", [
                ("certificates", .json(.array(sighting.certificates.map(certificateChunks)))),
                ("chainOmitted", .json(.bool(sighting.chainOmitted))),
                ("pin", .json(.string(sighting.pin.rawValue))),
            ], stream: .authToApp)
        case .failed(let code):
            return try frame("failed", [("code", .json(.string(code.rawValue)))], stream: .authToApp)
        }
    }

    public static func decodeAuthEvent(_ frame: UnsafeRawBufferPointer) throws -> AuthRunnerEvent {
        var decoded = try RunnerEnvelope.decode(frame, stream: .authToApp, types: ["form", "diagnostic", "succeeded", "serverKey", "failed"])
        switch decoded.type {
        case "form":
            guard decoded.nodeCount <= EngineRunnerProtocolContract.maximumFormFrameNodes else {
                throw RunnerProtocolError.limitExceeded
            }
            return .form(try decodeForm(decoded))
        case "diagnostic":
            try decoded.requireKeys(["line"])
            return .diagnostic(try decoded.body.value("line", EngineDiagnosticLine.init(rawValue:)))
        case "succeeded":
            try decoded.requireKeys(["connectURL", "cookie", "gatewayAddress", "matchedPin"])
            let connectURL = try decoded.body.value("connectURL", EngineConnectURL.init(rawValue:))
            let gatewayAddress = try decoded.body.value("gatewayAddress", IPAddressLiteral.init(rawValue:))
            let matchedPin = try decoded.body.value("matchedPin", ServerPin.init(rawValue:))
            guard let cookie = try decoded.secrets.take(RunnerSecrets.cookieSlot, required: true) else {
                throw RunnerProtocolError.invalidBody
            }
            return .succeeded(try AuthSuccess(connectURL: connectURL, gatewayAddress: gatewayAddress, matchedPin: matchedPin, cookie: cookie))
        case "serverKey":
            try decoded.requireKeys(["certificates", "chainOmitted", "pin"])
            guard case .bool(let chainOmitted)? = decoded.body.members["chainOmitted"] else {
                throw RunnerProtocolError.invalidBody
            }
            return .serverKey(try ServerKeySighting(
                pin: decoded.body.value("pin", ServerPin.init(rawValue:)),
                certificates: decoded.body.list("certificates", certificate(fromChunks:)),
                chainOmitted: chainOmitted
            ))
        default:
            try decoded.requireKeys(["code"])
            return .failed(try decoded.body.value("code", AuthFailureCode.init(rawValue:)))
        }
    }

    public static func encode(_ command: borrowing TunnelRunnerCommand) throws -> SecretBytes {
        switch command {
        case .tunnelStart(let start):
            return try encodeTunnelStart(start)
        case .openVPNStart(let start):
            return try frame("openVPNStart", [
                ("attemptID", .json(.string(start.attemptID.rawValue))),
                ("gatewayAddress", .json(.string(start.gatewayAddress.rawValue))),
                ("host", .json(.string(start.server.host))),
                ("leaseID", .json(.string(start.leaseID.rawValue))),
                ("number", .json(.string(Base64URLCodec.encode(start.number)))),
                ("port", .json(.number(String(start.server.port)))),
                ("transport", .json(.string(start.transport.rawValue))),
                ("trustDigest", .json(.string(start.trustDigest.rawValue))),
            ], stream: .helperToTunnel)
        case .stop:
            return try frame("stop", [], stream: .helperToTunnel)
        case .reconnect(let deadline):
            return try frame("reconnect", [deadlineField(deadline)], stream: .helperToTunnel)
        }
    }

    /// As text: a JSON number does not hold every 64-bit value.
    private static func deadlineField(_ deadline: UInt64) -> (key: String, value: SecretJSON.Value) {
        ("deadline", .json(.string(String(deadline))))
    }

    /// Only the one way to write it that the encoder uses.
    private static func deadline(from text: String) -> UInt64? {
        UInt64(text).flatMap { String($0) == text ? $0 : nil }
    }

    public static func decodeTunnelCommand(_ frame: UnsafeRawBufferPointer) throws -> TunnelRunnerCommand {
        var decoded = try RunnerEnvelope.decode(frame, stream: .helperToTunnel, types: ["tunnelStart", "openVPNStart", "stop", "reconnect"])
        if decoded.type == "stop" {
            try decoded.requireKeys([])
            return .stop
        }
        if decoded.type == "reconnect" {
            try decoded.requireKeys(["deadline"])
            return .reconnect(deadline: try decoded.body.value("deadline", deadline(from:)))
        }
        if decoded.type == "openVPNStart" {
            try decoded.requireKeys(["attemptID", "gatewayAddress", "host", "leaseID", "number", "port", "transport", "trustDigest"])
            let body = decoded.body
            return .openVPNStart(try OpenVPNStartCommand(
                server: body.value("host") { (host: JSONValue) in endpoint(host: host, port: body.members["port"]) },
                transport: body.value("transport", OpenVPN.Transport.init(rawValue:)),
                gatewayAddress: body.value("gatewayAddress", IPAddressLiteral.init(rawValue:)),
                leaseID: body.value("leaseID", LeaseID.init(rawValue:)),
                attemptID: body.value("attemptID", AttemptID.init(rawValue:)),
                number: body.value("number") { (text: String) in
                    try? Base64URLCodec.decode(text, expectedByteCount: EngineWireLimits.openVPNNumberBytes)
                },
                trustDigest: body.value("trustDigest", OpenVPNTrustDigest.init(rawValue:))
            ))
        }
        try decoded.requireKeys(["certificatePassphrase", "connectURL", "cookie", "gatewayAddress", "protocol", "serverPin"])
        let engineProtocol = try decoded.body.value("protocol", OpenConnectProtocol.init(rawValue:))
        let connectURL = try decoded.body.value("connectURL", EngineConnectURL.init(rawValue:))
        let gatewayAddress = try decoded.body.value("gatewayAddress", IPAddressLiteral.init(rawValue:))
        let serverPin = try decoded.body.value("serverPin", ServerPin.init(rawValue:))
        guard let cookie = try decoded.secrets.take(RunnerSecrets.cookieSlot, required: true) else {
            throw RunnerProtocolError.invalidBody
        }
        let passphrase = try decoded.secrets.take(RunnerSecrets.passphraseSlot, required: false)
        return .tunnelStart(try TunnelStartCommand(
            engineProtocol: engineProtocol,
            connectURL: connectURL,
            gatewayAddress: gatewayAddress,
            serverPin: serverPin,
            cookie: cookie,
            certificatePassphrase: passphrase
        ))
    }

    public static func encode(_ event: TunnelRunnerEvent) throws -> SecretBytes {
        switch event {
        case .tlsConnected:
            try frame("tlsConnected", [], stream: .tunnelToHelper)
        case .reconnecting:
            try frame("reconnecting", [], stream: .tunnelToHelper)
        case .requestedReconnect(let deadline):
            try frame("requestedReconnect", [deadlineField(deadline)], stream: .tunnelToHelper)
        case .up(let metadata):
            try frame("up", [("metadata", .json(EngineMetadataCodec.payload(metadata, overflow: .kinds)))], stream: .tunnelToHelper)
        case .metadata(let metadata):
            try frame("metadata", [("metadata", .json(EngineMetadataCodec.payload(metadata, overflow: .kinds)))], stream: .tunnelToHelper)
        case .diagnostic(let line):
            try frame("diagnostic", [("line", .json(.string(line.rawValue)))], stream: .tunnelToHelper)
        case .exited(let code):
            try frame("exited", [("code", .json(.string(code.rawValue)))], stream: .tunnelToHelper)
        }
    }

    public static func decodeTunnelEvent(_ frame: UnsafeRawBufferPointer) throws -> TunnelRunnerEvent {
        var decoded = try RunnerEnvelope.decode(
            frame,
            stream: .tunnelToHelper,
            types: ["tlsConnected", "up", "metadata", "reconnecting", "requestedReconnect", "diagnostic", "exited"]
        )
        switch decoded.type {
        case "tlsConnected":
            try decoded.requireKeys([])
            return .tlsConnected
        case "reconnecting":
            try decoded.requireKeys([])
            return .reconnecting
        case "requestedReconnect":
            try decoded.requireKeys(["deadline"])
            return .requestedReconnect(deadline: try decoded.body.value("deadline", deadline(from:)))
        case "up", "metadata":
            try decoded.requireKeys(["metadata"])
            let metadata = try decoded.body.value("metadata") { EngineMetadataCodec.decode($0, overflow: .kinds) }
            return decoded.type == "up" ? .up(metadata) : .metadata(metadata)
        case "diagnostic":
            try decoded.requireKeys(["line"])
            return .diagnostic(try decoded.body.value("line", EngineDiagnosticLine.init(rawValue:)))
        default:
            try decoded.requireKeys(["code"])
            return .exited(try decoded.body.value("code", TunnelExitCode.init(rawValue:)))
        }
    }

    // MARK: Certificates

    /// Base64url chunks, because no JSON string may be longer than one chunk.
    private static func certificateChunks(_ der: [UInt8]) -> JSONValue {
        let size = EngineRunnerProtocolContract.secretChunkBytes
        return .array(stride(from: 0, to: der.count, by: size).map {
            .string(Base64URLCodec.encode(Array(der[$0..<min($0 + size, der.count)])))
        })
    }

    /// Canonical chunks only: every one but the last is full, none is empty.
    private static func certificate(fromChunks value: JSONValue) -> [UInt8]? {
        let full = EngineRunnerProtocolContract.secretChunkCharacters
        guard case .array(let chunks) = value, !chunks.isEmpty else { return nil }
        var der: [UInt8] = []
        for (index, chunk) in chunks.enumerated() {
            guard let text = CodecValue.string(chunk), !text.isEmpty,
                  index == chunks.count - 1 ? text.utf8.count <= full : text.utf8.count == full,
                  let bytes = try? Base64URLCodec.decode(text, expectedByteCount: text.utf8.count * 6 / 8),
                  der.count + bytes.count <= ServerKeySighting.maximumCertificateBytes
            else { return nil }
            der += bytes
        }
        return der
    }

    // MARK: Encoders

    private static func encodeAuthStart(_ start: borrowing AuthStartRequest) throws -> SecretBytes {
        var plain: [(key: String, value: SecretJSON.Value)] = [
            ("authGroup", .json(start.authGroup.map { .string($0.rawValue) } ?? .null)),
            ("clientCertificatePath", .json(start.clientCertificatePath.map { .string($0.rawValue) } ?? .null)),
            ("endpoints", .json(.array(start.endpoints.map { endpoint in
                .object(["host": .string(endpoint.host), "port": .number(String(endpoint.port))])
            }))),
            ("gpEntry", .json(start.gpEntry.map { .string($0.rawValue) } ?? .null)),
            ("protocol", .json(.string(start.engineProtocol.rawValue))),
            ("serverPins", .json(.array(start.serverPins.map { .string($0.rawValue) }))),
            ("username", .json(start.username.map { .string($0.rawValue) } ?? .null)),
        ]
        var body: SecretBytes?
        try start.withLoginPasswordBytes { password in
            plain.append(("loginPassword", .chunks(password)))
            let hadPassphrase = try start.withCertificatePassphraseBytes { passphrase in
                body = try frame("authStart", plain + [("certificatePassphrase", .chunks(passphrase))], stream: .appToAuth)
            }
            if hadPassphrase == nil {
                body = try frame("authStart", plain + [("certificatePassphrase", .json(.null))], stream: .appToAuth)
            }
        }
        return try unwrap(body.take())
    }

    private static func encodeFormResponse(_ response: borrowing ChallengeResponse) throws -> SecretBytes {
        let fields = response.answeredFields
        let promptID = response.promptID
        var body: SecretBytes?
        // Every text answer's buffer must stay lent while the frame is
        // written, so the answers are gathered through nested borrows.
        func gather(_ index: Int, _ answers: [SecretJSON.Value]) throws {
            guard index < fields.count else {
                body = try frame("formResponse", [
                    ("answers", .array(answers)),
                    ("promptID", .json(.number(String(promptID.rawValue)))),
                ], stream: .appToAuth)
                return
            }
            let field = fields[index]
            if let selection = response.selection(for: field) {
                try gather(index + 1, answers + [.object([
                    ("field", .json(.string(field.rawValue))),
                    ("selection", .json(.number(String(selection)))),
                    ("text", .json(.null)),
                ])])
                return
            }
            let answered = try response.withText(for: field) { text in
                try gather(index + 1, answers + [.object([
                    ("field", .json(.string(field.rawValue))),
                    ("selection", .json(.null)),
                    ("text", .chunks(text)),
                ])])
            }
            guard answered != nil else { throw RunnerProtocolError.invalidBody }
        }
        try gather(0, [])
        return try unwrap(body.take())
    }

    private static func encodeForm(_ form: GatewayAuthForm) throws -> SecretBytes {
        let fields: [JSONValue] = form.fields.map { field in
            let kind: String
            var options = JSONValue.null
            switch field.kind {
            case .text: kind = "text"
            case .password: kind = "password"
            case .select(let choices):
                kind = "select"
                options = .array(choices.map { .object(["index": .number(String($0.index)), "label": .string($0.label)]) })
            }
            return .object(["kind": .string(kind), "label": .string(field.label), "name": .string(field.name.rawValue), "options": options])
        }
        let body: [String: JSONValue] = [
            "banner": form.banner.map { .string($0) } ?? .null,
            "error": form.errorText.map { .string($0) } ?? .null,
            "fields": .array(fields),
            "formID": .string(form.formID.rawValue),
            "message": form.message.map { .string($0) } ?? .null,
            "promptID": .number(String(form.promptID.rawValue)),
        ]
        // The root, `body`, `frameVersion` and `type` nodes, plus the body tree.
        guard 3 + nodeCount(.object(body)) <= EngineRunnerProtocolContract.maximumFormFrameNodes else {
            throw RunnerProtocolError.limitExceeded
        }
        return try frame("form", body.map { ($0.key, .json($0.value)) }, stream: .authToApp)
    }

    private static func encodeTunnelStart(_ start: borrowing TunnelStartCommand) throws -> SecretBytes {
        let plain: [(key: String, value: SecretJSON.Value)] = [
            ("connectURL", .json(.string(start.connectURL.rawValue))),
            ("gatewayAddress", .json(.string(start.gatewayAddress.rawValue))),
            ("protocol", .json(.string(start.engineProtocol.rawValue))),
            ("serverPin", .json(.string(start.serverPin.rawValue))),
        ]
        var body: SecretBytes?
        try start.withCookieBytes { cookie in
            let withCookie = plain + [("cookie", .chunks(cookie))]
            let hadPassphrase = try start.withCertificatePassphraseBytes { passphrase in
                body = try frame("tunnelStart", withCookie + [("certificatePassphrase", .chunks(passphrase))], stream: .helperToTunnel)
            }
            if hadPassphrase == nil {
                body = try frame("tunnelStart", withCookie + [("certificatePassphrase", .json(.null))], stream: .helperToTunnel)
            }
        }
        return try unwrap(body.take())
    }

    /// One envelope `{"body":…,"frameVersion":4,"type":…}` within the stream cap.
    private static func frame(
        _ type: String,
        _ body: [(key: String, value: SecretJSON.Value)],
        stream: RunnerStream
    ) throws -> SecretBytes {
        let document = SecretJSON.Value.object([
            ("body", .object(body)),
            ("frameVersion", .json(.number(String(EngineRunnerProtocolContract.frameVersion)))),
            ("type", .json(.string(type))),
        ])
        do {
            return try SecretJSON.encode(document, maximumBytes: stream.maximumFrameBytes)
        } catch SecretJSONError.tooLarge {
            throw RunnerProtocolError.limitExceeded
        } catch {
            throw RunnerProtocolError.invalidBody
        }
    }

    private static func unwrap(_ body: consuming SecretBytes?) throws -> SecretBytes {
        guard let body else { throw RunnerProtocolError.invalidBody }
        return body
    }

    static func nodeCount(_ value: JSONValue) -> Int {
        switch value {
        case .object(let members): 1 + members.values.reduce(0) { $0 + nodeCount($1) }
        case .array(let elements): 1 + elements.reduce(0) { $0 + nodeCount($1) }
        default: 1
        }
    }

    // MARK: Decoders

    /// Only the stored spelling of a host is accepted.
    private static func endpoint(host: JSONValue, port: JSONValue?) -> VPNEndpoint? {
        guard let host = CodecValue.string(host),
              let port = RunnerBody.unsigned(port, maximum: UInt64(UInt16.max)),
              let endpoint = try? VPNEndpoint(host: host, port: Int(port)),
              endpoint.host == host
        else {
            return nil
        }
        return endpoint
    }

    private static func decodeAuthStart(_ decoded: inout RunnerEnvelope) throws -> AuthStartRequest {
        try decoded.requireKeys([
            "authGroup", "certificatePassphrase", "clientCertificatePath", "endpoints", "gpEntry",
            "loginPassword", "protocol", "serverPins", "username",
        ])
        let body = decoded.body
        let engineProtocol = try body.value("protocol", OpenConnectProtocol.init(rawValue:))
        let gpEntry = try body.nullable("gpEntry", GlobalProtectEntry.init(rawValue:))
        let authGroup = try body.nullable("authGroup", OpenConnectAuthGroup.init(rawValue:))
        let username = try body.nullable("username") { raw in
            // Only the stored (NFC) spelling is accepted, so a value has one encoding.
            VPNUsername(rawValue: raw).flatMap { $0.rawValue.utf8.elementsEqual(raw.utf8) ? $0 : nil }
        }
        let clientCertificatePath = try body.nullable("clientCertificatePath", RunnerFilePath.init(rawValue:))
        let endpoints = try body.list("endpoints") { element -> VPNEndpoint? in
            guard element.objectKeys == ["host", "port"], let host = element.member("host") else { return nil }
            return endpoint(host: host, port: element.member("port"))
        }
        let serverPins = try body.list("serverPins") { element in
            CodecValue.string(element).flatMap(ServerPin.init(rawValue:))
        }
        guard let password = try decoded.secrets.take(RunnerSecrets.loginPasswordSlot, required: true) else {
            throw RunnerProtocolError.invalidBody
        }
        let passphrase = try decoded.secrets.take(RunnerSecrets.passphraseSlot, required: false)
        return try AuthStartRequest(
            engineProtocol: engineProtocol,
            gpEntry: gpEntry,
            authGroup: authGroup,
            username: username,
            endpoints: endpoints,
            serverPins: serverPins,
            clientCertificatePath: clientCertificatePath,
            loginPassword: password,
            certificatePassphrase: passphrase
        )
    }

    private static func decodeFormResponse(_ decoded: inout RunnerEnvelope) throws -> ChallengeResponse {
        try decoded.requireKeys(["answers", "promptID"])
        let promptID = try decoded.body.promptID()
        guard case .array(let answers)? = decoded.body.members["answers"],
              answers.count <= GatewayAuthForm.maximumFields
        else {
            throw RunnerProtocolError.invalidBody
        }
        var response = ChallengeResponse(promptID: promptID)
        for (index, answer) in answers.enumerated() {
            let slot = RunnerSecrets.answerSlot(index)
            var keys = answer.objectKeys ?? []
            if decoded.secrets.presence(slot) != .absent { keys.insert("text") }
            guard keys == ["field", "selection", "text"],
                  let field = CodecValue.string(answer.member("field")).flatMap(GatewayAuthFieldName.init(rawValue:)),
                  let selectionValue = answer.member("selection")
            else {
                throw RunnerProtocolError.invalidBody
            }
            let text = try decoded.secrets.take(slot, required: false)
            do {
                if let text {
                    guard case .null = selectionValue else { throw RunnerProtocolError.invalidBody }
                    try response.setText(text, for: field)
                } else {
                    guard let index = RunnerBody.unsigned(selectionValue, maximum: UInt64(UInt8.max)) else {
                        throw RunnerProtocolError.invalidBody
                    }
                    try response.setSelection(UInt8(index), for: field)
                }
            } catch let error as RunnerProtocolError {
                throw error
            } catch {
                throw RunnerProtocolError.invalidBody
            }
        }
        return response
    }

    private static func decodeForm(_ decoded: borrowing RunnerEnvelope) throws -> GatewayAuthForm {
        try decoded.requireKeys(["banner", "error", "fields", "formID", "message", "promptID"])
        let body = decoded.body
        let promptID = try body.promptID()
        let formID = try body.value("formID", GatewayFormID.init(rawValue:))
        let banner = try body.nullable("banner") { $0 }
        let errorText = try body.nullable("error") { $0 }
        let message = try body.nullable("message") { $0 }
        let fields = try body.list("fields") { element -> GatewayAuthForm.Field? in
            guard element.objectKeys == ["kind", "label", "name", "options"],
                  let name = CodecValue.string(element.member("name")).flatMap(GatewayAuthFieldName.init(rawValue:)),
                  let label = CodecValue.string(element.member("label")),
                  let kindToken = CodecValue.string(element.member("kind")),
                  let optionsValue = element.member("options")
            else {
                return nil
            }
            let kind: GatewayAuthForm.Kind
            switch (kindToken, optionsValue) {
            case ("text", .null): kind = .text
            case ("password", .null): kind = .password
            case ("select", .array(let rawOptions)):
                var options: [GatewayAuthForm.Option] = []
                for raw in rawOptions {
                    guard raw.objectKeys == ["index", "label"],
                          let index = RunnerBody.unsigned(raw.member("index"), maximum: UInt64(UInt8.max)),
                          let optionLabel = CodecValue.string(raw.member("label")),
                          let option = try? GatewayAuthForm.Option(index: UInt8(index), label: optionLabel)
                    else {
                        return nil
                    }
                    options.append(option)
                }
                kind = .select(options)
            default:
                return nil
            }
            return try? GatewayAuthForm.Field(name: name, label: label, kind: kind)
        }
        do {
            return try GatewayAuthForm(
                promptID: promptID,
                formID: formID,
                message: message,
                banner: banner,
                errorText: errorText,
                fields: fields
            )
        } catch {
            throw RunnerProtocolError.invalidBody
        }
    }
}

// MARK: Envelope

/// A parsed runner frame: its type, the plain body members and the secret
/// paths, which never entered `body`.
struct RunnerEnvelope: ~Copyable {
    let type: String
    let body: RunnerBody
    var secrets: RunnerSecrets
    let nodeCount: Int
    let materializedStrings: Int

    static func decode(_ frame: UnsafeRawBufferPointer, stream: RunnerStream, types: Set<String>) throws -> RunnerEnvelope {
        guard (1...stream.maximumFrameBytes).contains(frame.count) else {
            throw RunnerProtocolError.frameLengthInvalid
        }
        var secrets = RunnerSecrets()
        let parsed: (value: JSONValue?, nodeCount: Int, materializedStrings: Int)
        do {
            parsed = try InPlaceJSONParser.parse(frame, rootRole: RunnerSecrets.rootRole, sink: &secrets)
        } catch let error as CodecParseError {
            switch error {
            case .depthExceeded, .tooManyMembers, .tooManyElements, .tooManyNodes, .stringTooLong, .numberTooLong:
                throw RunnerProtocolError.limitExceeded
            default:
                throw RunnerProtocolError.malformedFrame
            }
        }
        guard let root = parsed.value, root.objectKeys == Set(EngineRunnerProtocolContract.envelopeKeys) else {
            throw RunnerProtocolError.malformedFrame
        }
        guard case .number(let version)? = root.member("frameVersion"),
              version == String(EngineRunnerProtocolContract.frameVersion)
        else {
            throw RunnerProtocolError.unsupportedFrameVersion
        }
        guard case .string(let type)? = root.member("type") else { throw RunnerProtocolError.malformedFrame }
        guard types.contains(type) else { throw RunnerProtocolError.unknownFrameType }
        guard case .object(let members)? = root.member("body") else { throw RunnerProtocolError.invalidBody }
        return RunnerEnvelope(
            type: type,
            body: RunnerBody(members: members),
            secrets: secrets,
            nodeCount: parsed.nodeCount,
            materializedStrings: parsed.materializedStrings
        )
    }

    /// The body's exact key set, counting present secret keys.
    func requireKeys(_ expected: Set<String>) throws {
        guard Set(body.members.keys).union(secrets.presentBodyKeys()) == expected else {
            throw RunnerProtocolError.invalidBody
        }
    }
}

/// Typed access to plain body members; every failure is `invalidBody`.
struct RunnerBody {
    let members: [String: JSONValue]

    func value<Value>(_ key: String, _ parse: (String) -> Value?) throws -> Value {
        guard let text = CodecValue.string(members[key]), let value = parse(text) else {
            throw RunnerProtocolError.invalidBody
        }
        return value
    }

    func value<Value>(_ key: String, _ parse: (JSONValue) -> Value?) throws -> Value {
        guard let raw = members[key], let value = parse(raw) else { throw RunnerProtocolError.invalidBody }
        return value
    }

    func nullable<Value>(_ key: String, _ parse: (String) -> Value?) throws -> Value? {
        guard let raw = members[key] else { throw RunnerProtocolError.invalidBody }
        if case .null = raw { return nil }
        guard let text = CodecValue.string(raw), let value = parse(text) else { throw RunnerProtocolError.invalidBody }
        return value
    }

    func list<Element>(_ key: String, _ parse: (JSONValue) -> Element?) throws -> [Element] {
        guard case .array(let raw)? = members[key] else { throw RunnerProtocolError.invalidBody }
        var elements: [Element] = []
        elements.reserveCapacity(raw.count)
        for item in raw {
            guard let element = parse(item) else { throw RunnerProtocolError.invalidBody }
            elements.append(element)
        }
        return elements
    }

    func promptID() throws -> ChallengePromptID {
        guard let raw = Self.unsigned(members["promptID"], maximum: UInt64(UInt32.max)),
              let promptID = ChallengePromptID(rawValue: UInt32(raw))
        else {
            throw RunnerProtocolError.invalidBody
        }
        return promptID
    }

    /// A non-negative integer token up to `maximum`.
    static func unsigned(_ value: JSONValue?, maximum: UInt64) -> UInt64? {
        guard case .number(let token)? = value, let number = UInt64(token), number <= maximum else { return nil }
        return number
    }
}

enum CodecValue {
    static func string(_ value: JSONValue?) -> String? {
        guard case .string(let text)? = value else { return nil }
        return text
    }
}

// MARK: Secret paths

/// One SecretChunks member of a runner frame, decoded as it is parsed into
/// its own builder. A refused chunk only poisons the accumulator; its bytes
/// are wiped when the slot drops with the envelope, after decode returns.
struct RunnerChunkSlot: ~Copyable {
    let maximumBytes: Int
    private(set) var presence = SecretPresence.absent
    private var accumulator: SecretChunkAccumulator?
    /// An element that was not a string (a body error, not an encoding one).
    private var elementWrongType = false

    init(maximumBytes: Int) {
        self.maximumBytes = maximumBytes
    }

    // A duplicate key fails the whole parse; every event keeps the first value.

    mutating func array() {
        guard presence == .absent else { return }
        presence = .array
        accumulator = try? SecretChunkAccumulator(maximumBytes: maximumBytes)
    }

    mutating func null() {
        if presence == .absent { presence = .null }
    }

    mutating func wrongType(element: Int?) {
        if element != nil {
            if presence == .array { elementWrongType = true }
        } else if presence == .absent {
            presence = .wrongType
        }
    }

    mutating func chunk(_ text: UnsafeRawBufferPointer?) {
        guard presence == .array, accumulator != nil else { return }
        if let text {
            accumulator!.append(chunk: text)
        } else {
            accumulator!.poison(.invalidCharacter)
        }
    }

    /// The secret once: absent or null is nil (`invalidBody` when
    /// `required`); a wrong JSON type is `invalidBody`; a bad encoding is
    /// `secretEncodingInvalid`.
    mutating func take(required: Bool) throws -> SecretBytes? {
        guard presence != .absent, presence != .null else {
            if required { throw RunnerProtocolError.invalidBody }
            return nil
        }
        guard presence == .array, !elementWrongType, let accumulator = accumulator.take() else {
            throw RunnerProtocolError.invalidBody
        }
        switch accumulator.finish() {
        case .success(let secret): return secret
        case .failure: throw RunnerProtocolError.secretEncodingInvalid
        }
    }
}

/// How one answer's `text` appeared; no secret bytes.
struct RunnerAnswerText: Sendable {
    var presence = SecretPresence.absent
    var elementWrongType = false
    var layout: SecretChunkLayout
    /// Where this answer's bytes begin in the shared builder.
    let start: Int
}

/// Every `answers[*].text` of one frame, decoded in document order into one
/// shared builder of 16 x 1,024 bytes, each answer under its own cap. An
/// answer's secret is copied out of it once, into its own storage. A refused
/// answer's bytes stay in the shared builder until it drops with the
/// envelope, after decode returns.
struct RunnerAnswerTexts: ~Copyable {
    static let capacity = GatewayAuthForm.maximumFields * ChallengeResponse.maximumAnswerBytes

    private var builder: SecretBytesBuilder?
    private var finished: SecretBytes?
    private var entries: [Int: RunnerAnswerText] = [:]

    func presence(_ index: Int) -> SecretPresence {
        entries[index]?.presence ?? .absent
    }

    mutating func array(_ index: Int) {
        guard index < GatewayAuthForm.maximumFields, entries[index] == nil else { return }
        if builder == nil { builder = try? SecretBytesBuilder(capacity: Self.capacity) }
        let start: Int
        switch builder {
        case .some(let current): start = current.count
        case .none: return
        }
        entries[index] = RunnerAnswerText(
            presence: .array,
            layout: SecretChunkLayout(maximumBytes: ChallengeResponse.maximumAnswerBytes),
            start: start
        )
    }

    mutating func null(_ index: Int) {
        guard index < GatewayAuthForm.maximumFields, entries[index] == nil else { return }
        entries[index] = RunnerAnswerText(presence: .null, layout: SecretChunkLayout(maximumBytes: 0), start: 0)
    }

    mutating func wrongType(_ index: Int, element: Int?) {
        guard index < GatewayAuthForm.maximumFields else { return }
        if element != nil {
            if entries[index]?.presence == .array { entries[index]?.elementWrongType = true }
        } else if entries[index] == nil {
            entries[index] = RunnerAnswerText(presence: .wrongType, layout: SecretChunkLayout(maximumBytes: 0), start: 0)
        }
    }

    /// Chunks of one answer arrive contiguously, so its bytes stay adjacent.
    mutating func chunk(_ index: Int, _ text: UnsafeRawBufferPointer?) {
        guard var entry = entries[index], entry.presence == .array, builder != nil else { return }
        if let text {
            entry.layout.append(chunk: text, into: &builder!)
        } else {
            entry.layout.poison(.invalidCharacter)
        }
        entries[index] = entry
    }

    mutating func take(_ index: Int) throws -> SecretBytes? {
        guard let entry = entries[index], entry.presence != .null else { return nil }
        guard entry.presence == .array, !entry.elementWrongType else { throw RunnerProtocolError.invalidBody }
        guard entry.layout.outcome == nil else { throw RunnerProtocolError.secretEncodingInvalid }
        if finished == nil, let builder = builder.take() { finished = builder.finish() }
        guard finished != nil else { throw RunnerProtocolError.invalidBody }
        var copy = try SecretBytesBuilder(capacity: entry.layout.byteCount)
        try finished!.withUnsafeBytes { all in
            try copy.append(contentsOf: UnsafeRawBufferPointer(rebasing: all[entry.start..<(entry.start + entry.layout.byteCount)]))
        }
        return copy.finish()
    }
}

/// The secret paths of a runner frame: `body.loginPassword`,
/// `body.certificatePassphrase`, `body.cookie` and `body.answers[*].text`,
/// whatever the frame's type. Every other member is plain. Move-only, like
/// the request-side sink, so no copy shares a secret in flight.
struct RunnerSecrets: ~Copyable, SecretPathSink {
    static let loginPasswordSlot = 0
    static let passphraseSlot = 1
    static let cookieSlot = 2
    /// A secret-shaped value under a malformed `answers`: validated and dropped.
    static let discardSlot = -1
    private static let rootTag = 0
    private static let bodyTag = 1
    private static let answersTag = 2
    private static let firstAnswerTag = 100
    private static let firstAnswerSlot = 10

    static let rootRole = ValueRole.container(rootTag)

    static func answerSlot(_ index: Int) -> Int { firstAnswerSlot + index }

    private var loginPassword = RunnerChunkSlot(maximumBytes: 4_096)
    private var passphrase = RunnerChunkSlot(maximumBytes: 1_024)
    private var cookie = RunnerChunkSlot(maximumBytes: 4_096)
    private var answers = RunnerAnswerTexts()

    func role(ofMember key: String, inContainer tag: Int) -> ValueRole {
        switch (tag, key) {
        case (Self.rootTag, "body"): return .container(Self.bodyTag)
        case (Self.bodyTag, "loginPassword"): return .secret(slot: Self.loginPasswordSlot, shape: .chunks)
        case (Self.bodyTag, "certificatePassphrase"): return .secret(slot: Self.passphraseSlot, shape: .chunks)
        case (Self.bodyTag, "cookie"): return .secret(slot: Self.cookieSlot, shape: .chunks)
        case (Self.bodyTag, "answers"): return .container(Self.answersTag)
        case (Self.answersTag, _): return .secret(slot: Self.discardSlot, shape: .chunks)
        case (let answer, "text") where answer >= Self.firstAnswerTag:
            return .secret(slot: Self.answerSlot(answer - Self.firstAnswerTag), shape: .chunks)
        default: return .plain
        }
    }

    func role(ofElement index: Int, inContainer tag: Int) -> ValueRole {
        tag == Self.answersTag ? .container(Self.firstAnswerTag + index) : .plain
    }

    mutating func secretString(slot: Int, element: Int?, text: UnsafeRawBufferPointer?) {
        switch slot {
        case Self.loginPasswordSlot: loginPassword.chunk(text)
        case Self.passphraseSlot: passphrase.chunk(text)
        case Self.cookieSlot: cookie.chunk(text)
        case Self.firstAnswerSlot...: answers.chunk(slot - Self.firstAnswerSlot, text)
        default: break
        }
    }

    mutating func secretNull(slot: Int) {
        switch slot {
        case Self.loginPasswordSlot: loginPassword.null()
        case Self.passphraseSlot: passphrase.null()
        case Self.cookieSlot: cookie.null()
        case Self.firstAnswerSlot...: answers.null(slot - Self.firstAnswerSlot)
        default: break
        }
    }

    mutating func secretArray(slot: Int) {
        switch slot {
        case Self.loginPasswordSlot: loginPassword.array()
        case Self.passphraseSlot: passphrase.array()
        case Self.cookieSlot: cookie.array()
        case Self.firstAnswerSlot...: answers.array(slot - Self.firstAnswerSlot)
        default: break
        }
    }

    mutating func secretWrongType(slot: Int, element: Int?) {
        switch slot {
        case Self.loginPasswordSlot: loginPassword.wrongType(element: element)
        case Self.passphraseSlot: passphrase.wrongType(element: element)
        case Self.cookieSlot: cookie.wrongType(element: element)
        case Self.firstAnswerSlot...: answers.wrongType(slot - Self.firstAnswerSlot, element: element)
        default: break
        }
    }

    func presence(_ slot: Int) -> SecretPresence {
        switch slot {
        case Self.loginPasswordSlot: loginPassword.presence
        case Self.passphraseSlot: passphrase.presence
        case Self.cookieSlot: cookie.presence
        case Self.firstAnswerSlot...: answers.presence(slot - Self.firstAnswerSlot)
        default: .absent
        }
    }

    /// The secret keys present directly in `body`.
    func presentBodyKeys() -> Set<String> {
        var keys: Set<String> = []
        if presence(Self.loginPasswordSlot) != .absent { keys.insert("loginPassword") }
        if presence(Self.passphraseSlot) != .absent { keys.insert("certificatePassphrase") }
        if presence(Self.cookieSlot) != .absent { keys.insert("cookie") }
        return keys
    }

    /// Hands out a slot's secret once. A missing or null value is nil (or
    /// `invalidBody` when `required`); a wrong JSON type is `invalidBody`; a
    /// non-canonical or oversized encoding is `secretEncodingInvalid`.
    mutating func take(_ slot: Int, required: Bool) throws -> SecretBytes? {
        switch slot {
        case Self.loginPasswordSlot: return try loginPassword.take(required: required)
        case Self.passphraseSlot: return try passphrase.take(required: required)
        case Self.cookieSlot: return try cookie.take(required: required)
        case Self.firstAnswerSlot...:
            let secret = try answers.take(slot - Self.firstAnswerSlot)
            if required, secret == nil { throw RunnerProtocolError.invalidBody }
            return secret
        default:
            if required { throw RunnerProtocolError.invalidBody }
            return nil
        }
    }
}
