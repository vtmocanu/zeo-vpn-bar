import Foundation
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
/// `malformedFrame`; a `frameVersion` other than 1 is
/// `unsupportedFrameVersion`; a type not sent on this stream is
/// `unknownFrameType`; a body with the wrong keys, types or values is
/// `invalidBody`; and a secret that is not canonical SecretChunks within its
/// cap is `secretEncodingInvalid`.
public enum RunnerFrameCodec {
    public static func encode(_ request: borrowing AuthRunnerRequest) throws -> SecretBytes {
        switch request {
        case .authStart(let start):
            return try encodeAuthStart(start)
        case .formResponse(let response):
            return try encodeFormResponse(response)
        case .cancel:
            return try frame("cancel", [], stream: .appToAuth)
        }
    }

    public static func decodeAuthRequest(_ frame: UnsafeRawBufferPointer) throws -> AuthRunnerRequest {
        let decoded = try RunnerEnvelope.decode(frame, stream: .appToAuth, types: ["authStart", "formResponse", "cancel"])
        switch decoded.type {
        case "authStart":
            return .authStart(try decodeAuthStart(decoded))
        case "formResponse":
            return .formResponse(try decodeFormResponse(decoded))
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
        case .failed(let code):
            return try frame("failed", [("code", .json(.string(code.rawValue)))], stream: .authToApp)
        }
    }

    public static func decodeAuthEvent(_ frame: UnsafeRawBufferPointer) throws -> AuthRunnerEvent {
        let decoded = try RunnerEnvelope.decode(frame, stream: .authToApp, types: ["form", "diagnostic", "succeeded", "failed"])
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
        default:
            try decoded.requireKeys(["code"])
            return .failed(try decoded.body.value("code", AuthFailureCode.init(rawValue:)))
        }
    }

    public static func encode(_ command: borrowing TunnelRunnerCommand) throws -> SecretBytes {
        switch command {
        case .tunnelStart(let start):
            return try encodeTunnelStart(start)
        case .stop:
            return try frame("stop", [], stream: .helperToTunnel)
        }
    }

    public static func decodeTunnelCommand(_ frame: UnsafeRawBufferPointer) throws -> TunnelRunnerCommand {
        let decoded = try RunnerEnvelope.decode(frame, stream: .helperToTunnel, types: ["tunnelStart", "stop"])
        guard decoded.type == "tunnelStart" else {
            try decoded.requireKeys([])
            return .stop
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
        case .up(let metadata):
            try frame("up", [("metadata", .json(EngineMetadataCodec.payload(metadata)))], stream: .tunnelToHelper)
        case .metadata(let metadata):
            try frame("metadata", [("metadata", .json(EngineMetadataCodec.payload(metadata)))], stream: .tunnelToHelper)
        case .diagnostic(let line):
            try frame("diagnostic", [("line", .json(.string(line.rawValue)))], stream: .tunnelToHelper)
        case .exited(let code):
            try frame("exited", [("code", .json(.string(code.rawValue)))], stream: .tunnelToHelper)
        }
    }

    public static func decodeTunnelEvent(_ frame: UnsafeRawBufferPointer) throws -> TunnelRunnerEvent {
        let decoded = try RunnerEnvelope.decode(
            frame,
            stream: .tunnelToHelper,
            types: ["tlsConnected", "up", "metadata", "reconnecting", "diagnostic", "exited"]
        )
        switch decoded.type {
        case "tlsConnected":
            try decoded.requireKeys([])
            return .tlsConnected
        case "reconnecting":
            try decoded.requireKeys([])
            return .reconnecting
        case "up", "metadata":
            try decoded.requireKeys(["metadata"])
            let metadata = try decoded.body.value("metadata") { EngineMetadataCodec.decode($0) }
            return decoded.type == "up" ? .up(metadata) : .metadata(metadata)
        case "diagnostic":
            try decoded.requireKeys(["line"])
            return .diagnostic(try decoded.body.value("line", EngineDiagnosticLine.init(rawValue:)))
        default:
            try decoded.requireKeys(["code"])
            return .exited(try decoded.body.value("code", TunnelExitCode.init(rawValue:)))
        }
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

    /// One envelope `{"body":…,"frameVersion":1,"type":…}` within the stream cap.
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

    private static func decodeAuthStart(_ decoded: RunnerEnvelope) throws -> AuthStartRequest {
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
            VPNUsername(rawValue: raw).flatMap { $0.rawValue == raw ? $0 : nil }
        }
        let clientCertificatePath = try body.nullable("clientCertificatePath", RunnerFilePath.init(rawValue:))
        let endpoints = try body.list("endpoints") { element -> VPNEndpoint? in
            guard element.objectKeys == ["host", "port"],
                  case .string(let host)? = element.member("host"),
                  let port = RunnerBody.unsigned(element.member("port"), maximum: UInt64(UInt16.max)),
                  let endpoint = try? VPNEndpoint(host: host, port: Int(port)),
                  endpoint.host == host
            else {
                return nil
            }
            return endpoint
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

    private static func decodeFormResponse(_ decoded: RunnerEnvelope) throws -> ChallengeResponse {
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

    private static func decodeForm(_ decoded: RunnerEnvelope) throws -> GatewayAuthForm {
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
struct RunnerEnvelope {
    let type: String
    let body: RunnerBody
    let secrets: RunnerSecrets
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

/// One SecretChunks member of a runner frame, decoded as it is parsed.
final class RunnerSecretSlot {
    var presence = SecretPresence.absent
    var accumulator: SecretChunkAccumulator?
    /// An element that was not a string (a body error, not an encoding one).
    var elementWrongType = false
    let maximumBytes: Int

    init(maximumBytes: Int) {
        self.maximumBytes = maximumBytes
    }
}

/// The secret paths of a runner frame: `body.loginPassword`,
/// `body.certificatePassphrase`, `body.cookie` and `body.answers[*].text`,
/// whatever the frame's type. Every other member is plain.
struct RunnerSecrets: SecretPathSink {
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

    private var slots: [Int: RunnerSecretSlot] = [:]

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
        guard let cell = slots[slot], cell.presence == .array, cell.accumulator != nil else { return }
        if let text {
            cell.accumulator!.append(chunk: text)
        } else {
            cell.accumulator!.poison(.invalidCharacter)
        }
    }

    mutating func secretNull(slot: Int) {
        cell(slot)?.presence = .null
    }

    mutating func secretArray(slot: Int) {
        guard let cell = cell(slot) else { return }
        cell.presence = .array
        cell.accumulator = try? SecretChunkAccumulator(maximumBytes: cell.maximumBytes)
    }

    mutating func secretWrongType(slot: Int, element: Int?) {
        if element != nil {
            slots[slot]?.elementWrongType = true
        } else {
            cell(slot)?.presence = .wrongType
        }
    }

    /// A fresh cell for a slot seen for the first time; nil for a duplicate
    /// key (the parse fails on it) or a slot that keeps nothing.
    private mutating func cell(_ slot: Int) -> RunnerSecretSlot? {
        guard slots[slot] == nil, let cap = Self.cap(slot) else { return nil }
        let cell = RunnerSecretSlot(maximumBytes: cap)
        slots[slot] = cell
        return cell
    }

    private static func cap(_ slot: Int) -> Int? {
        switch slot {
        case loginPasswordSlot: 4_096
        case passphraseSlot: 1_024
        case cookieSlot: 4_096
        case firstAnswerSlot..<(firstAnswerSlot + GatewayAuthForm.maximumFields): ChallengeResponse.maximumAnswerBytes
        default: nil
        }
    }

    func presence(_ slot: Int) -> SecretPresence {
        slots[slot]?.presence ?? .absent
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
    func take(_ slot: Int, required: Bool) throws -> SecretBytes? {
        guard let cell = slots[slot], cell.presence != .null else {
            if required { throw RunnerProtocolError.invalidBody }
            return nil
        }
        guard cell.presence == .array, !cell.elementWrongType, let accumulator = cell.accumulator.take() else {
            throw RunnerProtocolError.invalidBody
        }
        switch accumulator.finish() {
        case .success(let secret): return secret
        case .failure: throw RunnerProtocolError.secretEncodingInvalid
        }
    }
}
