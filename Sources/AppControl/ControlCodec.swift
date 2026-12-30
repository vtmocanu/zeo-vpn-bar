import Foundation
import StrictJSON

/// Why a frame body could not be decoded.
public enum ControlDecodeError: Error, Equatable, Sendable {
    /// Not a JSON object of the expected shape.
    case malformed
    /// A well-formed frame for a protocol version this build does not speak.
    case unsupportedVersion
    /// A well-formed request naming an operation this build does not know.
    case unknownOperation
    /// Larger than the frame cap for its direction.
    case tooLarge
}

/// JSON bodies for control frames. Every body carries `version`; the frame
/// length prefix is ``ControlFrameIO``'s job.
public enum ControlCodec {
    // MARK: Requests

    private struct RequestBody: Codable {
        let version: Int
        let operation: String
        let profile: String?
        let follow: Bool?
        let refresh: Bool?
        var attempt: String? = nil
        var newName: String? = nil
    }

    /// The create request has its own shape; the other operations keep theirs.
    private struct CreateBody: Encodable {
        let version: Int
        let operation: String
        let profileSpec: ControlProfileSpec
    }

    public static func encode(_ request: ControlRequest) throws -> Data {
        if request.operation == .createProfile {
            guard let spec = request.profileSpec else { throw ControlDecodeError.malformed }
            return try encoder().encode(CreateBody(
                version: ControlContract.version, operation: request.operation.rawValue, profileSpec: spec
            ))
        }
        return try encoder().encode(RequestBody(
            version: ControlContract.version,
            operation: request.operation.rawValue,
            profile: request.profile,
            follow: request.follow ? true : nil,
            refresh: request.refresh ? true : nil,
            attempt: request.attempt,
            newName: request.newName
        ))
    }

    /// Checks size, then version, then operation, so an old or newer tool
    /// gets the most specific refusal.
    public static func decodeRequest(_ data: Data) throws -> ControlRequest {
        guard data.count <= ControlContract.maximumRequestBytes else { throw ControlDecodeError.tooLarge }
        guard let versioned = try? JSONDecoder().decode(VersionOnly.self, from: data) else {
            throw ControlDecodeError.malformed
        }
        guard versioned.version == ControlContract.version else { throw ControlDecodeError.unsupportedVersion }
        guard let body = try? JSONDecoder().decode(RequestBody.self, from: data) else {
            throw ControlDecodeError.malformed
        }
        guard let operation = ControlRequest.Operation(rawValue: body.operation) else {
            throw ControlDecodeError.unknownOperation
        }
        if operation == .createProfile {
            return ControlRequest(operation: .createProfile, profileSpec: try decodeCreate(data))
        }
        if operation == .showProfile {
            // Strict: the envelope and one profile selector, nothing else.
            guard case .object(let envelope)? = try? JSONScanner.parse(data, maxDepth: 2),
                  Set(envelope.keys) == ["version", "operation", "profile"],
                  case .string(let profile)? = envelope["profile"],
                  !profile.isEmpty, profile.utf8.count <= ControlContract.maximumSelectorBytes
            else {
                throw ControlDecodeError.malformed
            }
            return ControlRequest(operation: .showProfile, profile: profile)
        }
        if operation == .renameProfile {
            // Strict: the envelope, one profile selector and the new name.
            guard case .object(let envelope)? = try? JSONScanner.parse(data, maxDepth: 2),
                  Set(envelope.keys) == ["version", "operation", "profile", "newName"],
                  let profile = string(envelope["profile"]), let newName = string(envelope["newName"]),
                  !profile.isEmpty, profile.utf8.count <= ControlContract.maximumSelectorBytes,
                  !newName.isEmpty, newName.utf8.count <= ControlContract.maximumSpecFieldBytes
            else {
                throw ControlDecodeError.malformed
            }
            return ControlRequest(operation: .renameProfile, profile: profile, newName: newName)
        }
        // Only a rename has a new name.
        guard body.newName == nil else { throw ControlDecodeError.malformed }
        if operation == .connectTracked || operation == .disconnectAttempt || operation == .quitGuarded {
            return try decodeTracked(operation, data)
        }
        // Only the tracked operations name an attempt.
        guard body.attempt == nil else { throw ControlDecodeError.malformed }
        if operation.isEnvelopeOnly {
            // Strict: the envelope and nothing else.
            guard case .object(let envelope)? = try? JSONScanner.parse(data, maxDepth: 2),
                  Set(envelope.keys) == ["version", "operation"]
            else {
                throw ControlDecodeError.malformed
            }
            return ControlRequest(operation: operation)
        }
        // `refresh` is `true` on a status with nothing else, or absent.
        if let refresh = body.refresh {
            guard refresh, operation == .status, body.profile == nil, body.follow == nil else {
                throw ControlDecodeError.malformed
            }
            return ControlRequest(operation: .status, refresh: true)
        }
        // A connect or disconnect names one profile and is never a log
        // follow; anything else is malformed.
        if operation.requiresProfile, body.profile == nil || body.follow == true { throw ControlDecodeError.malformed }
        if let profile = body.profile {
            guard !profile.isEmpty, profile.utf8.count <= ControlContract.maximumSelectorBytes else {
                throw ControlDecodeError.malformed
            }
        }
        return ControlRequest(operation: operation, profile: body.profile, follow: body.follow ?? false)
    }

    /// `connectTracked`, `disconnectAttempt` and `quitGuarded`, decoded
    /// strictly: exactly their keys, a valid selector where one is taken,
    /// and a canonical attempt token where one is.
    static func decodeTracked(_ operation: ControlRequest.Operation, _ data: Data) throws -> ControlRequest {
        guard case .object(let envelope)? = try? JSONScanner.parse(data, maxDepth: 2) else {
            throw ControlDecodeError.malformed
        }
        let keys: Set<String>
        switch operation {
        case .connectTracked: keys = ["version", "operation", "profile"]
        case .disconnectAttempt: keys = ["version", "operation", "profile", "attempt"]
        default: keys = ["version", "operation", "attempt"]
        }
        guard Set(envelope.keys) == keys else { throw ControlDecodeError.malformed }
        var profile: String?
        if keys.contains("profile") {
            guard case .string(let selector)? = envelope["profile"], !selector.isEmpty,
                  selector.utf8.count <= ControlContract.maximumSelectorBytes
            else {
                throw ControlDecodeError.malformed
            }
            profile = selector
        }
        var attempt: String?
        if keys.contains("attempt") {
            guard case .string(let token)? = envelope["attempt"], ControlContract.isAttemptToken(token) else {
                throw ControlDecodeError.malformed
            }
            attempt = token
        }
        return ControlRequest(operation: operation, profile: profile, attempt: attempt)
    }

    /// A create request, decoded strictly: duplicate keys, unknown keys at any
    /// level (so a password or certificate key is refused, never dropped),
    /// wrong types and values over the transport ceilings are all malformed.
    static func decodeCreate(_ data: Data) throws -> ControlProfileSpec {
        guard case .object(let envelope)? = try? JSONScanner.parse(data, maxDepth: 4),
              Set(envelope.keys) == ["version", "operation", "profileSpec"],
              case .object(let fields)? = envelope["profileSpec"],
              Set(fields.keys).isSubset(of: ControlProfileSpec.keys),
              let name = string(fields["name"]),
              let engineProtocol = string(fields["engineProtocol"]),
              let gpEntry = optionalString(fields["gpEntry"]),
              let authGroup = optionalString(fields["authGroup"]),
              let username = optionalString(fields["username"]),
              case .array(let rawEndpoints)? = fields["endpoints"],
              case .array(let rawPins)? = fields["serverPins"],
              rawEndpoints.count <= ControlContract.maximumSpecEndpoints,
              rawPins.count <= ControlContract.maximumSpecPins
        else {
            throw ControlDecodeError.malformed
        }
        var endpoints: [ControlProfileSpec.Endpoint] = []
        for raw in rawEndpoints {
            guard case .object(let endpoint) = raw,
                  Set(endpoint.keys) == ControlProfileSpec.endpointKeys,
                  let host = string(endpoint["host"]),
                  let port = string(endpoint["port"])
            else {
                throw ControlDecodeError.malformed
            }
            endpoints.append(.init(host: host, port: port))
        }
        var pins: [String] = []
        for raw in rawPins {
            guard let pin = string(raw) else { throw ControlDecodeError.malformed }
            pins.append(pin)
        }
        let spec = ControlProfileSpec(
            name: name, engineProtocol: engineProtocol, gpEntry: gpEntry.value, authGroup: authGroup.value,
            username: username.value, endpoints: endpoints, serverPins: pins
        )
        guard spec.isWithinTransportCeilings else { throw ControlDecodeError.malformed }
        return spec
    }

    private static func string(_ value: JSONValue?) -> String? {
        guard case .string(let text)? = value else { return nil }
        return text
    }

    /// Absent and null both mean none; any other non-string is refused.
    private struct OptionalField { let value: String? }
    private static func optionalString(_ value: JSONValue?) -> OptionalField? {
        switch value {
        case nil, .null?: return OptionalField(value: nil)
        case .string(let text)?: return OptionalField(value: text)
        default: return nil
        }
    }

    // MARK: Responses

    private struct VersionOnly: Decodable {
        let version: Int
    }

    private enum Kind: String, Codable {
        case statusBegin, profileStatus, logsBegin, profileLog, end, logEvent, actionBegin, stateEvent, actionResult
        case followEnd, profileCreated, helperBegin, helperEvent, helperResult, quitAccepted, profileSettings, error
        case trackedBegin, quitRefused, profileRenamed
    }

    private struct ResponseBody: Codable {
        let version: Int
        let kind: Kind
        var app: ControlAppStatus?
        var profileCount: Int?
        var profile: ControlProfileStatus?
        var log: ControlProfileLog?
        var event: ControlLogEvent?
        var state: ControlStateEvent?
        var result: ControlActionResult?
        var created: ControlProfileCreated?
        var renamed: ControlProfileRenamed?
        var settings: ControlProfileSettings?
        var helper: ControlHelperState?
        var helperResult: ControlHelperResult?
        var error: ControlError?
        var attempt: String?
        var quitRefusal: ControlQuitRefusal?

        init(_ kind: Kind) {
            version = ControlContract.version
            self.kind = kind
        }
    }

    public static func encode(_ response: ControlResponse) throws -> Data {
        var body: ResponseBody
        switch response {
        case .statusBegin(let app, let count):
            body = ResponseBody(.statusBegin)
            body.app = app
            body.profileCount = count
        case .profileStatus(let profile):
            body = ResponseBody(.profileStatus)
            body.profile = profile
        case .logsBegin(let count):
            body = ResponseBody(.logsBegin)
            body.profileCount = count
        case .profileLog(let log):
            body = ResponseBody(.profileLog)
            body.log = log
        case .end(let count):
            body = ResponseBody(.end)
            body.profileCount = count
        case .logEvent(let event):
            body = ResponseBody(.logEvent)
            body.event = event
        case .actionBegin(let state):
            body = ResponseBody(.actionBegin)
            body.state = state
        case .trackedBegin(let state, let attempt):
            body = ResponseBody(.trackedBegin)
            body.state = state
            body.attempt = attempt
        case .stateEvent(let state):
            body = ResponseBody(.stateEvent)
            body.state = state
        case .actionResult(let result):
            body = ResponseBody(.actionResult)
            body.result = result
        case .profileCreated(let created):
            body = ResponseBody(.profileCreated)
            body.created = created
        case .profileRenamed(let renamed):
            body = ResponseBody(.profileRenamed)
            body.renamed = renamed
        case .helperBegin(let helper):
            body = ResponseBody(.helperBegin)
            body.helper = helper
        case .helperEvent(let helper):
            body = ResponseBody(.helperEvent)
            body.helper = helper
        case .helperResult(let result):
            body = ResponseBody(.helperResult)
            body.helperResult = result
        case .followEnd:
            body = ResponseBody(.followEnd)
        case .quitAccepted:
            body = ResponseBody(.quitAccepted)
        case .quitRefused(let refusal):
            body = ResponseBody(.quitRefused)
            body.quitRefusal = refusal
        case .profileSettings(let settings):
            body = ResponseBody(.profileSettings)
            body.settings = settings
        case .error(let error):
            body = ResponseBody(.error)
            body.error = error
        }
        let data = try encoder().encode(body)
        guard data.count <= ControlContract.maximumResponseBytes else { throw ControlDecodeError.tooLarge }
        return data
    }

    public static func decodeResponse(_ data: Data) throws -> ControlResponse {
        guard data.count <= ControlContract.maximumResponseBytes else { throw ControlDecodeError.tooLarge }
        guard let versioned = try? JSONDecoder().decode(VersionOnly.self, from: data) else {
            throw ControlDecodeError.malformed
        }
        guard versioned.version == ControlContract.version else { throw ControlDecodeError.unsupportedVersion }
        guard let body = try? JSONDecoder().decode(ResponseBody.self, from: data) else {
            throw ControlDecodeError.malformed
        }
        switch body.kind {
        case .statusBegin:
            guard let app = body.app, let count = body.profileCount, Self.countIsValid(count) else { throw ControlDecodeError.malformed }
            return .statusBegin(app, profileCount: count)
        case .profileStatus:
            guard let profile = body.profile else { throw ControlDecodeError.malformed }
            return .profileStatus(profile)
        case .logsBegin:
            guard let count = body.profileCount, Self.countIsValid(count) else { throw ControlDecodeError.malformed }
            return .logsBegin(profileCount: count)
        case .profileLog:
            guard let log = body.log else { throw ControlDecodeError.malformed }
            return .profileLog(log)
        case .end:
            guard let count = body.profileCount, Self.countIsValid(count) else { throw ControlDecodeError.malformed }
            return .end(profileCount: count)
        case .logEvent:
            guard let event = body.event else { throw ControlDecodeError.malformed }
            return .logEvent(event)
        case .actionBegin:
            guard let state = body.state else { throw ControlDecodeError.malformed }
            return .actionBegin(state)
        case .trackedBegin:
            guard let state = body.state, let attempt = body.attempt, ControlContract.isAttemptToken(attempt) else {
                throw ControlDecodeError.malformed
            }
            return .trackedBegin(state, attempt: attempt)
        case .stateEvent:
            guard let state = body.state else { throw ControlDecodeError.malformed }
            return .stateEvent(state)
        case .actionResult:
            guard let result = body.result else { throw ControlDecodeError.malformed }
            return .actionResult(result)
        case .profileCreated:
            guard let created = body.created else { throw ControlDecodeError.malformed }
            return .profileCreated(created)
        case .profileRenamed:
            guard let renamed = body.renamed else { throw ControlDecodeError.malformed }
            return .profileRenamed(renamed)
        case .helperBegin:
            guard let helper = body.helper else { throw ControlDecodeError.malformed }
            return .helperBegin(helper)
        case .helperEvent:
            guard let helper = body.helper else { throw ControlDecodeError.malformed }
            return .helperEvent(helper)
        case .helperResult:
            guard let result = body.helperResult else { throw ControlDecodeError.malformed }
            return .helperResult(result)
        case .followEnd:
            return .followEnd
        case .quitAccepted:
            return .quitAccepted
        case .quitRefused:
            guard let refusal = body.quitRefusal else { throw ControlDecodeError.malformed }
            return .quitRefused(refusal)
        case .profileSettings:
            guard let settings = body.settings else { throw ControlDecodeError.malformed }
            return .profileSettings(settings)
        case .error:
            guard let error = body.error else { throw ControlDecodeError.malformed }
            return .error(error)
        }
    }

    /// A profile count a client may accumulate: never negative and never
    /// above the catalog limit.
    static func countIsValid(_ count: Int) -> Bool {
        (0...ControlContract.maximumProfiles).contains(count)
    }

    /// Sorted keys, so encoded bodies and the tool's `--json` output are
    /// stable.
    public static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }
}
