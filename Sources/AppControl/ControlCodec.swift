import Foundation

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
    }

    public static func encode(_ request: ControlRequest) throws -> Data {
        try encoder().encode(RequestBody(
            version: ControlContract.version,
            operation: request.operation.rawValue,
            profile: request.profile,
            follow: request.follow ? true : nil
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

    // MARK: Responses

    private struct VersionOnly: Decodable {
        let version: Int
    }

    private enum Kind: String, Codable {
        case statusBegin, profileStatus, logsBegin, profileLog, end, logEvent, actionBegin, stateEvent, actionResult
        case followEnd, error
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
        var error: ControlError?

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
        case .stateEvent(let state):
            body = ResponseBody(.stateEvent)
            body.state = state
        case .actionResult(let result):
            body = ResponseBody(.actionResult)
            body.result = result
        case .followEnd:
            body = ResponseBody(.followEnd)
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
        case .stateEvent:
            guard let state = body.state else { throw ControlDecodeError.malformed }
            return .stateEvent(state)
        case .actionResult:
            guard let result = body.result else { throw ControlDecodeError.malformed }
            return .actionResult(result)
        case .followEnd:
            return .followEnd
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
