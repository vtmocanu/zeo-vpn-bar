import PrivilegedIPC
import VPNCore

// The payloads of `engine.internet`, and `network.internet` in the status.
// Exact keys; unknown words are refused.

extension CodecScalars {
    static func internetRequestNumber(from value: JSONValue) -> InternetRequestNumber? {
        uint64(from: value).flatMap(UInt32.init(exactly:)).flatMap(InternetRequestNumber.init(rawValue:))
    }
}

extension RequestPayloadDecoders {
    /// First the key set and the JSON types (`invalidRequest`), then every
    /// value (`invalidArgument`).
    public static func decodeEngineInternet(_ payload: JSONValue) throws -> EngineInternetRequest {
        try requireExactKeys(payload, .engineInternet)
        guard let word = payload.member("action").flatMap(CodecScalars.string(from:)),
              let rawNumber = payload.member("number"), case .number = rawNumber,
              let rawPreparation = payload.member("preparation"), case .number = rawPreparation,
              let rawAddress = payload.member("testAddress") else { throw CodecSemanticError(.invalidRequest) }
        let addressWord = CodecScalars.string(from: rawAddress)
        if addressWord == nil { guard case .null = rawAddress else { throw CodecSemanticError(.invalidRequest) } }
        let profileID = try requireProfileID(payload)
        let leaseID = try requireLeaseID(payload)
        let attemptID = try requireAttemptID(payload)
        guard let action = InternetAction(rawValue: word),
              let number = CodecScalars.internetRequestNumber(from: rawNumber) else { throw CodecSemanticError(.invalidArgument) }
        // 0 names none.
        let preparation = CodecScalars.internetRequestNumber(from: rawPreparation)
        guard preparation != nil || CodecScalars.uint64(from: rawPreparation) == 0 else { throw CodecSemanticError(.invalidArgument) }
        let testAddress = addressWord.flatMap(IPAddressLiteral.init(rawValue:))
        guard (testAddress == nil) == (addressWord == nil) else { throw CodecSemanticError(.invalidArgument) }
        let capability = try requireCapability(payload)
        do {
            return try EngineInternetRequest(profileID: profileID, leaseID: leaseID, capability: capability, attemptID: attemptID,
                                             action: action, number: number, testAddress: testAddress, preparation: preparation)
        } catch {
            throw CodecSemanticError(.invalidArgument)
        }
    }
}

extension PayloadEncoders {
    /// `reason` is null unless the outcome is `refused`.
    public static func engineInternetResultPayload(_ result: EngineInternetResult) -> JSONValue {
        let (outcome, reason): (String, JSONValue) = switch result {
        case .starting: ("starting", .null)
        case .ended: ("ended", .null)
        case .unchanged: ("unchanged", .null)
        case .refused(let refusal): ("refused", .string(refusal.rawValue))
        }
        return .object(["outcome": .string(outcome), "reason": reason])
    }
}

extension ResultPayloadDecoders {
    public static func decodeEngineInternet(_ value: JSONValue) throws -> EngineInternetResult {
        try requireExactKeys(value, .engineInternet)
        guard let outcome = value.member("outcome").flatMap(CodecScalars.string(from:)), let reason = value.member("reason") else {
            throw ResponseDecodeError.malformed
        }
        switch (outcome, reason) {
        case ("starting", .null): return .starting
        case ("ended", .null): return .ended
        case ("unchanged", .null): return .unchanged
        case ("refused", .string(let word)):
            guard let refusal = EngineInternetResult.Refusal(rawValue: word) else { throw ResponseDecodeError.malformed }
            return .refused(refusal)
        default: throw ResponseDecodeError.malformed
        }
    }
}

/// `internet` is `{givenBack, last, prepared, running, state}`: `givenBack` is
/// null or a reason, `prepared` and `running` null or a request's number, and `last` null or
/// `{number, outcome, reason}`, its `reason` null unless the outcome is
/// `refused`.
enum EngineInternetReportCodec {
    static func payload(_ report: EngineInternetReport) -> JSONValue {
        .object([
            "givenBack": report.givenBack.map { .string($0.rawValue) } ?? .null,
            "last": report.last.map(endedPayload) ?? .null,
            "prepared": report.prepared.map { CodecScalars.numberToken($0.rawValue) } ?? .null,
            "running": report.running.map { CodecScalars.numberToken($0.rawValue) } ?? .null,
            "state": .string(report.state.rawValue),
        ])
    }

    static func decode(_ value: JSONValue) -> EngineInternetReport? {
        guard value.objectKeys == ["givenBack", "last", "prepared", "running", "state"],
              let state = value.member("state").flatMap(CodecScalars.string(from:)).flatMap(EngineInternetReport.State.init(rawValue:)),
              let givenBack = nullable(value, "givenBack", { CodecScalars.string(from: $0).flatMap(EngineInternetReport.GivenBack.init(rawValue:)) }),
              let running = nullable(value, "running", CodecScalars.internetRequestNumber(from:)),
              let last = nullable(value, "last", ended),
              let prepared = nullable(value, "prepared", CodecScalars.internetRequestNumber(from:))
        else { return nil }
        return try? EngineInternetReport(state: state, running: running, last: last, givenBack: givenBack, prepared: prepared)
    }

    private static func endedPayload(_ ended: EngineInternetReport.Ended) -> JSONValue {
        let (outcome, reason): (String, JSONValue) = switch ended.outcome {
        case .done: ("done", .null)
        case .refused(let reason): ("refused", .string(reason.rawValue))
        case .cleanupPending: ("cleanupPending", .null)
        }
        return .object(["number": CodecScalars.numberToken(ended.number.rawValue), "outcome": .string(outcome), "reason": reason])
    }

    private static func ended(_ value: JSONValue) -> EngineInternetReport.Ended? {
        guard value.objectKeys == ["number", "outcome", "reason"],
              let number = value.member("number").flatMap(CodecScalars.internetRequestNumber(from:)),
              let outcome = value.member("outcome").flatMap(CodecScalars.string(from:)), let reason = value.member("reason")
        else { return nil }
        switch (outcome, reason) {
        case ("done", .null): return .init(number: number, outcome: .done)
        case ("cleanupPending", .null): return .init(number: number, outcome: .cleanupPending)
        case ("refused", .string(let word)):
            return EngineInternetReport.Reason(rawValue: word).map { .init(number: number, outcome: .refused($0)) }
        default: return nil
        }
    }

    /// `.some(nil)` for null, nil when it is missing or not valid.
    private static func nullable<Element>(_ value: JSONValue, _ key: String, _ element: (JSONValue) -> Element?) -> Element?? {
        guard let member = value.member(key) else { return nil }
        if case .null = member { return .some(nil) }
        guard let decoded = element(member) else { return nil }
        return .some(decoded)
    }
}
