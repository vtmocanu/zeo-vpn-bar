/// Why the stand-in gateway ended before it was told to: its last word on its
/// channel. Only fixed words and numbers, nothing of what it received. It
/// explains a failure and never changes a result.
public struct GatewayEnding: Equatable, Sendable, Error {
    public enum Step: String, CaseIterable, Sendable {
        case nobodyCame = "nobody-came", noTLS = "no-tls", noRequest = "no-request", otherRequest = "other-request"
        case answer = "answer-not-sent", noWord = "no-word-from-the-lane", elsewhere = "elsewhere"
    }
    /// The case's connection, from 1, and its request, from 1. 0: none.
    public let connection: Int, request: Int
    public let step: Step
    /// The error's number without its sign.
    public let code: Int

    public init(connection: Int, request: Int, step: Step, code: Int32 = 0) {
        self.connection = min(max(connection, 0), 9)
        self.request = min(max(request, 0), 9)
        self.step = step
        self.code = min(Int(code.magnitude), 99_999)
    }

    public var text: String { "gateway-ended-\(step.rawValue)-connection-\(connection)-request-\(request)-code-\(code)" }

    /// Nil unless it is exactly what `text` gives for one of them.
    public init?(text: String) {
        let parts = text.split(separator: "-", omittingEmptySubsequences: false)
        guard text.utf8.count <= 100, parts.count > 6, let code = Int32(parts[parts.count - 1]),
              let request = Int(parts[parts.count - 3]), let connection = Int(parts[parts.count - 5]),
              let step = Step.allCases.first(where: { text.hasPrefix("gateway-ended-\($0.rawValue)-connection-") }) else { return nil }
        self.init(connection: connection, request: request, step: step, code: code)
        guard self.text == text else { return nil }
    }

    static func selfTest() throws {
        for step in Step.allCases {
            let ending = GatewayEnding(connection: 4, request: 1, step: step, code: -110)
            guard GatewayEnding(text: ending.text) == ending else { throw LaneMessageError.malformedHeader }
        }
        let right = "gateway-ended-no-tls-connection-4-request-1-code-110"
        guard GatewayEnding(text: right)?.text == right else { throw LaneMessageError.malformedHeader }
        for wrong in ["", "gateway-ended", "tunnel-established", right + "-", right + "0000", " " + right,
                      "gateway-ended-no-tls-connection-44-request-1-code-110", "gateway-ended-no-tls-connection-4-request-1-code--110",
                      "gateway-ended-something-connection-4-request-1-code-110", "gateway-ended-no-tls-connection-4-request-01-code-110",
                      "gateway-ended-no-tls-other-connection-4-request-1-code-110"] where GatewayEnding(text: wrong) != nil {
            throw LaneMessageError.malformedHeader
        }
    }
}
