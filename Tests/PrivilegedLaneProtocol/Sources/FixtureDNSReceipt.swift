import Foundation

/// Measurement 18: what the lane's synthetic gateway reports from inside the
/// tunnel, as one lane progress message each. A receipt names a query the
/// fixture answered, sent only after the whole reply frame went out;
/// `exhausted` says the answer cap was reached, so later probes cannot be
/// receipt-backed. Anything else on that channel is malformed.
public enum FixtureDNSReceipt: Equatable, Sendable {
    case answered(nonce: String)
    case exhausted

    static let answeredPrefix = "dns-query:"
    static let exhaustedToken = "dns-answers-exhausted"

    public var body: Data {
        switch self {
        case .answered(let nonce): Data((Self.answeredPrefix + nonce).utf8)
        case .exhausted: Data(Self.exhaustedToken.utf8)
        }
    }

    /// Strict: `dns-query:` and a nonce label of `n` and 16 lowercase hex
    /// digits, or exactly the exhausted token.
    public static func decode(_ body: Data) -> Self? {
        guard body.count <= answeredPrefix.utf8.count + 17, let text = String(data: body, encoding: .utf8) else { return nil }
        if text == exhaustedToken { return .exhausted }
        guard text.hasPrefix(answeredPrefix) else { return nil }
        let nonce = String(text.dropFirst(answeredPrefix.count))
        guard isNonce(nonce) else { return nil }
        return .answered(nonce: nonce)
    }

    public static func isNonce(_ label: String) -> Bool {
        let bytes = Array(label.utf8)
        return bytes.count == 17 && bytes[0] == UInt8(ascii: "n")
            && bytes.dropFirst().allSatisfy { (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0)
                || (UInt8(ascii: "a")...UInt8(ascii: "f")).contains($0) }
    }
}
