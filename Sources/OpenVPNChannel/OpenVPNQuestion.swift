import VPNCore

/// What a server asks after it has seen the password:
/// `CRV1:<flags>:<state>:<user name, base64>:<question>`. The state stands for
/// the password, so all of it but the question is handled as a secret.
public struct OpenVPNQuestion: ~Copyable, Sendable {
    public static let maximumBytes = 4_096

    public let text: String
    public let showsAnswer: Bool
    /// As the server sent it. The answer goes back with it.
    public let cookie: SecretBytes

    /// Nil when it is not such a question, or when no answer is wanted.
    public init?(_ cookie: consuming SecretBytes) {
        guard let parts = cookie.withUnsafeBytes(Self.read) else { return nil }
        (text, showsAnswer) = parts
        self.cookie = cookie
    }

    public consuming func takeCookie() -> SecretBytes { cookie }

    /// Looked at in place: a decoded copy would be out of our hands.
    private static func isBase64(_ bytes: Slice<UnsafeRawBufferPointer>) -> Bool {
        let padding = bytes.reversed().prefix { $0 == UInt8(ascii: "=") }.count
        return bytes.count % 4 == 0 && padding <= 2 && bytes.dropLast(padding).allSatisfy { byte in
            switch byte {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "0")...UInt8(ascii: "9"),
                 UInt8(ascii: "+"), UInt8(ascii: "/"): true
            default: false
            }
        }
    }

    private static func read(_ bytes: UnsafeRawBufferPointer) -> (String, Bool)? {
        let parts = bytes.split(separator: UInt8(ascii: ":"), maxSplits: 4, omittingEmptySubsequences: false)
        guard bytes.count <= maximumBytes, parts.count == 5, parts[0].elementsEqual("CRV1".utf8), !parts[2].isEmpty,
              isBase64(parts[3]) else { return nil }
        let flags = parts[1].split(separator: UInt8(ascii: ","))
        guard flags.contains(where: { $0.elementsEqual("R".utf8) }) else { return nil }
        return (String(decoding: parts[4], as: UTF8.self), flags.contains { $0.elementsEqual("E".utf8) })
    }
}
