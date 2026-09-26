import Foundation

/// A full-length server public-key pin: `pin-sha256:` followed by the standard
/// base64 of a 32-byte SHA-256 digest of the SubjectPublicKeyInfo.
///
/// The engine library matches pins by prefix, so a truncated pin would accept
/// other keys. This type is the only way to hold a pin; it accepts exactly the
/// canonical 55-byte form and nothing shorter.
public struct ServerPin: RawRepresentable, Hashable, Sendable {
    public static let prefix = "pin-sha256:"
    /// Base64 characters whose low two bits are zero: the only legal 43rd
    /// character of a canonical 32-byte encoding.
    static let canonicalFinalCharacters = Set("AEIMQUYcgkosw048".utf8)

    public let rawValue: String

    public init?(rawValue: String) {
        let bytes = Array(rawValue.utf8)
        let prefix = Array(Self.prefix.utf8)
        guard bytes.count == prefix.count + 44,
              bytes.starts(with: prefix)
        else {
            return nil
        }
        let body = bytes[prefix.count...]
        let digits = body.dropLast()
        guard body.last == UInt8(ascii: "="),
              digits.allSatisfy(Self.isStandardBase64),
              let final = digits.last,
              Self.canonicalFinalCharacters.contains(final)
        else {
            return nil
        }
        let encoded = String(decoding: body, as: UTF8.self)
        guard let decoded = Data(base64Encoded: encoded),
              decoded.count == 32,
              decoded.base64EncodedString() == encoded
        else {
            return nil
        }
        self.rawValue = rawValue
    }

    /// The 32-byte digest (not secret).
    public var digest: [UInt8] {
        let encoded = String(rawValue.utf8.dropFirst(Self.prefix.utf8.count)) ?? ""
        return Data(base64Encoded: encoded).map { [UInt8]($0) } ?? []
    }

    private static func isStandardBase64(_ byte: UInt8) -> Bool {
        (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte)
            || byte == UInt8(ascii: "+") || byte == UInt8(ascii: "/")
    }
}
