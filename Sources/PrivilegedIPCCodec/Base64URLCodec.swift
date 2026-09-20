import Foundation

/// Canonical unpadded base64url for the 32-byte lease capability.
///
/// A 32-byte value encodes to exactly 43 characters; the final character carries
/// four data bits plus two structural bits that must be zero for a canonical
/// encoding. Decoding therefore rejects padding, out-of-alphabet characters, the
/// wrong length, and any non-canonical trailing bits, so a hostile peer cannot
/// smuggle a second spelling of the same 32 bytes.
public enum Base64URLCodec {
    public enum DecodeError: Error, Equatable, Sendable {
        case invalidLength
        case invalidCharacter
        case nonCanonicalTrailingBits
    }

    private static let alphabet = Array(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8
    )

    /// Encodes arbitrary bytes as unpadded base64url.
    public static func encode(_ bytes: [UInt8]) -> String {
        var out: [UInt8] = []
        var index = 0
        while index < bytes.count {
            let remaining = bytes.count - index
            let b0 = UInt32(bytes[index])
            let b1 = remaining > 1 ? UInt32(bytes[index + 1]) : 0
            let b2 = remaining > 2 ? UInt32(bytes[index + 2]) : 0
            let chunk = (b0 << 16) | (b1 << 8) | b2
            out.append(alphabet[Int((chunk >> 18) & 0x3F)])
            out.append(alphabet[Int((chunk >> 12) & 0x3F)])
            if remaining > 1 { out.append(alphabet[Int((chunk >> 6) & 0x3F)]) }
            if remaining > 2 { out.append(alphabet[Int(chunk & 0x3F)]) }
            index += 3
        }
        return String(decoding: out, as: UTF8.self)
    }

    /// Decodes `expectedByteCount` bytes from an unpadded base64url string,
    /// rejecting any non-canonical spelling.
    public static func decode(_ string: String, expectedByteCount: Int) throws -> [UInt8] {
        let characters = Array(string.utf8)
        let expectedCharacterCount = (expectedByteCount * 8 + 5) / 6
        guard characters.count == expectedCharacterCount else {
            throw DecodeError.invalidLength
        }

        var values: [UInt32] = []
        values.reserveCapacity(characters.count)
        for character in characters {
            guard let value = decodedValue(character) else {
                throw DecodeError.invalidCharacter
            }
            values.append(value)
        }

        var out: [UInt8] = []
        out.reserveCapacity(expectedByteCount)
        var index = 0
        while index < values.count {
            let remaining = values.count - index
            let c0 = values[index]
            let c1 = remaining > 1 ? values[index + 1] : 0
            let c2 = remaining > 2 ? values[index + 2] : 0
            let c3 = remaining > 3 ? values[index + 3] : 0
            let chunk = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3
            out.append(UInt8((chunk >> 16) & 0xFF))
            if remaining > 2 { out.append(UInt8((chunk >> 8) & 0xFF)) }
            if remaining > 3 { out.append(UInt8(chunk & 0xFF)) }
            index += 4
        }

        guard out.count == expectedByteCount else { throw DecodeError.invalidLength }

        // Reject a non-canonical final character whose unused low bits are set.
        let leftoverCharacters = characters.count % 4
        if leftoverCharacters != 0, let last = values.last {
            let unusedBits = leftoverCharacters == 2 ? 4 : 2
            let mask = (UInt32(1) << UInt32(unusedBits)) - 1
            if last & mask != 0 {
                throw DecodeError.nonCanonicalTrailingBits
            }
        }
        return out
    }

    private static func decodedValue(_ character: UInt8) -> UInt32? {
        switch character {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"):
            return UInt32(character - UInt8(ascii: "A"))
        case UInt8(ascii: "a")...UInt8(ascii: "z"):
            return UInt32(character - UInt8(ascii: "a") + 26)
        case UInt8(ascii: "0")...UInt8(ascii: "9"):
            return UInt32(character - UInt8(ascii: "0") + 52)
        case UInt8(ascii: "-"):
            return 62
        case UInt8(ascii: "_"):
            return 63
        default:
            return nil
        }
    }
}
