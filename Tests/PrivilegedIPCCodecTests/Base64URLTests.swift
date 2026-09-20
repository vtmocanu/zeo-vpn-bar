import Foundation
import Testing
@testable import PrivilegedIPCCodec

@Test
func encodesThirtyTwoZeroBytesToFortyThreeCharacters() {
    let encoded = Base64URLCodec.encode([UInt8](repeating: 0, count: 32))
    #expect(encoded == String(repeating: "A", count: 43))
    #expect(encoded.count == 43)
}

@Test
func roundTripsArbitraryCapabilityBytes() throws {
    let bytes = (0..<32).map { UInt8($0) }
    let encoded = Base64URLCodec.encode(bytes)
    #expect(encoded.count == 43)
    #expect(!encoded.contains("=")) // never padded
    let decoded = try Base64URLCodec.decode(encoded, expectedByteCount: 32)
    #expect(decoded == bytes)
}

@Test
func encodesHighSextetsUsingURLSafeAlphabet() throws {
    // 0xFB forces sextet 62 ('-') as the first character; the trailing 0xFF
    // bytes force sextet 63 ('_'). Without these, a 0..31 vector never exercises
    // the url-safe alphabet positions, so a '+'/'/'-vs-'-'/'_' swap would go
    // undetected.
    let bytes: [UInt8] = [0xFB] + [UInt8](repeating: 0xFF, count: 31)
    let encoded = Base64URLCodec.encode(bytes)

    // Independent oracle: Foundation standard base64, mapped to url-safe form.
    let oracle = Data(bytes).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
    #expect(encoded == oracle)
    #expect(encoded.hasPrefix("-"))
    #expect(encoded.contains("_"))
    #expect(!encoded.contains("+"))
    #expect(!encoded.contains("/"))

    let decoded = try Base64URLCodec.decode(encoded, expectedByteCount: 32)
    #expect(decoded == bytes)
}

@Test
func rejectsWrongLength() {
    #expect(throws: Base64URLCodec.DecodeError.invalidLength) {
        _ = try Base64URLCodec.decode(String(repeating: "A", count: 42), expectedByteCount: 32)
    }
    #expect(throws: Base64URLCodec.DecodeError.invalidLength) {
        _ = try Base64URLCodec.decode(String(repeating: "A", count: 44), expectedByteCount: 32)
    }
    // Positive control: exactly 43 canonical characters decode.
    #expect(throws: Never.self) {
        _ = try Base64URLCodec.decode(String(repeating: "A", count: 43), expectedByteCount: 32)
    }
}

@Test
func rejectsPaddingAndOutOfAlphabetCharacters() {
    #expect(throws: Base64URLCodec.DecodeError.invalidCharacter) {
        _ = try Base64URLCodec.decode(String(repeating: "A", count: 42) + "=", expectedByteCount: 32)
    }
    // Standard base64 '+' and '/' are not in the url-safe alphabet.
    #expect(throws: Base64URLCodec.DecodeError.invalidCharacter) {
        _ = try Base64URLCodec.decode(String(repeating: "A", count: 42) + "+", expectedByteCount: 32)
    }
    #expect(throws: Base64URLCodec.DecodeError.invalidCharacter) {
        _ = try Base64URLCodec.decode(String(repeating: "A", count: 42) + "/", expectedByteCount: 32)
    }
}

@Test
func rejectsNonCanonicalTrailingBits() {
    // 42 canonical zero chars plus a final char whose low bits are set encodes
    // the same 32 bytes non-canonically and must be rejected.
    let nonCanonical = String(repeating: "A", count: 42) + "B"
    #expect(throws: Base64URLCodec.DecodeError.nonCanonicalTrailingBits) {
        _ = try Base64URLCodec.decode(nonCanonical, expectedByteCount: 32)
    }
    // Positive control: the canonical spelling of the same length decodes.
    #expect(throws: Never.self) {
        _ = try Base64URLCodec.decode(String(repeating: "A", count: 43), expectedByteCount: 32)
    }
}
