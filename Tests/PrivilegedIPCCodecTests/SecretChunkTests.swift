import Foundation
@testable import PrivilegedIPCCodec
import Testing
import VPNCore

// Streaming base64url and SecretChunks: canonical encodings only, one
// encoding per secret, and decoding straight into a fixed-capacity builder.

/// A test-only sink that keeps the bytes.
private struct Collector: ByteSink {
    var bytes: [UInt8] = []
    mutating func write(_ byte: UInt8) { bytes.append(byte) }
    mutating func write(_ bytes: UnsafeRawBufferPointer) { self.bytes.append(contentsOf: bytes) }
}

private func pattern(_ count: Int) -> [UInt8] {
    (0..<count).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) }
}

private func encoded(_ bytes: [UInt8]) throws -> [UInt8] {
    var sink = Collector()
    try bytes.withUnsafeBytes { try SecretBase64URL.encode($0, into: &sink) }
    return sink.bytes
}

private func decoded(_ text: String, capacity: Int = 64) throws -> [UInt8] {
    var builder = try SecretBytesBuilder(capacity: capacity)
    let characters = Array(text.utf8)
    try characters.withUnsafeBytes { try SecretBase64URL.decode($0, into: &builder) }
    return builder.finish().withUnsafeBytes { Array($0) }
}

private func chunks(_ bytes: [UInt8]) throws -> [UInt8] {
    var sink = Collector()
    try bytes.withUnsafeBytes { try SecretChunks.write($0, into: &sink) }
    return sink.bytes
}

/// Feeds each chunk text to an accumulator with the given cap.
private func accumulate(_ texts: [[UInt8]], maximumBytes: Int) throws -> Result<[UInt8], SecretEncodingError> {
    var accumulator = try SecretChunkAccumulator(maximumBytes: maximumBytes)
    for text in texts {
        text.withUnsafeBytes { accumulator.append(chunk: $0) }
    }
    switch accumulator.finish() {
    case .success(let secret): return .success(secret.withUnsafeBytes { Array($0) })
    case .failure(let error): return .failure(error)
    }
}

/// Splits a written chunk array back into its chunk texts.
private func chunkTexts(_ array: [UInt8]) -> [[UInt8]] {
    let inner = array.dropFirst().dropLast()
    return inner.split(separator: UInt8(ascii: ","), omittingEmptySubsequences: false).map { Array($0.dropFirst().dropLast()) }
}

@Suite("Codec: streaming base64url and SecretChunks")
struct SecretChunkTests {
    @Test
    func encodingMatchesTheCapabilityCodecAndRoundTrips() throws {
        for count in [0, 1, 2, 3, 4, 5, 31, 32, 33, 64] {
            let bytes = pattern(count)
            let text = try encoded(bytes)
            #expect(text == Array(Base64URLCodec.encode(bytes).utf8))
            #expect(text.count == SecretBase64URL.encodedCount(byteCount: count))
            if count > 0 {
                #expect(try decoded(String(decoding: text, as: UTF8.self)) == bytes)
            }
        }
    }

    @Test
    func decodeRejectsEveryNonCanonicalSpelling() throws {
        #expect(throws: SecretEncodingError.invalidLength) { _ = try decoded("") }
        #expect(throws: SecretEncodingError.invalidLength) { _ = try decoded("A") }
        #expect(throws: SecretEncodingError.invalidLength) { _ = try decoded("AAAAA") }
        #expect(throws: SecretEncodingError.invalidCharacter) { _ = try decoded("AA==") }
        #expect(throws: SecretEncodingError.invalidCharacter) { _ = try decoded("AB+/") }
        #expect(throws: SecretEncodingError.invalidCharacter) { _ = try decoded("AB C") }
        // "AB" carries 0x00 plus four set trailing bits; "AAB" two.
        #expect(throws: SecretEncodingError.nonCanonicalTrailingBits) { _ = try decoded("AB") }
        #expect(throws: SecretEncodingError.nonCanonicalTrailingBits) { _ = try decoded("AAB") }
        // Every non-zero pattern in the unused bits (A5 item 5, C1/C2).
        for text in ["AC", "AE", "AI", "AAC"] {
            #expect(throws: SecretEncodingError.nonCanonicalTrailingBits, "\(text)") { _ = try decoded(text) }
        }
        // Positive controls: the canonical spellings of the same lengths.
        #expect(try decoded("AA") == [0])
        #expect(try decoded("AAA") == [0, 0])
        #expect(try decoded("_w") == [0xFF])
        #expect(try decoded("__8") == [0xFF, 0xFF])
    }

    @Test
    func decodeRespectsTheBuilderCapacityBeforeWriting() throws {
        #expect(throws: SecretEncodingError.tooLarge) { _ = try decoded("AAAA", capacity: 2) }
        // Nothing is appended before the size check refuses (A5 item 6, C3).
        var builder = try SecretBytesBuilder(capacity: 3)
        try builder.append(0x01)
        #expect(throws: SecretEncodingError.tooLarge) {
            try Array("AAAA".utf8).withUnsafeBytes { try SecretBase64URL.decode($0, into: &builder) }
        }
        #expect(builder.count == 1)
        #expect(try decoded("AAAA", capacity: 3) == [0, 0, 0])
    }

    @Test
    func poisonKeepsTheFirstFailureAndStopsDecoding() throws {
        // A5 item 6, C8.
        var accumulator = try SecretChunkAccumulator(maximumBytes: 1_024)
        accumulator.poison(.invalidCharacter)
        accumulator.poison(.tooLarge)
        Array("AA".utf8).withUnsafeBytes { accumulator.append(chunk: $0) }
        #expect(accumulator.failure == .invalidCharacter)
        switch accumulator.finish() {
        case .success: Issue.record("expected the first failure")
        case .failure(let error): #expect(error == .invalidCharacter)
        }
    }

    @Test
    func writingZeroBytesIsRefused() {
        // A4 item 3: an empty secret has no SecretChunks encoding.
        var sink = Collector()
        #expect(throws: SecretEncodingError.invalidLength) {
            try [UInt8]().withUnsafeBytes { try SecretChunks.write($0, into: &sink) }
        }
        #expect(sink.bytes.isEmpty)
    }

    @Test(arguments: [1, 3_071, 3_072, 3_073, 6_144, 30_720])
    func chunkBoundaries(_ count: Int) throws {
        let bytes = pattern(count)
        let array = try chunks(bytes)
        let texts = chunkTexts(array)
        #expect(texts.count == (count + 3_071) / 3_072)
        for text in texts.dropLast() {
            #expect(text.count == 4_096)
        }
        #expect(texts.last?.count == SecretBase64URL.encodedCount(byteCount: count - (texts.count - 1) * 3_072))
        #expect(try accumulate(texts, maximumBytes: 30_720) == .success(bytes))
    }

    @Test
    func accumulatorRefusesEveryOtherLayout() throws {
        let full = Array(repeating: UInt8(ascii: "A"), count: 4_096)
        let short = Array("AAAA".utf8)
        // A short chunk may only come last.
        #expect(try accumulate([short, full], maximumBytes: 30_720) == .failure(.invalidLength))
        // A chunk longer than a full one.
        #expect(try accumulate([full + short], maximumBytes: 30_720) == .failure(.invalidLength))
        // One character decodes to nothing.
        #expect(try accumulate([Array("A".utf8)], maximumBytes: 30_720) == .failure(.invalidLength))
        // No chunk at all.
        #expect(try accumulate([], maximumBytes: 30_720) == .failure(.invalidLength))
        // Eleven chunks exceed 30,720 bytes.
        #expect(try accumulate(Array(repeating: full, count: 10) + [Array("AA".utf8)], maximumBytes: 30_720) == .failure(.invalidLength))
        #expect(try accumulate(Array(repeating: full, count: 10), maximumBytes: 30_720) == .success([UInt8](repeating: 0, count: 30_720)))
        // A cap that is not a multiple of 3,072: 1,024 bytes fit one chunk of at most 1,366 characters.
        #expect(try accumulate([Array(repeating: UInt8(ascii: "A"), count: 1_367)], maximumBytes: 1_024) == .failure(.tooLarge))
        #expect(try accumulate([Array(repeating: UInt8(ascii: "A"), count: 1_366)], maximumBytes: 1_024) == .success([UInt8](repeating: 0, count: 1_024)))
        #expect(try accumulate([Array("AB".utf8)], maximumBytes: 1_024) == .failure(.nonCanonicalTrailingBits))
        // A full chunk after a short one (A5 item 5, C18).
        #expect(try accumulate([full, Array(repeating: UInt8(ascii: "A"), count: 4_092), full], maximumBytes: 30_720) == .failure(.invalidLength))
        // The first failure sticks.
        #expect(try accumulate([Array("A=".utf8), Array("AB".utf8)], maximumBytes: 1_024) == .failure(.invalidCharacter))
    }
}
