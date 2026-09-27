import Foundation
import VPNCore

/// A destination for encoded frame bytes. Encoders run twice over the same
/// value: once into a ``ByteCounter`` to size one ``SecretBytesBuilder``
/// exactly, then into that builder, so no frame passes through a growable
/// buffer.
package protocol ByteSink: ~Copyable {
    mutating func write(_ byte: UInt8) throws
    mutating func write(_ bytes: UnsafeRawBufferPointer) throws
}

/// Counts bytes without keeping them.
package struct ByteCounter: ByteSink {
    package private(set) var count = 0

    package init() {}

    package mutating func write(_ byte: UInt8) { count += 1 }

    package mutating func write(_ bytes: UnsafeRawBufferPointer) { count += bytes.count }
}

extension SecretBytesBuilder: ByteSink {
    package mutating func write(_ byte: UInt8) throws { try append(byte) }

    package mutating func write(_ bytes: UnsafeRawBufferPointer) throws { try append(contentsOf: bytes) }
}

/// Why a secret's base64url text was refused.
package enum SecretEncodingError: Error, Equatable, Sendable {
    /// Wrong length: empty, a remainder of one character, a non-final chunk
    /// that is not full, a chunk longer than a full one, or too many chunks.
    case invalidLength
    case invalidCharacter
    case nonCanonicalTrailingBits
    /// The decoded bytes exceed the member's cap.
    case tooLarge
}

/// Canonical unpadded base64url, streamed between a byte sink and a
/// ``SecretBytesBuilder`` four characters and three bytes at a time, so a
/// secret never exists as a `String` or in a growable buffer.
package enum SecretBase64URL {
    private static let alphabet: StaticString = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    /// Characters needed for `byteCount` bytes (no padding).
    package static func encodedCount(byteCount: Int) -> Int {
        (byteCount / 3) * 4 + [0, 2, 3][byteCount % 3]
    }

    /// Bytes carried by `characterCount` characters, or nil for a remainder of
    /// one character, which no byte count produces.
    package static func decodedCount(characterCount: Int) -> Int? {
        switch characterCount % 4 {
        case 0: (characterCount / 4) * 3
        case 2: (characterCount / 4) * 3 + 1
        case 3: (characterCount / 4) * 3 + 2
        default: nil
        }
    }

    package static func encode<Sink: ByteSink & ~Copyable>(
        _ bytes: UnsafeRawBufferPointer,
        into sink: inout Sink
    ) throws {
        var index = 0
        while index < bytes.count {
            let remaining = bytes.count - index
            var group = UInt32(bytes[index]) << 16
            if remaining > 1 { group |= UInt32(bytes[index + 1]) << 8 }
            if remaining > 2 { group |= UInt32(bytes[index + 2]) }
            try sink.write(character(group >> 18))
            try sink.write(character(group >> 12))
            if remaining > 1 { try sink.write(character(group >> 6)) }
            if remaining > 2 { try sink.write(character(group)) }
            group = 0
            index += 3
        }
    }

    /// Appends the canonical decoding of `characters` to `builder`. Throws
    /// before appending anything when the length or the result size is wrong;
    /// a later character or trailing-bit error may leave a partial decode in
    /// the builder, which the caller drops (and so wipes).
    package static func decode(
        _ characters: UnsafeRawBufferPointer,
        into builder: inout SecretBytesBuilder
    ) throws(SecretEncodingError) {
        guard !characters.isEmpty, let byteCount = decodedCount(characterCount: characters.count) else {
            throw .invalidLength
        }
        guard byteCount <= builder.capacity - builder.count else { throw .tooLarge }
        var index = 0
        while index < characters.count {
            let remaining = min(4, characters.count - index)
            var group: UInt32 = 0
            for offset in 0..<4 {
                let value: UInt32
                if offset < remaining {
                    guard let decoded = sextet(characters[index + offset]) else { throw .invalidCharacter }
                    value = decoded
                } else {
                    value = 0
                }
                group = group << 6 | value
            }
            if remaining == 2, group & 0xFFFF != 0 {
                group = 0
                throw .nonCanonicalTrailingBits
            }
            if remaining == 3, group & 0xFF != 0 {
                group = 0
                throw .nonCanonicalTrailingBits
            }
            do {
                try builder.append(UInt8(truncatingIfNeeded: group >> 16))
                if remaining > 2 { try builder.append(UInt8(truncatingIfNeeded: group >> 8)) }
                if remaining > 3 { try builder.append(UInt8(truncatingIfNeeded: group)) }
            } catch {
                group = 0
                throw .tooLarge
            }
            group = 0
            index += 4
        }
    }

    private static func character(_ value: UInt32) -> UInt8 {
        alphabet.withUTF8Buffer { $0[Int(value & 0x3F)] }
    }

    private static func sextet(_ character: UInt8) -> UInt32? {
        switch character {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"): UInt32(character - UInt8(ascii: "A"))
        case UInt8(ascii: "a")...UInt8(ascii: "z"): UInt32(character - UInt8(ascii: "a") + 26)
        case UInt8(ascii: "0")...UInt8(ascii: "9"): UInt32(character - UInt8(ascii: "0") + 52)
        case UInt8(ascii: "-"): 62
        case UInt8(ascii: "_"): 63
        default: nil
        }
    }
}

/// SecretChunks: a secret written as 1...k canonical unpadded base64url
/// strings. Every chunk but the last is exactly 4,096 characters (3,072
/// bytes), every chunk decodes on its own to at least one byte, and the total
/// is at most the member's cap, so a given secret has exactly one encoding.
package enum SecretChunks {
    package static let chunkCharacters = 4_096
    package static let chunkBytes = 3_072

    /// The most chunks a secret of at most `maximumBytes` needs.
    package static func maximumChunks(maximumBytes: Int) -> Int {
        (maximumBytes + chunkBytes - 1) / chunkBytes
    }

    /// Writes `bytes` as a JSON array of chunk strings. An empty secret has
    /// no encoding (every chunk carries at least one byte) and throws
    /// `invalidLength` before anything is written.
    package static func write<Sink: ByteSink & ~Copyable>(
        _ bytes: UnsafeRawBufferPointer,
        into sink: inout Sink
    ) throws {
        guard !bytes.isEmpty else { throw SecretEncodingError.invalidLength }
        try sink.write(UInt8(ascii: "["))
        var start = 0
        repeat {
            if start > 0 { try sink.write(UInt8(ascii: ",")) }
            let end = min(start + chunkBytes, bytes.count)
            try sink.write(UInt8(ascii: "\""))
            try SecretBase64URL.encode(UnsafeRawBufferPointer(rebasing: bytes[start..<end]), into: &sink)
            try sink.write(UInt8(ascii: "\""))
            start = end
        } while start < bytes.count
        try sink.write(UInt8(ascii: "]"))
    }
}

/// Decodes one SecretChunks array chunk by chunk into a builder sized to the
/// member's cap. The first refused chunk poisons it; `finish` then yields
/// nothing and the partial secret is wiped with the builder.
package struct SecretChunkAccumulator: ~Copyable {
    private var builder: SecretBytesBuilder
    private let maximumChunks: Int
    private var chunkCount = 0
    private var sawShortChunk = false
    package private(set) var failure: SecretEncodingError?

    /// `maximumBytes` is a member cap from the frozen contracts, at most
    /// ``SecretBytesBuilder/maximumCapacity``.
    package init(maximumBytes: Int) throws {
        builder = try SecretBytesBuilder(capacity: maximumBytes)
        maximumChunks = SecretChunks.maximumChunks(maximumBytes: maximumBytes)
    }

    package mutating func append(chunk characters: UnsafeRawBufferPointer) {
        guard failure == nil else { return }
        guard !sawShortChunk,
              chunkCount < maximumChunks,
              (2...SecretChunks.chunkCharacters).contains(characters.count)
        else {
            failure = .invalidLength
            return
        }
        chunkCount += 1
        sawShortChunk = characters.count < SecretChunks.chunkCharacters
        do {
            try SecretBase64URL.decode(characters, into: &builder)
        } catch {
            failure = error
        }
    }

    /// Records a failure found outside the chunk text (an escape, a wrong
    /// element type).
    package mutating func poison(_ error: SecretEncodingError) {
        if failure == nil { failure = error }
    }

    /// The decoded secret, or the first failure. An empty array is
    /// `invalidLength`.
    package consuming func finish() -> Result<SecretBytes, SecretEncodingError> {
        if let failure { return .failure(failure) }
        guard chunkCount > 0 else { return .failure(.invalidLength) }
        return .success(builder.finish())
    }
}
