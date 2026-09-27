import Foundation
import VPNCore

/// Why a secret-bearing document could not be encoded.
package enum SecretJSONError: Error, Equatable, Sendable {
    /// The encoded document exceeds the caller's byte cap.
    case tooLarge
    /// A `raw` secret holds a byte its escape-free grammar forbids.
    case notEscapeFree
}

/// Writes a canonical JSON document that mixes plain values with secrets
/// lent as in-place buffers, into one ``SecretBytes`` sized exactly.
///
/// Canonical form matches ``CanonicalJSONWriter``: compact, object keys sorted
/// by UTF-8 bytes. Plain values go through that writer; secret values are
/// written from their buffers straight into the sink and never become a
/// ``JSONValue``, a `String` or a growable buffer. The buffers are valid only
/// inside the caller's `with…Bytes` closures, so a document never outlives
/// them.
package enum SecretJSON {
    package indirect enum Value {
        /// A plain value, never a secret.
        case json(JSONValue)
        /// A secret written verbatim as a string; it must be escape-free
        /// printable ASCII (0x20...0x7E other than `"` and `\`).
        case raw(UnsafeRawBufferPointer)
        /// A secret written as one canonical unpadded base64url string.
        case base64URL(UnsafeRawBufferPointer)
        /// A secret written as SecretChunks.
        case chunks(UnsafeRawBufferPointer)
        case array([Value])
        case object([(key: String, value: Value)])
    }

    /// Encodes `value` into one builder of exactly its size, which must not
    /// exceed `maximumBytes` (at most ``SecretBytesBuilder/maximumCapacity``).
    package static func encode(_ value: Value, maximumBytes: Int) throws -> SecretBytes {
        var counter = ByteCounter()
        try write(value, into: &counter)
        guard counter.count <= min(maximumBytes, SecretBytesBuilder.maximumCapacity) else {
            throw SecretJSONError.tooLarge
        }
        var builder = try SecretBytesBuilder(capacity: counter.count)
        try write(value, into: &builder)
        return builder.finish()
    }

    package static func write<Sink: ByteSink & ~Copyable>(_ value: Value, into sink: inout Sink) throws {
        switch value {
        case .json(let plain):
            try writePlain(plain, into: &sink)
        case .raw(let bytes):
            guard bytes.allSatisfy({ (0x20...0x7E).contains($0) && $0 != 0x22 && $0 != 0x5C }) else {
                throw SecretJSONError.notEscapeFree
            }
            try sink.write(UInt8(ascii: "\""))
            try sink.write(bytes)
            try sink.write(UInt8(ascii: "\""))
        case .base64URL(let bytes):
            try sink.write(UInt8(ascii: "\""))
            try SecretBase64URL.encode(bytes, into: &sink)
            try sink.write(UInt8(ascii: "\""))
        case .chunks(let bytes):
            try SecretChunks.write(bytes, into: &sink)
        case .array(let elements):
            try sink.write(UInt8(ascii: "["))
            for (offset, element) in elements.enumerated() {
                if offset > 0 { try sink.write(UInt8(ascii: ",")) }
                try write(element, into: &sink)
            }
            try sink.write(UInt8(ascii: "]"))
        case .object(let members):
            try sink.write(UInt8(ascii: "{"))
            let sorted = members.sorted { CanonicalJSONWriter.utf8LexicographicallyPrecedes($0.key, $1.key) }
            for (offset, member) in sorted.enumerated() {
                if offset > 0 { try sink.write(UInt8(ascii: ",")) }
                try writePlain(.string(member.key), into: &sink)
                try sink.write(UInt8(ascii: ":"))
                try write(member.value, into: &sink)
            }
            try sink.write(UInt8(ascii: "}"))
        }
    }

    /// The bytes written for plain values and keys only. Tests pin that it
    /// does not depend on any secret, which shows no secret goes through the
    /// plain writer.
    package static func plainByteCount(_ value: Value) -> Int {
        switch value {
        case .json(let plain): CanonicalJSONWriter.data(from: plain).count
        case .raw, .base64URL, .chunks: 0
        case .array(let elements): elements.reduce(0) { $0 + plainByteCount($1) }
        case .object(let members):
            members.reduce(0) { total, member in
                total + CanonicalJSONWriter.data(from: .string(member.key)).count + plainByteCount(member.value)
            }
        }
    }

    private static func writePlain<Sink: ByteSink & ~Copyable>(_ value: JSONValue, into sink: inout Sink) throws {
        let data = CanonicalJSONWriter.data(from: value)
        try data.withUnsafeBytes { try sink.write($0) }
    }
}
