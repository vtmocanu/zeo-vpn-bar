import Darwin
import Foundation

public enum CredentialContract {
    public static let keychainService = "io.github.vtmocanu.zeo-vpn-bar.credentials"
    public static let maximumSlotIDBytes = 64
    public static let maximumLabelCharacters = 80
    public static let maximumLabelBytes = 256
}

public enum CredentialContractError: Error, Equatable, Sendable {
    case invalidLabel
}

/// U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR are not control
/// characters, but they break a displayed name or label onto a new line.
func isLineOrParagraphSeparator(_ scalar: Unicode.Scalar) -> Bool {
    scalar.value == 0x2028 || scalar.value == 0x2029
}

public struct CredentialSlotID: RawRepresentable, Hashable, Sendable {
    public let rawValue: String

    public init?(rawValue: String) {
        let bytes = Array(rawValue.utf8)
        guard (1...CredentialContract.maximumSlotIDBytes).contains(bytes.count),
              let first = bytes.first,
              (97...122).contains(first),
              bytes.allSatisfy({ byte in
                  (97...122).contains(byte)
                      || (48...57).contains(byte)
                      || byte == 46
                      || byte == 95
                      || byte == 45
              })
        else {
            return nil
        }

        self.rawValue = rawValue
    }
}

public enum CredentialSlotKind: String, CaseIterable, Sendable {
    case password
    case passphrase
}

public enum CredentialPersistencePolicy: String, CaseIterable, Sendable {
    case allowed
    case forbidden
}

public struct CredentialSlotDescriptor: Equatable, Sendable {
    public let id: CredentialSlotID
    public let kind: CredentialSlotKind
    public let persistencePolicy: CredentialPersistencePolicy
    public let label: String

    public init(
        id: CredentialSlotID,
        kind: CredentialSlotKind,
        persistencePolicy: CredentialPersistencePolicy,
        label: String
    ) throws {
        guard (1...CredentialContract.maximumLabelCharacters).contains(label.count),
              label.utf8.count <= CredentialContract.maximumLabelBytes,
              label.unicodeScalars.allSatisfy({
                  !CharacterSet.controlCharacters.contains($0) && !isLineOrParagraphSeparator($0)
              })
        else {
            throw CredentialContractError.invalidLabel
        }

        self.id = id
        self.kind = kind
        self.persistencePolicy = persistencePolicy
        self.label = label
    }
}

/// The one storage primitive behind ``SecretBytes`` and ``SecretBytesBuilder``.
///
/// Every allocation is `capacity + 1` bytes, zero-filled, and never grows. The
/// byte after the last written byte is therefore always 0, so the bytes can be
/// lent to a C API as a NUL-terminated string without a copy. The whole
/// allocation is wiped with `memset_s` on release.
private final class WipeableByteBuffer: @unchecked Sendable {
    private let pointer: UnsafeMutableRawPointer
    let capacity: Int
    private(set) var count = 0

    init(capacity: Int) {
        self.capacity = capacity
        pointer = UnsafeMutableRawPointer.allocate(byteCount: capacity + 1, alignment: 1)
        pointer.initializeMemory(as: UInt8.self, repeating: 0, count: capacity + 1)
    }

    /// Appends within the fixed capacity; returns false, writing nothing, when
    /// the bytes do not fit.
    func append(_ bytes: UnsafeRawBufferPointer) -> Bool {
        guard bytes.count <= capacity - count else { return false }
        if let source = bytes.baseAddress, bytes.count > 0 {
            (pointer + count).copyMemory(from: source, byteCount: bytes.count)
        }
        count += bytes.count
        return true
    }

    func withUnsafeBytes<Result>(
        _ body: (UnsafeRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        try body(UnsafeRawBufferPointer(start: pointer, count: count))
    }

    /// The NUL-terminated view, or nil when an interior byte is NUL.
    func withCString<Result>(_ body: (UnsafePointer<CChar>) throws -> Result) rethrows -> Result? {
        guard count == 0 || memchr(pointer, 0, count) == nil else { return nil }
        return try body(UnsafePointer(pointer.assumingMemoryBound(to: CChar.self)))
    }

    deinit {
        _ = memset_s(pointer, capacity + 1, 0, capacity + 1)
        pointer.deallocate()
    }
}

public enum SecretBytesBuilderError: Error, Equatable, Sendable {
    case capacityExceeded
    /// The requested capacity is outside 0...``SecretBytesBuilder/maximumCapacity``.
    case invalidCapacity
}

/// A fixed-capacity, move-only secret under construction. It is filled in
/// place and finishes into ``SecretBytes`` without a copy, so a secret never
/// passes through a growable buffer or a `String`. Dropping an unfinished
/// builder wipes what it holds.
public struct SecretBytesBuilder: ~Copyable, @unchecked Sendable {
    /// The largest capacity, equal to the wire frame cap.
    public static let maximumCapacity = 65_536

    private var storage: WipeableByteBuffer

    /// One allocation of exactly `capacity` bytes (plus the terminator byte);
    /// it never grows. Throws `invalidCapacity` outside 0...65,536, so a bad
    /// size never traps the calling process.
    public init(capacity: Int) throws {
        guard (0...Self.maximumCapacity).contains(capacity) else {
            throw SecretBytesBuilderError.invalidCapacity
        }
        storage = WipeableByteBuffer(capacity: capacity)
    }

    public var count: Int { storage.count }

    public var capacity: Int { storage.capacity }

    /// The identity of the underlying allocation, for tests that pin that
    /// `finish()` hands it over without a copy.
    var storageIdentity: ObjectIdentifier { ObjectIdentifier(storage) }

    public mutating func append(_ byte: UInt8) throws {
        var value = byte
        let fitted = withUnsafeBytes(of: &value) { storage.append($0) }
        value = 0
        guard fitted else { throw SecretBytesBuilderError.capacityExceeded }
    }

    public mutating func append(contentsOf bytes: UnsafeRawBufferPointer) throws {
        guard storage.append(bytes) else { throw SecretBytesBuilderError.capacityExceeded }
    }

    /// Hands the same allocation to ``SecretBytes``; nothing is copied.
    public consuming func finish() -> SecretBytes {
        SecretBytes(storage: storage)
    }
}

public struct SecretBytes: ~Copyable, @unchecked Sendable {
    private var storage: WipeableByteBuffer

    public init(copying bytes: borrowing [UInt8]) {
        let buffer = WipeableByteBuffer(capacity: bytes.count)
        _ = bytes.withUnsafeBytes { buffer.append($0) }
        storage = buffer
    }

    fileprivate init(storage: WipeableByteBuffer) {
        self.storage = storage
    }

    public var count: Int { storage.count }

    /// The identity of the underlying allocation (see ``SecretBytesBuilder``).
    var storageIdentity: ObjectIdentifier { ObjectIdentifier(storage) }

    public borrowing func withUnsafeBytes<Result>(
        _ body: (UnsafeRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        try storage.withUnsafeBytes(body)
    }

    /// One new allocation filled directly from this buffer, with no
    /// intermediate array.
    public borrowing func duplicate() -> SecretBytes {
        let copy = WipeableByteBuffer(capacity: storage.count)
        _ = storage.withUnsafeBytes { copy.append($0) }
        return SecretBytes(storage: copy)
    }

    /// The bytes as a NUL-terminated C string for C APIs that take
    /// `const char *`. Returns nil, without calling `body`, when the bytes
    /// contain an interior NUL.
    public borrowing func withCStringBytes<R>(_ body: (UnsafePointer<CChar>) throws -> R) rethrows -> R? {
        try storage.withCString(body)
    }

    public var redactedSummary: String { "<redacted>" }
}
