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

private final class WipeableByteBuffer: @unchecked Sendable {
    private let pointer: UnsafeMutableRawPointer?
    let count: Int

    init(copying bytes: borrowing [UInt8]) {
        count = bytes.count
        guard !bytes.isEmpty else {
            pointer = nil
            return
        }

        let newPointer = UnsafeMutableRawPointer.allocate(byteCount: bytes.count, alignment: 1)
        bytes.withUnsafeBytes { source in
            newPointer.copyMemory(from: source.baseAddress!, byteCount: source.count)
        }
        pointer = newPointer
    }

    func withUnsafeBytes<Result>(
        _ body: (UnsafeRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        try body(UnsafeRawBufferPointer(start: pointer, count: count))
    }

    deinit {
        if let pointer {
            memset(pointer, 0, count)
            pointer.deallocate()
        }
    }
}

public struct SecretBytes: ~Copyable, @unchecked Sendable {
    private var storage: WipeableByteBuffer

    public init(copying bytes: borrowing [UInt8]) {
        storage = WipeableByteBuffer(copying: bytes)
    }

    public borrowing func withUnsafeBytes<Result>(
        _ body: (UnsafeRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        try storage.withUnsafeBytes(body)
    }

    public var redactedSummary: String { "<redacted>" }
}
