import VPNCore

public enum LeaseCapabilityError: Error, Equatable, Sendable {
    case invalidLength
}

public struct LeaseCapability: ~Copyable, @unchecked Sendable {
    public static let byteCount = 32
    public static let encodedCharacterCount = 43
    public static let verifierDomain = "zeovpnbar-lease-capability-v1"

    private var bytes: SecretBytes

    public init(copying bytes: borrowing [UInt8]) throws {
        guard bytes.count == Self.byteCount else {
            throw LeaseCapabilityError.invalidLength
        }
        self.bytes = SecretBytes(copying: bytes)
    }

    private init(bytes: consuming SecretBytes) {
        self.bytes = bytes
    }

    /// A second, independently wiped capability filled directly from this one,
    /// with no array staging. The engine lease handle sends each request with
    /// its own copy and keeps the original.
    public borrowing func duplicate() -> LeaseCapability {
        LeaseCapability(bytes: bytes.duplicate())
    }

    public borrowing func withUnsafeBytes<Result>(
        _ body: (UnsafeRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        try bytes.withUnsafeBytes(body)
    }

    public var redactedSummary: String { "<redacted>" }
}
