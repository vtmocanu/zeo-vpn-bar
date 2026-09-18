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

    public borrowing func withUnsafeBytes<Result>(
        _ body: (UnsafeRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        try bytes.withUnsafeBytes(body)
    }

    public var redactedSummary: String { "<redacted>" }
}
