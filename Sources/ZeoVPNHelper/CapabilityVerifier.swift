import CryptoKit
import Darwin
import Foundation
import PrivilegedIPC
import Security

/// The memory-only verifier for one lease capability:
/// `SHA256(LeaseCapability.verifierDomain || capabilityBytes)` held as 32 raw
/// bytes.
///
/// The type deliberately has no `Equatable`, `Hashable`, or description
/// conformance and reflects no children, so it cannot be compared with a
/// short-circuiting `==`, hashed, printed, or dumped. The only comparison is the
/// constant-time `matches(_:)`. It never enters the journal (verifiers do not
/// survive a helper restart).
struct CapabilityVerifier: CustomReflectable {
    static let byteCount = 32

    private let bytes: [UInt8]

    private init(bytes: [UInt8]) {
        self.bytes = bytes
    }

    /// Wraps an existing 32-byte digest, for comparison against a known vector.
    init?(digestBytes: [UInt8]) {
        guard digestBytes.count == Self.byteCount else { return nil }
        self.bytes = digestBytes
    }

    /// Derives the verifier from raw capability bytes, hashing the domain and the
    /// bytes incrementally so no concatenated copy of the secret is built.
    static func derive(fromCapabilityBytes capability: UnsafeRawBufferPointer) -> CapabilityVerifier {
        var hasher = SHA256()
        hasher.update(data: Data(LeaseCapability.verifierDomain.utf8))
        hasher.update(bufferPointer: capability)
        let digest = hasher.finalize()
        return CapabilityVerifier(bytes: digest.withUnsafeBytes { Array($0) })
    }

    static func derive(from capability: borrowing LeaseCapability) -> CapabilityVerifier {
        capability.withUnsafeBytes { derive(fromCapabilityBytes: $0) }
    }

    /// A fixed comparand used when no stored verifier exists, so the absent path
    /// performs the same constant-time comparison as the present one.
    static let placeholder = CapabilityVerifier(bytes: [UInt8](repeating: 0, count: byteCount))

    /// Constant-time comparison over the full 32 bytes.
    func matches(_ other: CapabilityVerifier) -> Bool {
        bytes.withUnsafeBytes { lhs in
            other.bytes.withUnsafeBytes { rhs in
                guard let left = lhs.baseAddress, let right = rhs.baseAddress,
                      lhs.count == Self.byteCount, rhs.count == Self.byteCount
                else {
                    return false
                }
                return timingsafe_bcmp(left, right, Self.byteCount) == 0
            }
        }
    }

    var customMirror: Mirror {
        Mirror(self, children: [])
    }
}

/// The source of fresh capability bytes. Production uses `SecRandomCopyBytes`;
/// a failure aborts creation and there is no fallback generator.
protocol CapabilityRandomSource: Sendable {
    /// Fills the whole buffer with cryptographically secure bytes, or returns
    /// `false` without any guarantee about the buffer's contents.
    func fill(_ buffer: UnsafeMutableRawBufferPointer) -> Bool
}

struct SystemCapabilityRandomSource: CapabilityRandomSource {
    func fill(_ buffer: UnsafeMutableRawBufferPointer) -> Bool {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return false }
        return SecRandomCopyBytes(kSecRandomDefault, buffer.count, base) == errSecSuccess
    }
}
