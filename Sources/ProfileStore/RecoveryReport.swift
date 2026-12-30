import Foundation

/// The specific domain rule a persisted value failed, mirrored from the
/// VPNCore validators so ProfileStore never duplicates the rule text.
public enum ValidationFailureKind: Equatable, Sendable {
    case invalidDisplayName
    case invalidEndpointCount
    case duplicateEndpoint
    case unsupportedExtension
    case invalidHost
    case invalidPort
    case invalidProfileID
    case invalidBackend
    /// The payload of an OpenConnect or network-policy extension failed a
    /// type, grammar or settings rule.
    case invalidExtension
    /// Two profiles reference the same imported client identity.
    case duplicateClientIdentity
}

/// A secret-free description of why a load entered recovery.
///
/// The report carries only categorised metadata: a reason tag, whether a
/// validated backup is present, the byte length of the original, and its digest.
/// It never carries the file's bytes, so it is safe to surface in UI, logs, or a
/// diagnostic export.
public struct RecoveryReport: Equatable, Sendable {
    public enum Reason: Error, Equatable, Sendable {
        /// The original file could not be read (permissions, I/O, or a symlink
        /// at the store path).
        case unreadable
        /// The bytes were not one well-formed JSON document.
        case malformedJSON
        /// A structurally valid file declared an unsupported schema version.
        case schemaMismatch(found: Int)
        /// A value violated a domain rule enforced by VPNCore.
        case validationFailed(ValidationFailureKind)
        /// The file contained a key outside the frozen contract.
        case unknownKeys
        /// The file repeated an object key.
        case duplicateKeys
        /// The catalog contained two profiles with the same identity.
        case duplicateID
        /// The catalog exceeded `VPNProfileContract.maximumProfiles`.
        case tooManyProfiles
        /// The file exceeded the pre-decode byte cap.
        case oversizeInput
    }

    public let reason: Reason
    public let backupAvailable: Bool
    public let originalByteCount: Int
    public let originalSHA256: String?
    public let peekedSchemaVersion: Int?

    public init(
        reason: Reason,
        backupAvailable: Bool,
        originalByteCount: Int,
        originalSHA256: String?,
        peekedSchemaVersion: Int?
    ) {
        self.reason = reason
        self.backupAvailable = backupAvailable
        self.originalByteCount = originalByteCount
        self.originalSHA256 = originalSHA256
        self.peekedSchemaVersion = peekedSchemaVersion
    }
}
