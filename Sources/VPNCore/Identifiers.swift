import Foundation

private let nilUUID = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))

private func canonicalUUID(_ value: String) -> String? {
    guard value.utf8.count == 36,
          let uuid = UUID(uuidString: value),
          uuid != nilUUID
    else {
        return nil
    }

    let canonical = uuid.uuidString.lowercased()
    return value == canonical ? canonical : nil
}

public struct ProfileID: RawRepresentable, Hashable, Sendable, Codable, CustomStringConvertible {
    public let rawValue: String

    public init() {
        rawValue = UUID().uuidString.lowercased()
    }

    public init?(rawValue: String) {
        guard let canonical = canonicalUUID(rawValue) else {
            return nil
        }
        self.rawValue = canonical
    }

    public init?(uuid: UUID) {
        guard uuid != nilUUID else {
            return nil
        }
        rawValue = uuid.uuidString.lowercased()
    }

    public var description: String { rawValue }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let value = try container.decode(String.self)
        guard let id = Self(rawValue: value) else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "ProfileID must be a canonical, non-nil lowercase UUID."
            )
        }
        self = id
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public struct AttemptID: RawRepresentable, Hashable, Sendable, Codable, CustomStringConvertible {
    public let rawValue: String

    public init() {
        rawValue = UUID().uuidString.lowercased()
    }

    public init?(rawValue: String) {
        guard let canonical = canonicalUUID(rawValue) else {
            return nil
        }
        self.rawValue = canonical
    }

    public init?(uuid: UUID) {
        guard uuid != nilUUID else {
            return nil
        }
        rawValue = uuid.uuidString.lowercased()
    }

    public var description: String { rawValue }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let value = try container.decode(String.self)
        guard let id = Self(rawValue: value) else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "AttemptID must be a canonical, non-nil lowercase UUID."
            )
        }
        self = id
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// The app-owned copy of an imported client certificate (PKCS#12). Referenced by
/// a profile's OpenConnect settings; unique across the catalog.
public struct ClientIdentityID: RawRepresentable, Hashable, Sendable, Codable, CustomStringConvertible {
    public let rawValue: String

    public init() {
        rawValue = UUID().uuidString.lowercased()
    }

    public init?(rawValue: String) {
        guard let canonical = canonicalUUID(rawValue) else {
            return nil
        }
        self.rawValue = canonical
    }

    public init?(uuid: UUID) {
        guard uuid != nilUUID else {
            return nil
        }
        rawValue = uuid.uuidString.lowercased()
    }

    public var description: String { rawValue }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let value = try container.decode(String.self)
        guard let id = Self(rawValue: value) else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "ClientIdentityID must be a canonical, non-nil lowercase UUID."
            )
        }
        self = id
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// A runner-assigned prompt number, unique within one attempt: the first form
/// is 1 and each later form is strictly greater. Challenge responses are keyed
/// by it, never by the gateway's form identifier.
public struct ChallengePromptID: RawRepresentable, Hashable, Comparable, Sendable {
    public let rawValue: UInt32

    public init?(rawValue: UInt32) {
        guard rawValue >= 1 else { return nil }
        self.rawValue = rawValue
    }

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}
