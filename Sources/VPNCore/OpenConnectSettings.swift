import Foundation

/// The OpenConnect protocol a profile speaks. The raw values are the profile
/// and wire tokens.
public enum OpenConnectProtocol: String, CaseIterable, Sendable {
    case anyConnect
    case globalProtect
}

/// Where a GlobalProtect profile signs in: the portal or a gateway directly.
public enum GlobalProtectEntry: String, CaseIterable, Sendable {
    case portal
    case gateway
}

/// An AnyConnect authentication group: 1...64 bytes of printable ASCII other
/// than `:`, `"` and `\`, with no leading or trailing space.
public struct OpenConnectAuthGroup: RawRepresentable, Hashable, Sendable {
    public static let maximumBytes = 64

    public let rawValue: String

    public init?(rawValue: String) {
        let bytes = Array(rawValue.utf8)
        guard (1...Self.maximumBytes).contains(bytes.count),
              bytes.first != 0x20,
              bytes.last != 0x20,
              bytes.allSatisfy({ (0x20...0x7E).contains($0) && $0 != 0x3A && $0 != 0x22 && $0 != 0x5C })
        else {
            return nil
        }
        self.rawValue = rawValue
    }
}

/// A sign-in user name, stored in NFC: 1...128 UTF-8 bytes after
/// normalization, with no scalar in general category Cc, Cf, Zl or Zp.
public struct VPNUsername: RawRepresentable, Hashable, Sendable {
    public static let maximumBytes = 128

    public let rawValue: String

    public init?(rawValue: String) {
        let normalized = rawValue.precomposedStringWithCanonicalMapping
        guard (1...Self.maximumBytes).contains(normalized.utf8.count),
              normalized.unicodeScalars.allSatisfy({ !isInvisibleOrBreaking($0) })
        else {
            return nil
        }
        self.rawValue = normalized
    }
}

/// Control, format, line-separator and paragraph-separator scalars: the ones
/// that hide text or break it across lines.
func isInvisibleOrBreaking(_ scalar: Unicode.Scalar) -> Bool {
    switch scalar.properties.generalCategory {
    case .control, .format, .lineSeparator, .paragraphSeparator:
        return true
    default:
        return false
    }
}

/// Grammar errors of ``OpenConnectSettings``. Kept apart from
/// ``VPNProfileValidationError`` so existing exhaustive switches keep compiling.
public enum OpenConnectSettingsError: Error, Equatable, Sendable {
    case gpEntryRequired
    case gpEntryNotAllowed
    case authGroupNotAllowed
    case clientIdentityNotAllowed
    case invalidPinCount
    case duplicatePin
}

/// The OpenConnect backend extension of a profile.
///
/// On disk it is the extension envelope's payload, with every key in
/// ``payloadKeys`` always present and optional ones written as JSON null.
public struct OpenConnectSettings: Equatable, Sendable {
    public static let schemaVersion: UInt16 = 1
    public static let payloadKeys = ["authGroup", "clientIdentityID", "gpEntry", "protocol", "serverPins", "username"]
    public static let maximumServerPins = 4

    public let engineProtocol: OpenConnectProtocol
    /// Required for GlobalProtect, absent for AnyConnect.
    public let gpEntry: GlobalProtectEntry?
    /// AnyConnect only.
    public let authGroup: OpenConnectAuthGroup?
    public let username: VPNUsername?
    /// 1...4 unique pins, in the profile's order.
    public let serverPins: [ServerPin]
    /// AnyConnect only.
    public let clientIdentityID: ClientIdentityID?

    public init(
        engineProtocol: OpenConnectProtocol,
        gpEntry: GlobalProtectEntry?,
        authGroup: OpenConnectAuthGroup?,
        username: VPNUsername?,
        serverPins: [ServerPin],
        clientIdentityID: ClientIdentityID?
    ) throws {
        switch engineProtocol {
        case .globalProtect:
            guard gpEntry != nil else { throw OpenConnectSettingsError.gpEntryRequired }
            guard authGroup == nil else { throw OpenConnectSettingsError.authGroupNotAllowed }
            guard clientIdentityID == nil else { throw OpenConnectSettingsError.clientIdentityNotAllowed }
        case .anyConnect:
            guard gpEntry == nil else { throw OpenConnectSettingsError.gpEntryNotAllowed }
        }
        guard (1...Self.maximumServerPins).contains(serverPins.count) else {
            throw OpenConnectSettingsError.invalidPinCount
        }
        guard Set(serverPins).count == serverPins.count else {
            throw OpenConnectSettingsError.duplicatePin
        }

        self.engineProtocol = engineProtocol
        self.gpEntry = gpEntry
        self.authGroup = authGroup
        self.username = username
        self.serverPins = serverPins
        self.clientIdentityID = clientIdentityID
    }
}
