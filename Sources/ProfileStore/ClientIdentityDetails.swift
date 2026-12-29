import Darwin
import Foundation
import VPNCore

/// What a client certificate shows about itself: for display only, never used
/// to decide whether to connect.
///
/// Not a secret, but the name is personal: it is not logged and not exported.
public struct ClientIdentityDetails: Equatable, Sendable {
    /// Counted in Unicode scalars, because one character can hold any number
    /// of them and the stored value has a limit in bytes.
    public static let maximumNameScalars = 256
    /// The years 1 to 9999, the range a certificate can state.
    static let expirySeconds: ClosedRange<Int64> = -62_135_596_800...253_402_300_799

    /// As the certificate states it: not yet safe to show without
    /// sanitizing. Cut to ``maximumNameScalars``.
    public let name: String?
    /// In whole seconds.
    public let expires: Date?

    /// Nil when nothing is known. A blank name and a date out of range count
    /// as missing.
    public init?(name: String?, expires: Date?) {
        self.name = name.flatMap { name in
            let cut = String(String.UnicodeScalarView(name.unicodeScalars.prefix(Self.maximumNameScalars)))
            return cut.allSatisfy(\.isWhitespace) ? nil : cut
        }
        self.expires = expires.flatMap { date in
            let seconds = date.timeIntervalSince1970.rounded(.down)
            guard let whole = Int64(exactly: seconds), Self.expirySeconds.contains(whole) else { return nil }
            return Date(timeIntervalSince1970: seconds)
        }
        if self.name == nil, self.expires == nil { return nil }
    }
}

/// What became of the details of one validated certificate.
public enum ClientIdentityDetailsResult: Equatable, Sendable {
    /// Stored with the copy.
    case saved(ClientIdentityDetails)
    /// Read, but not stored with the copy.
    case notSaved(ClientIdentityDetails)
    /// The file is valid, but its details cannot be read; trying again gives
    /// the same answer.
    case unreadable
}

public struct ImportedClientIdentity: Equatable, Sendable {
    public let id: ClientIdentityID
    public let details: ClientIdentityDetailsResult
}

/// Keeps the details in an extended attribute of the identity copy, so they
/// disappear with it. Older app versions ignore the attribute.
struct ClientIdentityDetailsStorage: Sendable {
    static let attribute = "io.github.vtmocanu.zeo-vpn-bar.client-identity-details"
    static let maximumBytes = 4_096
    private static let version = 1

    /// Writes the details to an open file; false if that failed. Tests
    /// replace this and ``flush`` to reach the failures.
    var write: @Sendable (ClientIdentityDetails, Int32) -> Bool = { details, file in
        guard let value = Self.encode(details) else { return false }
        return Self.set(value, on: file)
    }
    var flush: @Sendable (Int32) -> Bool = { fsync($0) == 0 }

    private struct Stored: Codable {
        let version: Int
        let name: String?
        let expires: Int64?
    }

    static func encode(_ details: ClientIdentityDetails) -> Data? {
        let stored = Stored(
            version: version,
            name: details.name,
            expires: details.expires.map { Int64($0.timeIntervalSince1970) }
        )
        guard let value = try? JSONEncoder().encode(stored), value.count <= maximumBytes else { return nil }
        return value
    }

    static func set(_ value: Data, on file: Int32) -> Bool {
        value.withUnsafeBytes { fsetxattr(file, attribute, $0.baseAddress, $0.count, 0, 0) } == 0
    }

    /// The stored details, or nil if there are none, they are too long or
    /// malformed, or a newer version wrote them.
    static func read(_ file: Int32) -> ClientIdentityDetails? {
        // The system refuses a value longer than the buffer.
        var buffer = [UInt8](repeating: 0, count: maximumBytes)
        let count = fgetxattr(file, attribute, &buffer, buffer.count, 0, 0)
        guard count > 0,
              let stored = try? JSONDecoder().decode(Stored.self, from: Data(buffer[..<count])),
              stored.version == version,
              stored.name.map({ $0.unicodeScalars.count <= ClientIdentityDetails.maximumNameScalars }) ?? true,
              stored.expires.map(ClientIdentityDetails.expirySeconds.contains) ?? true
        else { return nil }
        return ClientIdentityDetails(
            name: stored.name,
            expires: stored.expires.map { Date(timeIntervalSince1970: TimeInterval($0)) }
        )
    }
}
