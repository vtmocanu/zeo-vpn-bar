import StrictJSON
import VPNCore

/// A profile that a newer version of the app wrote, with a part that this
/// version does not know. It is kept in the file with every value as it was read
/// (only spaces, the order of keys and escapes are written anew), never connected
/// or changed: it is not a ``VPNProfile``, so nothing can run it without the
/// part that is not understood.
public struct NewerProfile: Identifiable, Equatable, Sendable {
    public let id: ProfileID
    public let displayName: String
    let json: JSONValue

    /// Whether `identity` is a text anywhere in it. Which text is its
    /// certificate is not known here, so each one counts.
    func mentions(_ identity: ClientIdentityID) -> Bool {
        Self.contains(identity.rawValue, in: json)
    }

    private static func contains(_ text: String, in value: JSONValue) -> Bool {
        switch value {
        case .string(let found): found == text
        case .array(let elements): elements.contains { contains(text, in: $0) }
        case .object(let members): members.contains { $0.key == text || contains(text, in: $0.value) }
        case .number, .bool, .null: false
        }
    }

    /// By the written bytes: two texts that only look the same are different.
    public static func == (a: Self, b: Self) -> Bool {
        a.id == b.id && a.json.written == b.json.written
    }
}
