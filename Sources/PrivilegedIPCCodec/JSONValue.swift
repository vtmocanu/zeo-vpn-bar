import Foundation

/// A structurally validated JSON value tree.
///
/// Numbers keep their raw decimal token so integer-only wire fields can reject
/// `1.0`, `1e0`, and out-of-range values that a lossy numeric decode would
/// silently coerce. Objects use a dictionary because the strict parser already
/// rejects duplicate keys, and canonical emission re-sorts keys by UTF-8 bytes.
public enum JSONValue: Equatable, Sendable {
    case object([String: JSONValue])
    case array([JSONValue])
    case string(String)
    case number(String)
    case bool(Bool)
    case null
}

public extension JSONValue {
    /// The child value for `key` when the receiver is an object.
    func member(_ key: String) -> JSONValue? {
        guard case .object(let members) = self else { return nil }
        return members[key]
    }

    /// The exact set of member names when the receiver is an object.
    var objectKeys: Set<String>? {
        guard case .object(let members) = self else { return nil }
        return Set(members.keys)
    }
}
