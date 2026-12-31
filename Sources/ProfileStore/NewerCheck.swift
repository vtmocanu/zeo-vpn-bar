import StrictJSON
import VPNCore

/// A check that says itself that this version cannot run it. It is kept in the
/// file as it is, with every value, until a newer version uses it again.
public struct NewerCheck: Equatable, Sendable {
    public let id: CheckID
    public let scope: CheckDefinition.Scope
    let json: JSONValue
    /// The check before it that this version can use; nil at the start. It
    /// keeps its place in the file by this.
    let after: CheckID?

    /// By the written bytes: two texts that only look the same are different.
    public static func == (a: Self, b: Self) -> Bool {
        a.id == b.id && a.scope == b.scope && a.after == b.after && a.json.written == b.json.written
    }

    /// The same ones, after `old` became `new`: one whose predecessor is gone
    /// comes after the nearest earlier check that is left. In the order in which
    /// the file then has them.
    static func placed(_ newer: [Self], from old: [CheckDefinition], among new: [CheckDefinition]) -> [Self] {
        let left = Set(new.map(\.id))
        let placed = newer.map { check in
            let before = old.firstIndex { $0.id == check.after }.map { old[...$0] } ?? []
            return Self(id: check.id, scope: check.scope, json: check.json, after: before.last { left.contains($0.id) }?.id)
        }
        return placed.filter { $0.after == nil } + new.flatMap { known in placed.filter { $0.after == known.id } }
    }
}
