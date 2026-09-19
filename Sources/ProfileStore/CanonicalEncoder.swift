import Foundation

extension JSONEncoder {
    /// A deterministic encoder for store artifacts.
    ///
    /// Sorted keys make golden bytes stable and match the frozen, already
    /// lexicographic contract key lists. Slashes are left unescaped; no store
    /// value contains one, so the setting only removes needless escaping.
    static var canonical: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }
}
