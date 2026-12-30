import Foundation

/// What is known about one file after a write to it failed. Such a write can
/// fail before the new file is in place, or after.
struct WriteTracker<Value: Sendable>: Sendable {
    struct Attempt: Sendable {
        /// What the file held before; nil if there was none.
        let before: Data?
        let after: Data
        let value: Value
    }

    /// Set while it is not known which file the failed write left behind.
    private(set) var open: Attempt?
    /// The file is in place, but a power cut could still undo that. So it is
    /// for a file that was only read: an earlier run may have left it so.
    private(set) var needsSync: Bool

    init(needsSync: Bool = false) { self.needsSync = needsSync }

    mutating func wrote() { self = Self() }

    mutating func failed(_ attempt: Attempt) { open = attempt }

    /// Finds out which file is there. Returns the new value if it is the new
    /// one, nil if nothing changed, and throws while it cannot tell.
    mutating func resolve(_ read: () throws -> Data?) throws -> Value? {
        guard let attempt = open else { return nil }
        let found: Data?
        do { found = try read() } catch { throw ProfileStoreError.writeOutcomeUnknown }
        if found == attempt.after {
            open = nil
            needsSync = true
            return attempt.value
        }
        guard found == attempt.before else { throw ProfileStoreError.writeOutcomeUnknown }
        open = nil
        return nil
    }

    mutating func confirm(_ sync: () throws -> Void) throws {
        guard needsSync else { return }
        do { try sync() } catch { throw ProfileStoreError.savedNotSynced }
        needsSync = false
    }
}
