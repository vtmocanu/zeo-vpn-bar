#if DEBUG
import Foundation
import PrivilegedLaneSupport

/// What one root invocation knows about its clean-ups, the journeys' own
/// included. A later attempt can succeed only because an earlier one had to
/// kill a child, so one failed attempt withholds the clean record for good.
final class RootCleanupHistory: @unchecked Sendable {
    /// The lane's record for a failed case after which nothing it owned is left.
    static let caseFailedClean = "case-failed-owned-resource-cleanup-complete"

    private let lock = NSLock()
    private var completed = false
    private var failed = false

    /// Something may be left, or was left until a rescue.
    func withhold() { lock.withLock { failed = true } }

    /// For a step that can fail with something left behind, a clean-up or not.
    func withholdingOnError<T>(_ step: () throws -> T) throws -> T {
        do { return try step() } catch { withhold(); throw error }
    }

    func attempt(_ cleanup: () throws -> Void) throws {
        try withholdingOnError(cleanup)
        lock.withLock { completed = true }
    }

    /// Only for a case that failed by itself: an interruption has its own
    /// record, and an error outside a case is not a failed case.
    /// `interrupted` is read after the clean-up, which a signal can reach too.
    func cleanRecord(caseFailed: Bool, interrupted: Bool, failure: any Error) -> String? {
        guard caseFailed, !interrupted, !(failure is RootRunFailure) else { return nil }
        return isClean ? Self.caseFailedClean : nil
    }

    /// A clean-up was complete, and none ever failed.
    var isClean: Bool { lock.withLock { completed && !failed } }

    static func selfTest() throws {
        let cause = RootResourceFailure.forcedChild
        func record(_ attempts: [Bool], caseFailed: Bool = true, interrupted: Bool = false,
                    failure: any Error = GuardFailure.executableUnsafe) -> String? {
            let history = RootCleanupHistory()
            for succeeds in attempts { try? history.attempt { if !succeeds { throw cause } } }
            return history.cleanRecord(caseFailed: caseFailed, interrupted: interrupted, failure: failure)
        }
        guard record([true]) == caseFailedClean, record([true, true]) == caseFailedClean,
              record([]) == nil, record([false]) == nil, record([false, true]) == nil, record([true, false]) == nil,
              record([true], caseFailed: false) == nil, record([true], interrupted: true) == nil,
              record([true], failure: RootRunFailure.interrupted) == nil else { throw GuardFailure.executableUnsafe }
        // A step outside a clean-up withholds it as well, and only when it fails.
        for fails in [false, true] {
            let history = RootCleanupHistory()
            try history.attempt {}
            _ = try? history.withholdingOnError { if fails { throw cause } }
            guard (history.cleanRecord(caseFailed: true, interrupted: false, failure: cause) == nil) == fails else {
                throw GuardFailure.executableUnsafe
            }
        }
        // The caller still gets the clean-up's own error.
        do { try RootCleanupHistory().attempt { throw cause }; throw GuardFailure.executableUnsafe }
        catch RootResourceFailure.forcedChild {}
    }
}
#endif
