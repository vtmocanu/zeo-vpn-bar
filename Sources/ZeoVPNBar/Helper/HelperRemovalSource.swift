import HelperClient
import VPNCore

/// Removes or resumes the helper. A capability separate from
/// ``HelperStatusSource``: builds without the live helper lane use
/// ``HelperRemovalNotIncluded``.
protocol HelperRemovalSource: Sendable {
    func remove(ledgerPolicy: HelperRemovalLedgerPolicy, hooks: HelperRemovalHooks) async -> HelperRemovalOutcome
    func resume() async -> HelperResumeOutcome
}

extension HelperRemoval: HelperRemovalSource {}

/// The removal capability for builds without a helper: nothing is reachable,
/// so nothing is removed or resumed.
struct HelperRemovalNotIncluded: HelperRemovalSource {
    func remove(ledgerPolicy: HelperRemovalLedgerPolicy, hooks: HelperRemovalHooks) async -> HelperRemovalOutcome {
        .helperUnreachable(.unavailable)
    }

    func resume() async -> HelperResumeOutcome {
        .helperUnreachable(.unavailable)
    }
}

/// A removal state that must outlive one helper status read.
enum HelperRemovalPhase: Equatable, Sendable {
    case removing
    /// The profiles whose lease records remain, or nil when unreadable.
    case incomplete([ProfileID]?)
    case needsAttention(HelperRemovalProblem)
}
