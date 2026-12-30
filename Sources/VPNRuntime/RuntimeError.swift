import Foundation
import ProfileStore
import VPNCore

/// Why cleanup cannot run right now.
public enum CleanupUnavailableReason: Equatable, Sendable {
    /// The cleanup manifest is corrupt on disk; the user must restore or discard
    /// it first. Never treated as "nothing to clean".
    case manifestRecovery
    /// The profile store has not loaded or is in recovery.
    case profileStoreUnavailable
}

/// One submission's hold on a credential prompt, from
/// ``RuntimeCoordinator/answeringPrompt(profileID:attemptID:displayed:submit:)``. Carries
/// no secret; the slots are submitted under it one by one.
public struct PromptClaim: Equatable, Sendable {
    let id = UUID()
}

/// Typed, secret-free errors from ``RuntimeCoordinator`` calls. Closed values
/// only: no text, no underlying `Error`, no display names.
public enum RuntimeError: Error, Equatable, Sendable {
    /// No adapter is installed for the profile's backend. Returned before any
    /// credential or helper call.
    case backendNotInstalled(VPNBackend)
    case profileNotFound
    /// The profile is being deleted; connect, submit, and staging are refused.
    case profileDeletionInProgress
    /// The profile already has an active attempt or teardown.
    case attemptInProgress
    /// The helper is being removed; no new attempt may start until it ends.
    case helperRemovalInProgress
    /// The app is quitting, or checking whether it may quit; no new attempt
    /// may start.
    case appQuitting
    /// The caller withdrew the start before the attempt existed.
    case startWithdrawn
    /// An automatic start was refused: an earlier lease is still to be cleaned
    /// up. A start by the user is allowed.
    case cleanupOwed
    /// The named attempt is not the profile's current attempt.
    case staleAttempt
    /// The request does not apply to the attempt's current phase.
    case invalidPhase
    /// The profile lacks settings its engine needs. Returned by connect after
    /// the backend check and before any credential or helper call.
    case profileIncomplete
    /// The stored profile is no longer the version the caller asked to
    /// connect. No attempt exists.
    case settingsChanged
    /// The challenge response names a prompt that was already answered or
    /// replaced; the response was wiped.
    case stalePrompt
    /// Another submission holds the current prompt; nothing of this one was
    /// taken.
    case promptBeingAnswered
    /// The slot is not one the current prompt asks for.
    case unexpectedSlot
    /// The slot's persistence policy forbids remembering it.
    case persistenceForbidden
    case cleanupUnavailable(CleanupUnavailableReason)
    /// A ProfileStore call failed with this typed error.
    case profileStore(ProfileStoreError)
    /// A CredentialStore call failed with this `OSStatus`.
    case credentialStore(status: Int32)
}
