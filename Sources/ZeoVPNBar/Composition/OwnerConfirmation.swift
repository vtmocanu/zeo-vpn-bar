import LocalAuthentication

enum OwnerConfirmationResult: Equatable, Sendable {
    case confirmed
    /// The user or macOS closed the dialog.
    case cancelled
    /// Wrong finger or password.
    case notConfirmed
    /// The user's account has no password, so macOS cannot ask for one.
    case noPassword
    /// macOS could not show the dialog.
    case unavailable
}

/// Asks the person at the Mac to confirm with Touch ID or the password.
@MainActor
protocol OwnerConfirmation: Sendable {
    /// `reason` completes the sentence "Zeo is trying to …".
    func confirm(reason: String) async -> OwnerConfirmationResult
    /// Closes the open dialog, if there is one.
    func cancel()
}

/// Injected graphs default to it, so no test opens the system's dialog.
final class NoOwnerConfirmation: OwnerConfirmation {
    nonisolated init() {}
    func confirm(reason: String) async -> OwnerConfirmationResult { .unavailable }
    func cancel() {}
}

/// macOS's own dialog. It asks for the password right away on a Mac without
/// Touch ID, and the app never sees what is typed there.
final class SystemOwnerConfirmation: OwnerConfirmation {
    private var open: LAContext?

    nonisolated init() {}

    func confirm(reason: String) async -> OwnerConfirmationResult {
        guard open == nil else { return .unavailable }
        // A new one each time: a context that was confirmed once stays so.
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        open = context
        defer { open = nil }
        return await withCheckedContinuation { continuation in
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { isConfirmed, error in
                continuation.resume(returning: isConfirmed ? .confirmed : Self.result(of: error))
            }
        }
    }

    func cancel() { open?.invalidate() }

    nonisolated static func result(of error: (any Error)?) -> OwnerConfirmationResult {
        guard let error = error as? LAError else { return .unavailable }
        return switch error.code {
        case .userCancel, .systemCancel, .appCancel: .cancelled
        case .authenticationFailed: .notConfirmed
        case .passcodeNotSet: .noPassword
        default: .unavailable
        }
    }
}
