import VPNCore
import VPNRuntime

/// One profile's row in the popover: its status, and the actions the app
/// allows right now.
struct PopoverRowDisplay: Equatable, Sendable, Identifiable {
    /// The connection control, one to one with ``ConnectControl``.
    enum Primary: Equatable, Sendable {
        case connect
        case disconnect
        case cancel
        /// A switch that is off and cannot be flipped.
        case disabled
    }

    /// Navigation and recovery beside the primary, never instead of it.
    enum Secondary: Equatable, Sendable {
        case enter
        case answer
        case tryAgain
        case retryCleanup
        case details

        var title: String {
            switch self {
            case .enter: return "Enter"
            case .answer: return "Answer"
            case .tryAgain: return "Try again"
            case .retryCleanup: return "Retry"
            case .details: return "Details"
            }
        }

        /// What the row runs, or nil when it opens the main window on the profile.
        var action: PopoverActions.Action? {
            switch self {
            case .enter, .answer, .details: return nil
            case .tryAgain: return .tryAgain
            case .retryCleanup: return .retryCleanup
            }
        }
    }

    let id: ProfileID
    /// Sanitized for display.
    let name: String
    let mark: ProfileStatusDisplay.Mark
    let line: String
    let notes: [String]
    /// The interface and address of a tunnel that is up now.
    let facts: String?
    /// A warning that holds whatever the runtime state is.
    let warning: String?
    let primary: Primary
    let secondary: Secondary?

    /// `canRetryCleanup` is false while the model would refuse a cleanup retry.
    init(
        id: ProfileID, name: String, state: ProfileRuntimeState, details: RuntimeConnectionDetails?,
        control: ConnectControl, canRetryCleanup: Bool, warning: String? = nil
    ) {
        self.id = id
        self.name = DisplayText.sanitize(name)
        self.warning = warning
        let status = ProfileStatusDisplay(state, details: details)
        mark = status.mark

        var reason: String?
        switch control {
        case .connect: primary = .connect
        case .disconnect: primary = .disconnect
        case .cancel: primary = .cancel
        case .notInstalled(let backend):
            primary = .disabled
            reason = UIText.backend(backend) + " engine not installed"
        case .unavailable(let unavailable):
            primary = .disabled
            reason = unavailable.text
        }
        if state == .disconnected, let reason {
            line = reason
            notes = []
        } else {
            line = status.line
            var notes = status.detail.map { [$0] } ?? []
            if let reason, reason != status.line, !notes.contains(reason) { notes.append(reason) }
            self.notes = notes
        }

        facts = status.mark == .connected
            ? Self.facts(ProfileStatusDisplay.current(details, for: state))
            : nil
        secondary = Self.secondary(state, canRetryCleanup: canRetryCleanup)
    }

    private static func facts(_ details: RuntimeConnectionDetails?) -> String? {
        guard let details, let interface = details.interfaceName else { return nil }
        let address = details.metadata?.ipv4?.address ?? details.metadata?.ipv6?.address
        return [interface.rawValue, address?.rawValue].compactMap { $0 }
            .map { GatewayDisplayText($0, maximumCharacters: 64).value }
            .joined(separator: " · ")
    }

    private static func secondary(_ state: ProfileRuntimeState, canRetryCleanup: Bool) -> Secondary? {
        switch state {
        case .waitingForAuthentication(_, .credentials): return .enter
        case .waitingForAuthentication(_, .engineChallenge): return .answer
        case .waitingForCredentialAccess: return .tryAgain
        case .cleanupPending(let summary):
            return summary.scope == .leaseRelease && canRetryCleanup ? .retryCleanup : nil
        case .connectedWithPersistenceWarning: return .details
        case .failed(.userCancelled): return nil
        case .failed: return .details
        case .disconnected, .connecting, .finalizingCredentials, .connected, .disconnecting: return nil
        }
    }
}
