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
    /// How far the connection is, for the menu bar icon.
    let phase: ConnectionPhase
    let line: String
    let notes: [String]
    /// The interface and address of a tunnel that is up now.
    let facts: String?
    /// A warning that holds whatever the runtime state is.
    let warning: String?
    /// The lines of ``warning``. Each is a text of its own in the row, so that
    /// one that wraps does not run into the next.
    var warnings: [String] { warning?.split(separator: "\n").map(String.init) ?? [] }
    /// Names of the connected VPN wait for the user's yes on its page.
    let namesWait: Bool
    static let namesWaitText = "Names wait for your approval"
    let primary: Primary
    let secondary: Secondary?

    /// While a retry waits, the primary is Cancel, although the runtime has no
    /// attempt and Connect stays available elsewhere.
    ///
    /// `canRetryCleanup` is false while the model would refuse a cleanup retry.
    init(
        id: ProfileID, name: String, state: ProfileRuntimeState, details: RuntimeConnectionDetails?,
        control: ConnectControl, canRetryCleanup: Bool, warning: String? = nil,
        reconnect: ReconnectStatus? = nil, namesWait: Bool = false, connectionNotes: [String] = []
    ) {
        self.namesWait = namesWait
        self.id = id
        self.name = DisplayText.sanitize(name)
        self.warning = warning
        let retry = reconnect?.shown(beside: state)
        let status = ProfileStatusDisplay(state, details: details, reconnect: retry)
        mark = status.mark
        phase = ConnectionPhase(state, details: details, reconnect: reconnect)

        var reason: String?
        let offered: Primary
        switch control {
        case .connect: offered = .connect
        case .disconnect: offered = .disconnect
        case .cancel: offered = .cancel
        case .notInstalled(let backend):
            offered = .disabled
            reason = UIText.backend(backend) + " engine not installed"
        case .unavailable(let unavailable):
            offered = .disabled
            reason = unavailable.text
        }
        primary = retry?.tryNumber != nil && state.attemptID == nil ? .cancel : offered
        var notes: [String] = []
        if state == .disconnected, retry?.tryNumber == nil, let reason {
            line = reason
        } else {
            line = status.line
            notes = status.detail.map { [$0] } ?? []
            if let reason, reason != status.line, !notes.contains(reason) { notes.append(reason) }
        }
        if case .stopped(let stop)? = retry { notes.append(ReconnectText.note(stop)) }
        self.notes = notes + connectionNotes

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
