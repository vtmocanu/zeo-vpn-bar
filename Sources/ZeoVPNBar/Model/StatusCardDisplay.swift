import VPNCore
import VPNRuntime

/// The card at the top of a profile's page: what is happening, why, and what
/// to do next. The prompts and Retry Cleanup are not actions here: views of
/// their own show them inside the card.
struct StatusCardDisplay: Equatable, Sendable {
    enum Tone: CaseIterable, Equatable, Sendable {
        case neutral
        case working
        case needsUser
        case good
        case bad
    }

    enum Action: CaseIterable, Hashable, Sendable {
        case connect
        /// Connect, as it is called after a failure.
        case tryAgain
        case disconnect
        case cancel
        /// Ends a waiting automatic reconnect that has no attempt yet.
        case cancelReconnect
        case retryCredentialAccess
        case retrySave
        case replaceSavedCredential
        case reviewServerKey

        var title: String {
            switch self {
            case .connect: return "Connect"
            case .tryAgain, .retryCredentialAccess: return "Try again"
            case .disconnect: return "Disconnect"
            case .cancel, .cancelReconnect: return "Cancel"
            case .retrySave: return "Retry Save"
            case .replaceSavedCredential: return "Replace Saved Credential…"
            case .reviewServerKey: return "Review Server Key…"
            }
        }

        var accessibilityLabel: String {
            self == .cancelReconnect ? "Cancel reconnecting" : title
        }

        /// Whether it is the step to take, when it comes first.
        var leads: Bool {
            switch self {
            case .connect, .tryAgain, .retryCredentialAccess, .replaceSavedCredential, .reviewServerKey: return true
            case .disconnect, .cancel, .cancelReconnect, .retrySave: return false
            }
        }
    }

    struct Notice: Equatable, Sendable {
        enum Kind: Equatable, Sendable {
            case note
            case warning
            case error
        }

        let kind: Kind
        let text: String
        var action: Action?
    }

    let mark: ProfileStatusDisplay.Mark
    let tone: Tone
    let title: String
    /// The title is the countdown of a waiting automatic reconnect, or its
    /// running try.
    let titleFollowsRetry: Bool
    let body: [String]
    let actions: [Action]
    let notices: [Notice]

    /// Reads the reconnecting flag only from the same attempt's `details`.
    init(
        state: ProfileRuntimeState, control: ConnectControl, details: RuntimeConnectionDetails? = nil,
        reconnect: ReconnectStatus? = nil, message: UIMessage? = nil, offersReplacement: Bool = false,
        offersKeyReview: Bool = false, warning: String? = nil, connectionNotices: [Notice] = []
    ) {
        let status = ProfileStatusDisplay(state, details: details)
        let retry = reconnect?.shown(beside: state)
        var card = Self.content(
            state, control, recovering: status.mark == .recovering, offersReplacement: offersReplacement, offersKeyReview: offersKeyReview
        )
        if let retry, let number = retry.tryNumber {
            card.tone = .working
            card.title = ReconnectText.progress(number)
            if state.attemptID == nil {
                card.body = Self.cause(state) + Self.reason(control)
                // Connect replaces a waiting retry; one that runs is
                // cancelled first.
                if case .waiting = retry, control == .connect {
                    card.actions = [.cancelReconnect, .connect]
                } else {
                    card.actions = [.cancelReconnect]
                }
            }
            mark = .working
            titleFollowsRetry = true
        } else {
            mark = status.mark
            titleFollowsRetry = false
        }
        tone = card.tone
        title = card.title
        body = card.body
        actions = card.actions

        var notices: [Notice] = []
        if case .connectedWithPersistenceWarning = state {
            notices.append(Notice(
                kind: .warning,
                text: "A credential could not be saved. The previously saved value is unchanged.",
                action: .retrySave
            ))
        }
        if let warning { notices.append(Notice(kind: .warning, text: warning)) }
        notices += connectionNotices
        if case .stopped(let stop)? = retry { notices.append(Notice(kind: .note, text: ReconnectText.note(stop))) }
        if let text = message?.text, !card.body.contains(text) { notices.append(Notice(kind: .error, text: text)) }
        self.notices = notices
    }

    private struct Content {
        var tone: Tone
        var title: String
        var body: [String] = []
        var actions: [Action] = []
    }

    private static func content(
        _ state: ProfileRuntimeState, _ control: ConnectControl, recovering: Bool, offersReplacement: Bool,
        offersKeyReview: Bool
    ) -> Content {
        switch state {
        case .disconnected:
            return disconnected(control)
        case .connecting:
            return Content(tone: .working, title: "Connecting", body: ["Setting up the connection."], actions: ordinary(control))
        case .waitingForAuthentication(_, .credentials):
            // The prompt has the only Cancel; it does the same.
            return Content(
                tone: .needsUser, title: "Needs credentials",
                body: ["Asked by this app. A question from the VPN server is shown separately and labelled as the server's."]
            )
        case .waitingForAuthentication(_, .engineChallenge):
            // The prompt's own Cancel is refused once its answer is on the
            // way, so the attempt keeps one too.
            return Content(
                tone: .needsUser, title: "Server asks a question",
                body: ["Second factor or another sign-in step."], actions: ordinary(control)
            )
        case .waitingForCredentialAccess:
            return Content(
                tone: .needsUser, title: "Waiting for the Keychain",
                body: ["The app could not read a saved credential from the Keychain. This does not mean that the credential is wrong. Unlock this Mac, then try again."],
                actions: [.retryCredentialAccess] + ordinary(control)
            )
        case .finalizingCredentials:
            return Content(
                tone: .working, title: "Finishing sign-in",
                body: ["The sign-in succeeded. The app is saving any credentials you chose to remember and preparing the tunnel."],
                actions: ordinary(control)
            )
        case .connected, .connectedWithPersistenceWarning:
            return recovering
                ? Content(
                    tone: .good, title: "Reconnecting",
                    body: ["The tunnel dropped and the VPN engine is bringing it back. Addresses on this VPN may not answer until it returns."],
                    actions: ordinary(control)
                )
                : Content(tone: .good, title: "Connected", actions: ordinary(control))
        case .disconnecting:
            return Content(
                tone: .neutral, title: "Disconnecting",
                body: ["Stopping the tunnel and releasing what this connection held."]
            )
        case .cleanupPending(let summary):
            switch summary.scope {
            case .leaseRelease:
                return Content(
                    tone: .needsUser, title: CleanupHold.title,
                    body: ["A route or a DNS setting of this VPN may still be in place."]
                        + Self.cleanupSteps(control),
                    actions: ordinary(control)
                )
            case .profileDeletion:
                return Content(tone: .needsUser, title: CleanupHold.title, body: [ConnectUnavailableReason.deletionPending.text])
            }
        case .failed(.userCancelled):
            let copy = FailureCopy(.userCancelled)
            return Content(tone: .neutral, title: copy.title, body: [copy.explanation] + reason(control), actions: ordinary(control))
        case .failed(let cause):
            let copy = FailureCopy(cause, offersReplacement: offersReplacement, offersKeyReview: offersKeyReview)
            var actions: [Action] = []
            if offersReplacement, [.authenticationRejected, .keyPassphrase, .certificatePassphrase].contains(cause) { actions.append(.replaceSavedCredential) }
            if offersKeyReview, cause == .pinMismatch { actions.append(.reviewServerKey) }
            if control == .connect { actions.append(.tryAgain) }
            return Content(
                tone: .bad, title: copy.title,
                body: [copy.explanation] + (copy.nextStep.map { [$0] } ?? []) + reason(control),
                actions: actions
            )
        }
    }

    private static func disconnected(_ control: ConnectControl) -> Content {
        switch control {
        case .connect:
            return Content(tone: .neutral, title: "Disconnected", body: ["Ready to connect."], actions: [.connect])
        case .notInstalled(let backend):
            return Content(
                tone: .neutral, title: "Can't connect: " + UIText.backend(backend) + " engine not installed", body: reason(control)
            )
        case .unavailable(.checkingSettings), .unavailable(.busy):
            // Passes by itself.
            return Content(tone: .neutral, title: "Disconnected", body: reason(control))
        case .unavailable:
            return Content(tone: .neutral, title: "Can't connect yet", body: reason(control))
        case .disconnect, .cancel:
            return Content(tone: .neutral, title: "Disconnected", actions: ordinary(control))
        }
    }

    /// The one connection control, when it is a button.
    private static func ordinary(_ control: ConnectControl) -> [Action] {
        switch control {
        case .connect: return [.connect]
        case .disconnect: return [.disconnect]
        case .cancel: return [.cancel]
        case .notInstalled, .unavailable: return []
        }
    }

    /// What to do about the open cleanup, above the page's own button.
    private static func cleanupSteps(_ control: ConnectControl) -> [String] {
        switch control {
        case .connect: [CleanupHold.onPage]
        case .unavailable(.ownCleanupOpen): [CleanupHold.onPage + " " + CleanupHold.thenConnect]
        default: reason(control)
        }
    }

    /// Why Connect is not offered.
    private static func reason(_ control: ConnectControl) -> [String] {
        switch control {
        case .notInstalled(let backend):
            return ["The " + UIText.backend(backend) + " engine is not installed in this build, so this profile cannot connect."]
        case .unavailable(let reason): return [reason.text]
        case .connect, .disconnect, .cancel: return []
        }
    }

    /// Why the last connection ended, beside the retry that follows it.
    private static func cause(_ state: ProfileRuntimeState) -> [String] {
        guard case .failed(let cause) = state else { return [] }
        return [FailureCopy(cause).explanation]
    }
}
