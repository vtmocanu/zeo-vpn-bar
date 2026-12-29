import VPNRuntime

/// A profile's mark and state line, shared by every surface that lists
/// profiles. It says only what the runtime state and the current attempt's
/// details can back.
struct ProfileStatusDisplay: Equatable, Sendable {
    /// Each kind is drawn with its own shape, so it never depends on colour.
    enum Mark: CaseIterable, Equatable, Sendable {
        case off
        case working
        case needsUser
        case connected
        case recovering
        case failed
    }

    let mark: Mark
    let line: String
    let detail: String?

    init(_ state: ProfileRuntimeState, isReconnecting: Bool) {
        switch state {
        case .disconnected:
            self.init(.off, "Disconnected")
        case .connecting:
            self.init(.working, "Connecting…")
        case .waitingForAuthentication(_, .credentials):
            self.init(.needsUser, "Needs credentials")
        case .waitingForAuthentication(_, .engineChallenge):
            self.init(.needsUser, "Server asks a question", "Second factor or another sign-in step")
        case .waitingForCredentialAccess:
            self.init(.needsUser, "Waiting for the Keychain", "Unlock this Mac, then try again")
        case .finalizingCredentials:
            self.init(.working, "Finishing sign-in…")
        case .connected where isReconnecting, .connectedWithPersistenceWarning where isReconnecting:
            self.init(.recovering, "Reconnecting…", "The tunnel dropped; trying again")
        case .connected:
            self.init(.connected, "Connected")
        case .connectedWithPersistenceWarning:
            self.init(.connected, "Connected, credential not saved")
        case .disconnecting:
            self.init(.working, "Disconnecting…")
        case .cleanupPending(let summary):
            switch summary.scope {
            case .leaseRelease:
                self.init(.needsUser, "Cleanup still owed", "The helper has not released this profile yet")
            case .profileDeletion:
                self.init(.needsUser, "Cleanup still owed", ConnectUnavailableReason.deletionPending.text)
            }
        case .failed(.userCancelled):
            // The runtime reports a cancelled attempt as a failure. Nothing
            // went wrong, so it is not marked as one.
            self.init(.off, "Cancelled")
        case .failed(let cause):
            // The state does not say whether the tunnel had been up.
            self.init(.failed, "Connection failed · " + RuntimeText.failure(cause))
        }
    }

    /// Reads the reconnecting flag only from the same attempt's details.
    init(_ state: ProfileRuntimeState, details: RuntimeConnectionDetails?) {
        self.init(state, isReconnecting: Self.current(details, for: state)?.isReconnecting ?? false)
    }

    /// With a retry that waits or runs, the row says so in the "working" tone
    /// and keeps the state it covers as the detail.
    init(_ state: ProfileRuntimeState, details: RuntimeConnectionDetails?, reconnect: ReconnectStatus?) {
        let base = Self(state, details: details)
        self = base
        guard let number = reconnect?.shown(beside: state)?.tryNumber else { return }
        self.init(.working, ReconnectText.progress(number), base.line)
    }

    /// States and details arrive as separate events, so details can belong to
    /// an earlier attempt; those are never shown.
    static func current(_ details: RuntimeConnectionDetails?, for state: ProfileRuntimeState) -> RuntimeConnectionDetails? {
        guard let details, let attemptID = state.attemptID, details.attemptID == attemptID else { return nil }
        return details
    }

    private init(_ mark: Mark, _ line: String, _ detail: String? = nil) {
        self.mark = mark
        self.line = line
        self.detail = detail
    }
}
