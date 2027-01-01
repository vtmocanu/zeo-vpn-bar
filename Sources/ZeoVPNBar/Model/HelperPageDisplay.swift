import HelperClient

/// What the Helper page says about one helper status. The buttons are the
/// status's own actions, except while a ``CleanupHold`` explains the pause.
struct HelperPageDisplay: Equatable, Sendable {
    /// What the page is about, above the card.
    static let introduction = "A small background service with administrator rights. It is the only part of Zeo VPN Bar that creates tunnels and changes network settings. It keeps a lease for each connection it is responsible for."

    let tone: StatusCardDisplay.Tone
    let title: String
    let body: String
    /// Below the card; nil when there is nothing to add.
    let note: String?
    /// The state beside the Helper item in the sidebar.
    let sidebar: String
    /// Marks the sidebar item while the last helper action's error stands: a
    /// ready helper can have one too, and the page may not be open.
    let sidebarShowsError: Bool
    /// The line on a profile's page that links to the Helper page, or nil
    /// while the helper does not stand in the way of connecting.
    let profileNotice: String?
    let actions: [HelperAction]
    /// The one step that moves the helper on, or nil where the actions only
    /// look again or remove.
    let leading: HelperAction?

    /// `blockingRemoval` names the profiles with an attempt, `leaseRecords`
    /// those a removal left records for; whether records could be read is the
    /// status's to say. Both are used only in the states they belong to.
    /// `message` is the last helper action's error. `hold` counts only while
    /// the helper is paused.
    init(
        status: HelperStatus, blockingRemoval: [String] = [], leaseRecords: [String] = [], message: String? = nil,
        hold: CleanupHold? = nil
    ) {
        let hold = status == .paused ? hold : nil
        actions = hold == nil ? status.actions : CleanupHold.actions
        switch status {
        case .paused where hold != nil: leading = nil
        case .notInstalled, .approvalRequired, .paused, .removalIncomplete, .removalNeedsAttention: leading = status.actions.first
        default: leading = nil
        }
        var tone = StatusCardDisplay.Tone.neutral
        var note: String?
        switch status {
        case .ready(let count):
            tone = .good
            (title, sidebar) = ("Ready", "Ready")
            switch count {
            case 0: body = "Holding no leases."
            case 1: body = "Holding 1 lease."
            default: body = "Holding \(count) leases."
            }
        case .notInstalled:
            (title, sidebar) = ("Not installed", "Not installed")
            body = "Connecting needs the helper. Install it, then approve it in System Settings if macOS asks."
        case .approvalRequired:
            tone = .needsUser
            (title, sidebar) = ("Waiting for your approval", "Needs approval")
            // The status is read again on activation, not while the app is in
            // the background.
            body = "In System Settings, open General, then Login Items & Extensions, and turn on Zeo VPN Bar. This page updates when you return to the app."
        case .paused where hold != nil:
            tone = .needsUser
            (title, sidebar) = ("Waiting for a cleanup", "Waiting")
            body = CleanupHold.text(hold?.names ?? [])
        case .paused:
            (title, sidebar) = ("Paused", "Paused")
            body = "It accepts no new connections until you resume it."
        case .notResponding:
            (title, sidebar) = ("Not responding", "Not responding")
            // Has the ways to restart it, and what a restart can interrupt.
            body = status.summary
        case .incompatible, .outdated:
            (title, sidebar) = ("Incompatible", "Incompatible")
            // Has the ways to start the right one, and what they can interrupt.
            body = status.summary
        case .unreachableOrUntrusted:
            (title, sidebar) = ("Unreachable or untrusted", "Unreachable or untrusted")
            body = "Zeo VPN Bar could not reach the installed helper, or could not confirm that it is its own, so it cannot use it now."
        case .unavailable:
            (title, sidebar) = ("Unavailable", "Unavailable")
            body = "The helper's state could not be read, so connecting is not possible now."
        case .notIncludedInThisBuild:
            (title, sidebar) = ("Not included in this build", "Not included")
            body = "This copy of the app has no helper, so it cannot connect. Profiles can still be edited."
        case .removing:
            tone = .working
            (title, sidebar) = ("Removing", "Removing…")
            body = "A removal is in progress. There is nothing to do until it ends."
        case .removalIncomplete(let profiles):
            tone = .bad
            (title, sidebar) = ("Removal did not finish", "Removal incomplete")
            let remain: String
            if let profiles {
                // The records are read again after the removal stopped, so
                // there may be none left while the helper is still paused.
                let names = leaseRecords.isEmpty ? "some profiles" : leaseRecords.joined(separator: ", ")
                remain = profiles.isEmpty ? "The helper stays paused." : "Lease records remain for \(names), so the helper stays paused."
            } else {
                remain = "The app's lease records could not be read, so the helper stays paused."
            }
            body = remain + " Retry first. If you remove it anyway, the cleanup of any remaining records is tried again once the helper is installed again."
        case .removalNeedsAttention(let problem):
            (title, sidebar) = ("Removal needs attention", "Needs attention")
            // The first two can also stand while the helper reads ready, so
            // they do not say that it is paused.
            switch problem {
            case .retryLimitReached:
                body = "The removal failed \(HelperRemoval.retryCap) times in a row. Resume the helper to keep using it."
            case .permanentCleanupFailure:
                body = "The helper found lease state it cannot clean up safely. Resume it to keep using it."
            case .manualRecovery:
                body = "The helper is paused and could not resume, because its records need manual recovery. Resume it again once it is repaired."
            }
        }
        if status.actions.contains(.removeHelper), !blockingRemoval.isEmpty {
            note = "The helper cannot be removed while a profile has an attempt in progress, including sign-in and disconnecting: "
                + blockingRemoval.joined(separator: ", ") + "."
        }
        sidebarShowsError = message != nil
        // The error may be about something else than the state that blocks
        // connecting now, so it never replaces the state.
        profileNotice = status.allowsPrivilegedActions
            ? nil : "Connecting is not possible now. " + (hold == nil ? status.title : "Helper: waiting for a cleanup") + "." + (message.map { " Last helper action: " + $0 } ?? "")
        self.tone = tone
        self.note = note
    }
}
