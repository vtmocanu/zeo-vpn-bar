import Foundation
import ProfileStore
import VPNCore
import VPNRuntime

/// What a notification says: a closed set of sentences written by the app. The
/// only variable part is the profile's name, and only when the user allows it.
struct NotificationText: Equatable, Sendable {
    enum Reason: CaseIterable, Sendable {
        case signIn
        case lockedKeychain
        case disconnected
        case couldNotConnect
        case certificateSoon
        case certificateWithinWeek
    }

    let title: String
    let body: String

    init(_ reason: Reason, name: String?) {
        let subject = name.map(DisplayText.sanitize).flatMap { $0.isEmpty ? nil : $0 } ?? "A VPN"
        switch reason {
        case .signIn:
            title = "\(subject) needs you"
            body = "Open Zeo VPN Bar to continue signing in."
        case .lockedKeychain:
            title = "\(subject) needs you"
            body = "Unlock your Keychain to continue connecting."
        // Also true while automatic reconnect tries again, and after it gave up.
        case .disconnected:
            title = "\(subject) disconnected"
            body = "Open Zeo VPN Bar for details."
        case .couldNotConnect:
            title = "\(subject) could not connect"
            body = "Open Zeo VPN Bar for details."
        // No number of days that would be wrong tomorrow.
        case .certificateSoon:
            title = "\(subject)'s client certificate expires soon"
            body = "Open Zeo VPN Bar for details."
        case .certificateWithinWeek:
            title = "\(subject)'s client certificate expires within 7 days"
            body = "Open Zeo VPN Bar for details."
        }
    }
}

/// Decides which notifications exist. It holds at most one per profile and
/// kind, and knows nothing about the system's notification centre: the caller
/// carries out the returned changes, in order.
///
/// Every notification has its own identifier, never reused, so withdrawing an
/// old one cannot remove its replacement.
struct NotificationPlanner {
    enum Kind: Hashable, Sendable {
        /// The profile waits for the user. Lives as long as that one prompt.
        case needsUser
        /// An attempt ended with a failure. Stays until the next attempt.
        case ended
        /// The profile's client certificate expires soon. Stays until the
        /// notice does not fit any more.
        case certificate
    }

    struct Settings: Equatable, Sendable {
        var needsUser = true
        var ended = true
        var certificate = true
        var showsNames = false

        func allows(_ kind: Kind) -> Bool {
            switch kind {
            case .needsUser: return needsUser
            case .ended: return ended
            case .certificate: return certificate
            }
        }
    }

    /// What an attempt waits for: the identity only, never the gateway's form.
    enum Prompt: Equatable, Sendable {
        case challenge(ChallengePromptID)
        case credentials([CredentialSlotID])
        case lockedKeychain

        init?(_ state: ProfileRuntimeState) {
            switch state {
            case .waitingForAuthentication(_, .engineChallenge(let form)): self = .challenge(form.promptID)
            case .waitingForAuthentication(_, .credentials(let slots)): self = .credentials(slots)
            case .waitingForCredentialAccess: self = .lockedKeychain
            case .disconnected, .connecting, .finalizingCredentials, .connected, .connectedWithPersistenceWarning,
                 .disconnecting, .cleanupPending, .failed:
                return nil
            }
        }
    }

    /// What the frontmost window of the active app really shows. Empty when in
    /// doubt: a notification too many is better than one that is missing.
    struct Visible: Equatable, Sendable {
        struct ShownPrompt: Equatable, Sendable {
            let profileID: ProfileID
            let attemptID: AttemptID
            let prompt: Prompt
        }

        var prompt: ShownPrompt?
        /// The profile whose page shows a failure or what it left behind.
        var endedProfile: ProfileID?
        /// The profile whose page shows the current warning about its
        /// certificate.
        var certificateProfile: ProfileID?
    }

    /// The notice that fits a profile's certificate now.
    struct DueCertificate: Equatable, Sendable {
        let notice: CertificateNotice
        /// On the last day a notice the user got can stay, but none is new.
        var isLastDay = false
    }

    struct ToldCertificate: Hashable, Sendable {
        let profileID: ProfileID
        let notice: CertificateNotice
    }

    struct Notification: Equatable, Sendable {
        let id: UUID
        let profileID: ProfileID
        let kind: Kind
        let text: NotificationText
        /// Only for ``Kind/certificate``.
        var certificate: CertificateNotice?
    }

    enum Change: Equatable, Sendable {
        case post(Notification)
        case withdraw(UUID)
    }

    private struct Key: Hashable {
        let profileID: ProfileID
        let kind: Kind
    }

    private struct Record {
        /// Kept after the attempt ended: a late report of an older one must
        /// not count.
        var newestAttempt: AttemptID?
        /// The attempt that automatic reconnect started last.
        var automaticAttempt: AttemptID?
        /// The newest attempt is an automatic retry that has neither connected
        /// nor asked the user anything. One that asked has withdrawn the
        /// drop's notification, so its failure needs one of its own.
        var isQuietRetry = false
        /// The prompt that was handled last, posted or not.
        var prompt: Prompt?
    }

    private(set) var settings: Settings
    private var records: [ProfileID: Record] = [:]
    /// The profiles that exist, with their names.
    private var names: [ProfileID: String] = [:]
    private var dueCertificates: [ProfileID: DueCertificate] = [:]
    /// The notices the user got, in this run or an earlier one.
    private var toldCertificates: Set<ToldCertificate> = []
    /// Those that are not stored yet.
    private var unstoredCertificates: [ToldCertificate] = []
    private var isShutDown = false
    private var live: [Key: Notification] = [:]
    private let makeID: @Sendable () -> UUID

    init(settings: Settings = Settings(), makeID: @escaping @Sendable () -> UUID = { UUID() }) {
        self.settings = settings
        self.makeID = makeID
    }

    // MARK: Events

    /// Call before automatic reconnect starts this attempt. What the
    /// supervisor shows can change before the attempt's first state arrives.
    mutating func automaticTryWillStart(_ profileID: ProfileID, _ attemptID: AttemptID) {
        guard isKnown(profileID) else { return }
        records[profileID, default: Record()].automaticAttempt = attemptID
    }

    /// Call for every runtime state.
    mutating func stateChanged(_ profileID: ProfileID, _ state: ProfileRuntimeState, visible: Visible) -> [Change] {
        // A state can still be on its way when its profile is gone.
        guard isKnown(profileID) else { return [] }
        var record = records[profileID] ?? Record()
        defer { records[profileID] = record }
        var changes: [Change] = []

        if let attemptID = state.attemptID, attemptID != record.newestAttempt {
            record.newestAttempt = attemptID
            record.isQuietRetry = attemptID == record.automaticAttempt
            record.prompt = nil
            changes += withdraw(profileID, .needsUser)
            if !record.isQuietRetry { changes += withdraw(profileID, .ended) }
        }
        let prompt = Prompt(state)
        if prompt != nil || state.isConnected {
            record.isQuietRetry = false
            changes += withdraw(profileID, .ended)
        }
        guard prompt != record.prompt else { return changes }
        record.prompt = prompt
        changes += withdraw(profileID, .needsUser)
        if let prompt, !isShown(record, of: profileID, in: visible) {
            changes += post(profileID, .needsUser, prompt == .lockedKeychain ? .lockedKeychain : .signIn)
        }
        return changes
    }

    /// Call with every end report. Only the newest attempt's counts.
    mutating func attemptEnded(_ profileID: ProfileID, _ report: AttemptEndReport, visible: Visible) -> [Change] {
        guard isKnown(profileID), let record = records[profileID], record.newestAttempt == report.attemptID,
              let cause = report.cause, !Self.followsUserRequest(cause),
              // One notification for the first drop, none for each failed retry.
              !record.isQuietRetry
        else { return [] }
        let withdrawn = withdraw(profileID, .ended)
        if visible.endedProfile == profileID { return withdrawn }
        return withdrawn + post(profileID, .ended, report.reachedConnected ? .disconnected : .couldNotConnect)
    }

    /// Call whenever the date, a certificate or a profile's choice of one can
    /// have changed, with every notice that fits now. `told` is what earlier
    /// runs stored.
    mutating func certificatesChanged(_ due: [ProfileID: DueCertificate], told: Set<ToldCertificate>) -> [Change] {
        dueCertificates = due
        toldCertificates.formUnion(told)
        var changes: [Change] = []
        for (key, notification) in live where key.kind == .certificate {
            let due = due[key.profileID]
            // One that is still on its way would be new.
            let isTooLate = due?.isLastDay == true && !wasTold(key.profileID, notification.certificate)
            if due?.notice != notification.certificate || isTooLate { changes += withdraw(key.profileID, .certificate) }
        }
        return changes + postDueCertificates()
    }

    /// Withdraws what the new settings do not allow. A notification that shows
    /// a name goes when names are turned off.
    mutating func settingsChanged(_ new: Settings) -> [Change] {
        let hidesNames = settings.showsNames && !new.showsNames
        settings = new
        return withdrawAll { hidesNames || !new.allows($0.kind) } + postDueCertificates()
    }

    /// The profiles that exist, with their names. The others are forgotten.
    mutating func profilesChanged(_ profiles: [ProfileID: String]) -> [Change] {
        names = profiles
        records = records.filter { profiles[$0.key] != nil }
        dueCertificates = dueCertificates.filter { profiles[$0.key] != nil }
        return withdrawAll { profiles[$0.profileID] == nil }
    }

    /// For quitting: nothing is left to answer or to open, and nothing that
    /// still happens posts again.
    mutating func shutDown() -> [Change] {
        isShutDown = true
        return withdrawAll { _ in true }
    }

    // MARK: Questions

    /// Whether the reason for this notification still holds. Posting takes
    /// time, so ask before and after.
    func isWanted(_ id: UUID) -> Bool { live.values.contains { $0.id == id } }

    /// As ``isWanted(_:)``, for one that was not shown yet: if the user has its
    /// reason on screen by now, it is given up.
    mutating func isStillNeeded(_ id: UUID, visible: Visible) -> Bool {
        guard let (key, _) = live.first(where: { $0.value.id == id }) else { return false }
        let isVisible = switch key.kind {
        case .needsUser: isShown(records[key.profileID], of: key.profileID, in: visible)
        case .ended: visible.endedProfile == key.profileID
        case .certificate: visible.certificateProfile == key.profileID
        }
        if isVisible {
            userWasTold(id)
            live[key] = nil
        }
        return !isVisible
    }

    /// Call when the system took the notification, or when it did not. One that
    /// it refused is given up, so that a later event can post it again.
    mutating func wasDelivered(_ id: UUID, _ accepted: Bool) {
        if accepted {
            userWasTold(id)
        } else if let key = live.first(where: { $0.value.id == id })?.key {
            live[key] = nil
        }
    }

    /// The notices to store since the last call.
    mutating func takeUnstoredCertificates() -> [ToldCertificate] {
        defer { unstoredCertificates = [] }
        return unstoredCertificates
    }

    /// The profile to open for a notification that was clicked.
    func profile(of id: UUID) -> ProfileID? { live.values.first { $0.id == id }?.profileID }

    // MARK: Parts

    private func isKnown(_ profileID: ProfileID) -> Bool { !isShutDown && names[profileID] != nil }

    private func isShown(_ record: Record?, of profileID: ProfileID, in visible: Visible) -> Bool {
        guard let attemptID = record?.newestAttempt, let prompt = record?.prompt else { return false }
        return visible.prompt == .init(profileID: profileID, attemptID: attemptID, prompt: prompt)
    }

    private mutating func postDueCertificates() -> [Change] {
        var changes: [Change] = []
        for (profileID, due) in dueCertificates {
            guard isKnown(profileID), !due.isLastDay, live[Key(profileID: profileID, kind: .certificate)] == nil,
                  !wasTold(profileID, due.notice)
            else { continue }
            let reason: NotificationText.Reason = due.notice.stage == .soon ? .certificateSoon : .certificateWithinWeek
            changes += post(profileID, .certificate, reason, certificate: due.notice)
        }
        return changes
    }

    private func wasTold(_ profileID: ProfileID, _ notice: CertificateNotice?) -> Bool {
        guard let notice else { return false }
        return toldCertificates.contains { $0.profileID == profileID && $0.notice.covers(notice) }
    }

    private mutating func userWasTold(_ id: UUID) {
        guard let notification = live.values.first(where: { $0.id == id }), let notice = notification.certificate else { return }
        let told = ToldCertificate(profileID: notification.profileID, notice: notice)
        if toldCertificates.insert(told).inserted { unstoredCertificates.append(told) }
    }

    private mutating func post(
        _ profileID: ProfileID, _ kind: Kind, _ reason: NotificationText.Reason, certificate: CertificateNotice? = nil
    ) -> [Change] {
        guard settings.allows(kind) else { return [] }
        let notification = Notification(
            id: makeID(), profileID: profileID, kind: kind,
            text: NotificationText(reason, name: settings.showsNames ? names[profileID] : nil), certificate: certificate
        )
        live[Key(profileID: profileID, kind: kind)] = notification
        return [.post(notification)]
    }

    private mutating func withdraw(_ profileID: ProfileID, _ kind: Kind) -> [Change] {
        live.removeValue(forKey: Key(profileID: profileID, kind: kind)).map { [.withdraw($0.id)] } ?? []
    }

    private mutating func withdrawAll(where matches: (Notification) -> Bool) -> [Change] {
        let gone = live.filter { matches($0.value) }
        for key in gone.keys { live[key] = nil }
        return gone.values.map { .withdraw($0.id) }
    }

    /// Causes that can follow the user's own Cancel or Disconnect.
    private static func followsUserRequest(_ cause: RuntimeFailureCause) -> Bool {
        cause == .userCancelled || cause == .timedOut(.disconnecting)
    }
}

extension ProfileRuntimeState {
    /// The tunnel is up.
    var isConnected: Bool {
        switch self {
        case .connected, .connectedWithPersistenceWarning: true
        default: false
        }
    }
}
