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
        case staysDisconnected
        case reconnected
        case rescued
        case certificateSoon
        case certificateWithinWeek
        case partlyLocal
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
        // Also true while automatic reconnect tries again.
        case .disconnected:
            title = "\(subject) disconnected"
            body = "Open Zeo VPN Bar for details."
        case .couldNotConnect:
            title = "\(subject) could not connect"
            body = "Open Zeo VPN Bar for details."
        case .staysDisconnected:
            title = "\(subject) stays disconnected"
            body = "Automatic reconnect has stopped. Open Zeo VPN Bar for details."
        case .reconnected:
            title = "\(subject) reconnected"
            body = "Automatic reconnect restored the connection."
        case .rescued:
            title = "\(subject) reconnected"
            body = "Nothing arrived through it any more, so Zeo VPN Bar reconnected it."
        // No number of days that would be wrong tomorrow.
        case .certificateSoon:
            title = "\(subject)'s client certificate expires soon"
            body = "Open Zeo VPN Bar for details."
        case .certificateWithinWeek:
            title = "\(subject)'s client certificate expires within 7 days"
            body = "Open Zeo VPN Bar for details."
        // "May": Zeo sees whose route a range has, not where traffic goes.
        case .partlyLocal:
            title = "Part of \(name == nil ? "a VPN" : subject) may go outside it"
            body = "The reason is a local network with the same addresses. Open Zeo VPN Bar for details."
        }
    }

    /// No check is named: what one tests contains a host or an address.
    init(failingChecks count: Int) {
        title = count == 1 ? "A check is failing" : "\(count) checks are failing"
        body = "Open Zeo VPN Bar for details."
    }
}

/// Decides which notifications exist. It holds at most one per profile and
/// kind, and knows nothing about the system's notification centre: the caller
/// carries out the returned changes, in order. The checks have one of their own
/// for the whole app.
///
/// Every notification has its own identifier, never reused, so withdrawing an
/// old one cannot remove its replacement.
struct NotificationPlanner {
    enum Kind: Hashable, Sendable {
        /// The profile waits for the user. Lives as long as that one prompt.
        case needsUser
        /// An attempt ended with a failure, or automatic reconnect gave up.
        /// Stays until the next attempt.
        case ended
        /// Automatic reconnect restored the connection, or the app renewed one
        /// that was frozen. Stays until it ends.
        case reconnected
        /// The profile's client certificate expires soon. Stays until the
        /// notice does not fit any more.
        case certificate
        /// A local network has some of the VPN's addresses. Stays until none does.
        case partlyLocal
        /// Checks are failing. Stays until none is.
        case checks
    }

    struct Settings: Equatable, Sendable {
        var needsUser = true
        var ended = true
        var reconnected = true
        var certificate = true
        var checks = true
        var showsNames = false

        func allows(_ kind: Kind) -> Bool {
            switch kind {
            case .needsUser: return needsUser
            case .ended, .partlyLocal: return ended
            case .reconnected: return reconnected
            case .certificate: return certificate
            case .checks: return checks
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
        /// The profile whose page shows why automatic reconnect stopped.
        var stoppedProfile: ProfileID?
        /// The profile whose page shows that it is connected.
        var connectedProfile: ProfileID?
        /// The profile whose page shows the current warning about its
        /// certificate.
        var certificateProfile: ProfileID?
        /// The failures whose rows on the Checks page show them.
        var checkFailures: Set<CheckFailure> = []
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
        /// Nil for ``Kind/checks``.
        let profileID: ProfileID?
        let kind: Kind
        let text: NotificationText
        /// Only for ``Kind/certificate``.
        var certificate: CertificateNotice?
        /// Only for ``Kind/ended``: automatic reconnect gave up.
        var isGivingUp = false
        /// Only for ``Kind/checks``: the failures that are news.
        var failures: Set<CheckFailure> = []

        fileprivate func with(id: UUID) -> Notification {
            Notification(id: id, profileID: profileID, kind: kind, text: text, certificate: certificate, isGivingUp: isGivingUp, failures: failures)
        }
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
        /// The attempt whose end made automatic reconnect give up.
        var gaveUpAfter: AttemptID?
        /// The connection that is up, if a quiet retry made it and the user
        /// was not told yet.
        var restored: AttemptID?
        /// The prompt that was handled last, posted or not.
        var prompt: Prompt?
        /// Dropped during the hold and is still down. Counted whatever the settings say.
        var isDownSinceHold = false
        /// The ranges of the current connection that a local network has.
        var localRanges: Set<IPPrefix> = []
    }

    /// How many of the user's VPNs are in trouble during a hold. Numbers only.
    struct Trouble: Equatable, Sendable {
        var needUser = 0
        var disconnected = 0
    }

    private(set) var settings: Settings
    private var records: [ProfileID: Record] = [:]
    /// The profiles that exist, with their names.
    private var names: [ProfileID: String] = [:]
    private var dueCertificates: [ProfileID: DueCertificate] = [:]
    /// The notices the user got, in this run or an earlier one.
    private var toldCertificates: Set<ToldCertificate> = []
    /// Those that the system took, by notification, while a hold could still
    /// keep them from being seen. They are not stored: after a quit now, the
    /// next run tells them.
    private var unconfirmedCertificates: [UUID: ToldCertificate] = [:]
    /// Those that are not stored yet and can be.
    private var unstoredCertificates: [ToldCertificate] = []
    /// The checks that are failing now and have the option to notify.
    private var checkFailures: Set<CheckFailure> = []
    /// Those the user was notified of or had in full view.
    private var toldFailures: Set<CheckFailure> = []
    /// The notification about them that the system took last.
    private var postedChecks: Notification?
    /// It took the place of an earlier one, which is gone.
    private var postedHasReplaced = false
    /// The one on its way, which replaces it once the system took it.
    private var pendingChecks: Notification?
    private var isShutDown = false
    /// See ``holdBegan()``.
    private var isHolding = false
    /// The live ones that the system took.
    private var delivered: Set<UUID> = []
    /// Of those, the ones a hold has removed although their reason may last.
    private var removed: Set<UUID> = []
    /// Of those, the ones the user cannot have seen: the system asked how to
    /// show them only during the hold.
    private var suppressed: Set<UUID> = []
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
            if !record.isQuietRetry {
                changes += withdraw(profileID, .ended)
                record.isDownSinceHold = false
            }
        }
        if !state.isConnected {
            record.restored = nil
            changes += withdraw(profileID, .reconnected)
        } else if record.isQuietRetry {
            record.restored = state.attemptID
        }
        let prompt = Prompt(state)
        if prompt != nil || state.isConnected {
            record.isQuietRetry = false
            record.isDownSinceHold = false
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
              let cause = report.cause, !Self.followsUserRequest(cause) else { return [] }
        if isHolding, report.reachedConnected { records[profileID]?.isDownSinceHold = true }
        // One notification for the first drop, none for each failed retry.
        guard !record.isQuietRetry, record.gaveUpAfter != report.attemptID else { return [] }
        let withdrawn = withdraw(profileID, .ended)
        if visible.endedProfile == profileID { return withdrawn }
        return withdrawn + post(profileID, .ended, report.reachedConnected ? .disconnected : .couldNotConnect)
    }

    /// Call when automatic reconnect gives up after at least one try, before
    /// the end report that made it stop, if there is one. That report then
    /// adds nothing.
    mutating func reconnectGaveUp(_ profileID: ProfileID, visible: Visible) -> [Change] {
        guard isKnown(profileID), let record = records[profileID] else { return [] }
        records[profileID]?.gaveUpAfter = record.newestAttempt
        let withdrawn = withdraw(profileID, .ended)
        if visible.stoppedProfile == profileID { return withdrawn }
        return withdrawn + post(profileID, .ended, .staysDisconnected)
    }

    /// Call whenever the ranges can have changed that a local network took from
    /// the profile's current connection; none without a connection. Each new
    /// one is told, whatever is on screen: no page says it clearly enough.
    mutating func localRangesChanged(_ profileID: ProfileID, _ ranges: Set<IPPrefix>) -> [Change] {
        guard isKnown(profileID) else { return [] }
        let earlier = records[profileID]?.localRanges ?? []
        guard ranges != earlier else { return [] }
        records[profileID, default: Record()].localRanges = ranges
        if ranges.isEmpty { return withdraw(profileID, .partlyLocal) }
        if ranges.isSubset(of: earlier) { return [] }
        return withdraw(profileID, .partlyLocal) + post(profileID, .partlyLocal, .partlyLocal)
    }

    /// The connection to call ``connectionHeld(_:_:visible:)`` for once it has
    /// been up for a while.
    func restoredConnection(of profileID: ProfileID) -> AttemptID? { records[profileID]?.restored }

    /// Call once for a restored connection. Nothing if it ended meanwhile.
    mutating func connectionHeld(_ profileID: ProfileID, _ attemptID: AttemptID, visible: Visible) -> [Change] {
        guard isKnown(profileID), records[profileID]?.restored == attemptID else { return [] }
        records[profileID]?.restored = nil
        return visible.connectedProfile == profileID ? [] : post(profileID, .reconnected, .reconnected)
    }

    /// Call when a frozen connection works again because the app had it renewed.
    mutating func connectionRescued(_ profileID: ProfileID, _ attemptID: AttemptID, visible: Visible) -> [Change] {
        guard isKnown(profileID), records[profileID]?.newestAttempt == attemptID else { return [] }
        let withdrawn = withdraw(profileID, .reconnected)
        return withdrawn + (visible.connectedProfile == profileID ? [] : post(profileID, .reconnected, .rescued))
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

    /// Call whenever the scheduled runs were counted, with the checks that are
    /// failing now and have the option to notify.
    mutating func checksChanged(_ failures: Set<CheckFailure>) -> [Change] {
        checkFailures = failures
        toldFailures.formIntersection(failures)
        return failures.isEmpty ? withdrawChecks() : postUntoldFailures()
    }

    /// Withdraws what the new settings do not allow. A notification that shows
    /// a name goes when names are turned off.
    mutating func settingsChanged(_ new: Settings) -> [Change] {
        let hidesNames = settings.showsNames && !new.showsNames
        settings = new
        return withdrawAll { hidesNames || !new.allows($0.kind) } + (new.checks ? [] : withdrawChecks())
            + postDueCertificates() + postUntoldFailures()
    }

    /// The profiles that exist, with their names. The others are forgotten.
    mutating func profilesChanged(_ profiles: [ProfileID: String]) -> [Change] {
        names = profiles
        records = records.filter { profiles[$0.key] != nil }
        dueCertificates = dueCertificates.filter { profiles[$0.key] != nil }
        return withdrawAll { $0.profileID.flatMap { profiles[$0] } == nil }
    }

    /// For quitting: nothing is left to answer or to open, and nothing that
    /// still happens posts again.
    mutating func shutDown() -> [Change] {
        isShutDown = true
        return withdrawAll { _ in true } + withdrawChecks()
    }

    // MARK: Holding back

    /// From now on the caller posts nothing. All events still count, so that
    /// ``holdEnded()`` knows what is true by then.
    mutating func holdBegan() {
        isHolding = true
        for profileID in records.keys { records[profileID]?.isDownSinceHold = false }
    }

    /// What the system has taken and not been asked to remove.
    var shown: Set<UUID> { delivered.intersection(all.map(\.id)) }

    /// Call when it is certain that the system has removed these for a hold.
    /// They stay here until the end of the hold, so that later events still
    /// count for them. After the hold, returns what has to be told again.
    mutating func wereRemoved(_ ids: Set<UUID>) -> [Change] {
        removed.formUnion(ids.intersection(all.map(\.id)))
        return isHolding ? [] : tellRemovedAgain()
    }

    /// Call when the system asks how to show this one during a hold.
    mutating func wasSuppressed(_ id: UUID) {
        guard isHolding, isWanted(id) else { return }
        suppressed.insert(id)
        if let untold = unconfirmedCertificates.removeValue(forKey: id) { toldCertificates.remove(untold) }
    }

    /// Call when no hold can keep this one from being seen any more: a notice
    /// about a certificate can be stored now, unless it was withdrawn.
    mutating func wasShown(_ id: UUID) {
        guard isWanted(id) else { return }
        if let told = unconfirmedCertificates.removeValue(forKey: id) { unstoredCertificates.append(told) }
    }

    /// Posts each reason that still holds and is not shown, once, with an
    /// identifier of its own: a post that was dropped for the hold may still
    /// go on. Those the system has not answered yet stay as they are, so that
    /// none is shown twice.
    mutating func holdEnded(onTheirWay: Set<UUID> = []) -> [Change] {
        guard isHolding else { return [] }
        isHolding = false
        guard !isShutDown else { return [] }
        var changes = tellRemovedAgain()
        let settled = delivered.union(onTheirWay).union(changes.compactMap { if case .post(let new) = $0 { new.id } else { nil } })
        for (key, notification) in live where !settled.contains(notification.id) {
            live[key] = nil
            // A connection that came back is no news any more; prompts follow.
            if key.kind != .reconnected, key.kind != .needsUser { changes += postAgain(notification, for: key) }
        }
        // Also a prompt that was on screen when the hold began.
        for profileID in records.keys { changes += postOpenPrompt(profileID) }
        if let pendingChecks, !settled.contains(pendingChecks.id) {
            let checks = pendingChecks.with(id: makeID())
            self.pendingChecks = checks
            changes.append(.post(checks))
        }
        return changes
    }

    /// The user had these, so only a prompt that is still open is told again,
    /// and one that the hold kept, or may have kept, from being seen.
    private mutating func tellRemovedAgain() -> [Change] {
        defer { (removed, suppressed) = ([], []) }
        var changes: [Change] = []
        for (key, notification) in live where removed.contains(notification.id) {
            live[key] = nil
            let unconfirmed = unconfirmedCertificates.removeValue(forKey: notification.id)
            if let unconfirmed { toldCertificates.remove(unconfirmed) }
            if key.kind == .needsUser {
                changes += postOpenPrompt(key.profileID)
            } else if suppressed.contains(notification.id) || unconfirmed != nil, key.kind != .reconnected {
                changes += postAgain(notification, for: key)
            }
        }
        if let checks = postedChecks, removed.contains(checks.id) {
            (postedChecks, postedHasReplaced) = (nil, false)
            if suppressed.contains(checks.id) {
                toldFailures.subtract(checks.failures)
                changes += postUntoldFailures()
            }
        }
        return changes
    }

    private mutating func postAgain(_ notification: Notification, for key: Key) -> [Change] {
        let new = notification.with(id: makeID())
        live[key] = new
        return [.post(new)]
    }

    /// Nothing if its notification is there or on its way.
    private mutating func postOpenPrompt(_ profileID: ProfileID) -> [Change] {
        guard isKnown(profileID), live[Key(profileID: profileID, kind: .needsUser)] == nil,
              let prompt = records[profileID]?.prompt else { return [] }
        return post(profileID, .needsUser, prompt == .lockedKeychain ? .lockedKeychain : .signIn)
    }

    /// The VPNs that need the user now, and those that went down during the hold.
    var trouble: Trouble {
        guard isHolding else { return Trouble() }
        let known = records.filter { names[$0.key] != nil }.values
        return Trouble(needUser: known.count { $0.prompt != nil }, disconnected: known.count(where: \.isDownSinceHold))
    }

    // MARK: Questions

    /// Whether the reason for this notification still holds. Posting takes
    /// time, so ask before and after.
    func isWanted(_ id: UUID) -> Bool { all.contains { $0.id == id } }

    /// As ``isWanted(_:)``, for one that was not shown yet: if the user has its
    /// reason on screen by now, it is given up.
    mutating func isStillNeeded(_ id: UUID, visible: Visible) -> Bool {
        if let notification = [pendingChecks, postedChecks].compactMap(\.self).first(where: { $0.id == id }) {
            return isNews(notification, visible: visible)
        }
        guard let (key, notification) = live.first(where: { $0.value.id == id }) else { return false }
        let isVisible = switch key.kind {
        case .needsUser: isShown(records[key.profileID], of: key.profileID, in: visible)
        case .ended: (notification.isGivingUp ? visible.stoppedProfile : visible.endedProfile) == key.profileID
        case .reconnected: visible.connectedProfile == key.profileID
        case .certificate: visible.certificateProfile == key.profileID
        case .partlyLocal, .checks: false
        }
        if isVisible {
            userWasTold(id)
            wasShown(id)
            live[key] = nil
        }
        return !isVisible
    }

    /// Whether the system should only list this one, without an alert: it is not
    /// news any more, but nothing else is left of the one that it replaced.
    func isOnlyListed(_ id: UUID, visible: Visible) -> Bool {
        guard let postedChecks, postedChecks.id == id, postedHasReplaced else { return false }
        return postedChecks.failures.intersection(checkFailures).isSubset(of: visible.checkFailures)
    }

    /// Call when the system took the notification, or when it did not. One that
    /// it refused is given up, so that a later event can post it again. Returns
    /// what a new one has replaced.
    @discardableResult
    mutating func wasDelivered(_ id: UUID, _ accepted: Bool) -> [Change] {
        if let pending = pendingChecks, pending.id == id {
            pendingChecks = nil
            guard accepted else { return [] }
            delivered.insert(id)
            let earlier = postedChecks
            (postedChecks, postedHasReplaced) = (pending, earlier != nil)
            toldFailures.formUnion(pending.failures)
            return earlier.map { [.withdraw($0.id)] } ?? []
        }
        if accepted {
            delivered = shown.union([id])
            userWasTold(id)
        } else if let key = live.first(where: { $0.value.id == id })?.key {
            live[key] = nil
        }
        return []
    }

    /// The notices to store since the last call.
    mutating func takeUnstoredCertificates() -> [ToldCertificate] {
        defer { unstoredCertificates = [] }
        return unstoredCertificates
    }

    /// What to open for a notification that was clicked.
    func destination(of id: UUID) -> WindowRequest? {
        guard let notification = all.first(where: { $0.id == id }) else { return nil }
        return notification.profileID.map { .profile($0) } ?? .checks
    }

    // MARK: Parts

    private var all: [Notification] { Array(live.values) + [pendingChecks, postedChecks].compactMap(\.self) }

    /// Posts if a failure is news. What was posted before stays until the
    /// system has taken the new one.
    private mutating func postUntoldFailures() -> [Change] {
        guard !isShutDown, settings.checks else { return [] }
        let news = checkFailures.subtracting(toldFailures), text = NotificationText(failingChecks: checkFailures.count)
        if let pendingChecks, pendingChecks.failures == news, pendingChecks.text == text { return [] }
        let outdated = pendingChecks
        pendingChecks = news.isEmpty ? nil : Notification(id: makeID(), profileID: nil, kind: .checks, text: text, failures: news)
        return (outdated.map { [.withdraw($0.id)] } ?? []) + (pendingChecks.map { [.post($0)] } ?? [])
    }

    private mutating func withdrawChecks() -> [Change] {
        defer { (pendingChecks, postedChecks) = (nil, nil) }
        return [pendingChecks, postedChecks].compactMap { $0.map { .withdraw($0.id) } }
    }

    /// Whether one of its failures still lasts and the user has not seen it.
    /// If none does, it is given up.
    private mutating func isNews(_ notification: Notification, visible: Visible) -> Bool {
        let current = notification.failures.intersection(checkFailures)
        if postedChecks?.id == notification.id {
            // See ``isOnlyListed(_:visible:)``.
            if postedHasReplaced || !current.isSubset(of: visible.checkFailures) { return true }
            postedChecks = nil
            return false
        }
        // Each one in view counts as seen, whatever becomes of the others.
        toldFailures.formUnion(current.intersection(visible.checkFailures))
        if !current.isSubset(of: toldFailures) { return true }
        pendingChecks = nil
        return false
    }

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
        guard let (key, notification) = live.first(where: { $0.value.id == id }), let notice = notification.certificate else { return }
        let told = ToldCertificate(profileID: key.profileID, notice: notice)
        if toldCertificates.insert(told).inserted { unconfirmedCertificates[id] = told }
    }

    private mutating func post(
        _ profileID: ProfileID, _ kind: Kind, _ reason: NotificationText.Reason, certificate: CertificateNotice? = nil
    ) -> [Change] {
        guard settings.allows(kind) else { return [] }
        let notification = Notification(
            id: makeID(), profileID: profileID, kind: kind,
            text: NotificationText(reason, name: settings.showsNames ? names[profileID] : nil), certificate: certificate,
            isGivingUp: reason == .staysDisconnected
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
    static func followsUserRequest(_ cause: RuntimeFailureCause) -> Bool {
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
