import Foundation
import ProfileStore
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #49: which notifications exist, and what they say.
@Suite("Notification planner")
struct NotificationPlannerTests {
    typealias Planner = NotificationPlanner

    /// A planner for one profile, with what is on screen now.
    private struct Rig {
        let id = ProfileID()
        var planner: Planner
        /// Notifications that a perfect system would show.
        var shown: [Planner.Notification] = []
        var posts = 0

        init(settings: Planner.Settings = .init(), name: String = "Work VPN") {
            planner = Planner(settings: settings)
            apply(planner.profilesChanged([id: name]))
        }

        mutating func apply(_ changes: [Planner.Change]) {
            for change in changes {
                switch change {
                case .post(let notification): shown.append(notification); posts += 1
                case .withdraw(let id): shown.removeAll { $0.id == id }
                }
            }
        }

        mutating func state(_ state: ProfileRuntimeState, automatic: Bool = false, visible: Planner.Visible = .init()) {
            if automatic, let attempt = state.attemptID { planner.automaticTryWillStart(id, attempt) }
            apply(planner.stateChanged(id, state, visible: visible))
        }

        mutating func end(
            _ attempt: AttemptID, _ cause: RuntimeFailureCause? = .engineExited, connected: Bool = true,
            visible: Planner.Visible = .init()
        ) {
            let report = AttemptEndReport(
                attemptID: attempt, cause: cause, connectedFor: connected ? .seconds(60) : nil, cleanup: .confirmed
            )
            apply(planner.attemptEnded(id, report, visible: visible))
        }

        var titles: [String] { shown.map(\.text.title) }

        /// The certificate notices to store since the last call.
        mutating func unstored() -> [CertificateNotice] { planner.takeUnstoredCertificates().map(\.notice) }
    }

    private static let slot = CredentialSlotID(rawValue: "password")!
    private static let otherSlot = CredentialSlotID(rawValue: "username")!
    private static let password = AuthenticationPrompt.credentials([slot])

    // MARK: Waiting for the user

    @Test("a prompt posts one notification, which goes when the prompt ends", arguments: [0, 1, 2, 3])
    func promptLifetime(ending: Int) {
        var rig = Rig(), attempt = AttemptID()
        rig.state(.connecting(attempt))
        #expect(rig.shown.isEmpty)
        rig.state(.waitingForAuthentication(attempt, Self.password))
        rig.state(.waitingForAuthentication(attempt, Self.password))
        #expect(rig.titles == ["A VPN needs you"] && rig.posts == 1)
        switch ending {
        case 0: rig.state(.connecting(attempt))
        case 1: rig.state(.disconnecting(attempt))
        case 2: rig.state(.connected(attempt))
        default:
            attempt = AttemptID()
            rig.state(.connecting(attempt))
        }
        #expect(rig.shown.isEmpty)
    }

    @Test("another prompt of the same attempt replaces the notification")
    func promptReplaced() {
        var rig = Rig(), attempt = AttemptID()
        rig.state(.waitingForAuthentication(attempt, Self.password))
        let first = rig.shown.first?.id
        rig.state(.waitingForAuthentication(attempt, .credentials([Self.slot, Self.otherSlot])))
        #expect(rig.shown.count == 1 && rig.shown.first?.id != first && rig.posts == 2)
        // The old one can still be withdrawn late without touching the new one.
        rig.apply([.withdraw(first!)])
        #expect(rig.shown.count == 1)
        attempt = AttemptID()
        rig.state(.waitingForAuthentication(attempt, Self.password))
        #expect(rig.shown.count == 1 && rig.posts == 3)
    }

    @Test("a locked Keychain has its own sentence and goes when it is open")
    func lockedKeychain() {
        var rig = Rig(), attempt = AttemptID()
        rig.state(.waitingForCredentialAccess(attempt))
        #expect(rig.shown.map(\.text.body) == ["Unlock your Keychain to continue connecting."])
        rig.state(.connecting(attempt))
        #expect(rig.shown.isEmpty)
    }

    @Test("a prompt the user is looking at posts nothing; only exactly that prompt counts")
    func visiblePrompt() {
        var rig = Rig(), attempt = AttemptID()
        let looking = Planner.Visible(prompt: .init(profileID: rig.id, attemptID: attempt, prompt: .credentials([Self.slot])))
        rig.state(.waitingForAuthentication(attempt, Self.password), visible: looking)
        rig.state(.waitingForAuthentication(attempt, Self.password))
        #expect(rig.posts == 0)
        rig.state(.waitingForAuthentication(attempt, .credentials([Self.otherSlot])), visible: looking)
        #expect(rig.posts == 1)
        // The page alone does not show the form.
        rig.state(.waitingForAuthentication(AttemptID(), Self.password), visible: .init(endedProfile: rig.id))
        #expect(rig.posts == 2)
    }

    // MARK: Ended

    @Test("a drop and a failed connect are told apart, and stay until the next attempt")
    func ended() {
        var rig = Rig()
        for (connected, title) in [(true, "A VPN disconnected"), (false, "A VPN could not connect")] {
            let attempt = AttemptID()
            rig.state(.connecting(attempt))
            #expect(rig.shown.isEmpty)
            rig.state(.failed(.engineExited))
            rig.end(attempt, connected: connected)
            #expect(rig.titles == [title])
            rig.state(.failed(.engineExited))
            rig.state(.disconnected)
            #expect(rig.titles == [title])
        }
    }

    @Test("nothing for what the user asked for", arguments: [nil, .userCancelled, .timedOut(.disconnecting)] as [RuntimeFailureCause?])
    func userRequest(cause: RuntimeFailureCause?) {
        var rig = Rig(), attempt = AttemptID()
        rig.state(.connected(attempt))
        rig.end(attempt, cause)
        #expect(rig.posts == 0)
        attempt = AttemptID()
        rig.state(.connected(attempt))
        rig.end(attempt)
        #expect(rig.posts == 1)
    }

    @Test("a late report of an older attempt does not count, also after the newer one ended")
    func lateReport() {
        var rig = Rig(), (old, new) = (AttemptID(), AttemptID())
        rig.state(.connected(old))
        rig.state(.connecting(new))
        rig.end(old)
        #expect(rig.posts == 0)
        rig.state(.disconnected)
        rig.end(old)
        #expect(rig.posts == 0)
        rig.end(AttemptID())
        #expect(rig.posts == 0)
    }

    @Test("a failure the user sees on the profile's page posts nothing")
    func visibleFailure() {
        var rig = Rig(), attempt = AttemptID()
        rig.state(.connected(attempt))
        rig.end(attempt, visible: .init(endedProfile: rig.id))
        #expect(rig.posts == 0)
        attempt = AttemptID()
        rig.state(.connected(attempt))
        rig.end(attempt, visible: .init(endedProfile: ProfileID()))
        #expect(rig.posts == 1)
    }

    // MARK: Automatic reconnect

    @Test("one notification for a drop, whatever the retries do, until the VPN is back")
    func retries() {
        var rig = Rig(), attempt = AttemptID()
        rig.state(.connected(attempt))
        rig.end(attempt)
        let first = rig.shown
        #expect(rig.titles == ["A VPN disconnected"])
        for _ in 0..<5 {
            attempt = AttemptID()
            rig.state(.connecting(attempt), automatic: true)
            rig.state(.failed(.gatewayUnreachable))
            rig.end(attempt, .gatewayUnreachable, connected: false)
            #expect(rig.shown == first && rig.posts == 1)
        }
        attempt = AttemptID()
        rig.state(.connecting(attempt), automatic: true)
        rig.state(.connected(attempt), automatic: true)
        #expect(rig.shown.isEmpty)
        // It connected, so this is a new drop.
        rig.end(attempt)
        #expect(rig.titles == ["A VPN disconnected"] && rig.posts == 2)
        // The user's own attempt.
        rig.state(.connecting(AttemptID()))
        #expect(rig.shown.isEmpty)
    }

    /// A drop, and as many failed retries.
    private static func failing(_ rig: inout Rig, retries: Int) {
        var attempt = AttemptID()
        rig.state(.connected(attempt))
        rig.end(attempt)
        for _ in 0..<retries {
            attempt = AttemptID()
            rig.state(.connecting(attempt), automatic: true)
            rig.state(.failed(.gatewayUnreachable))
            rig.end(attempt, .gatewayUnreachable, connected: false)
        }
    }

    @Test("when the retries stop, one notification takes the place of the drop's and alerts again")
    func gaveUp() {
        var rig = Rig()
        Self.failing(&rig, retries: 1)
        let attempt = AttemptID()
        rig.state(.connecting(attempt), automatic: true)
        rig.state(.failed(.sessionRejected))
        // The supervisor hears of the end first.
        rig.apply(rig.planner.reconnectGaveUp(rig.id, visible: .init()))
        rig.end(attempt, .sessionRejected, connected: false)
        #expect(rig.titles == ["A VPN stays disconnected"] && rig.posts == 2)
        #expect(rig.shown.first?.text.body == "Automatic reconnect has stopped. Open Zeo VPN Bar for details.")
        rig.state(.connecting(AttemptID()))
        #expect(rig.shown.isEmpty)
    }

    @Test("giving up when a restored connection drops gives one notification, also without a report")
    func gaveUpAfterConnection() {
        var rig = Rig(), attempt = Self.restored(&rig)
        rig.state(.failed(.sessionRejected))
        rig.apply(rig.planner.reconnectGaveUp(rig.id, visible: .init()))
        rig.end(attempt, .sessionRejected)
        #expect(rig.titles == ["A VPN stays disconnected"] && rig.posts == 2)

        // Another drop, reported first; the stop comes at the next check.
        attempt = AttemptID()
        rig.state(.connected(attempt))
        rig.end(attempt)
        #expect(rig.titles == ["A VPN disconnected"] && rig.posts == 3)
        rig.apply(rig.planner.reconnectGaveUp(rig.id, visible: .init()))
        #expect(rig.titles == ["A VPN stays disconnected"] && rig.posts == 4)
    }

    @Test("giving up posts nothing on the profile's page, with the option off, or for an unknown profile")
    func gaveUpQuietly() {
        var rig = Rig()
        Self.failing(&rig, retries: 1)
        rig.apply(rig.planner.reconnectGaveUp(rig.id, visible: .init(stoppedProfile: rig.id)))
        #expect(rig.shown.isEmpty && rig.posts == 1)
        rig.apply(rig.planner.settingsChanged(.init(ended: false)))
        rig.apply(rig.planner.reconnectGaveUp(rig.id, visible: .init()))
        rig.apply(rig.planner.reconnectGaveUp(ProfileID(), visible: .init()))
        #expect(rig.posts == 1)
    }

    @Test("the failure on the page is not the end of the retries: only that one gives the notification up")
    func gaveUpSeen() throws {
        var rig = Rig()
        Self.failing(&rig, retries: 1)
        rig.apply(rig.planner.reconnectGaveUp(rig.id, visible: .init(endedProfile: rig.id)))
        #expect(rig.titles == ["A VPN stays disconnected"])
        let id = try #require(rig.shown.first?.id)
        var needed = rig.planner.isStillNeeded(id, visible: .init(endedProfile: rig.id))
        #expect(needed)
        needed = rig.planner.isStillNeeded(id, visible: .init(stoppedProfile: rig.id))
        #expect(!needed && !rig.planner.isWanted(id))
    }

    /// A drop, and the retry that connects.
    private static func restored(_ rig: inout Rig) -> AttemptID {
        failing(&rig, retries: 0)
        let attempt = AttemptID()
        rig.state(.connecting(attempt), automatic: true)
        rig.state(.connected(attempt))
        return attempt
    }

    @Test("a restored connection that holds is told once, until it ends")
    func reconnected() {
        var rig = Rig()
        let attempt = Self.restored(&rig)
        #expect(rig.shown.isEmpty && rig.planner.restoredConnection(of: rig.id) == attempt)
        rig.apply(rig.planner.connectionHeld(rig.id, attempt, visible: .init()))
        #expect(rig.titles == ["A VPN reconnected"] && rig.posts == 2)
        rig.apply(rig.planner.connectionHeld(rig.id, attempt, visible: .init()))
        rig.state(.connected(attempt))
        #expect(rig.posts == 2 && rig.planner.restoredConnection(of: rig.id) == nil)
        rig.state(.disconnecting(attempt))
        #expect(rig.shown.isEmpty)
    }

    @Test("a frozen connection that was renewed is told, also one that the user made, but not an older one or one in view")
    func rescued() {
        var rig = Rig()
        let attempt = AttemptID()
        rig.state(.connecting(attempt))
        rig.state(.connected(attempt))
        rig.apply(rig.planner.connectionRescued(rig.id, AttemptID(), visible: .init()))
        rig.apply(rig.planner.connectionRescued(rig.id, attempt, visible: .init(connectedProfile: rig.id)))
        #expect(rig.posts == 0)
        rig.apply(rig.planner.connectionRescued(rig.id, attempt, visible: .init()))
        rig.apply(rig.planner.connectionRescued(rig.id, attempt, visible: .init()))
        #expect(rig.titles == ["A VPN reconnected"] && rig.posts == 2)
        rig.state(.disconnecting(attempt))
        #expect(rig.shown.isEmpty)
    }

    @Test("no word about a connection that dropped, was made by the user or with their help, or is in view")
    func notReconnected() {
        var rig = Rig(), attempt = Self.restored(&rig)
        rig.state(.failed(.engineExited))
        rig.end(attempt)
        rig.apply(rig.planner.connectionHeld(rig.id, attempt, visible: .init()))
        #expect(rig.titles == ["A VPN disconnected"])

        rig = Rig()
        attempt = AttemptID()
        rig.state(.connecting(attempt))
        rig.state(.connected(attempt))
        #expect(rig.planner.restoredConnection(of: rig.id) == nil)

        rig = Rig()
        Self.failing(&rig, retries: 0)
        attempt = AttemptID()
        rig.state(.connecting(attempt), automatic: true)
        rig.state(.waitingForAuthentication(attempt, Self.password))
        rig.state(.connected(attempt))
        #expect(rig.planner.restoredConnection(of: rig.id) == nil)

        rig = Rig()
        attempt = Self.restored(&rig)
        rig.apply(rig.planner.connectionHeld(rig.id, attempt, visible: .init(connectedProfile: rig.id)))
        #expect(rig.posts == 1)

        rig = Rig(settings: .init(reconnected: false))
        attempt = Self.restored(&rig)
        rig.apply(rig.planner.connectionHeld(rig.id, attempt, visible: .init()))
        #expect(rig.posts == 1)
    }

    @Test("a retry that needs the user becomes an ordinary attempt")
    func retryNeedsUser() {
        var rig = Rig(), attempt = AttemptID()
        rig.state(.connected(attempt))
        rig.end(attempt)
        attempt = AttemptID()
        rig.state(.connecting(attempt), automatic: true)
        rig.state(.waitingForAuthentication(attempt, Self.password), automatic: true)
        #expect(rig.titles == ["A VPN needs you"])
        rig.state(.disconnecting(attempt))
        rig.end(attempt, .authenticationRejected, connected: false)
        #expect(rig.titles == ["A VPN could not connect"])
    }

    @Test("only the announced attempt is a retry")
    func retryIdentity() {
        var rig = Rig(), attempt = AttemptID()
        rig.state(.connected(attempt))
        rig.end(attempt)
        rig.planner.automaticTryWillStart(rig.id, AttemptID())
        attempt = AttemptID()
        rig.state(.connecting(attempt))
        #expect(rig.shown.isEmpty)
        rig.end(attempt, connected: false)
        #expect(rig.titles == ["A VPN could not connect"])
    }

    @Test("a notification not shown yet is given up once its reason is on screen")
    func seenMeanwhile() {
        var rig = Rig(), attempt = AttemptID()
        rig.state(.waitingForAuthentication(attempt, Self.password))
        var id = rig.shown[0].id
        var needed = rig.planner.isStillNeeded(id, visible: .init(endedProfile: rig.id))
        #expect(needed)
        let looking = Planner.Visible(prompt: .init(profileID: rig.id, attemptID: attempt, prompt: .credentials([Self.slot])))
        needed = rig.planner.isStillNeeded(id, visible: looking)
        #expect(!needed && !rig.planner.isWanted(id))
        attempt = AttemptID()
        rig.state(.connected(attempt))
        rig.end(attempt)
        id = rig.shown.last!.id
        needed = rig.planner.isStillNeeded(id, visible: .init())
        #expect(needed)
        needed = rig.planner.isStillNeeded(id, visible: .init(endedProfile: rig.id))
        #expect(!needed)
    }

    // MARK: Client certificates

    private static func due(_ stage: CertificateNotice.Stage, _ certificate: ClientIdentityID, isLastDay: Bool = false) -> Planner.DueCertificate {
        .init(notice: .init(certificate: certificate, stage: stage), isLastDay: isLastDay)
    }

    @Test("each stage posts once, a later one replaces it, and the expiry withdraws it")
    func certificateStages() {
        var rig = Rig()
        let certificate = ClientIdentityID()
        rig.apply(rig.planner.certificatesChanged([:], told: []))
        #expect(rig.shown.isEmpty)
        for _ in 0..<2 { rig.apply(rig.planner.certificatesChanged([rig.id: Self.due(.soon, certificate)], told: [])) }
        #expect(rig.titles == ["A VPN's client certificate expires soon"] && rig.posts == 1)
        let soon = rig.shown[0].id
        rig.planner.wasDelivered(soon, true)
        // A hold could still keep it from being seen.
        var unstored = rig.unstored()
        #expect(unstored.isEmpty)
        for _ in 0..<2 { rig.planner.wasShown(soon) }
        for _ in 0..<2 { rig.apply(rig.planner.certificatesChanged([rig.id: Self.due(.withinWeek, certificate)], told: [])) }
        #expect(rig.titles == ["A VPN's client certificate expires within 7 days"] && rig.posts == 2)
        let week = rig.shown[0].id
        rig.planner.wasDelivered(week, true)
        rig.apply(rig.planner.certificatesChanged([rig.id: Self.due(.withinWeek, certificate, isLastDay: true)], told: []))
        #expect(rig.shown.count == 1)
        rig.apply(rig.planner.certificatesChanged([:], told: []))
        #expect(rig.shown.isEmpty && rig.posts == 2)
        // Withdrawn before it was certain that the system had shown it.
        rig.planner.wasShown(week)
        unstored = rig.unstored()
        #expect(unstored.map(\.stage) == [.soon])
        unstored = rig.unstored()
        #expect(unstored.isEmpty)
    }

    @Test("a notice still on its way when the last day begins is given up")
    func certificateLastDay() {
        var rig = Rig()
        let certificate = ClientIdentityID()
        rig.apply(rig.planner.certificatesChanged([rig.id: Self.due(.withinWeek, certificate)], told: []))
        #expect(rig.shown.count == 1)
        for _ in 0..<2 {
            rig.apply(rig.planner.certificatesChanged([rig.id: Self.due(.withinWeek, certificate, isLastDay: true)], told: []))
            #expect(rig.shown.isEmpty && rig.posts == 1)
        }
    }

    @Test("a notice from an earlier run is not repeated; the next stage and another certificate are told")
    func certificateToldBefore() {
        let certificate = ClientIdentityID(), other = ClientIdentityID()
        let cases: [(CertificateNotice.Stage, Planner.DueCertificate, Int)] = [
            (.soon, Self.due(.soon, certificate), 0), (.withinWeek, Self.due(.withinWeek, certificate), 0),
            // The clock went back.
            (.withinWeek, Self.due(.soon, certificate), 0),
            (.soon, Self.due(.withinWeek, certificate), 1), (.withinWeek, Self.due(.soon, other), 1),
            (.soon, Self.due(.withinWeek, certificate, isLastDay: true), 0),
        ]
        for (index, (stage, due, posts)) in cases.enumerated() {
            var rig = Rig()
            let told = Planner.ToldCertificate(profileID: rig.id, notice: .init(certificate: certificate, stage: stage))
            rig.apply(rig.planner.certificatesChanged([rig.id: due], told: [told]))
            #expect(rig.posts == posts, "case \(index)")
            let unstored = rig.unstored()
            #expect(unstored.isEmpty)
        }
    }

    @Test("only a notice that was delivered or seen counts as told")
    func certificateTold() {
        var rig = Rig()
        let due = [rig.id: Self.due(.soon, ClientIdentityID())]
        rig.apply(rig.planner.certificatesChanged(due, told: []))
        // Permission denied, or refused by the system.
        rig.planner.wasDelivered(rig.shown[0].id, false)
        var unstored = rig.unstored()
        #expect(unstored.isEmpty)
        rig.apply(rig.planner.certificatesChanged(due, told: []))
        #expect(rig.posts == 2)
        let id = rig.shown.last!.id
        var needed = rig.planner.isStillNeeded(id, visible: .init(endedProfile: rig.id, certificateProfile: ProfileID()))
        #expect(needed)
        unstored = rig.unstored()
        #expect(unstored.isEmpty)
        needed = rig.planner.isStillNeeded(id, visible: .init(certificateProfile: rig.id))
        #expect(!needed)
        unstored = rig.unstored()
        #expect(unstored == [due[rig.id]!.notice])
        rig.apply(rig.planner.certificatesChanged(due, told: []))
        #expect(rig.posts == 2)
    }

    @Test("turning the option on posts what is due; a replaced certificate withdraws the old notice")
    func certificateSettings() {
        var rig = Rig(settings: .init(certificate: false))
        rig.apply(rig.planner.certificatesChanged([rig.id: Self.due(.soon, ClientIdentityID())], told: []))
        #expect(rig.posts == 0)
        rig.apply(rig.planner.settingsChanged(.init()))
        #expect(rig.shown.count == 1)
        let old = rig.shown[0].id
        rig.apply(rig.planner.certificatesChanged([rig.id: Self.due(.soon, ClientIdentityID())], told: []))
        #expect(rig.shown.count == 1 && rig.shown[0].id != old && !rig.planner.isWanted(old))
        rig.apply(rig.planner.settingsChanged(.init(certificate: false)))
        #expect(rig.shown.isEmpty)
    }

    @Test("a connection neither removes nor repeats a certificate's notice, and a deleted profile or a quit does remove it")
    func certificateBeside() {
        for quits in [true, false] {
            var rig = Rig()
            let attempt = AttemptID(), due = [rig.id: Self.due(.soon, ClientIdentityID())]
            rig.apply(rig.planner.certificatesChanged(due, told: []))
            rig.state(.connected(attempt))
            rig.end(attempt)
            #expect(rig.shown.count == 2)
            rig.apply(quits ? rig.planner.shutDown() : rig.planner.profilesChanged([:]))
            rig.apply(rig.planner.certificatesChanged(due, told: []))
            #expect(rig.shown.isEmpty && rig.posts == 2)
        }
    }

    // MARK: Settings and profiles

    @Test("a kind that is off posts nothing, and turning it off withdraws")
    func kinds() {
        var rig = Rig(settings: .init(needsUser: false, ended: false)), attempt = AttemptID()
        rig.state(.waitingForAuthentication(attempt, Self.password))
        rig.end(attempt, .authenticationRejected)
        #expect(rig.posts == 0)

        rig = Rig()
        attempt = AttemptID()
        rig.state(.connected(attempt))
        rig.end(attempt)
        rig.apply(rig.planner.settingsChanged(.init(needsUser: false)))
        #expect(rig.shown.count == 1)
        rig.apply(rig.planner.settingsChanged(.init(ended: false)))
        #expect(rig.shown.isEmpty)
    }

    @Test("a deleted profile and a quit withdraw everything")
    func withdrawn() {
        for quits in [true, false] {
            var rig = Rig()
            let attempt = AttemptID()
            rig.state(.connected(attempt))
            rig.end(attempt)
            let id = rig.shown[0].id
            #expect(rig.planner.isWanted(id) && rig.planner.destination(of: id) == .profile(rig.id))
            rig.apply(quits ? rig.planner.shutDown() : rig.planner.profilesChanged([:]))
            #expect(rig.shown.isEmpty && !rig.planner.isWanted(id) && rig.planner.destination(of: id) == nil)
            // Still on their way when it happened.
            rig.state(.waitingForAuthentication(AttemptID(), Self.password))
            rig.end(attempt)
            let late = AttemptID()
            rig.state(.connecting(late), automatic: true)
            rig.end(late)
            #expect(rig.posts == 1)
        }
    }

    // MARK: Checks

    private static func failures(_ numbers: UInt64...) -> Set<CheckFailure> {
        Set(numbers.map { CheckFailure(check: CheckID(), result: $0) })
    }

    /// Reports the checks, and lets the system take what is posted.
    private static func report(_ failures: Set<CheckFailure>, to rig: inout Rig) {
        rig.apply(rig.planner.checksChanged(failures))
        takeNewest(&rig)
    }

    private static func takeNewest(_ rig: inout Rig) {
        guard let id = rig.shown.last?.id, rig.planner.isStillNeeded(id, visible: .init()) else { return }
        rig.apply(rig.planner.wasDelivered(id, true))
    }

    @Test("each failing check alerts once, in one notification, which goes with the last")
    func checks() {
        var rig = Rig()
        let first = Self.failures(1), second = Self.failures(2), more = Self.failures(3, 4)
        Self.report(first, to: &rig)
        #expect(rig.titles == ["A check is failing"] && rig.posts == 1)
        #expect(rig.planner.destination(of: rig.shown[0].id) == .checks)
        Self.report(first, to: &rig)
        #expect(rig.posts == 1)
        // The same whether the user dismissed the first one: the app is not told.
        Self.report(first.union(second), to: &rig)
        #expect(rig.titles == ["2 checks are failing"] && rig.posts == 2)
        Self.report(first.union(second).union(more), to: &rig)
        #expect(rig.titles == ["4 checks are failing"] && rig.posts == 3)
        Self.report(more, to: &rig)
        #expect(rig.titles == ["4 checks are failing"] && rig.posts == 3)
        Self.report([], to: &rig)
        #expect(rig.shown.isEmpty && rig.posts == 3)
        Self.report(Self.failures(9), to: &rig)
        #expect(rig.titles == ["A check is failing"] && rig.posts == 4)
    }

    @Test("a failure in full view counts as seen, for that check only")
    func checksInSight() {
        var rig = Rig()
        let first = Self.failures(1), second = Self.failures(2)
        rig.apply(rig.planner.checksChanged(first))
        let id = rig.shown[0].id
        let isNews = rig.planner.isStillNeeded(id, visible: .init(checkFailures: first))
        #expect(!isNews)
        rig.shown = []
        Self.report(first, to: &rig)
        #expect(rig.posts == 1 && rig.shown.isEmpty)
        rig.apply(rig.planner.checksChanged(first.union(second)))
        #expect(rig.titles == ["2 checks are failing"])
        let next = rig.shown[0].id
        let nextIsNews = rig.planner.isStillNeeded(next, visible: .init(checkFailures: first))
        #expect(nextIsNews)
    }

    @Test("one of two failures that is in view counts as seen, also when the system refuses the notification")
    func checksPartlyInSight() {
        var rig = Rig()
        let first = Self.failures(1), second = Self.failures(2)
        rig.apply(rig.planner.checksChanged(first.union(second)))
        let id = rig.shown[0].id
        let isNews = rig.planner.isStillNeeded(id, visible: .init(checkFailures: first))
        #expect(isNews)
        rig.apply(rig.planner.wasDelivered(id, false))
        rig.shown = []
        // The second check recovers, and the first is out of view by now.
        rig.apply(rig.planner.checksChanged(first))
        #expect(rig.shown.isEmpty && rig.posts == 1)
        rig.apply(rig.planner.checksChanged(first.union(second)))
        #expect(rig.titles == ["2 checks are failing"] && rig.posts == 2)
    }

    @Test("the earlier notification stays until the system has taken the new one")
    func checksReplaced() {
        var rig = Rig()
        let first = Self.failures(1), second = Self.failures(2)
        Self.report(first, to: &rig)
        let earlier = rig.shown[0].id
        rig.apply(rig.planner.checksChanged(first.union(second)))
        #expect(rig.shown.count == 2 && rig.planner.isWanted(earlier))
        let refused = rig.shown[1].id
        rig.apply(rig.planner.wasDelivered(refused, false))
        #expect(rig.planner.isWanted(earlier) && !rig.planner.isWanted(refused))
        rig.shown.removeAll { $0.id == refused }
        // The new check recovers before the next try is taken.
        rig.apply(rig.planner.checksChanged(first.union(second)))
        #expect(rig.shown.count == 2)
        rig.apply(rig.planner.checksChanged(first))
        #expect(rig.shown.map(\.id) == [earlier])
        Self.report(first.union(second), to: &rig)
        #expect(rig.titles == ["2 checks are failing"] && !rig.planner.isWanted(earlier))
    }

    @Test("an answer that comes late does not count for a newer failure of the same check")
    func checksLate() {
        var rig = Rig()
        let check = CheckID()
        rig.apply(rig.planner.checksChanged([.init(check: check, result: 1)]))
        let old = rig.shown[0].id
        rig.apply(rig.planner.checksChanged([]))
        rig.apply(rig.planner.checksChanged([.init(check: check, result: 9)]))
        #expect(!rig.planner.isWanted(old) && rig.shown.count == 1)
        rig.apply(rig.planner.wasDelivered(old, true))
        #expect(rig.shown.count == 1 && rig.planner.isWanted(rig.shown[0].id))
        let newest = rig.shown[0].id
        let isNews = rig.planner.isStillNeeded(newest, visible: .init())
        #expect(isNews)
    }

    @Test("the option withdraws and brings back what is news; a quit ends it")
    func checksOption() {
        var rig = Rig()
        let first = Self.failures(1), second = Self.failures(2)
        Self.report(first, to: &rig)
        rig.apply(rig.planner.settingsChanged(.init(checks: false)))
        #expect(rig.shown.isEmpty)
        rig.apply(rig.planner.settingsChanged(.init()))
        #expect(rig.shown.isEmpty && rig.posts == 1, "the user was told")
        rig.apply(rig.planner.settingsChanged(.init(checks: false)))
        Self.report(first.union(second), to: &rig)
        #expect(rig.posts == 1)
        rig.apply(rig.planner.settingsChanged(.init()))
        Self.takeNewest(&rig)
        #expect(rig.titles == ["2 checks are failing"] && rig.posts == 2)
        // It names no profile, so neither names nor profiles matter to it.
        rig.apply(rig.planner.settingsChanged(.init(showsNames: true)))
        rig.apply(rig.planner.settingsChanged(.init()))
        rig.apply(rig.planner.profilesChanged([:]))
        #expect(rig.shown.count == 1)
        rig.apply(rig.planner.shutDown())
        Self.report(first.union(Self.failures(3)), to: &rig)
        #expect(rig.shown.isEmpty && rig.posts == 2)
    }

    // MARK: Text

    @Test("the name appears only when it is allowed, and goes when it no longer is")
    func names() {
        var rig = Rig(settings: .init(showsNames: true), name: "Lab\u{202E}\n")
        let attempt = AttemptID()
        rig.state(.waitingForAuthentication(attempt, Self.password))
        #expect(rig.titles == ["Lab\u{FFFD}\u{FFFD} needs you"])
        rig.apply(rig.planner.settingsChanged(.init(showsNames: false)))
        #expect(rig.shown.isEmpty)
    }

    @Test("each range that a local network takes is told once, and the notification goes when none is left")
    func localRanges() throws {
        var rig = Rig(settings: .init(showsNames: true))
        let first = try #require(IPPrefix(rawValue: "198.51.100.0/24")), second = try #require(IPPrefix(rawValue: "203.0.113.0/24"))
        rig.state(.connected(AttemptID()))
        rig.apply(rig.planner.localRangesChanged(rig.id, []))
        #expect(rig.posts == 0)
        rig.apply(rig.planner.localRangesChanged(rig.id, [first]))
        rig.apply(rig.planner.localRangesChanged(rig.id, [first]))
        #expect(rig.titles == ["Part of Work VPN may go outside it"] && rig.posts == 1)
        rig.apply(rig.planner.localRangesChanged(rig.id, [first, second]))
        #expect(rig.shown.count == 1 && rig.posts == 2)
        // Fewer is no news, and the reason still holds.
        rig.apply(rig.planner.localRangesChanged(rig.id, [second]))
        #expect(rig.shown.count == 1 && rig.posts == 2)
        let id = try #require(rig.shown.first?.id)
        let isStillNeeded = rig.planner.isStillNeeded(id, visible: .init(connectedProfile: rig.id))
        #expect(isStillNeeded)
        rig.apply(rig.planner.localRangesChanged(rig.id, []))
        #expect(rig.shown.isEmpty)
        rig.apply(rig.planner.localRangesChanged(rig.id, [first]))
        #expect(rig.shown.count == 1 && rig.posts == 3)
        rig.apply(rig.planner.settingsChanged(.init(ended: false)))
        #expect(rig.shown.isEmpty)
    }

    @Test("every sentence is one of these")
    func sentences() {
        let all = NotificationText.Reason.allCases.map { reason in
            let text = NotificationText(reason, name: nil)
            return "\(text.title) | \(text.body)"
        }
        #expect(all == [
            "A VPN needs you | Open Zeo VPN Bar to continue signing in.",
            "A VPN needs you | Unlock your Keychain to continue connecting.",
            "A VPN disconnected | Open Zeo VPN Bar for details.",
            "A VPN could not connect | Open Zeo VPN Bar for details.",
            "A VPN stays disconnected | Automatic reconnect has stopped. Open Zeo VPN Bar for details.",
            "A VPN reconnected | Automatic reconnect restored the connection.",
            "A VPN reconnected | Nothing arrived through it any more, so Zeo VPN Bar reconnected it.",
            "A VPN's client certificate expires soon | Open Zeo VPN Bar for details.",
            "A VPN's client certificate expires within 7 days | Open Zeo VPN Bar for details.",
            "Part of a VPN may go outside it | The reason is a local network with the same addresses. Open Zeo VPN Bar for details.",
        ])
        #expect([1, 2, 16].map { NotificationText(failingChecks: $0).title } == ["A check is failing", "2 checks are failing", "16 checks are failing"])
        #expect(NotificationText(failingChecks: 2).body == "Open Zeo VPN Bar for details.")
    }
}
