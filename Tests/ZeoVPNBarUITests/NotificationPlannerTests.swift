import Foundation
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
            #expect(rig.planner.isWanted(id) && rig.planner.profile(of: id) == rig.id)
            rig.apply(quits ? rig.planner.shutDown() : rig.planner.profilesChanged([:]))
            #expect(rig.shown.isEmpty && !rig.planner.isWanted(id) && rig.planner.profile(of: id) == nil)
            // Still on their way when it happened.
            rig.state(.waitingForAuthentication(AttemptID(), Self.password))
            rig.end(attempt)
            let late = AttemptID()
            rig.state(.connecting(late), automatic: true)
            rig.end(late)
            #expect(rig.posts == 1)
        }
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
        ])
    }
}
