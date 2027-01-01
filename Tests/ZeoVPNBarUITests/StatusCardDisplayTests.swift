import AppKit
import Foundation
import ProfileStore
import SwiftUI
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #42: the status card, the failure copy and the sidebar's selection.
@Suite("Status card display", .timeLimit(.minutes(1)))
@MainActor
struct StatusCardDisplayTests {
    typealias Card = StatusCardDisplay
    typealias T = PopoverDisplayTests

    static func card(
        _ state: ProfileRuntimeState, _ control: ConnectControl, reconnecting: Bool = false,
        reconnect: ReconnectStatus? = nil, message: UIMessage? = nil, offersReplacement: Bool = false
    ) throws -> Card {
        Card(state: state, control: control, details: try T.details(reconnecting: reconnecting), reconnect: reconnect,
             message: message, offersReplacement: offersReplacement)
    }

    static func texts(_ card: Card) -> [String] { [card.title] + card.body + card.notices.map(\.text) }

    // MARK: States

    @Test("every runtime state has its tone, title and actions")
    func states() throws {
        let form = try GatewayChallengeUITests.form()
        let a = T.attempt
        let cases: [(ProfileRuntimeState, ConnectControl, Card.Tone, String, [Card.Action])] = [
            (.disconnected, .connect, .neutral, "Disconnected", [.connect]),
            (.connecting(a), .cancel, .working, "Connecting", [.cancel]),
            // The credential prompt has the only Cancel, the server's question keeps both.
            (.waitingForAuthentication(a, .credentials([T.slot])), .cancel, .needsUser, "Needs credentials", []),
            (.waitingForAuthentication(a, .engineChallenge(form)), .cancel, .needsUser, "Server asks a question", [.cancel]),
            (.waitingForCredentialAccess(a), .cancel, .needsUser, "Waiting for the Keychain", [.retryCredentialAccess, .cancel]),
            (.finalizingCredentials(a), .cancel, .working, "Finishing sign-in", [.cancel]),
            (.connected(a), .disconnect, .good, "Connected", [.disconnect]),
            (.connectedWithPersistenceWarning(a, slots: [T.slot: -25308]), .disconnect, .good, "Connected", [.disconnect]),
            (.disconnecting(a), .unavailable(.busy), .neutral, "Disconnecting", []),
            (.cleanupPending(T.lease), .connect, .needsUser, "Cleanup not finished", [.connect]),
            (.cleanupPending(T.deletion), .unavailable(.deletionPending), .needsUser, "Cleanup not finished", []),
            (.failed(.userCancelled), .connect, .neutral, "Cancelled", [.connect]),
            (.failed(.gatewayUnreachable), .connect, .bad, "Connection failed", [.tryAgain]),
        ]
        for (state, control, tone, title, actions) in cases {
            let card = try Self.card(state, control)
            #expect(card.tone == tone, "\(title)")
            #expect(card.title == title)
            #expect(card.actions == actions, "\(title)")
            #expect(card.mark == ProfileStatusDisplay(state, isReconnecting: false).mark, "\(title)")
            #expect(!card.titleFollowsRetry)
        }
    }

    @Test("a locked Keychain is not called a wrong password")
    func keychain() throws {
        let card = try Self.card(.waitingForCredentialAccess(T.attempt), .cancel)
        #expect(card.actions.map(\.title) == ["Try again", "Cancel"])
        #expect(card.body.joined().contains("does not mean that the credential is wrong"))
    }

    @Test("a dropped tunnel shows Reconnecting only for its own attempt, and keeps Retry Save")
    func engineReconnect() throws {
        let saved = ProfileRuntimeState.connectedWithPersistenceWarning(T.attempt, slots: [T.slot: -25308])
        for state in [ProfileRuntimeState.connected(T.attempt), saved] {
            let card = try Self.card(state, .disconnect, reconnecting: true)
            #expect(card.title == "Reconnecting")
            #expect(card.mark == .recovering)
            #expect(card.actions == [.disconnect])
        }
        #expect(try Self.card(saved, .disconnect, reconnecting: true).notices.map(\.action) == [.retrySave])
        #expect(try Self.card(saved, .disconnect).notices.map(\.action) == [.retrySave])
        #expect(try Self.card(.connected(AttemptID()), .disconnect, reconnecting: true).title == "Connected")
    }

    // MARK: Unavailable

    @Test("without Connect the card gives the reason and no way to connect")
    func unavailable() throws {
        let missing = try Self.card(.disconnected, .notInstalled(.openVPN))
        #expect(missing.title == "Can't connect: OpenVPN engine not installed")
        #expect(missing.body == ["The OpenVPN engine is not installed in this build, so this profile cannot connect."])
        #expect(missing.actions == [])
        for reason in T.reasons {
            let card = try Self.card(.disconnected, .unavailable(reason))
            #expect(card.body == [reason.text])
            #expect(card.actions == [])
            #expect(card.title == ([.checkingSettings, .busy].contains(reason) ? "Disconnected" : "Can't connect yet"))
            for state in [ProfileRuntimeState.failed(.pinMismatch), .cleanupPending(T.lease)] {
                let ended = try Self.card(state, .unavailable(reason))
                // The page has the button itself, so its text is shorter.
                let isOwn = reason == .ownCleanupOpen && state == .cleanupPending(T.lease)
                #expect(ended.body.last == (isOwn ? CleanupHold.onPage + " " + CleanupHold.thenConnect : reason.text))
                #expect(ended.actions == [])
            }
        }
    }

    // MARK: Automatic reconnect

    @Test("a waiting retry shows the failure with Cancel, and Connect only when it is available")
    func waitingRetry() throws {
        let waiting = ReconnectStatus.waiting(number: 2, next: .now)
        for state in [ProfileRuntimeState.failed(.gatewayUnreachable), .disconnected] {
            let card = try Self.card(state, .connect, reconnect: waiting)
            #expect(card.title == "Reconnecting, try 2 of 5")
            #expect(card.titleFollowsRetry)
            #expect(card.tone == .working)
            #expect(card.actions == [.cancelReconnect, .connect])
            #expect(try Self.card(state, .unavailable(.helperNotReady), reconnect: waiting).actions == [.cancelReconnect])
        }
        let failed = try Self.card(.failed(.gatewayUnreachable), .unavailable(.helperNotReady), reconnect: waiting)
        #expect(failed.body == ["The gateway could not be reached.", ConnectUnavailableReason.helperNotReady.text])
        #expect(Card.Action.cancelReconnect.accessibilityLabel == "Cancel reconnecting")
    }

    @Test("a running retry offers one Cancel, also before it is an attempt")
    func runningRetry() throws {
        let trying = ReconnectStatus.trying(number: 1)
        #expect(try Self.card(.failed(.gatewayUnreachable), .connect, reconnect: trying).actions == [.cancelReconnect])
        let attempt = try Self.card(.connecting(T.attempt), .cancel, reconnect: trying)
        #expect(attempt.title == "Reconnecting, try 1 of 5")
        #expect(attempt.actions == [.cancel])
        // The state wins once it says more than the retry.
        #expect(try Self.card(.connected(T.attempt), .disconnect, reconnect: trying).title == "Connected")
    }

    @Test("a stopped retry says why, and Try again stays")
    func stoppedRetry() throws {
        let stop = ReconnectStop.policy(.triesUsed)
        let card = try Self.card(.failed(.gatewayUnreachable), .connect, reconnect: .stopped(stop))
        #expect(card.title == "Connection failed")
        #expect(card.actions == [.tryAgain])
        #expect(card.notices == [.init(kind: .note, text: ReconnectText.note(stop))])
    }

    // MARK: Messages and replacement

    @Test("a refused action is shown once")
    func message() throws {
        #expect(try Self.card(.disconnected, .connect, message: .unexpected).notices == [.init(kind: .error, text: UIMessage.unexpected.text)])
        let same = try Self.card(.disconnected, .unavailable(.checkingSettings), message: .connectUnavailable(.checkingSettings))
        #expect(same.notices == [])
    }

    @Test("Replace comes first after a rejected sign-in, and only when the model offers it")
    func replacement() throws {
        let rejected = ProfileRuntimeState.failed(.authenticationRejected)
        let offered = try Self.card(rejected, .connect, offersReplacement: true)
        #expect(offered.title == "Sign-in rejected")
        #expect(offered.actions == [.replaceSavedCredential, .tryAgain])
        #expect(offered.body.joined().contains("saved credential"))
        let other = try Self.card(rejected, .connect)
        #expect(other.actions == [.tryAgain])
        #expect(!other.body.joined().contains("saved"))
    }

    @Test("a certificate that did not open is about its passphrase, not about the sign-in or the server")
    func certificatePassphrase() throws {
        let failed = ProfileRuntimeState.failed(.certificatePassphrase)
        let offered = try Self.card(failed, .connect, offersReplacement: true)
        #expect(offered.actions == [.replaceSavedCredential, .tryAgain])
        #expect(offered.body == [
            "The passphrase does not open this profile's client certificate.",
            "Replace the saved passphrase. If it is right, the file may be damaged: import the certificate again.",
        ])
        let other = try Self.card(failed, .connect)
        #expect(other.title == "Connection failed" && other.actions == [.tryAgain])
        #expect(other.body.last?.hasPrefix("Check the certificate passphrase, then try again.") == true)
    }

    // MARK: Failure copy

    @Test("only a rejected sign-in and a cancel have a title of their own")
    func failureTitles() {
        for cause in T.failures {
            let copy = FailureCopy(cause)
            #expect(copy.title == (cause == .authenticationRejected ? "Sign-in rejected" : "Connection failed"))
            #expect(!copy.explanation.isEmpty)
        }
        #expect(FailureCopy(.userCancelled).title == "Cancelled")
        #expect(Set(T.failures.map { FailureCopy($0).explanation }).count >= T.failures.count - 1)
    }

    @Test("a server key mismatch names the pin check and a safe next step")
    func pinMismatch() throws {
        let card = try Self.card(.failed(.pinMismatch), .connect)
        #expect(card.body == [
            "The server's public key failed this profile's pin check, so this attempt was stopped.",
            "Verify the full public-key pin with your VPN administrator before changing it.",
        ])
        #expect(card.actions == [.tryAgain])
        let offered = Card(state: .failed(.pinMismatch), control: .connect, offersKeyReview: true)
        #expect(offered.actions == [.reviewServerKey, .tryAgain])
        #expect(offered.body.last == "The server may have a new key. Review it before you connect again.")
        #expect(Card(state: .failed(.gatewayUnreachable), control: .connect, offersKeyReview: true).actions == [.tryAgain])
    }

    // MARK: Selection

    @Test("the selection follows a deleted profile to its pending deletion and to nothing else")
    func selection() {
        let a = ProfileID(), b = ProfileID()
        #expect(SidebarItem.settled(.profile(a), profiles: [b], pending: [a]) == .pendingDeletion(a))
        // Cleaned up already, or the pending cleanup has finished.
        #expect(SidebarItem.settled(.profile(a), profiles: [b], pending: []) == nil)
        #expect(SidebarItem.settled(.pendingDeletion(a), profiles: [b], pending: []) == nil)
        // Still listed, or another selection: nothing moves.
        #expect(SidebarItem.settled(.profile(a), profiles: [a, b], pending: [a]) == .profile(a))
        #expect(SidebarItem.settled(.profile(b), profiles: [b], pending: [a]) == .profile(b))
        #expect(SidebarItem.settled(.pendingDeletion(a), profiles: [b], pending: [a]) == .pendingDeletion(a))
        #expect(SidebarItem.settled(nil, profiles: [b], pending: [a]) == nil)
        #expect(SidebarItem.settled(.helper, profiles: [], pending: []) == .helper)
        #expect(SidebarItem.settled(.checks, profiles: [], pending: []) == .checks)
        #expect(SidebarItem.settled(.settings, profiles: [], pending: []) == .settings)
        #expect(SidebarItem.chosen(.helper, over: .profile(a), profiles: [a]) == .helper)
        // The list clearing a row that went away is not the user's choice.
        #expect(SidebarItem.chosen(nil, over: .profile(a), profiles: [b]) == .profile(a))
        #expect(SidebarItem.chosen(nil, over: .profile(b), profiles: [b]) == nil)
        #expect(SidebarItem.chosen(.profile(b), over: .profile(a), profiles: [b]) == .profile(b))
    }

    @Test("a delete settles the sidebar once its pending deletion was looked for")
    func deleteSettles() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        await h.model.reloadCleanupLists()
        #expect(h.model.settledSidebar == SettledSidebar(profiles: [a.id], pending: []))
        await h.model.deleteProfile(a.id)
        #expect(h.model.settledSidebar == SettledSidebar(profiles: [], pending: h.model.pendingDeletions.map(\.id)))
    }

    @Test("an older read of the pending deletions changes neither the list nor the selection")
    func staleReads() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        let model = h.model
        let row = PendingDeletion(id: a.id, name: a.displayName, steps: [PendingCleanupStep(kind: .helperLease, status: .pending)])
        await model.reloadCleanupLists()
        let before = model.settledSidebar

        // Began before the delete, ends after the profiles were read again.
        let old = model.beginCleanupRead()
        model.profiles = []
        #expect(!model.showPendingDeletions([], from: old))
        #expect(model.settledSidebar == before)

        // The delete's own read finds the row; the older one ends after it.
        let new = model.beginCleanupRead()
        #expect(model.showPendingDeletions([row], from: new))
        #expect(!model.showPendingDeletions([], from: old))
        #expect(model.pendingDeletions == [row])
        #expect(model.settledSidebar == SettledSidebar(profiles: [], pending: [a.id]))

        // The same profiles, and the cleanup finished between two reads.
        let first = model.beginCleanupRead()
        let second = model.beginCleanupRead()
        #expect(model.showPendingDeletions([], from: second))
        #expect(!model.showPendingDeletions([row], from: first))
        #expect(model.pendingDeletions.isEmpty)
        #expect(model.settledSidebar == SettledSidebar(profiles: [], pending: []))
    }

    @Test("each cleanup step's symbol matches its status")
    func outcomes() {
        func outcome(_ status: CleanupStepStatus) -> PendingCleanupStep.Outcome {
            PendingCleanupStep(kind: .helperLease, status: status).outcome
        }
        #expect(outcome(.completed) == .done)
        #expect(outcome(.pending) == .pending)
        #expect(outcome(.failed(retryable: true, code: 1)) == .failed)
        #expect(outcome(.failed(retryable: false, code: 6)) == .failed)
    }

    @Test("the line under the name gives engine, protocol and servers")
    func summary() throws {
        func profile(_ count: Int, _ settings: OpenConnectSettings? = nil) throws -> VPNProfile {
            try VPNProfile(
                displayName: "Profile A", backend: .openConnect,
                endpoints: try (0..<count).map { try VPNEndpoint(host: "vpn-\($0).example.com", port: 443 + $0) },
                backendExtension: settings.map { .openConnect($0) }
            )
        }
        let pin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
        let gateway = try OpenConnectSettings(
            engineProtocol: .globalProtect, gpEntry: .gateway, authGroup: nil, username: nil, serverPins: [pin], clientIdentityID: nil
        )
        #expect(ProfileSummary.text(try profile(1)) == "OpenConnect · vpn-0.example.com:443")
        #expect(ProfileSummary.text(try profile(2, gateway)) == "OpenConnect · GlobalProtect gateway · vpn-0.example.com:443 and 1 backup")
        #expect(ProfileSummary.text(try profile(3)) == "OpenConnect · vpn-0.example.com:443 and 2 backups")
    }

    @Test("the card builds in every tone, with prompts and notices")
    func builds() throws {
        let cards = [
            try Self.card(.disconnected, .connect, message: .unexpected),
            try Self.card(.connecting(T.attempt), .cancel, reconnect: .trying(number: 1)),
            try Self.card(.waitingForCredentialAccess(T.attempt), .cancel),
            try Self.card(.connectedWithPersistenceWarning(T.attempt, slots: [T.slot: -25308]), .disconnect, reconnecting: true),
            try Self.card(.failed(.authenticationRejected), .connect, offersReplacement: true),
        ]
        #expect(Set(cards.map(\.tone)).count == Card.Tone.allCases.count)
        for card in cards {
            let host = NSHostingView(rootView: StatusCardView(display: card, perform: { _ in }, retryTitle: { Text("Retry") }, content: {}))
            host.layoutSubtreeIfNeeded()
            #expect(host.fittingSize.height > 0)
        }
    }
}
