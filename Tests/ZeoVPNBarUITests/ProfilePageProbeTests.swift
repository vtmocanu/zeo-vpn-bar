import AppKit
@testable import ProfileStore
import SwiftUI
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #49: a notification is left out only for what is really in sight.
@Suite("Profile page in sight", .timeLimit(.minutes(1)))
@MainActor
struct ProfilePageProbeTests {
    private static let card = NSRect(x: 0, y: 0, width: 300, height: 120)

    @Test("every condition is needed")
    func conditions() {
        typealias C = ProfilePageProbe.Conditions
        let met = C(card: Self.card, visiblePart: Self.card)
        #expect(met.areMet)
        let changes: [(inout C) -> Void] = [
            { $0.appIsActive = false }, { $0.windowIsKey = false }, { $0.windowIsVisible = false }, { $0.hasSheet = true },
            { $0.visiblePart = .zero }, { $0.visiblePart.size.height = 100 }, { $0.card = .zero },
        ]
        for (index, change) in changes.enumerated() {
            var changed = met
            change(&changed)
            #expect(!changed.areMet, "condition \(index)")
        }
    }

    @Test("the page reports its own profile while it is in a window, and nothing in a window that is not in front")
    func page() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let profile = h.model.profiles[0]
        #expect(h.model.profilePage == nil)
        let host = NSHostingView(rootView: ProfileDetailView(model: h.model, profile: profile) {})
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 700), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        host.layoutSubtreeIfNeeded()
        let page = try #require(h.model.profilePage)
        #expect(page.content == .init(profileID: profile.id, state: .disconnected) && page.window === window)
        #expect(page.bounds.height > 20 && page.bounds.width > 300)
        #expect(page.shown == nil && h.model.notifications.visible() == .init())
    }

    @Test("the warning about the certificate counts for its own profile, and only in the current wording")
    func certificateLine() async throws {
        let w = try await ClientCertificateDetailsTests.world(stored: ClientIdentityDetails(name: nil, expires: Date(timeIntervalSince1970: 1_802_088_000)))
        defer { w.cleanUp() }
        let warning = try #require(w.warning)
        #expect(w.model.certificateLine == nil)
        let drawn = CertificateWarningProbe.Content(profileID: w.profile.id, certificate: w.identity, warning: warning)
        #expect(w.model.certificateProfile(onPageOf: drawn) == w.profile.id)
        #expect(w.model.certificateProfile(onPageOf: .init(profileID: w.profile.id, certificate: w.identity, warning: "Client certificate expires today")) == nil)
        #expect(w.model.certificateProfile(onPageOf: .init(profileID: w.profile.id, certificate: ClientIdentityID(), warning: warning)) == nil)
        #expect(w.model.certificateProfile(onPageOf: .init(profileID: ProfileID(), certificate: w.identity, warning: warning)) == nil)

        let host = NSHostingView(rootView: ProfileDetailView(model: w.model, profile: w.profile) {})
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 700), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        host.layoutSubtreeIfNeeded()
        let line = try #require(w.model.certificateLine)
        #expect(line.content == drawn && line.window === window)
        #expect(line.bounds.height > 10 && line.bounds.width > 100)
        #expect(line.shown == nil && w.model.notifications.visible() == .init())
    }

    @Test("the page counts only once it has drawn the current state")
    func prompt() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let (id, attempt) = (h.model.profiles[0].id, AttemptID())
        let (up, asks, ended) = (ProfileRuntimeState.connected(attempt), ProfileRuntimeState.waitingForCredentialAccess(attempt),
                                 ProfileRuntimeState.failed(.engineExited))
        h.model.runtimeStates[id] = up
        #expect(h.model.visible(onPage: .init(profileID: id, state: up)) == .init(connectedProfile: id))
        h.model.runtimeStates[id] = asks
        #expect(h.model.visible(onPage: .init(profileID: id, state: up)) == .init())
        #expect(h.model.visible(onPage: .init(profileID: id, state: asks))
            == .init(prompt: .init(profileID: id, attemptID: attempt, prompt: .lockedKeychain)))
        h.model.runtimeStates[id] = ended
        #expect(h.model.visible(onPage: .init(profileID: id, state: asks)) == .init())
        #expect(h.model.visible(onPage: .init(profileID: id, state: ended)) == .init(endedProfile: id))
    }

    @Test("the end of the retries counts as seen only once the card says why they stopped", arguments: [true, false])
    func reconnectStop(cleaned: Bool) async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let (id, attempt) = (h.model.profiles[0].id, AttemptID())
        #expect(await h.model.setReconnectAutomatically(true, for: id) == nil)
        h.model.reconnect.manualAttemptRequested(id, attempt)
        h.model.reconnect.stateChanged(id, .connected(attempt))
        h.model.reconnect.attemptEnded(id, AttemptEndReport(
            attemptID: attempt, cause: .sessionRejected, connectedFor: .seconds(60), cleanup: .confirmed
        ))
        let stop = try #require(h.model.shownReconnect(id)?.stop)
        let state: ProfileRuntimeState = cleaned ? .disconnected : .failed(.sessionRejected)
        h.model.runtimeStates[id] = state
        #expect(h.model.visible(onPage: .init(profileID: id, state: state)).stoppedProfile == nil)
        #expect(h.model.visible(onPage: .init(profileID: id, state: state, stop: .refused)).stoppedProfile == nil)
        #expect(h.model.visible(onPage: .init(profileID: id, state: .connected(attempt), stop: stop)) == .init())
        #expect(h.model.visible(onPage: .init(profileID: id, state: state, stop: stop))
            == .init(endedProfile: cleaned ? nil : id, stoppedProfile: id))

        let host = NSHostingView(rootView: ProfileDetailView(model: h.model, profile: h.model.profiles[0]) {})
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 700), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        host.layoutSubtreeIfNeeded()
        #expect(h.model.profilePage?.content == .init(profileID: id, state: state, stop: stop))
    }

    @Test("a drop is still posted when its cleanup finishes before the page is judged", arguments: [true, false])
    func cleanupClears(clears: Bool) async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let (id, attempt) = (h.model.profiles[0].id, AttemptID())
        let report = AttemptEndReport(attemptID: attempt, cause: .engineExited, connectedFor: .seconds(60), cleanup: .confirmed)
        let delivery = FakeDelivery()
        delivery.current = .allowed
        var judged = false
        let dispatcher = NotificationDispatcher(delivery: delivery, settle: {
            if clears { h.model.runtimeStates[id] = .disconnected }
            judged = true
        })
        // The page has drawn whatever the model says.
        dispatcher.visible = { h.model.visible(onPage: .init(profileID: id, state: h.model.runtimeStates[id] ?? .disconnected)) }
        dispatcher.handle { planner, _ in planner.profilesChanged([id: "Work VPN"]) }
        h.model.runtimeStates[id] = .connected(attempt)
        dispatcher.handle { $0.stateChanged(id, .connected(attempt), visible: $1) }
        dispatcher.handle { $0.attemptEnded(id, report, visible: $1) }
        h.model.runtimeStates[id] = .cleanupPending(PopoverDisplayTests.lease)
        #expect(await eventually { judged })
        for _ in 0..<20 { await Task.yield() }
        #expect(delivery.shown.count == (clears ? 1 : 0))
    }
}
