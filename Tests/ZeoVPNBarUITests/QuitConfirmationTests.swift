import AppKit
import Foundation
import SwiftUI
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #49 M2: the menu's Quit asks first while a VPN is connected.
@Suite("Quit confirmation", .timeLimit(.minutes(1)))
@MainActor
struct QuitConfirmationTests {
    @Test("asks only for connected profiles, names them in list order, and only while the setting is on")
    func question() async throws {
        let h = try await UIHarness.make(profiles: ["Work VPN", "Lab", "Staging"].map { try UIFixtures.profile($0) })
        defer { try? FileManager.default.removeItem(at: h.base) }
        let model = h.model
        let ids = model.profiles.map(\.id)
        #expect(model.quitQuestion == nil)
        for state in [ProfileRuntimeState.connecting(AttemptID()), .waitingForCredentialAccess(AttemptID()), .failed(.engineExited)] {
            model.runtimeStates[ids[0]] = state
            #expect(model.quitQuestion == nil)
        }
        model.runtimeStates[ids[2]] = .connected(AttemptID())
        #expect(model.quitQuestion == "Quit Zeo VPN Bar? This disconnects \(model.profiles[2].displayName).")
        model.runtimeStates[ids[0]] = .connectedWithPersistenceWarning(AttemptID(), slots: [:])
        #expect(model.quitQuestion
            == "Quit Zeo VPN Bar? This disconnects \(model.profiles[0].displayName), \(model.profiles[2].displayName).")

        #expect(await model.setAppPreference(.confirmQuitWhileConnected, to: false) == nil)
        #expect(model.quitQuestion == nil)
    }

    @Test("zeovpn quit never waits for the question")
    func toolDoesNotAsk() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        defer { try? FileManager.default.removeItem(at: h.base) }
        h.model.runtimeStates[h.model.profiles[0].id] = .connected(AttemptID())
        #expect(h.model.quitQuestion != nil)
        #expect(h.model.controlQuit().frames == [.quitAccepted])
    }

    private static func connected() async throws -> (h: UIHarness, terminations: Counter) {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        let counter = Counter()
        h.model.terminateApp = { counter.count += 1 }
        h.model.runtimeStates[h.model.profiles[0].id] = .connected(AttemptID())
        return (h, counter)
    }

    /// The sidebar with the page. The question takes its place from it.
    private static func split(in view: NSView) -> NSSplitView? {
        (view as? NSSplitView) ?? view.subviews.lazy.compactMap { split(in: $0) }.first
    }

    @MainActor
    private final class Counter { var count = 0 }

    @Test("Command-Q in the main window asks while a VPN is connected, and otherwise quits at once")
    func appMenu() async throws {
        let (h, terminations) = try await Self.connected()
        defer { try? FileManager.default.removeItem(at: h.base) }
        #expect(!h.model.quitFromAppMenu(sheetIsOpen: true))
        #expect(!h.model.asksToQuit && terminations.count == 0)
        // Again and again: still only asked.
        for _ in 0..<2 { #expect(h.model.quitFromAppMenu(sheetIsOpen: false)) }
        #expect(h.model.asksToQuit && h.model.opensMainWindow && terminations.count == 0)

        h.model.asksToQuit = false
        h.model.runtimeStates[h.model.profiles[0].id] = .disconnected
        #expect(h.model.quitFromAppMenu(sheetIsOpen: false))
        #expect(!h.model.asksToQuit && terminations.count == 1)
    }

    @Test("the question adds nothing that can hold up a logout, a restart or a shutdown: no dialog and no delegate that answers for the app")
    func systemQuit() async throws {
        #expect(!AppDelegate.instancesRespond(to: #selector(NSApplicationDelegate.applicationShouldTerminate(_:))))
        let (h, _) = try await Self.connected()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let host = NSHostingView(rootView: MainWindowView(model: h.model))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 680, height: 440), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        host.layoutSubtreeIfNeeded()
        let before = try #require(Self.split(in: host)).frame.height
        #expect(h.model.quitFromAppMenu(sheetIsOpen: false))
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return (Self.split(in: host)?.frame.height ?? before) < before - 40 })
        #expect(window.attachedSheet == nil && NSApp?.modalWindow == nil)
        #expect(host.fittingSize.height <= 440 + 40, "the question must fit in the smallest window")
    }

    @Test("zeovpn quit is accepted while the question is open")
    func toolDuringQuestion() async throws {
        let (h, terminations) = try await Self.connected()
        defer { try? FileManager.default.removeItem(at: h.base) }
        #expect(h.model.quitFromAppMenu(sheetIsOpen: false))
        let answer = h.model.controlQuit()
        #expect(answer.frames == [.quitAccepted])
        answer.unsubscribe?()
        #expect(await eventually { terminations.count == 1 })
    }

    @Test("the question goes when the last VPN disconnects")
    func questionEnds() async throws {
        let (h, _) = try await Self.connected()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let host = NSHostingView(rootView: MainWindowView(model: h.model))
        host.frame = NSRect(x: 0, y: 0, width: 680, height: 440)
        host.layoutSubtreeIfNeeded()
        #expect(h.model.quitFromAppMenu(sheetIsOpen: false))
        host.layoutSubtreeIfNeeded()
        h.model.runtimeStates[h.model.profiles[0].id] = .disconnected
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return !h.model.asksToQuit })
    }

    @Test("main window image", .enabled(if: renderDirectory != nil))
    func image() async throws {
        let (h, _) = try await Self.connected()
        defer { try? FileManager.default.removeItem(at: h.base) }
        try await MainWindowRenderTests.writeWindow(MainWindowView(model: h.model), "window-quit", size: NSSize(width: 680, height: 440),
                                                    prepare: { _ = h.model.quitFromAppMenu(sheetIsOpen: false) })
    }
}
