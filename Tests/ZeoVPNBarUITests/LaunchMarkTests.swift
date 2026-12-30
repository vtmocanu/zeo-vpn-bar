import AppControl
import CoreServices
import Foundation
import Testing
@testable import ZeoVPNBarUI

/// That macOS sends the mark at a login, and only then, needs a real login.
@Suite("Launch mark")
@MainActor
struct LaunchMarkTests {
    private static func event(_ id: Int, property: Int? = nil) -> NSAppleEventDescriptor {
        let event = NSAppleEventDescriptor(
            eventClass: AEEventClass(kCoreEventClass), eventID: AEEventID(id), targetDescriptor: nil,
            returnID: AEReturnID(kAutoGenerateReturnID), transactionID: AETransactionID(kAnyTransactionID))
        if let property {
            event.setParam(NSAppleEventDescriptor(enumCode: OSType(property)), forKeyword: AEKeyword(keyAEPropData))
        }
        return event
    }

    @Test("only the open event with the login item's mark is a login; without an open event nothing is known")
    func mark() {
        #expect(LaunchMark.openedAtLogin(Self.event(kAEOpenApplication, property: keyAELaunchedAsLogInItem)) == true)
        #expect(LaunchMark.openedAtLogin(Self.event(kAEOpenApplication)) == false)
        #expect(LaunchMark.openedAtLogin(Self.event(kAEOpenApplication, property: keyAELaunchedAsServiceItem)) == false)
        #expect(LaunchMark.openedAtLogin(Self.event(kAEReopenApplication, property: keyAELaunchedAsLogInItem)) == nil)
        #expect(LaunchMark.openedAtLogin(nil) == nil)
    }

    @Test("the status answer has the mark as the app saw it, and starts nothing", arguments: [nil, false, true])
    func status(mark: Bool?) async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile(UIFixtures.nameA)])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let states = h.model.runtimeStates
        h.model.openedAtLogin = mark
        let answer = h.model.controlAnswer(ControlRequest(operation: .status))
        guard case .statusBegin(let app, _)? = answer.frames.first else {
            Issue.record("no status")
            return
        }
        #expect(app.openedAtLogin == mark)
        #expect(h.model.runtimeStates == states)
    }
}
