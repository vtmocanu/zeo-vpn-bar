import OpenVPNChannel
import PrivilegedIPC
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// What the runner says about the routes of its server, where the user sees it
/// without opening the details.
@Suite("OpenVPN: notices of a connection", .timeLimit(.minutes(1)))
@MainActor
struct OpenVPNNoticeTests {
    private let attempt = AttemptID()

    /// The server's words are shown as text, cleaned and cut.
    @Test func anExclusionThatCannotBeReadIsNamed() {
        let copy = FailureCopy(.exclusionUnreadable(range: "a.example.com\u{202E}\n255.255.255.0"))
        #expect(copy.explanation.contains("a.example.com") && copy.explanation.contains("outside the VPN"))
        #expect(!copy.explanation.contains("\u{202E}") && !copy.explanation.contains("\n"))
        #expect(copy.nextStep?.contains("address") == true)
        #expect(FailureCopy(.exclusionUnreadable(range: String(repeating: "a", count: 600))).explanation.count < 300)
        for range in [nil, "", "\u{202E}"] { #expect(!FailureCopy(.exclusionUnreadable(range: range)).explanation.contains("“")) }
        #expect(!RuntimeText.failure(.exclusionUnreadable(range: "a.example.com")).contains("a.example.com"))
    }

    private func details(_ notes: [OpenVPNNote], attempt: AttemptID? = nil) throws -> RuntimeConnectionDetails {
        var value = RuntimeConnectionDetails(attemptID: attempt ?? self.attempt)
        value.diagnostics = try notes.map { try #require(EngineDiagnosticLine(rawValue: $0.rawValue)) }
        value.metadata = try ConnectionDetailsUITests.metadata(address: "192.0.2.10")
        return value
    }

    @Test func everyNoteIsAValidDiagnosticLine() {
        for note in OpenVPNNote.allCases { #expect(EngineDiagnosticLine(rawValue: note.rawValue) != nil, "\(note)") }
    }

    @Test func theCardAndThePopoverShowThem() throws {
        let details = try details([.allTraffic, .unreadableRoute, .oldCipher])
        let state = ProfileRuntimeState.connected(attempt)
        let notices = AppModel.openVPNNotices(state: state, details: details)
        #expect(notices.count == 2)
        #expect(notices[0].text == "This server wants to carry all your traffic. Zeo does not do that yet.")
        #expect(notices[1].text == "A route of the server could not be read.")
        let card = StatusCardDisplay(state: state, control: .disconnect, details: details, connectionNotices: notices)
        #expect(card.notices == notices)
        let row = PopoverRowDisplay(
            id: ProfileID(), name: "Work VPN", state: state, details: details, control: .disconnect, canRetryCleanup: true,
            connectionNotes: notices.map(\.text))
        #expect(notices.allSatisfy { row.notes.contains($0.text) })
    }

    /// The runner says so. The app does not guess it from the addresses.
    @Test func aServerWithoutOtherRoutesIsSaid() throws {
        let notices = AppModel.openVPNNotices(state: .connected(attempt), details: try details([.allTraffic, .noOtherRoute]))
        #expect(notices.map(\.text) == [
            "This server wants to carry all your traffic. Zeo does not do that yet. Besides the VPN's own network, it sends no route that Zeo can use.",
        ])
    }

    @Test func theWishToBlockOtherTrafficIsSaidOnce() throws {
        let notices = AppModel.openVPNNotices(state: .connected(attempt), details: try details([.blockingLeftOut]))
        #expect(notices.map(\.text) == ["This server asks to block IPv4, IPv6 or DNS outside the VPN. Zeo does not do that."])
    }

    @Test func onlyAConnectionThatIsUpAndItsOwnLinesCount() throws {
        #expect(AppModel.openVPNNotices(state: .connecting(attempt), details: try details([.unreadableRoute])).isEmpty)
        #expect(AppModel.openVPNNotices(state: .disconnected, details: try details([.unreadableRoute])).isEmpty)
        #expect(AppModel.openVPNNotices(
            state: .connected(attempt), details: try details([.unreadableRoute], attempt: AttemptID())).isEmpty)
        #expect(AppModel.openVPNNotices(state: .connected(attempt), details: try details([.oldCipher, .compression])).isEmpty)
    }
}
