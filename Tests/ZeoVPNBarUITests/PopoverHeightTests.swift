import AppKit
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// How small a window may make the popover, and what its list shows then. In
/// the menu bar window the list once had no height at all. The images cannot
/// show that: they are drawn at the height the content would like to have.
@Suite("Popover height")
@MainActor
struct PopoverHeightTests {
    /// The height the content takes when it is offered none, and the list's
    /// scroll view at that height, if it has one. The header is always the same.
    private static func measure(_ rows: [PopoverRowDisplay], content: PopoverDisplay.Content? = nil, pending: String? = nil, question: String? = nil) -> (minimum: CGFloat, scroll: NSScrollView?) {
        let host = NSHostingController(rootView: PopoverContentView(
            display: PopoverDisplay(
                header: MenuBarIconDisplay(storeStatus: .ready, rows: Self.rows(1)).header, content: content ?? .rows(rows), pendingDeletions: pending,
                helper: HelperStatus.ready(activeLeaseCount: 0).title, version: AppVersion.current, canAddProfile: true
            ),
            refusal: { _ in nil }, perform: { _, _ in }, open: { _ in }, quit: {}, quitQuestion: question
        ))
        let minimum = host.sizeThatFits(in: NSSize(width: PopoverContentView.width, height: 0)).height
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: PopoverContentView.width, height: minimum), styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host.view
        window.layoutIfNeeded()
        return (minimum, scrollView(in: host.view))
    }

    private static func scrollView(in view: NSView) -> NSScrollView? {
        (view as? NSScrollView) ?? view.subviews.lazy.compactMap { scrollView(in: $0) }.first
    }

    private static func rows(_ count: Int) -> [PopoverRowDisplay] {
        (0..<count).map { PopoverDisplayTests.row(.disconnected, .connect, name: "VPN \($0)") }
    }

    /// Everything but the list.
    private var frame: CGFloat { Self.measure([]).minimum }

    @Test("every row is visible while the rows fit", arguments: [1, 2, 4])
    func rowsAreVisible(count: Int) {
        let measured = Self.measure(Self.rows(count))
        let list = measured.minimum - frame
        // A row has two lines of text and its padding.
        #expect(list >= CGFloat(count) * 45)
        #expect(list < 440)
        #expect(measured.scroll == nil)
    }

    @Test("many rows take the maximum and scroll")
    func manyRows() throws {
        let measured = Self.measure(Self.rows(30))
        #expect(abs(measured.minimum - frame - 440) <= 1)
        let scroll = try #require(measured.scroll)
        #expect(abs(scroll.frame.height - 440) <= 1)
        #expect(try #require(scroll.documentView).frame.height > 30 * 45)
        // A budget for the whole popover with every optional line, so that it
        // does not grow unnoticed. It does not show that a screen has room.
        #expect(Self.measure(Self.rows(30), pending: "2 deletions still need this Mac's attention").minimum <= 640)
    }

    @Test("a failure whose text wraps makes its row higher")
    func longFailure() {
        let name = "A profile with a name that needs more than one line in the popover"
        let failed = PopoverDisplayTests.row(.failed(.pinMismatch), .connect, name: name)
        #expect(Self.measure([failed]).minimum > Self.measure(Self.rows(1)).minimum)
    }

    @Test("a certificate warning adds its full line to the row")
    func certificateWarning() {
        let warning = ClientIdentityExpiry.expires(inDays: 45, on: Date(timeIntervalSince1970: 1_800_000_000)).warning(in: .gmt)
        #expect(warning != nil)
        let warned = Self.measure([PopoverDisplayTests.row(.disconnected, .connect, name: "VPN 0", warning: warning)])
        // The height of a caption line.
        #expect(warned.minimum - Self.measure(Self.rows(1)).minimum >= 13)
        #expect(warned.scroll == nil)
    }

    #if ZEOVPN_ROUTE_SLICE
    @Test("a row with all three warnings shows each one whole and apart from the others, also with a long name")
    func allWarnings() throws {
        let certificate = try #require(ClientIdentityExpiry.expires(inDays: 41, on: Date(timeIntervalSince1970: 1_800_000_000)).warning(in: .gmt))
        let all = [RouteReportDisplay.partlyLocal, AppModel.silentServers, certificate]
        for name in ["VPN 0", "Work VPN for the northern region, second site"] {
            func height(_ warnings: [String]) -> CGFloat {
                Self.measure([PopoverDisplayTests.row(
                    .connected(PopoverDisplayTests.attempt), .disconnect, name: name,
                    warning: warnings.isEmpty ? nil : warnings.joined(separator: "\n"))]).minimum
            }
            let none = height([])
            let each = all.map { height([$0]) - none }
            #expect(each.allSatisfy { $0 >= 13 })
            // As much as each needs alone, with its distance to the text above.
            #expect(abs(height(all) - none - each.reduce(0, +)) <= 1)
        }
    }
    #endif

    @Test("the question before quitting shows a short text whole and scrolls a long one")
    func quitQuestion() throws {
        let short = Self.measure(Self.rows(1), question: "Quit Zeo VPN Bar? This disconnects Work VPN.")
        #expect(short.scroll == nil)
        let names = (0..<30).map { "A profile with a long name \($0)" }.joined(separator: ", ")
        let long = Self.measure(Self.rows(1), question: "Quit Zeo VPN Bar? This disconnects " + names + ".")
        let scroll = try #require(long.scroll)
        #expect(abs(scroll.frame.height - 96) <= 1)
        #expect(try #require(scroll.documentView).frame.height > 96)
        #expect(long.minimum - short.minimum < 96)
    }

    @Test("without profiles the popover offers to add one")
    func noProfiles() {
        #expect(Self.measure([], content: .empty).minimum - frame >= 60)
    }

    @Test("a warning about unconfirmed route cleanup gets its own line, also when it wraps or the row has other text")
    func routeCleanupWarning() {
        func height(_ state: ProfileRuntimeState, _ warning: String?) -> CGFloat {
            Self.measure([PopoverDisplayTests.row(state, .connect, name: "VPN 0", warning: warning)]).minimum
        }
        let short = "Route cleanup not confirmed", long = short + " (last seen: 2 protection routes)"
        for state in [ProfileRuntimeState.disconnected, .failed(.pinMismatch)] {
            let without = height(state, nil)
            #expect(height(state, short) - without >= 12)
            #expect(height(state, long) >= height(state, short))
            // Twice the text needs more lines, and none of them is cut off.
            #expect(height(state, long + " " + long) > height(state, short))
            // A certificate warning below it keeps its own line.
            #expect(height(state, long + "\nCertificate expires in 45 days") - height(state, long) >= 12)
        }
    }
}
