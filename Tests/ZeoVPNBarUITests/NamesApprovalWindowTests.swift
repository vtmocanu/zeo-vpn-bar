import AppKit
import Foundation
import PrivilegedIPC
import ProfileStore
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// The approval window with a long list: the list scrolls, the buttons stay.
@Suite("Approval window with many names", .timeLimit(.minutes(1)))
@MainActor
struct NamesApprovalWindowTests {
    private struct Service: NamesApprovalService {
        let reading: NamesApprovalReading

        func read(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> NamesApprovalReading { reading }
        func approve(_ proposal: NamesProposal, for profileID: ProfileID, attempt: AttemptID?, answer: NamesAnswerID, through coordinator: RuntimeCoordinator) async -> NamesApprovalAnswer {
            .notCurrent
        }
        func takeBack(for profileID: ProfileID) async -> NamesTakeBackAnswer { .done }
    }

    /// Half from the gateway and half from the profile, as neither may have all.
    private static func names(_ count: Int, added: [String] = [], server: String = "192.0.2.53") throws -> ApprovedNames {
        let own = (0..<(count / 2)).map { "team-\($0).example.com" } + added
        #expect(count - count / 2 <= EngineNetworkMetadata.maximumSplitDNSDomains && own.count <= NetworkPolicy.maximumExtraDomains
            && count + added.count <= DNSApprovalNames.maximumNames)
        return try names(gateway: count - count / 2, own: own, server: server)
    }

    private static func names(gateway: Int, own: [String], server: String) throws -> ApprovedNames {
        ApprovedNames(
            servers: [try #require(IPAddressLiteral(rawValue: server))],
            gatewayNames: try (0..<gateway).map { try #require(DNSDomain(rawValue: "department-\($0).corp.example.com")) },
            addedNames: try own.map { try #require(DNSDomain(rawValue: $0)) },
            gateways: [try VPNEndpoint(host: "vpn.example.com", port: 443)],
            keys: [try #require(ServerPin(rawValue: "pin-sha256:" + Data(repeating: 7, count: 32).base64EncodedString()))]
        )
    }

    private static func window(_ names: ApprovedNames, kept: [ApprovedNames] = []) async throws -> (NamesApprovalView, URL) {
        let h = try await UIHarness.make(profiles: [UIFixtures.profile("Work VPN")], start: false)
        var dependencies = h.model.dependencies
        dependencies.namesApproval = Service(reading: NamesApprovalReading(
            waiting: NamesProposal(token: try #require(DNSProposalDigest(rawValue: String(repeating: "a", count: 64))), names: names,
                                   isInUse: false, reason: kept.isEmpty ? .first : .settings),
            kept: kept.map { KeptNamesApproval(names: $0, term: .until(Date(timeIntervalSince1970: 1_798_700_000))) }))
        let model = AppModel(dependencies: dependencies).ignoringUnresponsiveHelper()
        await model.start()
        let review = NamesApprovalReview(model: model, profile: try #require(model.profiles.first))
        await review.start()
        guard case .asking = review.phase else { throw CocoaError(.featureUnsupported) }
        return (NamesApprovalView(review: review), h.base)
    }

    /// The view at the size it asks for, in a window that is never on the screen.
    private static func laidOut(_ view: some View) -> (NSView, NSWindow) {
        let host = NSHostingView(rootView: view), size = host.fittingSize
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        window.layoutIfNeeded()
        host.layoutSubtreeIfNeeded()
        return (host, window)
    }

    private static func scrollView(in view: NSView) -> NSScrollView? {
        (view as? NSScrollView) ?? view.subviews.lazy.compactMap(scrollView).first
    }

    /// SwiftUI builds the buttons for accessibility only while something reads
    /// the screen, so this looks at the room that is left for them.
    @Test("a long list leaves room below it, also when it is at its end", arguments: [60, 64])
    func roomBelow(count: Int) async throws {
        let (view, base) = try await Self.window(Self.names(count))
        defer { try? FileManager.default.removeItem(at: base) }
        let (host, window) = Self.laidOut(view)
        defer { window.close() }
        let list = try #require(Self.scrollView(in: host)), content = try #require(list.documentView)
        let before = list.convert(list.bounds, to: nil), height = host.fittingSize.height
        #expect(height <= window.frame.height, "asks for \(height), has \(window.frame.height)")
        // The note, the buttons, two spaces and the padding are below it.
        #expect(before.minY > 24 + 20 + 16 + 14 + 16 && before.maxY < window.frame.height)
        let end = content.isFlipped ? content.frame.height - list.contentSize.height : 0
        list.contentView.scroll(to: NSPoint(x: 0, y: end))
        list.reflectScrolledClipView(list.contentView)
        host.layoutSubtreeIfNeeded()
        let last = content.isFlipped ? content.bounds.maxY - 1 : 1
        #expect(content.visibleRect.contains(NSPoint(x: 1, y: last)), "\(content.visibleRect) of \(content.bounds)")
        #expect(list.convert(list.bounds, to: nil) == before && host.fittingSize.height == height)
    }

    @Test("a list that is too long scrolls, and the window grows no further")
    func scrolls() async throws {
        var heights: [Int: CGFloat] = [:]
        for count in [2, 60, 64] {
            let (view, base) = try await Self.window(Self.names(count))
            defer { try? FileManager.default.removeItem(at: base) }
            let (host, window) = Self.laidOut(view)
            defer { window.close() }
            heights[count] = host.fittingSize.height
            let scroll = Self.scrollView(in: host)
            guard count > 2 else { #expect(scroll == nil); continue }
            let list = try #require(scroll)
            let content = try #require(list.documentView)
            #expect(content.frame.height > list.contentSize.height + 200, "\(count) names")
            #expect(list.frame.height > 250 && list.frame.height <= 300, "\(count) names")
        }
        let short = try #require(heights[2]), long = try #require(heights[60])
        #expect(short < long && heights[64] == long && long <= 800, "\(heights)")
    }

    @Test("with a new name, a missing one and a new DNS server the window still fits a small screen")
    func longest() async throws {
        let kept = try Self.names(62, added: ["lab.example.com"], server: "192.0.2.54")
        let (view, base) = try await Self.window(Self.names(62, added: ["dev.example.com"]), kept: [kept])
        defer { try? FileManager.default.removeItem(at: base) }
        let height = NSHostingView(rootView: view).fittingSize.height
        #expect(height <= 800, "\(height)")
        guard renderDirectory != nil else { return }
        for appearance in [NSAppearance.Name.aqua, .darkAqua] { try PopoverRenderTests.write(view, "names-approval-longest", appearance) }
    }

    @Test("pictures of the window", .enabled(if: renderDirectory != nil), arguments: [2, 60])
    func pictures(count: Int) async throws {
        let (view, base) = try await Self.window(Self.names(count))
        defer { try? FileManager.default.removeItem(at: base) }
        for appearance in [NSAppearance.Name.aqua, .darkAqua] { try PopoverRenderTests.write(view, "names-approval-\(count)", appearance) }
    }
}
