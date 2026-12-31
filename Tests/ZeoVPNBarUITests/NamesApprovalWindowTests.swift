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

    private static func scrollView(in view: NSView) -> NSScrollView? {
        (view as? NSScrollView) ?? view.subviews.lazy.compactMap(scrollView).first
    }

    /// The buttons that a person can reach, by title, where they are on the screen.
    private static func buttons(in element: Any, depth: Int = 0) -> [String: NSRect] {
        guard depth < 40, let item = element as? any NSAccessibilityProtocol else { return [:] }
        var found: [String: NSRect] = [:]
        if item.accessibilityRole() == .button {
            let title = [item.accessibilityLabel(), item.accessibilityTitle()].compactMap { $0 }.first { !$0.isEmpty }
            if let title { found[title] = item.accessibilityFrame() }
        }
        for child in item.accessibilityChildren() ?? [] { found.merge(buttons(in: child, depth: depth + 1)) { first, _ in first } }
        return found
    }

    @Test("the buttons are below the list, inside the window, also when the list is at its end", arguments: [60, 64])
    func buttonsStay(count: Int) async throws {
        let (view, base) = try await Self.window(Self.names(count))
        defer { try? FileManager.default.removeItem(at: base) }
        let host = NSHostingView(rootView: view)
        host.frame = NSRect(origin: .zero, size: host.fittingSize)
        let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        host.layoutSubtreeIfNeeded()
        let list = try #require(Self.scrollView(in: host)), content = try #require(list.documentView)
        // SwiftUI fills the list and its accessibility tree some turns later.
        #expect(await eventually {
            host.layoutSubtreeIfNeeded()
            return content.frame.height > list.contentSize.height && Self.buttons(in: host).count >= 2
        })
        let listFrame = window.convertToScreen(list.convert(list.bounds, to: nil))
        for atEnd in [false, true] {
            if atEnd {
                let end = content.isFlipped ? content.frame.height - list.contentSize.height : 0
                list.contentView.scroll(to: NSPoint(x: 0, y: end))
                list.reflectScrolledClipView(list.contentView)
                host.layoutSubtreeIfNeeded()
                #expect(content.visibleRect.contains(NSPoint(x: 1, y: content.isFlipped ? content.bounds.maxY - 1 : 1)))
            }
            let found = Self.buttons(in: host)
            for title in ["Cancel", NamesApprovalText.approve] {
                let frame = try #require(found[title], "\(title) is missing, found \(found.keys.sorted())")
                #expect(frame.width > 20 && frame.height > 10 && window.frame.contains(frame), "\(title): \(frame)")
                #expect(frame.maxY <= listFrame.minY, "\(title) must be below the list")
            }
        }
    }

    @Test("a list that is too long scrolls, and the window grows no further")
    func scrolls() async throws {
        var heights: [Int: CGFloat] = [:]
        for count in [2, 60, 64] {
            let (view, base) = try await Self.window(Self.names(count))
            defer { try? FileManager.default.removeItem(at: base) }
            let host = NSHostingView(rootView: view)
            host.frame = NSRect(origin: .zero, size: host.fittingSize)
            host.layoutSubtreeIfNeeded()
            heights[count] = host.fittingSize.height
            let scroll = Self.scrollView(in: host)
            guard count > 2 else { #expect(scroll == nil); continue }
            let list = try #require(scroll)
            let content = try #require(list.documentView)
            // SwiftUI fills the list some turns later.
            #expect(await eventually {
                host.layoutSubtreeIfNeeded()
                return content.frame.height > list.contentSize.height + 200
            }, "\(count) names")
            #expect(list.frame.height > 180 && list.frame.height <= 220, "\(count) names")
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
