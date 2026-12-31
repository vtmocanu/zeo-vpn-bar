import HelperClient
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #51: what the Helper page says for every helper status.
@Suite("Helper page display")
struct HelperPageDisplayTests {
    typealias Page = HelperPageDisplay

    struct Expected: Sendable {
        let status: HelperStatus
        let tone: StatusCardDisplay.Tone
        let title: String
        let actions: [HelperAction]
    }

    static let every: [Expected] = [
        .init(status: .ready(activeLeaseCount: 1), tone: .good, title: "Ready", actions: [.removeHelper]),
        .init(status: .notInstalled, tone: .neutral, title: "Not installed", actions: [.installHelper]),
        .init(status: .approvalRequired, tone: .needsUser, title: "Waiting for your approval", actions: [.openSystemSettings, .checkAgain]),
        .init(status: .paused, tone: .neutral, title: "Paused", actions: [.resumeHelper, .removeHelper]),
        .init(status: .notResponding, tone: .neutral, title: "Not responding", actions: [.openSystemSettings, .checkAgain]),
        .init(status: .incompatible, tone: .neutral, title: "Incompatible", actions: [.openSystemSettings, .checkAgain]),
        .init(status: .outdated(activeLeaseCount: 1), tone: .neutral, title: "Incompatible", actions: [.openSystemSettings, .checkAgain, .removeHelper]),
        .init(status: .unreachableOrUntrusted, tone: .neutral, title: "Unreachable or untrusted", actions: [.openSystemSettings, .checkAgain]),
        .init(status: .unavailable, tone: .neutral, title: "Unavailable", actions: [.checkAgain]),
        .init(status: .notIncludedInThisBuild, tone: .neutral, title: "Not included in this build", actions: []),
        .init(status: .removing, tone: .working, title: "Removing", actions: []),
        .init(status: .removalIncomplete(profiles: []), tone: .bad, title: "Removal did not finish", actions: [.retryRemoval, .removeAnyway]),
        .init(status: .removalNeedsAttention(.retryLimitReached), tone: .neutral, title: "Removal needs attention", actions: [.resumeHelper, .checkAgain]),
        .init(status: .removalNeedsAttention(.permanentCleanupFailure), tone: .neutral, title: "Removal needs attention", actions: [.resumeHelper, .checkAgain]),
        .init(status: .removalNeedsAttention(.manualRecovery), tone: .neutral, title: "Removal needs attention", actions: [.resumeHelper, .checkAgain]),
    ]

    @Test("every status has its tone and title, and exactly its own actions", arguments: every)
    func statuses(expected: Expected) {
        let page = Page(status: expected.status)
        #expect(page.tone == expected.tone)
        #expect(page.title == expected.title)
        #expect(page.actions == expected.actions)
        #expect(page.actions == expected.status.actions)
        #expect(!page.body.isEmpty)
        #expect(!page.sidebar.isEmpty)
        #expect(page.note == nil)
    }

    @Test("only a step that moves the helper on is the main button, and never a removal", arguments: every)
    func leading(expected: Expected) {
        let leading = Page(status: expected.status).leading
        switch expected.status {
        case .notInstalled: #expect(leading == .installHelper)
        case .approvalRequired: #expect(leading == .openSystemSettings)
        case .paused, .removalNeedsAttention: #expect(leading == .resumeHelper)
        case .removalIncomplete: #expect(leading == .retryRemoval)
        default: #expect(leading == nil)
        }
        if let leading { #expect(expected.actions.contains(leading)) }
    }

    @Test("ready says how many leases the helper holds", arguments: [
        (0, "Holding no leases."), (1, "Holding 1 lease."), (2, "Holding 2 leases."),
    ] as [(UInt16, String)])
    func leases(count: UInt16, text: String) {
        #expect(Page(status: .ready(activeLeaseCount: count)).body == text)
    }

    @Test("an incomplete removal names its profiles")
    func leaseRecords() {
        let named = Page(status: .removalIncomplete(profiles: [ProfileID(), ProfileID()]), leaseRecords: ["Staging", "Lab"])
        #expect(named.body.hasPrefix("Lease records remain for Staging, Lab, so"))
        let unnamed = Page(status: .removalIncomplete(profiles: [ProfileID()]))
        #expect(unnamed.body.hasPrefix("Lease records remain for some profiles, so"))
        // Read again after the removal stopped, and none was left.
        let none = Page(status: .removalIncomplete(profiles: []))
        #expect(none.body.hasPrefix("The helper stays paused. Retry first."))
        #expect(!none.body.contains("remain for"))
    }

    @Test("unreadable lease records are said to be unreadable, whatever names come along", arguments: [[], ["Staging"]])
    func unreadableLeaseRecords(names: [String]) {
        let page = Page(status: .removalIncomplete(profiles: nil), leaseRecords: names)
        #expect(page.body.hasPrefix("The app's lease records could not be read, so"))
        #expect(!page.body.contains("remain for"))
    }

    @Test("a removal in progress claims nothing about the helper, which may not have been asked yet")
    func removing() {
        let body = Page(status: .removing).body
        #expect(!body.contains("paused") && !body.contains("lease"))
    }

    @Test("each removal problem has its own text, and none promises another removal")
    func removalProblems() {
        let problems: [HelperRemovalProblem] = [.retryLimitReached, .permanentCleanupFailure, .manualRecovery]
        let bodies = problems.map { Page(status: .removalNeedsAttention($0)).body }
        #expect(Set(bodies).count == problems.count)
        #expect(bodies.allSatisfy { $0.contains("Resume ") })
        #expect(bodies[0].contains("\(HelperRemoval.retryCap) times"))
        // These two can also stand while the helper reads ready.
        #expect(bodies[..<2].allSatisfy { !$0.contains("paused") })
        #expect(bodies[2].contains("paused") && bodies[2].contains("manual recovery"))
    }

    @Test("profiles that block removal are named only where removal is offered", arguments: every)
    func blockedRemoval(expected: Expected) throws {
        let note = Page(status: expected.status, blockingRemoval: ["Staging", "Lab"]).note
        if expected.actions.contains(.removeHelper) {
            #expect(try #require(note).hasSuffix(": Staging, Lab."))
        } else {
            #expect(note == nil)
        }
    }

    @Test("a profile's page has a line only while the helper blocks connecting", arguments: every)
    func profileNotice(expected: Expected) throws {
        let plain = Page(status: expected.status)
        let failed = Page(status: expected.status, message: "It failed.")
        #expect(!plain.sidebarShowsError)
        // Also for a ready helper, whose error no other page shows.
        #expect(failed.sidebarShowsError)
        if expected.status.allowsPrivilegedActions {
            #expect(plain.profileNotice == nil)
            #expect(failed.profileNotice == nil)
        } else {
            let notice = try #require(plain.profileNotice)
            #expect(notice.hasSuffix(expected.status.title + "."))
            #expect(failed.profileNotice == notice + " Last helper action: It failed.")
        }
    }

    @Test("a helper that cannot be used may be unreachable or untrusted, and both are said")
    func unreachableOrUntrusted() {
        let page = Page(status: .unreachableOrUntrusted)
        #expect(page.body.contains("could not reach") && page.body.contains("could not confirm"))
        #expect(page.sidebar == "Unreachable or untrusted")
    }

    @Test("not responding keeps the ways to restart the helper and the warning about tunnels")
    func notResponding() {
        let body = Page(status: .notResponding).body
        #expect(body.contains("launchctl kickstart -k system/"))
        #expect(body.contains("can interrupt a VPN tunnel"))
    }
}
