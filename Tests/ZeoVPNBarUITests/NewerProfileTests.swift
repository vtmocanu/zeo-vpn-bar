import Foundation
import Testing
import VPNCore
@testable import ProfileStore
@testable import ZeoVPNBarUI

@MainActor
@Suite("ZeoVPNBar: a profile of a newer version")
struct NewerProfileUITests {
    private static let newerID = "22222222-2222-4222-8222-222222222222"

    private static func json(id: String, name: String, policy: String = "null") -> String {
        #"{"backend":"openConnect","backendExtension":null,"displayName":"\#(name)","#
            + #""endpoints":[{"host":"vpn.example.com","port":443}],"id":"\#(id)","networkPolicyExtension":\#(policy)}"#
    }

    private static let newer = json(id: newerID, name: "Profile B", policy: #"{"payload":{"later":true},"schemaVersion":99}"#)

    private func harness(_ profiles: [String]) async throws -> UIHarness {
        try await UIHarness.make(beforeLoad: { directory in
            let text = #"{"profiles":[\#(profiles.joined(separator: ","))],"schemaVersion":1}"#
            try Data(text.utf8).write(to: directory.appendingPathComponent("profiles.json"))
        })
    }

    @Test("it is listed apart from the VPNs, which stay usable")
    func listed() async throws {
        let h = try await harness([Self.newer, Self.json(id: "11111111-1111-4111-8111-111111111111", name: "Profile A")])
        #expect(h.model.storeStatus == .ready)
        #expect(h.model.profiles.map(\.displayName) == ["Profile A"])
        #expect(h.model.newerProfiles.map(\.id.rawValue) == [Self.newerID])
        #expect(h.model.popoverDisplay.newerProfiles == "1 VPN needs a newer version of Zeo")
        #expect(h.model.popoverRows.map(\.name) == ["Profile A"])
    }

    @Test("it can be deleted, which leaves the other newer one as it was")
    func delete() async throws {
        let other = Self.json(id: "33333333-3333-4333-8333-333333333333", name: "Profile C", policy: #"{"payload":{"later":1.0},"schemaVersion":99}"#)
        let h = try await harness([Self.newer, other])
        await h.model.deleteProfile(try #require(ProfileID(rawValue: Self.newerID)))
        #expect(h.model.newerProfiles.map(\.displayName) == ["Profile C"])
        #expect(h.model.pendingDeletions.isEmpty)
        #expect(h.model.notice == .profileDeleted(name: "Profile B"))
        #expect(try Data(contentsOf: h.paths.profilesFile) == Data(#"{"profiles":[\#(other)],"schemaVersion":1}"#.utf8))
    }

    @Test("a deletion during which another copy writes the file says whether it is given up or finished later", arguments: [false, true])
    func writtenDuringTheDeletion(recordStays: Bool) async throws {
        let theirs = Data(#"{"profiles":[\#(Self.newer.replacingOccurrences(of: ":99}", with: ":100}"))],"schemaVersion":1}"#.utf8)
        let h = try await UIHarness.make(beforeLoad: { directory in
            try Data(#"{"profiles":[\#(Self.newer)],"schemaVersion":1}"#.utf8).write(to: directory.appendingPathComponent("profiles.json"))
        }, makeStore: { paths in
            ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter { phase in
                // Only once the deletion is recorded: then the other copy
                // writes, and after that the record is to go again.
                guard phase == .afterTempWrite, let records = try? Data(contentsOf: paths.manifestFile),
                      records.range(of: Data(Self.newerID.utf8)) != nil else { return }
                if try Data(contentsOf: paths.profilesFile) != theirs {
                    try theirs.write(to: paths.profilesFile)
                } else if recordStays {
                    throw ProfileStoreError.ioFailure(code: EIO)
                }
            })
        })
        let id = try #require(ProfileID(rawValue: Self.newerID))
        await h.model.deleteProfile(id)
        #expect(try Data(contentsOf: h.paths.profilesFile) == theirs)
        #expect(h.model.notice == nil)
        // Its page, which has the text, stays: it is still listed, and nothing
        // moves the selection while the file is not the one that was read.
        #expect(h.model.newerProfiles.map(\.id) == [id])
        #expect(h.model.settledSidebar == nil)
        #expect(h.model.pendingDeletions.map(\.id) == (recordStays ? [id] : []))
        let text = try #require(h.model.profileMessages[id]?.text)
        #expect(text == (recordStays
            ? "Another copy of Zeo changed your profiles during the deletion. Zeo finishes deleting “Profile B” at the next start. A change that the other copy made to it meanwhile is deleted too."
            : "Another copy of Zeo changed your profiles, so nothing was saved. Quit Zeo and open it again."))
        let next = await h.restarted()
        #expect(next.model.newerProfiles.count == (recordStays ? 0 : 1))
        #expect(next.model.pendingDeletions.isEmpty)
    }

    @Test("the selection follows it to its pending deletion, whose page shows the message")
    func selectionFollows() async throws {
        let h = try await harness([Self.newer])
        let model = h.model, id = try #require(ProfileID(rawValue: Self.newerID))
        let older = model.beginCleanupRead()
        model.newerProfiles = []
        #expect(!model.showPendingDeletions([], from: older))
        let row = PendingDeletion(id: id, name: "Profile B", steps: [PendingCleanupStep(kind: .credentials, status: .pending)])
        #expect(model.showPendingDeletions([row], from: model.beginCleanupRead()))
        let lists = try #require(model.settledSidebar)
        // The list clears the row first; that is not the user's choice.
        let cleared = SidebarItem.chosen(nil, over: .newerProfile(id), profiles: lists.profiles)
        #expect(cleared == .newerProfile(id))
        #expect(SidebarItem.settled(cleared, profiles: lists.profiles, pending: lists.pending) == .pendingDeletion(id))
        // Gone without a rest, or still there.
        #expect(SidebarItem.settled(.newerProfile(id), profiles: [], pending: []) == nil)
        #expect(SidebarItem.settled(.newerProfile(id), profiles: [id], pending: []) == .newerProfile(id))
    }

    @Test("alone it keeps the normal window, so that nobody thinks the VPN is gone")
    func alone() async throws {
        let h = try await harness([Self.newer])
        #expect(!h.model.showsSetup)
        #expect(h.model.newerProfiles.count == 1)
    }

    @Test("without one the popover says nothing")
    func none() async throws {
        #expect(try await harness([]).model.popoverDisplay.newerProfiles == nil)
    }
}
