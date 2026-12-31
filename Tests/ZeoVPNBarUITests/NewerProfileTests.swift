import Foundation
import os
import Testing
import VPNCore
@testable import ProfileStore
@testable import ZeoVPNBarUI

@MainActor
@Suite("ZeoVPNBar: a profile of a newer version")
struct NewerProfileUITests {
    nonisolated private static let newerID = "22222222-2222-4222-8222-222222222222"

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

    @Test("its checks are still there after a start and after another VPN is deleted, and go only with it")
    func checksStay() async throws {
        let other = "11111111-1111-4111-8111-111111111111", gone = "44444444-4444-4444-8444-444444444444"
        /// One of a kind that this version knows, and one that needs a newer version.
        func checks(of profile: String) -> [String] {
            [#""type":"tcpConnect","host":"198.51.100.7","port":443,"timeoutSeconds":3,"revision":"\#(UUID().uuidString)""#, #""needs":99"#]
                .map { #"{"id":"\#(UUID().uuidString)","profile":"\#(profile)",\#($0)}"# }
        }
        let h = try await UIHarness.make(beforeLoad: { directory in
            let profiles = [Self.newer, Self.json(id: other, name: "Profile A")].joined(separator: ",")
            try Data(#"{"profiles":[\#(profiles)],"schemaVersion":1}"#.utf8).write(to: directory.appendingPathComponent("profiles.json"))
            let all = [Self.newerID, other, gone].flatMap(checks).joined(separator: ",")
            try Data(#"{"checks":[\#(all)],"schemaVersion":5}"#.utf8).write(to: directory.appendingPathComponent("checks.json"))
        })
        let model = try #require(h.model.checks)
        func has(_ profile: String, _ count: Int) throws -> Bool {
            let scope = CheckDefinition.Scope.profile(try #require(ProfileID(rawValue: profile)))
            return model.checks(of: scope).count == count && model.newerCount(of: scope) == count
        }
        // The checks of a VPN that is not in the file went at the start.
        #expect(try has(Self.newerID, 1) && has(other, 1) && has(gone, 0))
        await h.model.deleteProfile(try #require(ProfileID(rawValue: other)))
        #expect(try has(Self.newerID, 1) && has(other, 0))
        let file = CheckStore(paths: h.paths)
        guard case .ready(let known, let newer) = await file.load() else { Issue.record("not read"); return }
        #expect(known.count == 1 && newer.count == 1)
        await h.model.deleteProfile(try #require(ProfileID(rawValue: Self.newerID)))
        #expect(try has(Self.newerID, 0) && model.profiles.isEmpty)
    }

    @Test("a deletion that is refused because another copy wrote the file keeps the checks, also when its record stays", arguments: [false, true])
    func refusedDeletion(recordStays: Bool) async throws {
        let theirs = Self.newer.replacingOccurrences(of: ":99}", with: ":100}")
        func root(_ profile: String) -> Data { Data(#"{"profiles":[\#(profile)],"schemaVersion":1}"#.utf8) }
        let checks = Data((#"{"checks":[{"id":"\#(UUID().uuidString)","needs":99,"profile":"\#(Self.newerID)"}],"schemaVersion":5}"#).utf8)
        // Counted from the deletion on: the cleanup record, the profiles, and the record taken back.
        let writes = OSAllocatedUnfairLock<Int?>(initialState: nil)
        let h = try await UIHarness.make(beforeLoad: { directory in
            try root(Self.newer).write(to: directory.appendingPathComponent("profiles.json"))
            try checks.write(to: directory.appendingPathComponent("checks.json"))
        }, makeStore: { paths in
            let file = paths.profilesFile, written = root(theirs)
            return ProfileStore(paths: paths, migrators: [], writer: AtomicFileWriter { phase in
                guard phase == .afterTempWrite else { return }
                switch writes.withLock({ count in count = count.map { $0 + 1 }; return count }) {
                case 2: try written.write(to: file)
                case 3 where recordStays: throw ProfileStoreError.ioFailure(code: EIO)
                default: break
                }
            })
        })
        let id = try #require(ProfileID(rawValue: Self.newerID)), model = try #require(h.model.checks)
        writes.withLock { $0 = 0 }
        await h.model.deleteProfile(id)
        #expect(try await h.model.profileStore.cleanupEntries().count == (recordStays ? 1 : 0))
        #expect(model.newerCount(of: .profile(id)) == 1)
        #expect(try Data(contentsOf: h.paths.storeDirectory.appendingPathComponent("checks.json")) == checks)

        // The next start knows of no deletion, or finishes the one that was asked for.
        let next = await h.restarted()
        #expect(try #require(next.model.checks).newerCount(of: .profile(id)) == (recordStays ? 0 : 1))
        #expect(next.model.newerProfiles.count == (recordStays ? 0 : 1))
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
