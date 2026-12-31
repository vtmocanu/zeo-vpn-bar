import Foundation
import Testing
import VPNCore
@testable import ProfileStore
@testable import ZeoVPNBar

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
