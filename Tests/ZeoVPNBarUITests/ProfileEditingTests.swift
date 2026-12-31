import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D5: the draft validator matches VPNCore exactly, and saving keeps
/// identity and edits.
@Suite("Profile editing", .timeLimit(.minutes(1)))
@MainActor
struct ProfileEditingTests {
    private static func draft(_ name: String = "Work VPN", _ rows: [(String, String)] = [("vpn.example.com", "443")]) -> ProfileDraft {
        ProfileDraft(displayName: name, backend: .openConnect, endpoints: rows.map { ProfileDraft.Endpoint(host: $0.0, port: $0.1) })
    }

    /// What VPNCore itself accepts for the same raw input.
    private static func coreAccepts(_ draft: ProfileDraft) -> Bool {
        do {
            let endpoints = try draft.endpoints.map { row -> VPNEndpoint in
                guard let port = Int(row.port) else { throw VPNEndpointValidationError.invalidPort }
                return try VPNEndpoint(host: row.host, port: port)
            }
            _ = try VPNProfile(displayName: draft.displayName, backend: draft.backend, endpoints: endpoints)
            return true
        } catch {
            return false
        }
    }

    private static func rows(_ count: Int) -> [(String, String)] {
        (0..<count).map { ("vpn\($0).example.com", "443") }
    }

    @Test("the validator accepts exactly what VPNProfile accepts, over every fixture")
    func differential() {
        let fixtures: [(String, ProfileDraft, Bool)] = [
            ("0 rows", Self.draft("A", []), false),
            ("1 row", Self.draft("A", Self.rows(1)), true),
            ("16 rows", Self.draft("A", Self.rows(16)), true),
            ("17 rows", Self.draft("A", Self.rows(17)), false),
            ("DNS duplicate after normalization", Self.draft("A", [("VPN.Example.com.", "443"), ("vpn.example.com", "443")]), false),
            ("IPv6 duplicate after normalization", Self.draft("A", [("2001:db8::1", "443"), ("2001:0db8:0:0:0:0:0:1", "443")]), false),
            ("same host, different ports", Self.draft("A", [("vpn.example.com", "443"), ("vpn.example.com", "8443")]), true),
            ("IPv4 literal", Self.draft("A", [("192.0.2.10", "443")]), true),
            ("whitespace-only name", Self.draft("   ", Self.rows(1)), false),
            ("80 graphemes", Self.draft(String(repeating: "a", count: 80), Self.rows(1)), true),
            ("81 graphemes", Self.draft(String(repeating: "a", count: 81), Self.rows(1)), false),
            ("control character", Self.draft("Work\u{7}VPN", Self.rows(1)), false),
            ("256 UTF-8 bytes", Self.draft(String(repeating: "\u{1F600}", count: 64), Self.rows(1)), true),
            ("257 UTF-8 bytes", Self.draft("a" + String(repeating: "\u{1F600}", count: 64), Self.rows(1)), false),
            ("line separator", Self.draft("Profile A\u{2028}Profile B", Self.rows(1)), false),
            ("paragraph separator", Self.draft("Profile A\u{2029}Profile B", Self.rows(1)), false),
            ("non-integer port", Self.draft("A", [("vpn.example.com", "https")]), false),
            ("port 0", Self.draft("A", [("vpn.example.com", "0")]), false),
            ("port 65536", Self.draft("A", [("vpn.example.com", "65536")]), false),
            ("scheme in host", Self.draft("A", [("https://vpn.example.com", "443")]), false),
            ("bracketed IPv6", Self.draft("A", [("[2001:db8::1]", "443")]), false),
        ]
        for (label, draft, expected) in fixtures {
            let validation = ProfileDraftValidator.validate(draft)
            // Each fixture must actually land on the expected side of the rule.
            #expect(Self.coreAccepts(draft) == expected, "fixture not exercised: \(label)")
            #expect(validation.isValid == Self.coreAccepts(draft), "validator disagrees with VPNCore: \(label)")
        }
    }

    @Test("errors identify their field")
    func fieldErrors() {
        let bad = Self.draft("", [("vpn.example.com", "443"), ("bad host", "x"), ("VPN.example.com", "443")])
        let errors = ProfileDraftValidator.validate(bad).errors
        #expect(errors[.displayName] == .invalidDisplayName)
        #expect(errors[.host(1)] == .invalidHost)
        #expect(errors[.port(1)] == .invalidPort)
        #expect(errors[.host(0)] == nil)
        // Duplicates are judged only when every row is valid.
        #expect(errors[.duplicate(2)] == nil)

        let duplicate = ProfileDraftValidator.validate(Self.draft("A", [("vpn.example.com", "443"), ("VPN.example.com.", "443")]))
        #expect(duplicate.errors == [.duplicate(1): .duplicateEndpoint])
        #expect(ProfileDraftValidator.validate(Self.draft("A", [])).errors == [.endpointCount: .invalidEndpointCount])
    }

    @Test("create mints a new identity; edit keeps it; the store holds the normalized values")
    func createAndEdit() async throws {
        let h = try await UIHarness.make()
        let create = ProfileEditor(model: h.model, mode: .create)
        create.draft = Self.draft("  Work VPN  ", [("VPN.Example.com.", "443")])
        #expect(await create.save())
        let created = try #require(h.model.profiles.first)
        #expect(created.displayName == "Work VPN")
        #expect(created.endpoints == [try VPNEndpoint(host: "vpn.example.com", port: 443)])

        let edit = ProfileEditor(model: h.model, mode: .edit(created.id))
        #expect(edit.draft.displayName == "Work VPN")
        edit.draft.displayName = UIFixtures.nameB
        edit.draft.endpoints.append(ProfileDraft.Endpoint(host: "2001:db8::1", port: "8443"))
        #expect(await edit.save())
        #expect(h.model.profiles.map(\.id) == [created.id])
        #expect(h.model.profiles.first?.displayName == UIFixtures.nameB)
        #expect(h.model.profiles.first?.endpoints.count == 2)

        let second = ProfileEditor(model: h.model, mode: .create)
        second.draft = Self.draft(UIFixtures.nameA)
        #expect(await second.save())
        #expect(Set(h.model.profiles.map(\.id)).count == 2)
    }

    @Test("an ordinary edit keeps the user's routes and names")
    func editKeepsNetworkPolicy() async throws {
        let policy = try NetworkPolicy(excludedRoutes: [#require(IPPrefix(rawValue: "203.0.113.0/24"))],
                                       includedRoutes: [#require(IPPrefix(rawValue: "198.51.100.0/24"))], extraDomains: [#require(DNSDomain(rawValue: "corp.example"))],
                                       dnsServers: [#require(IPAddressLiteral(rawValue: "198.51.100.53"))])
        let plain = try UIFixtures.profile(UIFixtures.nameA)
        let profile = try VPNProfile(id: plain.id, displayName: plain.displayName, backend: plain.backend, endpoints: plain.endpoints,
                                     networkPolicyExtension: policy)
        let h = try await UIHarness.make(profiles: [profile])
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        editor.draft.displayName = UIFixtures.nameB
        #expect(await editor.save())
        let saved = try #require(h.model.profiles.first)
        #expect(saved.displayName == UIFixtures.nameB && saved.networkPolicyExtension == policy)
    }

    @Test("an invalid save shows field errors and keeps every edit")
    func invalidSaveKeepsDraft() async throws {
        let h = try await UIHarness.make()
        let editor = ProfileEditor(model: h.model, mode: .create)
        let typed = Self.draft("Work VPN", [("VPN.Example.com.", "443"), ("vpn.example.com", "99999")])
        editor.draft = typed

        #expect(!(await editor.save()))
        #expect(editor.draft == typed)
        #expect(editor.fieldErrors == [.port(1): .invalidPort])
        #expect(h.model.profiles.isEmpty)
    }

    @Test("a store refusal shows at form level and keeps the draft; editing a vanished profile does not re-add it")
    func storeErrorsAtFormLevel() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        editor.draft.displayName = UIFixtures.nameB
        let typed = editor.draft

        await h.model.deleteProfile(profile.id)
        #expect(!(await editor.save()))
        #expect(editor.formMessage == .profileStore(.profileNotFound))
        #expect(editor.draft == typed)
        #expect(try await h.model.profileStore.profiles().isEmpty)
    }

    @Test("editing during an attempt is allowed, leaves that attempt running, and applies on the next connect")
    func renameDuringAttempt() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        for slot in FakeEngineAdapter.allSlots {
            try await h.saveCredential(UIFixtures.loginSentinel, profileID: profile.id, slot: slot)
        }
        await h.model.connect(profile.id)
        let first = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(await eventually { h.engine.session(first) != nil })
        #expect(await eventually { h.model.runtimeStates[profile.id]?.attemptID == first })

        let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(editor.appliesOnNextConnect)
        editor.draft.displayName = UIFixtures.nameB
        #expect(await editor.save())
        #expect(await h.model.coordinator.state(of: profile.id).attemptID == first)
        #expect(h.engine.session(first)?.profileName == UIFixtures.nameA)

        await h.model.disconnect(profile.id)
        #expect(await h.awaitState(profile.id) { $0.attemptID == nil })
        await h.model.connect(profile.id)
        let second = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(second != first)
        #expect(await eventually { h.engine.session(second) != nil })
        #expect(h.engine.session(second)?.profileName == UIFixtures.nameB)
    }
}
