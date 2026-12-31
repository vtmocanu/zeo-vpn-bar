import AppKit
import Foundation
import OpenVPNImport
@testable import ProfileStore
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #125, M2: from a chosen file to the saved profile.
@Suite("OpenVPN import window", .timeLimit(.minutes(1)))
@MainActor
struct OpenVPNImportModelTests {
    private static let fingerprint = Array(repeating: "AB", count: 32).joined(separator: ":")

    private static let staticKey: String = {
        let label = "OpenVPN Static key V1"
        let line = String(repeating: "0123456789abcdef", count: 2)
        return "-----BEGIN \(label)-----\n" + String(repeating: line + "\n", count: 16) + "-----END \(label)-----\n"
    }()

    private static func text(_ extra: String...) -> String {
        (["client", "dev tun", "remote vpn.example.com 1194 udp", "auth-user-pass", "peer-fingerprint \(fingerprint)"] + extra)
            .joined(separator: "\n") + "\n"
    }

    private func write(_ text: String, _ name: String = "Work VPN.ovpn", in harness: UIHarness) throws -> URL {
        let url = harness.base.appending(path: name)
        try Data(text.utf8).write(to: url)
        return url
    }

    private func review(_ model: OpenVPNImportModel) -> OpenVPNImportDisplay? {
        if case .review(let display) = model.stage { display } else { nil }
    }

    @Test("a file is reviewed, saved and shown as a complete profile")
    func saves() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text("<tls-crypt>", Self.staticKey + "</tls-crypt>"), in: harness))
        #expect(review(model)?.servers == ["vpn.example.com, port 1194, UDP"])
        #expect(review(model)?.signIn == ["Username and password"])
        #expect(model.name == "Work VPN")
        // Nothing is stored before the user saves.
        #expect(harness.model.profiles.isEmpty)
        await model.save()
        guard case .saved(let id) = model.stage else { Issue.record("not saved: \(model.stage)"); return }
        #expect(model.endNote == OpenVPNImportModel.keyNote)
        #expect(harness.model.profiles.map(\.id) == [id])
        #expect(harness.model.profiles.first?.backend == .openVPN)
        guard case .complete = harness.model.openVPNStates[id] else { Issue.record("not complete"); return }
    }

    @Test("the user name can come with the import or later, and a new import keeps it")
    func username() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text(), in: harness))
        #expect(model.asksForUsername && model.canSave)
        model.username = "user\u{202E}a"
        #expect(model.usernameIsWrong && !model.canSave)
        model.username = ""
        await model.save()
        let id = try #require(harness.model.profiles.first?.id)
        #expect(harness.model.openVPNDisplay(id)?.asksForUsername == true && harness.model.openVPNUsername(id) == nil)

        await harness.model.setOpenVPNUsername("user.a", for: id)
        #expect(harness.model.openVPNUsername(id) == "user.a")
        let again = OpenVPNImportModel(app: harness.model, replacing: id)
        await again.open(try write(Self.text(), "New.ovpn", in: harness))
        #expect(again.username == "user.a")
        #expect(!again.keepsUsername)
        again.username = ""
        #expect(again.keepsUsername && again.canSave)
        again.username = "user.b"
        await again.save()
        #expect(harness.model.openVPNUsername(id) == "user.b")
    }

    @Test("a refused file names its line and stores nothing")
    func refuses() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text("up /bin/example"), in: harness))
        guard case .refused(let lines, _) = model.stage else { Issue.record("not refused"); return }
        #expect(lines.count == 1)
        #expect(lines.first?.hasPrefix("Line 6, up: ") == true)
        #expect(!model.canSave)
        await model.save()
        #expect(harness.model.profiles.isEmpty)
    }

    @Test("a missing file is asked for; a wrong one is refused and can be chosen again")
    func asksForParts() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text("tls-crypt keys/shared.key"), in: harness))
        guard case .parts(let parts) = model.stage, let part = parts.first else { Issue.record("no parts"); return }
        #expect(parts.map(\.fileName) == ["shared.key"])
        await model.add(try write("not a key\n", "wrong.key", in: harness), for: part)
        #expect(model.partMessage != nil)
        #expect(model.stage == .parts(parts))
        await model.add(try write(Self.staticKey, "shared.key", in: harness), for: part)
        #expect(model.partMessage == nil)
        #expect(review(model) != nil)
    }

    @Test("a second file for the same part comes too late and changes nothing")
    func latePart() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text("tls-crypt shared.key", "key client.key", "cert client.crt"), in: harness))
        guard case .parts(let parts) = model.stage, let part = parts.first else { Issue.record("no parts"); return }
        #expect(parts.count == 3)
        await model.add(try write(Self.staticKey, "shared.key", in: harness), for: part)
        #expect(model.stage == .parts(Array(parts.dropFirst())))
        await model.add(try write("not a key\n", "wrong.key", in: harness), for: part)
        #expect(model.partMessage == nil)
        #expect(model.stage == .parts(Array(parts.dropFirst())))
    }

    /// Unpacks in the test's own process, which the app never does.
    private struct UnpackingValidator: ClientIdentityValidating {
        let isAvailable = true
        func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? { nil }
        func unpack(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> SecretBytes {
            SecretBytes(copying: Array(try PKCS12Unpacking.unpack(contents, passphrase: passphrase)))
        }
    }

    /// The fixture holds no authority, so the file names the server's
    /// certificate itself.
    @Test("a PKCS#12 file waits for its passphrase, and a wrong one can be corrected")
    func pkcs12() async throws {
        let harness = try await UIHarness.make(openVPN: true, identityValidator: UnpackingValidator())
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text("pkcs12 client.p12"), in: harness))
        guard case .parts(let parts) = model.stage, let part = parts.first else { Issue.record("no parts"); return }
        let source = harness.base.appending(path: "client.p12")
        try M8IdentityFixture.data.write(to: source)
        await model.add(source, for: part)
        #expect(model.locked?.name == "client.p12" && model.stage == .parts(parts))
        await model.unlock(SecretBytes(copying: Array("wrong".utf8)))
        #expect(model.partMessage == UIMessage.clientIdentity(.wrongPassphrase).text && model.locked != nil)
        await model.unlock(SecretBytes(copying: Array(M8IdentityFixture.passphrase.utf8)))
        #expect(model.partMessage == nil && model.locked == nil)
        #expect(review(model)?.certificate != nil)
        await model.save()
        #expect(model.endNote == OpenVPNImportModel.keyNote)
        let id = try #require(harness.model.profiles.first?.id)
        guard case .complete = harness.model.openVPNStates[id] else { Issue.record("not complete"); return }
    }

    @Test("a link, a folder, an empty and a too large file are refused")
    func files() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let real = try write(Self.text(), in: harness)
        let link = harness.base.appending(path: "link.ovpn")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: real)
        let large = try write(String(repeating: "#", count: 64 * 1_024 + 1), "large.ovpn", in: harness)
        for url in [link, harness.base, try write("", "empty.ovpn", in: harness), large] {
            let model = OpenVPNImportModel(app: harness.model)
            await model.open(url)
            guard case .refused(let lines, _) = model.stage else { Issue.record("\(url.lastPathComponent)"); continue }
            #expect(lines.count == 1)
        }
    }

    @Test("a closed window keeps nothing and saves nothing")
    func closed() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text(), in: harness))
        model.discard()
        await model.save()
        #expect(harness.model.profiles.isEmpty)
        let late = OpenVPNImportModel(app: harness.model)
        late.discard()
        await late.open(try write(Self.text(), in: harness))
        #expect(late.stage == .reading)
    }

    @Test("a new import keeps the profile and its name")
    func replaces() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let first = OpenVPNImportModel(app: harness.model)
        await first.open(try write(Self.text(), in: harness))
        await first.save()
        let id = try #require(harness.model.profiles.first?.id)
        let again = OpenVPNImportModel(app: harness.model, replacing: id)
        await again.open(try write(Self.text("remote b.example.com 443 tcp"), "Other.ovpn", in: harness))
        await again.save()
        #expect(again.stage == .saved(id))
        #expect(again.title == "New file for Work VPN")
        // There was no key, so nothing is said about one.
        #expect(again.endNote == OpenVPNImportModel.savedNote)
        #expect(harness.model.profiles.map(\.displayName) == ["Work VPN"])
        #expect(harness.model.profiles.first?.endpoints.map(\.host) == ["vpn.example.com", "b.example.com"])
    }

    @Test("deleting the profile removes its settings and keys")
    func deletes() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text("<tls-crypt>", Self.staticKey + "</tls-crypt>"), in: harness))
        await model.save()
        let id = try #require(harness.model.profiles.first?.id)
        #expect(try await !harness.credentialStore.openVPNKeySlots(profileID: id).isEmpty)
        await harness.model.deleteProfile(id)
        #expect(harness.model.profiles.isEmpty)
        #expect(try await harness.credentialStore.openVPNKeySlots(profileID: id).isEmpty)
        let folder = harness.storeDirectory.appending(path: "openvpn")
        #expect(((try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []).isEmpty)
    }

    @Test("old settings are named in one sentence, and default routing is not applied")
    func warnings() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text("cipher AES-256-CBC", "comp-lzo", "redirect-gateway def1"), in: harness))
        let display = try #require(review(model))
        #expect(display.warnings.filter { $0.contains("old settings") && $0.contains("AES-CBC") && $0.contains("compression") }.count == 1)
        #expect(display.notApplied.contains { $0.hasPrefix("All traffic through the VPN") })
    }

    @Test("the networks and names of the file are shown before Save")
    func throughVPN() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text(
            "route 192.0.2.0 255.255.255.0", "route 203.0.113.0 255.255.255.0 net_gateway",
            "dhcp-option DOMAIN example.com", "dhcp-option DNS 192.0.2.53"), in: harness))
        #expect(review(model)?.throughVPN == [
            "Network 192.0.2.0/24", "Except network 203.0.113.0/24", "Names under example.com",
        ])
        #expect(review(model)?.dnsServers == ["192.0.2.53"])
    }

    @Test("quitting asks while chosen files would be lost, and not after the end")
    func unsaved() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        #expect(!model.hasUnsavedChanges)
        await model.open(try write(Self.text("tls-crypt shared.key"), in: harness))
        #expect(model.hasUnsavedChanges)
        guard case .parts(let parts) = model.stage, let part = parts.first else { Issue.record("no parts"); return }
        await model.add(try write(Self.staticKey, "shared.key", in: harness), for: part)
        #expect(model.hasUnsavedChanges && !model.endedWithoutProfile)
        await model.save()
        #expect(!model.hasUnsavedChanges && !model.endedWithoutProfile)
        let refused = OpenVPNImportModel(app: harness.model)
        await refused.open(try write(Self.text("up /bin/example"), in: harness))
        #expect(!refused.hasUnsavedChanges && refused.endedWithoutProfile)
    }

    @Test("long texts of the file are cut")
    func longTexts() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text("static-challenge \"\(String(repeating: "a", count: 200))\" 1"), in: harness))
        #expect(review(model)?.signIn.last == "A code: " + String(repeating: "a", count: 160))
    }

    private final class Moment {
        var now: Date
        init(_ now: Date) { self.now = now }
    }

    @Test("the page and the editor show the servers, the username, the certificate and the old settings")
    func shown() async throws {
        let harness = try await UIHarness.make(openVPN: true, identityValidator: UnpackingValidator())
        defer { harness.model.certificateTimer?.cancel() }
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text("pkcs12 client.p12", "cipher AES-256-CBC", "comp-lzo"), in: harness))
        guard case .parts(let parts) = model.stage, let part = parts.first else { Issue.record("no parts"); return }
        let source = harness.base.appending(path: "client.p12")
        try M8IdentityFixture.data.write(to: source)
        await model.add(source, for: part)
        await model.unlock(SecretBytes(copying: Array(M8IdentityFixture.passphrase.utf8)))
        model.username = "user.a"
        await model.save()
        let id = try #require(harness.model.profiles.first?.id)
        guard case .complete(let record)? = harness.model.openVPNStates[id] else { Issue.record("not complete"); return }
        let text = try #require(record.settings.clientCertificate)
        let expires = try #require(OpenVPNFile.certificateDetails(text)?.expires)

        // Ten days before, then at the expiry itself.
        let app = harness.model, sleeps = HeldDelays(), start = ContinuousClock.now
        defer { sleeps.release() }
        let moment = Moment(expires.addingTimeInterval(-10 * 86_400))
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(identifier: "UTC"))
        app.certificateDate = { moment.now }
        app.certificateCalendar = { [calendar] in calendar }
        app.certificateInstant = { start }
        app.certificateSleep = { await sleeps.sleep(start.duration(to: $0)) }
        app.refreshCertificateExpiry()
        // The timer also waits for a certificate that only an import has.
        #expect(await eventually { sleeps.requested.last.map { $0 > .zero && $0 <= .seconds(86_400) } == true })
        let editor = ProfileEditor(model: app, mode: .edit(id))
        let display = try #require(editor.openVPNImport)
        #expect(display == app.openVPNDisplay(id))
        #expect(OpenVPNServersNote.lines(editor) == ["vpn.example.com, port 1194, UDP"])
        #expect(display.asksForUsername && display.username == "user.a" && display.problem == nil)
        #expect(display.certificate?.warns == true && display.certificate?.offersDetails == false)
        #expect(display.certificate?.expiry?.hasPrefix("Expires in 10 days, on ") == true)
        #expect(display.oldSettings?.contains("AES-CBC") == true && display.oldSettings?.contains("compression") == true)
        moment.now = expires
        app.refreshCertificateExpiry()
        #expect(editor.openVPNImport?.certificate?.expiry?.hasPrefix("Expired on ") == true)

        for tab in [ProfileEditorTab.general, .signInAndTrust] {
            let host = NSHostingView(rootView: ProfileEditorView(editor: editor, tab: tab))
            host.frame = NSRect(x: 0, y: 0, width: 720, height: 680)
            host.layoutSubtreeIfNeeded()
        }
        #expect(!editor.hasUnsavedChanges)
    }

    @Test("servers that an older version changed are shown as the profile has them, and a file without a certificate shows none")
    func shownAfterAChange() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text(), in: harness))
        await model.save()
        let id = try #require(harness.model.profiles.first?.id)
        guard case .complete(let record)? = harness.model.openVPNStates[id] else { Issue.record("not complete"); return }
        let editor = ProfileEditor(model: harness.model, mode: .edit(id))
        let display = try #require(editor.openVPNImport)
        #expect(display.certificate == nil && display.oldSettings == nil && display.asksForUsername && display.username == nil)
        harness.model.openVPNStates[id] = .serversDiffer(record)
        editor.draft.endpoints[0].host = "b.example.com"
        #expect(OpenVPNServersNote.lines(editor) == ["b.example.com, port 1194"])
        harness.model.openVPNStates[id] = .incomplete(.settingsMissing)
        #expect(editor.openVPNImport?.servers.isEmpty == true && editor.openVPNImport?.problem != nil)
        #expect(OpenVPNServersNote.lines(editor) == ["b.example.com, port 1194"])
    }

    @Test("without the engine nothing offers an import or Connect, and Connect says what is missing")
    func switchedOff() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA, backend: .openVPN)
        let harness = try await UIHarness.make(profiles: [profile])
        #expect(!harness.model.importsOpenVPN && harness.model.openVPNDisplay(profile.id) == nil)
        let control = harness.model.connectControl(for: profile)
        #expect(control == .notInstalled(.openVPN))
        let card = StatusCardDisplay(state: .disconnected, control: control, details: nil)
        #expect(card.title == "Can't connect: OpenVPN engine not installed")
        #expect(card.body == ["The OpenVPN engine is not installed in this build, so this profile cannot connect."])
    }
}
