import AppKit
import Foundation
import OpenVPNImport
import PrivilegedIPC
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
    private nonisolated static let fingerprint = Array(repeating: "AB", count: 32).joined(separator: ":")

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

    /// Read from the files again, not from the model that saved it.
    private func savedUsername(_ id: ProfileID, _ harness: UIHarness) async throws -> String? {
        let store = ProfileStore(paths: harness.paths, migrators: [])
        try await store.load()
        guard case .ready(let record) = try await store.openVPNRecord(for: id) else { throw CancellationError() }
        return record.settings.username?.rawValue
    }

    @Test("a name typed at the first import is saved, and a blank one at a new import keeps it")
    func usernameIsSaved() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text(), in: harness))
        model.username = "user.a"
        await model.save()
        let id = try #require(harness.model.profiles.first?.id)
        #expect(try await savedUsername(id, harness) == "user.a")

        let again = OpenVPNImportModel(app: harness.model, replacing: id)
        await again.open(try write(Self.text("cipher AES-256-GCM"), "New.ovpn", in: harness))
        again.username = ""
        await again.save()
        guard case .saved = again.stage else { Issue.record("not saved: \(again.stage)"); return }
        #expect(try await savedUsername(id, harness) == "user.a")
        #expect(harness.model.openVPNUsername(id) == "user.a")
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

    @Test("the question before a deletion says what of an import goes and what stays")
    func deletionQuestion() {
        let openVPN = UIText.deletion(.openVPN), openConnect = UIText.deletion(.openConnect)
        #expect(openVPN.contains("keys in the Keychain") && openVPN.contains("The file you imported is not deleted."))
        #expect(!openVPN.contains("certificate copy"))
        #expect(openConnect.contains("client certificate copy") && !openConnect.contains("imported"))
        for text in [openVPN, openConnect] { #expect(text.hasSuffix("This cannot be undone.") && !text.contains("  ")) }
    }

    @Test("a setting inside a connection block and one that is missing are named in plain words")
    func refusalTexts() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        func lines(_ text: String) async throws -> [String] {
            let model = OpenVPNImportModel(app: harness.model)
            await model.open(try write(text, in: harness))
            guard case .refused(let lines, _) = model.stage else { return [] }
            return lines
        }
        let block = "client\ndev tun\nauth-user-pass\npeer-fingerprint \(Self.fingerprint)\n<connection>\nremote vpn.example.com\nauth SHA256\n</connection>\n"
        #expect(try await lines(block) == ["Line 7, auth: Zeo does not support this setting inside a connection block."])
        #expect(try await lines(Self.text().replacingOccurrences(of: "dev tun\n", with: ""))
            == ["dev: the file does not have this setting, and Zeo needs it."])
    }

    @Test("old settings are named in one sentence, and default routing is not applied")
    func warnings() async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text("cipher AES-256-CBC", "comp-lzo", "redirect-gateway def1",
                                                 "ncp-ciphers BF-CBC:AES-256-GCM", "tls-version-min 1.0"), in: harness))
        let display = try #require(review(model))
        #expect(display.warnings.filter { $0.contains("old settings") && $0.contains("AES-CBC") && $0.contains("compression") }.count == 1)
        #expect(display.notApplied.contains { $0.hasPrefix("All traffic through the VPN") })
        #expect(display.notApplied.contains { $0.hasPrefix("Some of the file's ciphers") } && display.notApplied.contains { $0.contains("TLS 1.2 or newer") })
    }

    @Test("the warning says AES-CBC without negotiation only when the file names it for such a server", arguments: [
        (.aes128CBC, .required, "AES-CBC without negotiation."), (nil, .required, "AES-CBC."), (.aes256GCM, .required, "AES-CBC."),
        (.aes256CBC, .fallback, "AES-CBC if the server cannot negotiate."), (nil, .never, nil),
    ] as [(OpenVPN.Cipher?, OpenVPNSettings.CBCUse, String?)])
    func theWarningNamesTheUseOfCBC(cipher: OpenVPN.Cipher?, use: OpenVPNSettings.CBCUse, words: String?) {
        var settings = OpenVPNSettings(servers: [], trust: .authority("", mark: .extendedKeyUsage, name: nil))
        (settings.cipher, settings.cbc) = (cipher, use)
        #expect(OpenVPNImportDisplay.oldSettings(settings)
            == words.map { "This server uses old settings: \($0) Ask its administrator to update it." })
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

    /// Also with a username and old settings.
    private func importWithCertificate(_ harness: UIHarness, replacing: ProfileID? = nil) async throws -> (ProfileID, Date) {
        let model = OpenVPNImportModel(app: harness.model, replacing: replacing)
        await model.open(try write(Self.text("pkcs12 client.p12", "cipher AES-256-CBC", "comp-lzo"), in: harness))
        guard case .parts(let parts) = model.stage else { throw CancellationError() }
        let part = try #require(parts.first), source = harness.base.appending(path: "client.p12")
        try M8IdentityFixture.data.write(to: source)
        await model.add(source, for: part)
        await model.unlock(SecretBytes(copying: Array(M8IdentityFixture.passphrase.utf8)))
        model.username = "user.a"
        await model.save()
        let id = try #require(harness.model.profiles.first?.id)
        let text = try #require(harness.model.openVPNRecord(id)?.settings.clientCertificate)
        return (id, try #require(OpenVPNFile.certificateDetails(text)?.expires))
    }

    private final class Moment {
        var now: Date
        init(_ now: Date) { self.now = now }
    }

    @Test("the page and the editor show the servers, the username, the certificate and the old settings")
    func shown() async throws {
        let harness = try await UIHarness.make(openVPN: true, identityValidator: UnpackingValidator())
        defer { harness.model.certificateTimer?.cancel() }
        let (id, expires) = try await importWithCertificate(harness)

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
        // One second before, a new import sets the timer, and the timer alone
        // brings the page over the expiry.
        moment.now = expires.addingTimeInterval(-1)
        _ = try await importWithCertificate(harness, replacing: id)
        #expect(editor.openVPNImport?.certificate?.expiry == "Expires today")
        #expect(await eventually { sleeps.requested.last == .seconds(1) })
        moment.now = expires
        #expect(await eventually {
            sleeps.release()
            return editor.openVPNImport?.certificate?.expiry?.hasPrefix("Expired on ") == true
        })

        // Shows only that both pages can be laid out.
        for tab in [ProfileEditorTab.general, .signInAndTrust] {
            let host = NSHostingView(rootView: ProfileEditorView(editor: editor, tab: tab))
            host.frame = NSRect(x: 0, y: 0, width: 720, height: 680)
            host.layoutSubtreeIfNeeded()
        }
        #expect(!editor.hasUnsavedChanges)
    }

    @Test("a certificate of an import that expires soon warns in the popup and on the page, and is notified once per import")
    func expiryIsTold() async throws {
        let delivery = FakeDelivery()
        let harness = try await UIHarness.make(openVPN: true, identityValidator: UnpackingValidator(), notifications: delivery)
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(identifier: "UTC"))
        let moment = Moment(Date(timeIntervalSince1970: 0))
        func setUp(_ model: AppModel) {
            model.certificateNotices = NotificationCenter()
            model.certificateDate = { moment.now }
            model.certificateCalendar = { [calendar] in calendar }
        }
        harness.model.certificateTimer?.cancel()
        setUp(harness.model)
        defer { harness.model.certificateTimer?.cancel() }
        let (id, expires) = try await importWithCertificate(harness)
        let profile = try #require(harness.model.profiles.first)
        #expect(harness.model.popoverRows.first?.warning == nil && delivery.presented == 0)

        moment.now = expires.addingTimeInterval(-20 * 86_400)
        harness.model.refreshCertificateExpiry()
        let warning = try #require(harness.model.certificateWarning(for: profile))
        #expect(warning.hasPrefix("Client certificate expires in 20 days, on "))
        #expect(harness.model.popoverRows.first?.warning == warning)
        #expect(await eventually { delivery.shown.values.map(\.title) == ["A VPN's client certificate expires soon"] })
        let certificate = try #require(harness.model.clientCertificate(of: profile))
        #expect(harness.model.certificateProfile(onPageOf: .init(profileID: id, certificate: certificate, warning: warning)) == id)
        // The app writes it on its own. Another start reads it from the file.
        var stored: CertificateNotice?
        for _ in 0..<2000 where stored == nil {
            let store = ProfileStore(paths: harness.paths, migrators: [])
            try await store.load()
            stored = await store.localPreferences.certificateNotice(of: id)
            if stored == nil { try await Task.sleep(for: .milliseconds(5)) }
        }
        #expect(stored == CertificateNotice(certificate: certificate, stage: .soon))

        // The next start of the app does not say it again.
        let later = FakeDelivery()
        let next = await harness.restarted(identityValidator: UnpackingValidator(), notifications: later, before: setUp)
        defer { next.model.certificateTimer?.cancel() }
        #expect(next.model.certificateWarning(for: profile) == warning)
        // Time enough for one that should not come.
        try await Task.sleep(for: .milliseconds(500))
        #expect(later.presented == 0)

        // A new import counts as a new certificate.
        _ = try await importWithCertificate(next, replacing: id)
        #expect(next.model.clientCertificate(of: profile) != certificate)
        #expect(await eventually { later.presented == 1 })
    }

    @MainActor
    private final class Seen { var isWithdrawn: Bool? }

    @Test("while a new import is saved, no notice about the old certificate is there or comes")
    func noNoticeDuringAReplacement() async throws {
        let delivery = FakeDelivery()
        let harness = try await UIHarness.make(openVPN: true, identityValidator: UnpackingValidator(), notifications: delivery)
        let app = harness.model, seen = Seen()
        app.certificateNotices = NotificationCenter()
        defer { app.certificateTimer?.cancel() }
        let (id, expires) = try await importWithCertificate(harness)
        app.certificateDate = { expires.addingTimeInterval(-20 * 86_400) }
        app.refreshCertificateExpiry()
        #expect(await eventually { delivery.shown.count == 1 })
        // The old key goes once the new settings are on the disk. The app
        // still knows only the old import then.
        harness.backend.setBeforeNext(.delete) {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated {
                    app.refreshCertificateExpiry()
                    seen.isWithdrawn = delivery.shown.isEmpty
                }
            }
        }
        _ = try await importWithCertificate(harness, replacing: id)
        #expect(seen.isWithdrawn == true)
        #expect(app.importReplacements.isEmpty)
        #expect(await eventually { delivery.shown.count == 1 && delivery.presented == 2 })
    }

    @Test("without the engine a stored import gives no warning and no notification")
    func expiryIsNotToldWithoutTheEngine() async throws {
        let harness = try await UIHarness.make(openVPN: true, identityValidator: UnpackingValidator())
        let (id, expires) = try await importWithCertificate(harness)
        harness.model.certificateTimer?.cancel()
        let delivery = FakeDelivery()
        let model = await harness.restarted(openVPN: false, notifications: delivery) {
            $0.certificateNotices = NotificationCenter()
            $0.certificateDate = { expires.addingTimeInterval(-3 * 86_400) }
        }.model
        defer { model.certificateTimer?.cancel() }
        let profile = try #require(model.profiles.first { $0.id == id })
        #expect(model.certificateWarning(for: profile) == nil && model.popoverRows.first?.warning == nil)
        // Time enough for one that should not come.
        try await Task.sleep(for: .milliseconds(500))
        #expect(delivery.questions == 0 && delivery.presented == 0)
    }

    private nonisolated static let authority = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"

    @Test("the approval of names says when the rules accept any server of an authority, and when they are not those of the file now", arguments: [
        (OpenVPN.ServerTrust.authority(authority, mark: .extendedKeyUsage, name: nil), NamesApprovalReview.RulesNote?.some(.anyServer)),
        (.authority(authority, mark: .extendedKeyUsage, name: .name("vpn.example.com")), nil),
        (.fingerprints([fingerprint], mark: nil), nil),
    ])
    func approvalOfAnyServer(trust: OpenVPN.ServerTrust, note: NamesApprovalReview.RulesNote?) async throws {
        let harness = try await UIHarness.make(openVPN: true)
        let model = OpenVPNImportModel(app: harness.model)
        await model.open(try write(Self.text(), in: harness))
        await model.save()
        let profile = try #require(harness.model.profiles.first), imported = try #require(harness.model.openVPNRecord(profile.id))
        let settings = OpenVPNSettings(servers: imported.settings.servers, trust: trust)
        let rules = try #require(OpenVPNTrustDigest(trust))
        let other = try #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: "0a", count: 32)))
        for (shown, want) in [(rules, note), (other, .notInFile)] {
            let names = ApprovedNames(servers: [try #require(IPAddressLiteral(rawValue: "192.0.2.53"))],
                                      gatewayNames: [try #require(DNSDomain(rawValue: "corp.example.com"))],
                                      addedNames: [], gateways: profile.endpoints, rules: [shown])
            let proposal = NamesProposal(token: try #require(DNSProposalDigest(rawValue: String(repeating: "a", count: 64))), names: names, isInUse: false)
            var dependencies = harness.model.dependencies
            dependencies.namesApproval = OneProposal(proposal: proposal)
            let app = AppModel(dependencies: dependencies).ignoringUnresponsiveHelper()
            await app.start()
            app.openVPNStates[profile.id] = .complete(OpenVPNRecord(importID: imported.importID, settings: settings, clientKeyNeedsPassphrase: false))
            let review = NamesApprovalReview(model: app, profile: profile)
            await review.start()
            #expect(review.phase == .asking(proposal, nil) && review.rulesNote == want)
        }
    }

    private struct OneProposal: NamesApprovalService {
        let proposal: NamesProposal
        func read(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> NamesApprovalReading { .init(waiting: proposal) }
        func approve(_ proposal: NamesProposal, for profileID: ProfileID, attempt: AttemptID?, answer: NamesAnswerID, through coordinator: RuntimeCoordinator) async -> NamesApprovalAnswer { .notCurrent }
        func takeBack(for profileID: ProfileID) async -> NamesTakeBackAnswer { .done }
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
        #expect(OpenVPNServersNote.note(editor).hasPrefix("They come from the imported file."))
        harness.model.openVPNStates[id] = .serversDiffer(record)
        #expect(editor.openVPNImport?.problem != nil && !OpenVPNServersNote.note(editor).contains("imported file"))
        editor.draft.endpoints[0].host = "b.example.com"
        #expect(OpenVPNServersNote.lines(editor) == ["b.example.com, port 1194"])
        harness.model.openVPNStates[id] = .incomplete(.settingsMissing)
        #expect(editor.openVPNImport?.servers.isEmpty == true && editor.openVPNImport?.problem != nil)
        #expect(OpenVPNServersNote.lines(editor) == ["b.example.com, port 1194"])
        #expect(!OpenVPNServersNote.note(editor).contains("imported file"))
        harness.model.openVPNStates[id] = nil
        #expect(editor.openVPNImport == nil && !OpenVPNServersNote.note(editor).contains("imported file"))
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

    /// The same stores, opened by an app without the engine and then again by
    /// one with it.
    @Test("without the engine imports are listed, renamed and deleted with their keys, and nothing goes into recovery")
    func handledWithoutTheEngine() async throws {
        var harness: UIHarness! = try await UIHarness.make(profiles: [try UIFixtures.profile(UIFixtures.nameA)], openVPN: true)
        var ids: [ProfileID] = []
        for name in ["First", "Second"] {
            let model = OpenVPNImportModel(app: harness.model)
            await model.open(try write(Self.text("<tls-crypt>", Self.staticKey + "</tls-crypt>"), "\(name).ovpn", in: harness))
            await model.save()
            guard case .saved(let id) = model.stage else { Issue.record("not saved: \(model.stage)"); return }
            ids.append(id)
        }
        let folder = harness.storeDirectory.appending(path: "openvpn")
        func settingsFiles() throws -> Set<String> { Set(try FileManager.default.contentsOfDirectory(atPath: folder.path)) }
        #expect(try settingsFiles() == Set(ids.map(\.rawValue)) && harness.backend.itemCount == 2)
        let settings = try Data(contentsOf: folder.appending(path: ids[1].rawValue))
        let keys = harness.backend.storedAccounts.filter { $0.hasPrefix(ids[1].rawValue + ":") }

        let after = await harness.restarted(openVPN: false)
        let without = after.model
        #expect(without.storeStatus == .ready && !without.manifestInRecovery)
        #expect(without.profiles == harness.model.profiles && without.profiles.map(\.displayName) == [UIFixtures.nameA, "First", "Second"])
        #expect(!without.importsOpenVPN)
        for profile in without.profiles where profile.backend == .openVPN {
            #expect(without.connectControl(for: profile) == .notInstalled(.openVPN) && without.openVPNDisplay(profile.id) == nil)
        }
        await without.deleteProfile(ids[0])
        #expect(without.profileMessages[ids[0]] == nil && without.pendingDeletions.isEmpty)
        #expect(keys.count == 1 && harness.backend.storedAccounts == keys)
        // Before the next save, which would write both files again.
        for file in [harness.paths.profilesFile, harness.paths.profilesBackupFile] {
            #expect(try !String(contentsOf: file, encoding: .utf8).contains(ids[0].rawValue))
        }
        let editor = ProfileEditor(model: without, mode: .edit(ids[1]))
        editor.draft.displayName = "Renamed"
        #expect(await editor.save())
        #expect(without.storeStatus == .ready && without.profiles.map(\.displayName) == [UIFixtures.nameA, "Renamed"])
        // It does not know the settings files, so it leaves them.
        #expect(try settingsFiles() == Set(ids.map(\.rawValue)))

        // Nothing is removed while the first copy may still import.
        harness = nil
        #expect(await eventually { OpenVPNPresence(paths: after.paths).beginAlone() })
        let with = await after.restarted(openVPN: true).model
        #expect(with.storeStatus == .ready && with.profiles == without.profiles)
        #expect(try settingsFiles() == [ids[1].rawValue] && Data(contentsOf: folder.appending(path: ids[1].rawValue)) == settings)
        #expect(after.backend.storedAccounts == keys)
        guard case .complete = with.openVPNStates[ids[1]] else { Issue.record("the renamed import is not complete"); return }
    }
}
