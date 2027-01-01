import Foundation
import Observation
import OpenVPNImport
import ProfileStore
import VPNCore
import VPNRuntime

/// One import, from the chosen file to the saved profile. The keys stay in
/// this object until they are saved or the window closes.
@MainActor @Observable
final class OpenVPNImportModel: Identifiable {
    enum Stage: Equatable {
        case reading
        /// Files that the chosen one names.
        case parts([OpenVPNFile.MissingPart])
        case refused([String], hasMore: Bool)
        case review(OpenVPNImportDisplay)
        case saved(ProfileID)
        /// Ended without a profile; the text says why.
        case failed(String)
    }

    struct LockedFile: Equatable {
        let part: OpenVPNFile.MissingPart
        let url: URL
        var name: String { OpenVPNImportDisplay.fromFile(url.lastPathComponent) }
    }

    static let keyNote = "Zeo has stored the key in your Keychain. The file that it came from still contains it; delete that file if you do not need it."
    static let savedNote = "The VPN is saved."

    private(set) var stage = Stage.reading
    /// The reason why a chosen part was not taken.
    private(set) var partMessage: String?
    /// A PKCS#12 file that waits for its passphrase.
    private(set) var locked: LockedFile?
    /// That file is being opened.
    private(set) var isOpening = false
    private(set) var isSaving = false
    /// What the window says after the import was saved.
    private(set) var endNote = savedNote
    var name = ""
    /// For a server that asks for one. It can also be entered later.
    var username = ""
    private(set) var asksForUsername = false
    /// The profile that gets a new import, or nil for a new profile.
    let replacing: ProfileID?

    @ObservationIgnored private let app: AppModel
    @ObservationIgnored private var file: OpenVPNFile?
    @ObservationIgnored private var imported: ImportedOpenVPN?
    @ObservationIgnored private var isClosed = false

    init(app: AppModel, replacing: ProfileID? = nil) {
        self.app = app
        self.replacing = replacing
    }

    var title: String {
        guard let replacing else { return "New VPN from an OpenVPN file" }
        let name = app.profiles.first { $0.id == replacing }.map { DisplayText.sanitize($0.displayName) }
        return "New file for " + (name ?? "this VPN")
    }

    /// Quitting now would lose the files that were chosen.
    var hasUnsavedChanges: Bool {
        switch stage {
        case .parts, .review: true
        case .reading, .refused, .saved, .failed: false
        }
    }

    var endedWithoutProfile: Bool {
        switch stage {
        case .refused, .failed: true
        case .reading, .parts, .review, .saved: false
        }
    }

    var canSave: Bool {
        guard case .review = stage, !isSaving, !usernameIsWrong else { return false }
        return replacing != nil || (try? VPNProfile(
            displayName: name, backend: .openVPN, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 1)])) != nil
    }

    /// Too long, or with characters that no field shows.
    var usernameIsWrong: Bool { asksForUsername && !username.isEmpty && VPNUsername(rawValue: username) == nil }

    /// The field was emptied. The profile then keeps the name that it has.
    var keepsUsername: Bool { asksForUsername && username.isEmpty && replacing.flatMap(app.openVPNUsername) != nil }

    func open(_ url: URL) async {
        do {
            let contents = try await Self.read(url)
            guard !isClosed else { return }
            file = try OpenVPNFile(contents)
            if name.isEmpty { name = String(DisplayText.sanitize(url.deletingPathExtension().lastPathComponent).prefix(80)) }
            goOn()
        } catch let refusals as OpenVPNRefusals {
            refuse(refusals)
        } catch let error as ClientIdentityError {
            stage = .refused([Self.text(error)], hasMore: false)
        } catch {
            stage = .refused([Self.text(.readFailed(code: 0))], hasMore: false)
        }
    }

    func add(_ url: URL, for part: OpenVPNFile.MissingPart) async {
        guard !isOpening else { return }
        partMessage = nil
        if part.isPKCS12 {
            guard case .parts(let parts) = stage, parts.contains(part) else { return }
            locked = LockedFile(part: part, url: url)
            return
        }
        do {
            let contents = try await Self.read(url)
            // Another file can have filled this part in the meantime.
            guard !isClosed, case .parts(let parts) = stage, parts.contains(part) else { return }
            try file?.add(contents, for: part)
            goOn()
        } catch let refusal as OpenVPNRefusal {
            partMessage = OpenVPNImportDisplay.partName(part.option) + ": " + OpenVPNImportDisplay.text(refusal.reason)
        } catch let error as ClientIdentityError {
            partMessage = Self.text(error)
        } catch {
            partMessage = Self.text(.readFailed(code: 0))
        }
    }

    func refuseLongPassphrase() { partMessage = UIMessage.clientIdentity(.passphraseTooLong).text }

    /// Opens the waiting PKCS#12 file. After a wrong passphrase it waits again.
    func unlock(_ passphrase: consuming SecretBytes) async {
        guard let locked, !isOpening else { return }
        isOpening = true
        defer { isOpening = false }
        partMessage = nil
        do {
            let text = try await app.profileStore.unpackClientIdentity(from: locked.url, passphrase: passphrase)
            guard !isClosed, case .parts(let parts) = stage, parts.contains(locked.part) else { return }
            try file?.add(text, for: locked.part)
            self.locked = nil
            goOn()
        } catch let refusal as OpenVPNRefusal {
            partMessage = OpenVPNImportDisplay.partName(refusal.option ?? "") + ": " + OpenVPNImportDisplay.text(refusal.reason)
        } catch let error as ClientIdentityError {
            partMessage = UIMessage.clientIdentity(error).text
        } catch {
            partMessage = Self.text(.readFailed(code: 0))
        }
    }

    /// A chosen file can be on a slow drive, so it is not read here.
    @concurrent
    private static func read(_ url: URL) async throws -> SecretBytes {
        try OpenVPNFileReader.read(at: url, maximumBytes: OpenVPNFile.maximumBytes)
    }

    private func goOn() {
        let missing = file?.missingParts ?? []
        guard missing.isEmpty else {
            stage = .parts(missing)
            return
        }
        guard let whole = file.take() else { return }
        do {
            let result = try whole.finish()
            stage = .review(OpenVPNImportDisplay(
                result.settings,
                certificate: ClientIdentityDetails(name: result.certificate?.name, expires: result.certificate?.expires),
                needsPassphrase: result.clientKeyNeedsPassphrase, now: app.certificateDate(), calendar: app.certificateCalendar()))
            if result.settings.clientCertificate != nil || result.settings.controlKeyKind != nil { endNote = Self.keyNote }
            asksForUsername = result.settings.asksForPassword
            if username.isEmpty, let replacing { username = app.openVPNUsername(replacing) ?? "" }
            imported = consume result
        } catch { refuse(error) }
    }

    private func refuse(_ refusals: OpenVPNRefusals) {
        file = nil
        stage = .refused(refusals.refusals.map(OpenVPNImportDisplay.text), hasMore: refusals.hasMore)
    }

    func save() async {
        guard canSave, let openVPN = app.dependencies.openVPN, let result = imported.take() else { return }
        isSaving = true
        defer { isSaving = false }
        if let replacing {
            app.reconnect.withdrawLoginStart(replacing)
            app.importReplacements.insert(replacing)
            app.applyNotificationCertificates()
        }
        do {
            let id: ProfileID
            if let replacing {
                try await openVPN.replace(replacing, with: result, username: VPNUsername(rawValue: username))
                id = replacing
            } else {
                id = try await openVPN.add(result, name: name, username: VPNUsername(rawValue: username)).id
            }
            stage = .saved(id)
        } catch OpenVPNProfiles.Failure.unknown {
            stage = .failed("Zeo cannot tell whether the profile was saved. Quit and reopen Zeo, then look for it in the list.")
        } catch OpenVPNProfiles.Failure.leftBehind {
            stage = .failed(replacing == nil
                ? "The profile could not be saved. A part of it, such as its key, may still be on this Mac. Zeo tries to remove it later."
                : "The new import could not be saved. The profile is unchanged. The new key may still be in your Keychain. It goes at the latest with the next import, or when you delete the profile.")
        } catch {
            stage = .failed(replacing == nil
                ? "The profile could not be saved. Nothing was kept. Choose the file again."
                : "The new import could not be saved. The profile is unchanged. Choose the file again.")
        }
        await app.reloadLists()
        if let replacing {
            app.importReplacements.remove(replacing)
            app.applyNotificationCertificates()
        }
    }

    /// Drops the keys when the window closes.
    func discard() {
        isClosed = true
        locked = nil
        file = nil
        imported = nil
    }

    private static func text(_ error: ClientIdentityError) -> String {
        switch error {
        case .fileTooLarge: "The file is too large."
        case .fileEmpty: "The file is empty."
        case .notRegularFile: "Choose the file itself, not a link or a folder."
        default: "The file could not be read."
        }
    }
}
