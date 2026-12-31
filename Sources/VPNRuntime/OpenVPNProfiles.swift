import CredentialStore
import ProfileStore
import VPNCore

/// Stores imported OpenVPN profiles: the settings in a file, the keys in the
/// Keychain, and the profile in the shared file.
///
/// The import ID in the settings file names the import in use. The order of the
/// writes makes a stop after any of them harmless: what is not in use yet, or
/// not any more, is found and removed by ``removeLeftovers()``. A profile whose
/// settings file is missing or unreadable keeps all its keys, because the file
/// may come back; the next import or its deletion removes them.
public actor OpenVPNProfiles {
    public enum Status: Equatable, Sendable {
        case complete(OpenVPNRecord)
        /// The profile and its import name different servers, because an older
        /// Zeo changed them or a new import was stopped before its last step.
        case serversDiffer(OpenVPNRecord)
        case incomplete(Reason)

        public enum Reason: Equatable, Sendable {
            case settingsMissing, settingsUnreadable, newerVersion, keyMissing
        }
    }

    public enum Failure: Error, Equatable, Sendable {
        /// Another import is being saved, here or by another copy of Zeo, or
        /// that copy removes leftovers.
        case busy
        /// Nothing was saved.
        case notSaved
        /// The import was not saved, but a key or its settings may still be
        /// there.
        case leftBehind
        /// It is not known what was saved. The next start finds out.
        case unknown
    }

    private let profiles: ProfileStore
    private let credentials: CredentialStore
    private let presence: OpenVPNPresence
    private var isSaving = false

    public init(profiles: ProfileStore, credentials: CredentialStore, presence: OpenVPNPresence) {
        self.profiles = profiles
        self.credentials = credentials
        self.presence = presence
    }

    // MARK: Import

    /// After it returns, call `presence.endImport()`.
    private func beginImport() throws(Failure) {
        guard !isSaving else { throw .busy }
        switch presence.startImport() {
        case .begun: return
        case .busy: throw .busy
        case .unavailable: throw .notSaved
        }
    }

    /// Saves an import as a new profile. The profile comes last, so that it is
    /// never there without its settings and keys.
    public func add(
        _ imported: consuming ImportedOpenVPN, name: String, username: VPNUsername? = nil
    ) async throws -> VPNProfile {
        try beginImport()
        defer { presence.endImport() }
        guard Self.hasItsKeys(imported) else { throw Failure.notSaved }
        isSaving = true
        defer { isSaving = false }
        let id = ProfileID()
        let record = Self.record(imported, username)
        do {
            // The settings come first: they are what a clean-up looks for.
            try await profiles.saveOpenVPNRecord(record, for: id)
            try await saveKeys(imported, record, for: id)
        } catch {
            throw await remove(id) ? Failure.notSaved : .leftBehind
        }
        do {
            return try await profiles.publishOpenVPNProfile(id, newName: name, endpoints: record.settings.endpoints)
        } catch ProfileStoreError.savedNotSynced, ProfileStoreError.writeOutcomeUnknown {
            // The profile is or may be stored, so its keys and settings stay.
            throw Failure.unknown
        } catch {
            throw await remove(id) ? Failure.notSaved : .leftBehind
        }
    }

    /// Replaces the import of a stored profile. Until the settings file is
    /// replaced the old one is in use, afterwards the new one. An error other
    /// than ``Failure/unknown`` means that the old one stays in use, or that
    /// the profile was deleted meanwhile. A key is
    /// removed only when it is certain which import the file names from now on.
    /// Without a new user name the profile keeps the one it has.
    public func replace(
        _ id: ProfileID, with imported: consuming ImportedOpenVPN, username: VPNUsername? = nil
    ) async throws {
        try beginImport()
        defer { presence.endImport() }
        guard Self.hasItsKeys(imported) else { throw Failure.notSaved }
        isSaving = true
        defer { isSaving = false }
        guard try await profiles.profile(id: id)?.backend == .openVPN else { throw ProfileStoreError.profileNotFound }
        var known: VPNUsername?
        if case .ready(let old)? = try? await profiles.openVPNRecord(for: id) { known = old.settings.username }
        let record = Self.record(imported, username ?? known)
        do {
            try await saveKeys(imported, record, for: id)
        } catch {
            throw await removeKeys(of: record.importID, for: id) ? Failure.notSaved : .leftBehind
        }
        do {
            try await profiles.saveOpenVPNRecord(record, for: id)
        } catch {
            // The file decides, not the error. Until it is certain that the
            // file stays as it is, both imports keep their keys.
            switch try? await profiles.durableOpenVPNRecord(for: id) {
            case .ready(let found)? where found.importID == record.importID: break
            case .ready?, .missing?:
                throw await removeKeys(of: record.importID, for: id) ? Failure.notSaved : .leftBehind
            case .unreadable?, .newerVersion?, nil: throw Failure.unknown
            }
        }
        await removeOtherKeys(than: record.importID, for: id)
        do {
            try await profiles.publishOpenVPNProfile(id, newName: nil, endpoints: record.settings.endpoints)
        } catch ProfileStoreError.profileNotFound, ProfileStoreError.profileDeletionPending {
            // Deleted meanwhile. The new settings and keys go only once it is
            // certain that the profile stays deleted. Until then they are the
            // import in use, and the next start finds out.
            guard presence.beginAlone() else { throw Failure.unknown }
            defer { presence.endAlone() }
            guard (try? await profiles.leftoverOpenVPNProfiles())?.contains(id) == true else { throw Failure.unknown }
            throw await remove(id) ? Failure.notSaved : .leftBehind
        } catch {
            // The new import is in use. The status says that the servers differ.
        }
    }

    /// Gives the profile the servers of its import again.
    public func useImportedServers(_ id: ProfileID) async throws {
        try beginImport()
        defer { presence.endImport() }
        // A new import in between would get the servers of the old one.
        isSaving = true
        defer { isSaving = false }
        guard case .ready(let record) = try await profiles.openVPNRecord(for: id) else { throw ProfileStoreError.profileNotFound }
        try await profiles.publishOpenVPNProfile(id, newName: nil, endpoints: record.settings.endpoints)
    }

    /// The name that the user signs in with, also for another one later. The
    /// import and its keys stay as they are.
    public func setUsername(_ username: VPNUsername, for id: ProfileID) async throws {
        // Another copy that imports meanwhile would lose its import to this one.
        guard !isSaving, presence.beginImport() else { throw Failure.busy }
        defer { presence.endImport() }
        isSaving = true
        defer { isSaving = false }
        guard case .ready(let record) = try await profiles.openVPNRecord(for: id) else { throw ProfileStoreError.profileNotFound }
        var settings = record.settings
        settings.username = username
        try await profiles.saveOpenVPNRecord(
            OpenVPNRecord(importID: record.importID, settings: settings, clientKeyNeedsPassphrase: record.clientKeyNeedsPassphrase),
            for: id)
    }

    // MARK: State

    public func status(of id: ProfileID) async throws -> Status {
        guard let profile = try await profiles.profile(id: id), profile.backend == .openVPN else {
            throw ProfileStoreError.profileNotFound
        }
        let record: OpenVPNRecord
        switch try await profiles.openVPNRecord(for: id) {
        case .missing: return .incomplete(.settingsMissing)
        case .unreadable: return .incomplete(.settingsUnreadable)
        case .newerVersion: return .incomplete(.newerVersion)
        case .ready(let found): record = found
        }
        let binding = CredentialBinding(openVPN: record)
        for key in record.keys {
            let state = try await credentials.currentState(profileID: id, slotID: key.slot(record.importID), binding: binding)
            guard state == .saved else { return .incomplete(.keyMissing) }
        }
        return profile.endpoints == record.settings.endpoints ? .complete(record) : .serversDiffer(record)
    }

    // MARK: Clean-up

    /// Removes the keys of imports that are not in use, and the settings and
    /// keys of profiles that do not exist. Does nothing during an import, nor
    /// while another copy of Zeo runs, which may be importing or still have a
    /// deleted profile in its list; the next start does it then.
    public func removeLeftovers() async throws {
        guard !isSaving, presence.beginAlone() else { return }
        isSaving = true
        defer {
            isSaving = false
            presence.endAlone()
        }
        for id in try await profiles.leftoverOpenVPNProfiles() {
            // Asked again for each: removing the one before took time, and a
            // version that does not announce itself may have put this one back.
            guard try await profiles.leftoverOpenVPNProfiles().contains(id) else { continue }
            await remove(id)
        }
        for profile in try await profiles.profiles() where profile.backend == .openVPN {
            // An error with one profile does not stop the others.
            guard case .ready(let record)? = try? await profiles.durableOpenVPNRecord(for: profile.id) else { continue }
            await removeOtherKeys(than: record.importID, for: profile.id)
        }
    }

    /// Keys first: without the settings nothing would lead to them any more.
    /// False when something may still be there.
    @discardableResult
    private func remove(_ id: ProfileID) async -> Bool {
        if case .failed = await credentials.purge(profileID: id) { return false }
        return (try? await profiles.removeOpenVPNRecord(for: id)) != nil
    }

    /// False when one may still be there.
    private func removeKeys(of importID: OpenVPNImportID, for id: ProfileID) async -> Bool {
        var isGone = true
        for key in OpenVPNKey.allCases {
            if case .failed = await credentials.forget(profileID: id, slotID: key.slot(importID)) { isGone = false }
        }
        return isGone
    }

    private func removeOtherKeys(than importID: OpenVPNImportID, for id: ProfileID) async {
        let current = OpenVPNKey.allCases.map { $0.slot(importID) }
        for slot in (try? await credentials.openVPNKeySlots(profileID: id)) ?? [] where !current.contains(slot) {
            _ = await credentials.forget(profileID: id, slotID: slot)
        }
    }

    // MARK: Parts

    /// Exactly the keys that the settings ask for.
    private static func hasItsKeys(_ imported: borrowing ImportedOpenVPN) -> Bool {
        (imported.settings.clientCertificate != nil) == (imported.clientKey != nil)
            && (imported.settings.controlKeyKind != nil) == (imported.controlKey != nil)
    }

    private static func record(_ imported: borrowing ImportedOpenVPN, _ username: VPNUsername?) -> OpenVPNRecord {
        var settings = imported.settings
        settings.username = settings.asksForPassword ? username ?? settings.username : nil
        return OpenVPNRecord(
            importID: OpenVPNImportID(), settings: settings, clientKeyNeedsPassphrase: imported.clientKeyNeedsPassphrase)
    }

    private func saveKeys(_ imported: borrowing ImportedOpenVPN, _ record: OpenVPNRecord, for id: ProfileID) async throws {
        let binding = CredentialBinding(openVPN: record)
        switch imported.clientKey {
        case .some(let key):
            try await credentials.saveOpenVPNKey(profileID: id, slotID: OpenVPNKey.client.slot(record.importID), binding: binding, secret: key)
        case .none: break
        }
        switch imported.controlKey {
        case .some(let key):
            try await credentials.saveOpenVPNKey(profileID: id, slotID: OpenVPNKey.control.slot(record.importID), binding: binding, secret: key)
        case .none: break
        }
    }
}
