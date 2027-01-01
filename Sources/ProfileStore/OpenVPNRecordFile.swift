import Darwin
import Foundation
import OpenVPNRecordCoding
import VPNCore

/// The settings of imported OpenVPN profiles. They are not in the shared
/// profile file, because an older Zeo could then not read any profile.
extension ProfileStore {
    public enum OpenVPNRecordState: Equatable, Sendable {
        case missing
        case ready(OpenVPNRecord)
        /// Damaged, or changed by another program.
        case unreadable
        case newerVersion
    }

    public func openVPNRecord(for profile: ProfileID) throws -> OpenVPNRecordState {
        try requireLoaded()
        return try readOpenVPNRecord(profile)
    }

    private func readOpenVPNRecord(_ profile: ProfileID) throws -> OpenVPNRecordState {
        switch try POSIXFile.read(at: paths.openVPNFile(profile), cap: OpenVPNRecordCoding.maximumBytes) {
        case .missing: .missing
        case .data(let data):
            switch OpenVPNRecordCoding.decode(data) {
            case .ready(let record): .ready(record)
            case .unreadable: .unreadable
            case .newerVersion: .newerVersion
            }
        case .oversize, .notRegularFile: .unreadable
        }
    }

    /// Writes the settings of a profile in one step and reads them back. After
    /// an error, ``openVPNRecord(for:)`` tells which ones are in the file.
    /// Those of a stored profile are replaced only while the profile file is the
    /// one in memory: another copy may have saved the profile in a newer form.
    public func saveOpenVPNRecord(_ record: OpenVPNRecord, for profile: ProfileID) throws {
        try requireLoaded()
        try requireReady()
        try requireManifestReady()
        try requireWritable()
        guard !manifest.isTombstoned(profile) else { throw ProfileStoreError.profileDeletionPending }
        guard !catalog.contains(profile) || isProfilesFileCurrent() else { throw ProfileStoreError.profilesFileChanged }
        let data = try OpenVPNRecordCoding.encode(record)
        // Before anything reaches the disk: a text in the wrong place could be
        // a key, and a file that stays behind would hold it.
        guard data.count <= OpenVPNRecordCoding.maximumBytes, OpenVPNRecordCoding.decode(data) == .ready(record) else {
            throw ProfileStoreError.writeVerificationFailed
        }
        try POSIXFile.ensureDirectory(paths.storeDirectory)
        try writer.writeAtomically(
            data, to: paths.openVPNFile(profile), backup: nil, directory: paths.openVPNDirectory,
            preserveExistingPrimaryAsBackup: false, readCap: OpenVPNRecordCoding.maximumBytes,
            verify: { written in
                guard OpenVPNRecordCoding.decode(written) == .ready(record) else { throw ProfileStoreError.writeVerificationFailed }
            })
        try POSIXFile.fsyncDirectory(paths.storeDirectory)
    }

    /// The settings now in the file, once it is certain that they stay there
    /// after a crash. Throws when that is not certain.
    public func durableOpenVPNRecord(for profile: ProfileID) throws -> OpenVPNRecordState {
        try requireLoaded()
        // Without the folder there are no settings, and only its absence has
        // to last.
        let hasFolder = try openVPNFileNames() != nil
        if hasFolder { try writer.syncDirectory(paths.openVPNDirectory) }
        try writer.syncDirectory(paths.storeDirectory)
        return hasFolder ? try readOpenVPNRecord(profile) : .missing
    }

    /// Makes an imported profile visible, or gives it the servers of its
    /// import. The name and the user's own routes of a stored one stay.
    /// After `savedNotSynced` it is in the file, after `writeOutcomeUnknown` it
    /// may be; after any other error it is not.
    @discardableResult
    public func publishOpenVPNProfile(_ id: ProfileID, newName: String?, endpoints: [VPNEndpoint]) throws -> VPNProfile {
        try requireLoaded()
        try requireReady()
        let stored = catalog.profiles.first { $0.id == id }
        guard (stored == nil) == (newName != nil), stored?.backend ?? .openVPN == .openVPN else {
            throw stored == nil ? ProfileStoreError.profileNotFound : .duplicateProfileID
        }
        let profile = try VPNProfile(
            id: id, displayName: stored?.displayName ?? newName ?? "", backend: .openVPN, endpoints: endpoints,
            networkPolicyExtension: stored?.networkPolicyExtension)
        try publish(profile)
        return profile
    }

    /// The profiles whose settings are left over: neither in the profile file
    /// nor in its backup, and with no clean-up open. Empty as long as one of
    /// the files cannot be read, when the profile file is not the one that was
    /// loaded or saved last, and when there is none at all: the right one
    /// may come back, and the keys would be gone. Throws while the last write of
    /// the profile file is not confirmed, for the same reason.
    public func leftoverOpenVPNProfiles() throws -> [ProfileID] {
        try requireLoaded()
        try requireReady()
        try requireManifestReady()
        try syncProfiles()
        guard isProfilesFileCurrent(), let backup = backupProfileIDs(), let names = try openVPNFileNames() else { return [] }
        // Every write here is one step of this actor, so none is under way.
        for name in names where name.hasPrefix(".tmp.") {
            POSIXFile.remove(paths.openVPNDirectory.appendingPathComponent(name, isDirectory: false))
        }
        return names.compactMap(ProfileID.init(rawValue:)).filter {
            !catalog.contains($0) && !backup.contains($0) && !manifest.isTombstoned($0)
        }
    }

    /// Nil when there is no folder yet.
    private func openVPNFileNames() throws -> [String]? {
        var status = stat()
        guard lstat(paths.openVPNDirectory.path, &status) == 0 else {
            if errno == ENOENT { return nil }
            throw ProfileStoreError.ioFailure(code: errno)
        }
        guard (status.st_mode & S_IFMT) == S_IFDIR else { throw ProfileStoreError.ioFailure(code: ENOTDIR) }
        return try FileManager.default.contentsOfDirectory(atPath: paths.openVPNDirectory.path)
    }

    /// Removes the settings of a profile that is not stored any more. They stay
    /// when the profile file or its backup, as they are now, name it or cannot
    /// be read: another copy may have put the profile back.
    public func removeOpenVPNRecord(for profile: ProfileID) throws {
        try requireLoaded()
        try requireReady()
        guard !catalog.contains(profile), profileIDs(in: paths.profilesFile)?.contains(profile) == false,
              backupProfileIDs()?.contains(profile) == false
        else { throw ProfileStoreError.duplicateProfileID }
        try POSIXFile.removeIfPresent(paths.openVPNFile(profile))
    }
}
