import Foundation
import VPNCore

/// What the preferences file held when it was last read or written.
enum LocalPreferencesFile: Equatable, Sendable {
    case missing
    case tree(LocalPreferencesTree)
    case unreadable
    case newerVersion
}

/// The local preferences file. It lives in this actor so that restoring
/// profiles cannot skip clearing the automatic flags. A problem here never
/// changes ``LoadState`` or blocks profiles.
extension ProfileStore {
    public var localPreferences: LocalPreferences {
        switch localPreferencesFile {
        case .missing: return LocalPreferences(condition: .ready, tree: LocalPreferencesTree())
        case .tree(let tree): return LocalPreferences(condition: .ready, tree: pruned(tree))
        case .unreadable: return LocalPreferences(condition: .unreadable, tree: LocalPreferencesTree())
        case .newerVersion: return LocalPreferences(condition: .newerVersion, tree: LocalPreferencesTree())
        }
    }

    /// A failure can still leave the new value on disk; read
    /// ``localPreferences`` again after one.
    public func setReconnectAutomatically(_ value: Bool, for profileID: ProfileID) throws {
        guard try profile(id: profileID) != nil else { throw ProfileStoreError.profileNotFound }
        var tree = pruned(try editableLocalPreferences())
        tree.setAutomaticFlag(.reconnectAutomatically, of: profileID, to: value)
        try persistLocalPreferences(tree)
    }

    /// A failure can still leave the new value on disk, as with
    /// ``setReconnectAutomatically(_:for:)``.
    public func setConnectAtLogin(_ value: Bool, for profileID: ProfileID) throws {
        guard try profile(id: profileID) != nil else { throw ProfileStoreError.profileNotFound }
        var tree = pruned(try editableLocalPreferences())
        tree.setAutomaticFlag(.connectAtLogin, of: profileID, to: value)
        try persistLocalPreferences(tree)
    }

    /// A failure can still leave the new value on disk, as with
    /// ``setReconnectAutomatically(_:for:)``.
    public func setAppPreference(_ preference: AppPreference, to value: Bool) throws {
        var tree = pruned(try editableLocalPreferences())
        tree.setAppPreference(preference, to: value)
        try persistLocalPreferences(tree)
    }

    /// A failure can still leave the new value on disk, as with
    /// ``setReconnectAutomatically(_:for:)``.
    public func setNewCheckSchedule(_ schedule: CheckDefinition.Schedule?) throws {
        var tree = pruned(try editableLocalPreferences())
        tree.newCheckSchedule = schedule
        try persistLocalPreferences(tree)
    }

    /// A failure can still leave the new value on disk, as with
    /// ``setReconnectAutomatically(_:for:)``.
    public func setHiddenInPopup(_ value: Bool, for profileID: ProfileID) throws {
        guard try profile(id: profileID) != nil else { throw ProfileStoreError.profileNotFound }
        var tree = pruned(try editableLocalPreferences())
        tree.setHiddenInPopup(value, of: profileID)
        try persistLocalPreferences(tree)
    }

    /// Keeps that the user turned off the line about these two profiles, for
    /// the shared addresses that the digest names. A failure can still leave
    /// the new value on disk, as with ``setReconnectAutomatically(_:for:)``.
    public func setDismissedOverlap(_ digest: String, _ a: ProfileID, _ b: ProfileID) throws {
        for id in [a, b] {
            guard try profile(id: id) != nil else { throw ProfileStoreError.profileNotFound }
        }
        var tree = pruned(try editableLocalPreferences())
        tree.setDismissedOverlap(digest, a, b)
        try persistLocalPreferences(tree)
    }

    /// Keeps that the user turned off the warning about this profile's share of
    /// all public addresses, in percent. A failure can still leave the new
    /// value on disk, as with ``setReconnectAutomatically(_:for:)``.
    public func setDismissedShare(_ percent: Int, of profileID: ProfileID) throws {
        guard try profile(id: profileID) != nil else { throw ProfileStoreError.profileNotFound }
        var tree = pruned(try editableLocalPreferences())
        tree.setDismissedShare(percent, of: profileID)
        try persistLocalPreferences(tree)
    }

    /// Stores the profile's menu bar label, normalized; nil removes it. No two
    /// profiles can have the same one. A failure can still leave the new value
    /// on disk, as with ``setReconnectAutomatically(_:for:)``.
    public func setMenuBarLabel(_ text: String?, for profileID: ProfileID) throws {
        // Without profiles that are being deleted: nobody can see their labels.
        let order = try profiles().map(\.id)
        guard order.contains(profileID) else { throw ProfileStoreError.profileNotFound }
        let label = try text.map { text in
            guard let label = ProfileLabel.normalized(text) else { throw LocalPreferencesError.invalidLabel }
            return label
        }
        var tree = pruned(try editableLocalPreferences())
        if let label {
            // Over all profiles: of two with the same label in the file, the
            // first owns it and can still be saved.
            let labels = LocalPreferences(condition: .ready, tree: tree).menuBarLabels(for: order)
            if let holder = order.first(where: { $0 != profileID && labels[$0] == label }) { throw LocalPreferencesError.labelInUse(by: holder) }
        }
        tree.setMenuBarLabel(label, of: profileID)
        try persistLocalPreferences(tree)
    }

    /// Keeps that the user got this notice, so it is not repeated after a
    /// restart. Does nothing when the profile has another certificate by now,
    /// or got a later notice.
    ///
    /// The app does this by itself, so unlike a change by the user it never
    /// replaces a preferences file that could not be read, also when the file
    /// changes meanwhile.
    public func recordCertificateNotice(_ notice: CertificateNotice, for profileID: ProfileID) throws {
        guard try clientCertificateID(of: profileID) == notice.certificate else { return }
        loadLocalPreferences()
        let current = localPreferencesFile
        var tree: LocalPreferencesTree
        switch current {
        case .missing: tree = LocalPreferencesTree()
        case .tree(let read): tree = pruned(read)
        case .newerVersion, .unreadable: return
        }
        if tree.certificateNotice(of: profileID)?.covers(notice) == true { return }
        tree.setCertificateNotice(notice, of: profileID)
        try persistLocalPreferences(tree, replacing: current)
    }

    private func clientCertificateID(of profileID: ProfileID) throws -> ClientIdentityID? {
        guard let profile = try profile(id: profileID) else { return nil }
        guard profile.backend == .openVPN else { return profile.clientIdentityID }
        guard case .ready(let record) = try openVPNRecord(for: profileID) else { return nil }
        return record.clientCertificateID
    }

    /// Reads the file without ever writing it.
    func loadLocalPreferences() { localPreferencesFile = readLocalPreferencesFile() }

    private func readLocalPreferencesFile() -> LocalPreferencesFile {
        let outcome = try? POSIXFile.read(
            at: paths.localPreferencesFile, cap: LocalPreferencesTree.maximumFileBytes
        )
        switch outcome {
        case .missing?:
            return .missing
        case .data(let data)?:
            switch LocalPreferencesTree.decode(data) {
            case .tree(let tree): return .tree(tree)
            case .newerVersion: return .newerVersion
            case .invalid: return .unreadable
            }
        case .oversize?, .notRegularFile?, nil:
            return .unreadable
        }
    }

    /// Drops every automatic flag and confirms the write. A restore calls
    /// this before it touches the profile files and stops if it throws, so a
    /// restored profile never regains an old automatic action.
    ///
    /// An existing file is written even when it shows no flag: an earlier
    /// clear may have been renamed into place without being confirmed.
    func clearAutomaticActionsForRestore() throws {
        loadLocalPreferences()
        if localPreferencesFile == .missing { return }
        var tree = try editableLocalPreferences()
        tree.removeAutomaticActions()
        try persistLocalPreferences(tree)
    }

    /// The tree to change, from the file as it is now: what was read at load
    /// may be out of date, and must not replace a newer file. An unreadable
    /// file is kept aside first.
    private func editableLocalPreferences() throws -> LocalPreferencesTree {
        try requireOpen()
        loadLocalPreferences()
        switch localPreferencesFile {
        case .missing: return LocalPreferencesTree()
        case .tree(let tree): return tree
        case .newerVersion: throw LocalPreferencesError.newerVersion
        case .unreadable:
            try POSIXFile.copyFile(
                from: paths.localPreferencesFile,
                to: paths.localPreferencesQuarantineURL(timestamp: timestamp())
            )
            try POSIXFile.fsyncDirectory(paths.storeDirectory)
            return LocalPreferencesTree()
        }
    }

    /// With `current`, fails if the file holds something else just before it is
    /// replaced.
    private func persistLocalPreferences(_ tree: LocalPreferencesTree, replacing current: LocalPreferencesFile? = nil) throws {
        try requireOpen()
        let data = tree.encoded()
        guard data.count <= LocalPreferencesTree.maximumFileBytes else { throw LocalPreferencesError.tooLarge }
        do {
            // No backup: an old flag must not come back from one.
            try writer.writeAtomically(
                data,
                to: paths.localPreferencesFile,
                backup: nil,
                directory: paths.storeDirectory,
                preserveExistingPrimaryAsBackup: false,
                readCap: LocalPreferencesTree.maximumFileBytes,
                verify: { written in
                    guard LocalPreferencesTree.decode(written) == .tree(tree),
                          current == nil || readLocalPreferencesFile() == current
                    else {
                        throw ProfileStoreError.writeVerificationFailed
                    }
                }
            )
        } catch {
            // The writer can fail after the rename.
            loadLocalPreferences()
            throw error
        }
        localPreferencesFile = .tree(tree)
    }

    /// Without entries of unknown profiles. One that only a newer version can
    /// use is not unknown: that version needs them again. While the profile file is in
    /// recovery the catalog is empty, so nothing is dropped then.
    private func pruned(_ tree: LocalPreferencesTree) -> LocalPreferencesTree {
        guard state == .ready else { return tree }
        var tree = tree
        tree.removeProfiles(except: Set(catalog.ids.map(\.rawValue)))
        return tree
    }
}
