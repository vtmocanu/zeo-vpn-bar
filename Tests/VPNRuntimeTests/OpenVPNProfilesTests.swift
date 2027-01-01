import CredentialStore
import CredentialStoreTestSupport
import Foundation
import TestFolders
import Testing
import VPNCore
@testable import ProfileStore
@testable import VPNRuntime

/// Saving, replacing and removing an imported profile, also when it is stopped
/// after any of its writes.
@Suite struct OpenVPNProfilesTests {
    private final class Steps: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0

        func next() -> Int {
            lock.withLock {
                count += 1
                return count
            }
        }
    }

    /// Zeo's files and Keychain, over several starts.
    private final class Rig: Sendable {
        let paths: ProfileStorePaths
        let keychain = InMemoryCredentialBackend()
        /// All starts of a test are one program.
        let presence: OpenVPNPresence

        init() throws {
            let base = TestFolders.run.appending(path: "openvpn-profiles-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
            paths = ProfileStorePaths(baseDirectory: base)
            presence = OpenVPNPresence(paths: paths)
        }

        deinit { try? FileManager.default.removeItem(at: paths.baseDirectory) }

        /// One start. From write step `stop` on, nothing works any more, as if
        /// Zeo had ended there.
        func start(stop: Int? = nil) async throws -> (store: ProfileStore, openVPN: OpenVPNProfiles) {
            keychain.setWriteFailure(nil)
            keychain.setDeleteFailure(nil)
            keychain.setEnd(afterAdds: nil)
            let steps = Steps()
            let keychain = keychain
            let writer = AtomicFileWriter { _ in
                guard let stop else { return }
                let step = steps.next()
                guard step >= stop else { return }
                keychain.setWriteFailure(-1)
                keychain.setDeleteFailure(-1)
                throw ProfileStoreError.ioFailure(code: EIO)
            }
            let store = ProfileStore(paths: paths, migrators: [], writer: writer, presence: presence)
            try await store.load()
            return (store, OpenVPNProfiles(profiles: store, credentials: CredentialStore(backend: keychain), presence: presence))
        }

        /// Puts `backup` in place of the profile file's backup, damages the
        /// profile file and restores, as after a fault of the disk.
        func restore(_ backup: Data) async throws {
            try backup.write(to: paths.profilesBackupFile)
            try Data("damaged".utf8).write(to: paths.profilesFile)
            let store = ProfileStore(paths: paths)
            try await store.load()
            try await store.restoreFromValidatedBackup(clearing: CheckStore(paths: paths))
        }

        var settingsFiles: [String] {
            (try? FileManager.default.contentsOfDirectory(atPath: paths.openVPNDirectory.path)) ?? []
        }
    }

    /// For a child task: a `Task` of its own would leave the test's thread and
    /// hold one of the shared pool.
    private func failure(_ body: @Sendable () async throws -> Void) async -> (any Error)? {
        do { try await body() } catch { return error }
        return nil
    }

    /// Holds a write until the test lets it go.
    private final class Gate: @unchecked Sendable {
        private let lock = NSLock()
        private let opened = DispatchSemaphore(value: 0)
        private var isArmed = false
        private var arrived = false

        var isWaiting: Bool { lock.withLock { arrived } }
        func arm() { lock.withLock { isArmed = true } }
        func open() { opened.signal() }

        func pass() throws {
            let waits = lock.withLock {
                guard isArmed else { return false }
                (isArmed, arrived) = (false, true)
                return true
            }
            guard waits else { return }
            guard opened.wait(timeout: .now() + 30) == .success else { throw ProfileStoreError.ioFailure(code: ETIMEDOUT) }
        }
    }

    private final class Fault: @unchecked Sendable {
        private let lock = NSLock()
        private var value = false
        var isOn: Bool {
            get { lock.withLock { value } }
            set { lock.withLock { value = newValue } }
        }
    }

    private static let certificate = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"

    private func imported(_ hosts: String..., key: String = "first") throws -> ImportedOpenVPN {
        var settings = OpenVPNSettings(
            servers: try hosts.map { .init(endpoint: try VPNEndpoint(host: $0, port: 1_194), transport: .udp) },
            trust: .authority(Self.certificate, mark: .extendedKeyUsage, name: nil))
        settings.clientCertificate = Self.certificate
        settings.controlKeyKind = .tlsCrypt
        settings.digest = .sha256
        return ImportedOpenVPN(
            settings: settings, certificate: nil, clientKey: SecretBytes(copying: Array(key.utf8)),
            clientKeyNeedsPassphrase: false, controlKey: SecretBytes(copying: Array("control".utf8)))
    }

    /// Either whole profiles with exactly their own keys and files, or nothing.
    private func expectNothingLeftOver(_ rig: Rig, _ store: ProfileStore, _ openVPN: OpenVPNProfiles) async throws {
        var accounts: [String] = []
        var files: [String] = []
        for profile in try await store.profiles() where profile.backend == .openVPN {
            switch try await openVPN.status(of: profile.id) {
            case .complete(let record), .serversDiffer(let record):
                accounts += record.keys.map { "\(profile.id.rawValue):\($0.slot(record.importID).rawValue)" }
                files.append(profile.id.rawValue)
            case .incomplete(let reason): Issue.record("incomplete: \(reason)")
            }
        }
        #expect(rig.keychain.storedAccounts == accounts.sorted())
        #expect(rig.settingsFiles.sorted() == files.sorted())
    }

    @Test func anImportIsStoredAndFoundAfterARestart() async throws {
        let rig = try Rig()
        let id = try await rig.start().openVPN.add(imported("a.example.com", "b.example.com"), name: "Work VPN").id
        let (store, openVPN) = try await rig.start()
        let profile = try #require(try await store.profile(id: id))
        #expect(profile.endpoints.map(\.host) == ["a.example.com", "b.example.com"])
        guard case .complete(let record) = try await openVPN.status(of: id) else { Issue.record("not complete"); return }
        #expect(record.settings.clientCertificate == Self.certificate)
        try await expectNothingLeftOver(rig, store, openVPN)
    }

    /// The shared file holds nothing that an older Zeo would not read.
    @Test func theSharedFileHoldsNoSettingsAndNoFileHoldsAKey() async throws {
        let rig = try Rig()
        let id = try await rig.start().openVPN.add(imported("a.example.com", key: "secret-key-text"), name: "Work VPN").id
        let shared = try String(contentsOf: rig.paths.profilesFile, encoding: .utf8)
        #expect(shared.contains(#""backendExtension":null"#))
        #expect(!shared.contains("CERTIFICATE"))
        #expect(!(try String(contentsOf: rig.paths.openVPNFile(id), encoding: .utf8)).contains("secret-key-text"))
    }

    @Test(arguments: 1...14)
    func aStoppedImportLeavesAllOrNothing(stop: Int) async throws {
        let rig = try Rig()
        _ = try await rig.start().openVPN.add(imported("b.example.com"), name: "Other VPN")
        _ = try? await rig.start(stop: stop).openVPN.add(imported("a.example.com"), name: "Work VPN")
        let (store, openVPN) = try await rig.start()
        try await openVPN.removeLeftovers()
        try await expectNothingLeftOver(rig, store, openVPN)
    }

    /// How the profile file ends after its new version is in place.
    enum LateFailure: CaseIterable { case notSynced, unreadable }

    /// The profile is stored, or may be, so nothing of it is removed.
    @Test(arguments: LateFailure.allCases)
    func aLateFailureOfTheProfileFileKeepsTheKeys(failure: LateFailure) async throws {
        let rig = try Rig()
        let file = rig.paths.profilesFile
        func setReadable(_ readable: Bool) throws {
            try FileManager.default.setAttributes([.posixPermissions: readable ? 0o600 : 0], ofItemAtPath: file.path)
        }
        let renames = Steps(), syncs = Steps()
        let store = ProfileStore(paths: rig.paths, migrators: [], writer: AtomicFileWriter { phase in
            // The settings file is written first, then the profile file.
            switch (failure, phase) {
            case (.notSynced, .directorySync):
                if syncs.next() >= 2 { throw ProfileStoreError.ioFailure(code: EIO) }
            case (.unreadable, .afterRename):
                guard renames.next() == 2 else { return }
                try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: file.path)
                throw ProfileStoreError.ioFailure(code: EIO)
            default: break
            }
        })
        try await store.load()
        let openVPN = OpenVPNProfiles(profiles: store, credentials: CredentialStore(backend: rig.keychain), presence: rig.presence)
        await #expect(throws: OpenVPNProfiles.Failure.unknown) {
            try await openVPN.add(imported("a.example.com"), name: "Work VPN")
        }
        // Nor does a clean-up in the same run remove anything.
        await #expect(throws: failure == .notSynced ? ProfileStoreError.savedNotSynced : .writeOutcomeUnknown) {
            try await openVPN.removeLeftovers()
        }
        #expect(rig.keychain.itemCount == 2)
        #expect(rig.settingsFiles.count == 1)

        try setReadable(true)
        let (after, again) = try await rig.start()
        try await again.removeLeftovers()
        #expect(try await after.profiles().count == 1)
        try await expectNothingLeftOver(rig, after, again)
    }

    /// The keys are the only writes that the file steps above do not count.
    @Test(arguments: [1, 2], [false, true])
    func aStopAfterAKeyLeavesOneImport(keys: Int, replaces: Bool) async throws {
        let rig = try Rig()
        let id = try await rig.start().openVPN.add(imported("b.example.com"), name: "Other VPN").id
        let last = try await rig.start().openVPN
        rig.keychain.setEnd(afterAdds: keys)
        if replaces {
            try? await last.replace(id, with: imported("a.example.com", key: "second"))
        } else {
            _ = try? await last.add(imported("a.example.com"), name: "Work VPN")
        }
        let (store, openVPN) = try await rig.start()
        try await openVPN.removeLeftovers()
        try await expectNothingLeftOver(rig, store, openVPN)
        #expect(rig.keychain.itemCount == 2 * (try await store.profiles().count))
    }

    /// A missing profile file may come back, so nothing is removed without it.
    @Test func leftoversStayUntilThereIsAProfileFile() async throws {
        let rig = try Rig()
        _ = try? await rig.start(stop: 5).openVPN.add(imported("a.example.com"), name: "Work VPN")
        let (store, openVPN) = try await rig.start()
        try await openVPN.removeLeftovers()
        #expect(rig.settingsFiles.count == 1)
        #expect(rig.keychain.itemCount == 2)
        _ = try await openVPN.add(imported("b.example.com"), name: "Other VPN")
        try await openVPN.removeLeftovers()
        try await expectNothingLeftOver(rig, store, openVPN)
    }

    @Test(arguments: 1...14)
    func aStoppedReplacementLeavesOneImport(stop: Int) async throws {
        let rig = try Rig()
        let id = try await rig.start().openVPN.add(imported("a.example.com"), name: "Work VPN").id
        _ = try? await rig.start(stop: stop).openVPN.replace(id, with: imported("b.example.com", key: "second"))
        let (store, openVPN) = try await rig.start()
        try await openVPN.removeLeftovers()
        try await expectNothingLeftOver(rig, store, openVPN)
        if case .serversDiffer = try await openVPN.status(of: id) { try await openVPN.useImportedServers(id) }
        guard case .complete = try await openVPN.status(of: id) else { Issue.record("not complete"); return }
    }

    @Test func aLockedKeychainSavesNothing() async throws {
        let rig = try Rig()
        let (store, openVPN) = try await rig.start()
        rig.keychain.setWriteFailure(-1)
        await #expect(throws: OpenVPNProfiles.Failure.notSaved) { try await openVPN.add(imported("a.example.com"), name: "Work VPN") }
        #expect(try await store.profiles().isEmpty)
        #expect(rig.settingsFiles.isEmpty)
        #expect(rig.keychain.itemCount == 0)
    }

    /// The keys of both imports stay until it is certain which one the file
    /// names after a crash.
    @Test(arguments: [nil, "{}", #"{"schemaVersion":2}"#])
    func anUncertainReplacementKeepsBothKeys(damage: String?) async throws {
        let rig = try Rig()
        let id = try await rig.start().openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let file = rig.paths.openVPNFile(id)
        let store = ProfileStore(paths: rig.paths, migrators: [], writer: AtomicFileWriter { phase in
            guard phase == .afterRename || (phase == .directorySync && damage == nil) else { return }
            if let damage { try Data(damage.utf8).write(to: file) }
            throw ProfileStoreError.ioFailure(code: EIO)
        })
        try await store.load()
        let openVPN = OpenVPNProfiles(profiles: store, credentials: CredentialStore(backend: rig.keychain), presence: rig.presence)
        await #expect(throws: OpenVPNProfiles.Failure.unknown) {
            try await openVPN.replace(id, with: imported("b.example.com", key: "second"))
        }
        // Nor does a clean-up in the same run remove one.
        try? await openVPN.removeLeftovers()
        #expect(rig.keychain.itemCount == 4)
        guard damage == nil else { return }
        let (after, again) = try await rig.start()
        try await again.removeLeftovers()
        try await expectNothingLeftOver(rig, after, again)
    }

    /// A store that cannot write, for a profile that lost its settings.
    @Test func aReplacementWithoutAFolderSavesNothing() async throws {
        let rig = try Rig()
        let (_, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let old = rig.keychain.storedAccounts
        try FileManager.default.removeItem(at: rig.paths.openVPNDirectory)
        let folder = rig.paths.openVPNDirectory.deletingLastPathComponent().path
        try FileManager.default.setAttributes([.immutable: true], ofItemAtPath: folder)
        defer { try? FileManager.default.setAttributes([.immutable: false], ofItemAtPath: folder) }
        await #expect(throws: OpenVPNProfiles.Failure.notSaved) {
            try await openVPN.replace(id, with: imported("b.example.com", key: "second"))
        }
        #expect(rig.keychain.storedAccounts == old)
    }

    @Test func oneProfileThatCannotBeSyncedDoesNotStopTheCleanUp() async throws {
        let rig = try Rig()
        let (_, first) = try await rig.start()
        var ids: [ProfileID] = []
        for name in ["First VPN", "Second VPN"] { ids.append(try await first.add(imported("a.example.com"), name: name).id) }
        // An old key of each, as after a stop before the clean-up.
        for id in ids {
            guard case .complete(let record) = try await first.status(of: id) else { Issue.record("not complete"); return }
            try await CredentialStore(backend: rig.keychain).saveOpenVPNKey(
                profileID: id, slotID: OpenVPNKey.client.slot(OpenVPNImportID()), binding: CredentialBinding(openVPN: record),
                secret: SecretBytes(copying: Array("old".utf8)))
        }
        #expect(rig.keychain.itemCount == 6)
        // The first sync is for the profile file.
        let syncs = Steps()
        let store = ProfileStore(paths: rig.paths, migrators: [], writer: AtomicFileWriter { phase in
            if phase == .directorySync, syncs.next() == 2 { throw ProfileStoreError.ioFailure(code: EIO) }
        })
        try await store.load()
        let openVPN = OpenVPNProfiles(profiles: store, credentials: CredentialStore(backend: rig.keychain), presence: rig.presence)
        try await openVPN.removeLeftovers()
        #expect(rig.keychain.itemCount == 5)
        try await openVPN.removeLeftovers()
        #expect(rig.keychain.itemCount == 4)
    }

    /// The file may come back, so all keys stay until the next import.
    @Test func aProfileWithoutSettingsKeepsItsKeysUntilTheNextImport() async throws {
        let rig = try Rig()
        let id = try await rig.start().openVPN.add(imported("a.example.com"), name: "Work VPN").id
        try FileManager.default.removeItem(at: rig.paths.openVPNFile(id))
        // The first write step comes after the new keys.
        _ = try? await rig.start(stop: 1).openVPN.replace(id, with: imported("b.example.com", key: "second"))
        let (store, openVPN) = try await rig.start()
        try await openVPN.removeLeftovers()
        #expect(rig.keychain.itemCount == 4)
        try await openVPN.replace(id, with: imported("b.example.com", key: "third"))
        try await expectNothingLeftOver(rig, store, openVPN)
    }

    @Test func whatStaysBehindIsSaid() async throws {
        let rig = try Rig()
        let (_, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        rig.keychain.setWriteFailure(-1)
        rig.keychain.setDeleteFailure(-1)
        await #expect(throws: OpenVPNProfiles.Failure.leftBehind) { try await openVPN.add(imported("b.example.com"), name: "Other VPN") }
        await #expect(throws: OpenVPNProfiles.Failure.leftBehind) { try await openVPN.replace(id, with: imported("b.example.com")) }
        guard case .complete = try await openVPN.status(of: id) else { Issue.record("not complete"); return }
        let (store, again) = try await rig.start()
        try await again.removeLeftovers()
        try await expectNothingLeftOver(rig, store, again)
    }

    @Test func aReplacementKeepsTheNameAndRemovesTheOldKey() async throws {
        let rig = try Rig()
        let (store, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        try await openVPN.replace(id, with: imported("b.example.com", key: "second"))
        guard case .complete(let record) = try await openVPN.status(of: id) else {
            Issue.record("not complete"); return
        }
        #expect(try await store.profile(id: id)?.displayName == "Work VPN")
        #expect(try await store.profile(id: id)?.endpoints.map(\.host) == ["b.example.com"])
        #expect(rig.keychain.itemCount == 2)
        #expect(rig.keychain.storedBytes(.init(profileID: id, slotID: OpenVPNKey.client.slot(record.importID))) == Array("second".utf8))
    }

    @Test func serversChangedByAnOlderVersionAreNoticed() async throws {
        let rig = try Rig()
        let (store, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        try await store.upsert(VPNProfile(id: id, displayName: "New name", backend: .openVPN,
                                          endpoints: [VPNEndpoint(host: "other.example.com", port: 1_194)]))
        guard case .serversDiffer = try await openVPN.status(of: id) else { Issue.record("not noticed"); return }
        try await openVPN.useImportedServers(id)
        guard case .complete = try await openVPN.status(of: id) else { Issue.record("not complete"); return }
        #expect(try await store.profile(id: id)?.displayName == "New name")
    }

    // MARK: Restore of the profile file

    /// Its keys are gone, and its settings too once Zeo has started again.
    @Test(arguments: [false, true])
    func aDeletedProfileThatComesBackNeedsANewImport(startedAgain: Bool) async throws {
        let rig = try Rig()
        let (store, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let backup = try Data(contentsOf: rig.paths.profilesBackupFile)
        try await store.deleteProfile(id: id, cleanupSteps: [])
        #expect(await CredentialStore(backend: rig.keychain).purge(profileID: id) == .removed)
        try await store.removeCleanupEntry(profileID: id)
        if startedAgain { try await openVPN.removeLeftovers() }

        try await rig.restore(backup)
        let (after, again) = try await rig.start()
        try await again.removeLeftovers()
        #expect(try await again.status(of: id) == .incomplete(startedAgain ? .settingsMissing : .keyMissing))
        try await again.replace(id, with: imported("a.example.com", key: "second"))
        guard case .complete = try await again.status(of: id) else { Issue.record("not complete"); return }
        try await expectNothingLeftOver(rig, after, again)
    }

    @Test func aProfileNewerThanTheBackupLeavesNothing() async throws {
        let rig = try Rig()
        let (_, openVPN) = try await rig.start()
        let old = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let backup = try Data(contentsOf: rig.paths.profilesBackupFile)
        _ = try await openVPN.add(imported("b.example.com"), name: "Other VPN")

        try await rig.restore(backup)
        let (after, again) = try await rig.start()
        try await again.removeLeftovers()
        #expect(try await after.profiles().map(\.id) == [old])
        try await expectNothingLeftOver(rig, after, again)
    }

    /// The backup has only a copy of the servers, so the latest import stays.
    @Test(arguments: ["a.example.com", "b.example.com"])
    func theLatestImportStaysAfterARestore(host: String) async throws {
        let rig = try Rig()
        let (_, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let backup = try Data(contentsOf: rig.paths.profilesBackupFile)
        try await openVPN.replace(id, with: imported(host, key: "second"))
        guard case .complete(let latest) = try await openVPN.status(of: id) else { Issue.record("not complete"); return }

        try await rig.restore(backup)
        let (after, again) = try await rig.start()
        try await again.removeLeftovers()
        #expect(try await again.status(of: id) == (host == "a.example.com" ? .complete(latest) : .serversDiffer(latest)))
        #expect(rig.keychain.storedBytes(.init(profileID: id, slotID: OpenVPNKey.client.slot(latest.importID))) == Array("second".utf8))
        try await expectNothingLeftOver(rig, after, again)
        try await again.useImportedServers(id)
        #expect(try await again.status(of: id) == .complete(latest))
    }

    @Test func whatIsMissingIsNamed() async throws {
        let rig = try Rig()
        let (_, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let file = rig.paths.openVPNFile(id)
        let whole = try Data(contentsOf: file)

        try Data("{}".utf8).write(to: file)
        #expect(try await openVPN.status(of: id) == .incomplete(.settingsUnreadable))
        try Data(#"{"schemaVersion":2}"#.utf8).write(to: file)
        #expect(try await openVPN.status(of: id) == .incomplete(.newerVersion))
        try FileManager.default.removeItem(at: file)
        #expect(try await openVPN.status(of: id) == .incomplete(.settingsMissing))
        // Another server in the file: the key was not saved for it.
        try Data(String(decoding: whole, as: UTF8.self).replacing("a.example.com", with: "b.example.com").utf8).write(to: file)
        #expect(try await openVPN.status(of: id) == .incomplete(.keyMissing))
        // Weaker encryption in the file.
        try Data(String(decoding: whole, as: UTF8.self).replacing(#""digest":"SHA256""#, with: #""digest":"SHA1""#).utf8).write(to: file)
        #expect(try await openVPN.status(of: id) == .incomplete(.keyMissing))
        try whole.write(to: file)
        _ = try rig.keychain.deleteAll(forProfile: id)
        #expect(try await openVPN.status(of: id) == .incomplete(.keyMissing))
    }

    /// An older Zeo deletes the profile and its keys, and does not know of the
    /// settings file.
    @Test func theSettingsOfADeletedProfileAreRemovedLater() async throws {
        let rig = try Rig()
        let (store, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        try await store.deleteProfile(id: id, cleanupSteps: [.credentialSweep(slot: nil, status: .pending)])
        // The clean-up is still open: nothing is touched.
        try await openVPN.removeLeftovers()
        #expect(rig.settingsFiles == [id.rawValue])
        try await store.removeCleanupEntry(profileID: id)
        try await openVPN.removeLeftovers()
        #expect(rig.settingsFiles.isEmpty)
        #expect(rig.keychain.itemCount == 0)
    }

    @Test func nothingIsRemovedWhileTheBackupCannotBeRead() async throws {
        let rig = try Rig()
        let (store, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        try await store.deleteProfile(id: id, cleanupSteps: [])
        try await store.removeCleanupEntry(profileID: id)
        try Data("damaged".utf8).write(to: rig.paths.profilesBackupFile)
        try await openVPN.removeLeftovers()
        #expect(rig.settingsFiles == [id.rawValue])
    }

    /// A newer Zeo has the profile in its file, or only in the backup, with a
    /// setting that this version does not know.
    @Test(arguments: [true, false])
    func aProfileOfANewerVersionKeepsItsParts(isInBackup: Bool) async throws {
        let rig = try Rig()
        let (store, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        try await store.deleteProfile(id: id, cleanupSteps: [])
        try await store.removeCleanupEntry(profileID: id)
        let keys = rig.keychain.itemCount
        try Data(Self.newerProfiles([id]).utf8).write(to: isInBackup ? rig.paths.profilesBackupFile : rig.paths.profilesFile)
        // As it runs, and after a start that reads the file.
        try await openVPN.removeLeftovers()
        let next = try await rig.start()
        #expect(await next.store.listing().newer.count == (isInBackup ? 0 : 1))
        try await next.openVPN.removeLeftovers()
        #expect(rig.settingsFiles == [id.rawValue])
        #expect(keys > 0 && rig.keychain.itemCount == keys)
    }

    /// The import window was open while a newer Zeo saved the profile.
    @Test func aProfileSavedByANewerVersionMeanwhileIsNotImportedAgain() async throws {
        let rig = try Rig()
        let (_, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let settings = try Data(contentsOf: rig.paths.openVPNFile(id)), accounts = rig.keychain.storedAccounts
        try Data(Self.newerProfiles([id]).utf8).write(to: rig.paths.profilesFile)
        await #expect(throws: OpenVPNProfiles.Failure.notSaved) { try await openVPN.replace(id, with: imported("b.example.com", key: "second")) }
        #expect(try Data(contentsOf: rig.paths.openVPNFile(id)) == settings)
        #expect(rig.keychain.storedAccounts == accounts)
    }

    /// While another copy runs, nothing is removed: it may be importing, or
    /// still have a deleted profile in its list. Once it has ended, all is.
    @Test func nothingIsRemovedWhileAnotherCopyRuns() async throws {
        let rig = try Rig()
        let (store, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        try await store.deleteProfile(id: id, cleanupSteps: [])
        try await store.removeCleanupEntry(profileID: id)
        let keys = rig.keychain.itemCount
        var other: OpenVPNPresence? = OpenVPNPresence(paths: rig.paths)
        #expect(other?.announceForChange() == true)
        try await openVPN.removeLeftovers()
        #expect(rig.settingsFiles == [id.rawValue])
        #expect(keys > 0 && rig.keychain.itemCount == keys)
        // Both still run, so an import is possible.
        _ = try await openVPN.add(imported("b.example.com"), name: "Other VPN")
        other = nil
        try await openVPN.removeLeftovers()
        #expect(!rig.settingsFiles.contains(id.rawValue))
        #expect(rig.keychain.itemCount == keys)
    }

    @Test func noImportStartsWhileAnotherCopyRemovesLeftovers() async throws {
        let rig = try Rig()
        let id = try await rig.start().openVPN.add(imported("a.example.com"), name: "Work VPN").id
        try #require(rig.presence.beginAlone())
        let late = OpenVPNPresence(paths: rig.paths)
        let store = ProfileStore(paths: rig.paths, presence: late)
        let openVPN = OpenVPNProfiles(profiles: store, credentials: CredentialStore(backend: rig.keychain), presence: late)
        // Nothing is read, so nothing old can be written later.
        await #expect(throws: ProfileStoreError.ioFailure(code: EWOULDBLOCK)) { try await store.load() }
        await #expect(throws: OpenVPNProfiles.Failure.busy) { try await openVPN.add(imported("b.example.com"), name: "Other VPN") }
        await #expect(throws: OpenVPNProfiles.Failure.busy) { try await openVPN.replace(id, with: imported("b.example.com", key: "second")) }
        rig.presence.endAlone()
        await store.waitForOtherCopies()
        try await store.load()
        try await openVPN.replace(id, with: imported("b.example.com", key: "second"))
    }

    /// The first look at the lock file fails, and another copy changes the
    /// profiles meanwhile: the VPNs stay usable, but the old list is not written.
    @Test func aListReadWithoutTheLockIsNotWrittenOverANewerOne() async throws {
        let rig = try Rig()
        let id = try await rig.start().openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let away = rig.paths.baseDirectory.appending(path: "lock")
        try FileManager.default.moveItem(at: rig.paths.openVPNLockFile, to: away)
        // A link is never followed, so the lock cannot be had.
        try FileManager.default.createSymbolicLink(at: rig.paths.openVPNLockFile, withDestinationURL: away)
        let late = ProfileStore(paths: rig.paths, presence: OpenVPNPresence(paths: rig.paths))
        try await late.load()
        #expect(try await late.profiles().map(\.id) == [id])
        await #expect(throws: ProfileStoreError.ioFailure(code: EWOULDBLOCK)) { try await late.deleteProfile(id: id, cleanupSteps: []) }
        try FileManager.default.removeItem(at: rig.paths.openVPNLockFile)
        try FileManager.default.moveItem(at: away, to: rig.paths.openVPNLockFile)
        _ = try await rig.start().openVPN.add(imported("b.example.com"), name: "Other VPN")
        let file = try Data(contentsOf: rig.paths.profilesFile)
        for _ in 0..<2 {
            await #expect(throws: ProfileStoreError.profilesFileChanged) { try await late.deleteProfile(id: id, cleanupSteps: []) }
        }
        #expect(try Data(contentsOf: rig.paths.profilesFile) == file)
        // Read again, everything works.
        try await late.load()
        try await late.deleteProfile(id: id, cleanupSteps: [])
    }

    /// Only one copy at a time imports, so keys, settings and servers of two
    /// imports never mix. The one refused has changed nothing.
    @Test func noImportStartsWhileAnotherCopyImports() async throws {
        let rig = try Rig()
        let (_, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let accounts = rig.keychain.storedAccounts, settings = try Data(contentsOf: rig.paths.openVPNFile(id))
        let file = try Data(contentsOf: rig.paths.profilesFile)
        let other = OpenVPNPresence(paths: rig.paths)
        try #require(other.beginImport())
        await #expect(throws: OpenVPNProfiles.Failure.busy) { try await openVPN.replace(id, with: imported("b.example.com", key: "second")) }
        await #expect(throws: OpenVPNProfiles.Failure.busy) { try await openVPN.add(imported("b.example.com"), name: "Other VPN") }
        let username = try #require(VPNUsername(rawValue: "user.a"))
        await #expect(throws: OpenVPNProfiles.Failure.busy) { try await openVPN.setUsername(username, for: id) }
        await #expect(throws: OpenVPNProfiles.Failure.busy) { try await openVPN.useImportedServers(id) }
        #expect(rig.keychain.storedAccounts == accounts)
        #expect(try Data(contentsOf: rig.paths.openVPNFile(id)) == settings)
        #expect(try Data(contentsOf: rig.paths.profilesFile) == file)
        other.endImport()
        // The other copy still runs, and the old keys go at once all the same.
        try await openVPN.replace(id, with: imported("b.example.com", key: "second"))
        #expect(rig.keychain.itemCount == accounts.count)
        guard case .complete = try await openVPN.status(of: id) else { Issue.record("not complete"); return }
        // An import that fails lets go as well.
        await #expect(throws: (any Error).self) { try await openVPN.replace(ProfileID(), with: imported("b.example.com")) }
        #expect(other.beginImport())
    }

    /// A deletion waits for an import in another copy, which would write the
    /// profile back. An import that begins after it is refused.
    @Test(.offCooperativePool) func aDeletionDoesNotFallIntoAnotherCopysImport() async throws {
        let rig = try Rig()
        let id = try await rig.start().openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let gate = Gate()
        let store = ProfileStore(paths: rig.paths, migrators: [], writer: AtomicFileWriter { phase in
            if phase == .afterRename { try gate.pass() }
        }, presence: rig.presence)
        try await store.load()
        let openVPN = OpenVPNProfiles(profiles: store, credentials: CredentialStore(backend: rig.keychain), presence: rig.presence)
        let other = ProfileStore(paths: rig.paths, presence: OpenVPNPresence(paths: rig.paths))
        try await other.load()
        gate.arm()
        // The new settings are written, the servers not yet.
        async let replaced: Void = openVPN.replace(id, with: imported("b.example.com", key: "second"))
        while !gate.isWaiting { try await Task.sleep(for: .milliseconds(5)) }
        await #expect(throws: ProfileStoreError.ioFailure(code: EWOULDBLOCK)) { try await other.deleteProfile(id: id, cleanupSteps: []) }
        gate.open()
        try await replaced
        guard case .complete = try await openVPN.status(of: id) else { Issue.record("not complete"); return }
        try await other.load()
        try await other.deleteProfile(id: id, cleanupSteps: [])
        let file = try Data(contentsOf: rig.paths.profilesFile)
        await #expect(throws: (any Error).self) { try await openVPN.replace(id, with: imported("c.example.com", key: "third")) }
        #expect(try Data(contentsOf: rig.paths.profilesFile) == file)
    }

    /// This copy's import ends while its deletion still writes: the lock stays
    /// until the deletion is over too.
    @Test func theLastOfAnImportAndADeletionLetsGo() throws {
        let rig = try Rig()
        let mine = OpenVPNPresence(paths: rig.paths), other = OpenVPNPresence(paths: rig.paths)
        try #require(mine.beginImport())
        let ran: Void? = mine.whileNoOtherCopyImports {
            mine.endImport()
            #expect(!other.beginImport())
        }
        #expect(ran != nil)
        #expect(other.beginImport())
    }

    /// A crash left the record of a deletion. A copy that read the profiles
    /// without the lock does not finish it over a newer list, and says so before
    /// any credential goes.
    @Test func aDeletionIsNotFinishedFromAListReadWithoutTheLock() async throws {
        let rig = try Rig()
        let (_, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let before = try Data(contentsOf: rig.paths.profilesFile)
        try await rig.start().store.deleteProfile(id: id, cleanupSteps: [])
        try before.write(to: rig.paths.profilesFile)
        let away = rig.paths.baseDirectory.appending(path: "lock")
        try FileManager.default.moveItem(at: rig.paths.openVPNLockFile, to: away)
        try FileManager.default.createSymbolicLink(at: rig.paths.openVPNLockFile, withDestinationURL: away)
        let late = ProfileStore(paths: rig.paths, presence: OpenVPNPresence(paths: rig.paths))
        try await late.load()
        try FileManager.default.removeItem(at: rig.paths.openVPNLockFile)
        try FileManager.default.moveItem(at: away, to: rig.paths.openVPNLockFile)
        _ = try await rig.start().openVPN.add(imported("b.example.com"), name: "Other VPN")
        let file = try Data(contentsOf: rig.paths.profilesFile)
        await #expect(throws: ProfileStoreError.profilesFileChanged) { try await late.prepareCleanup() }
        await #expect(throws: ProfileStoreError.profilesFileChanged) { try await late.removeCleanupEntry(profileID: id) }
        #expect(try Data(contentsOf: rig.paths.profilesFile) == file)
    }

    /// A program that is being started holds copies of the descriptors for a
    /// moment. A copy made here stands for them.
    @Test func aCopyOfTheDescriptorKeepsNoLock() throws {
        let rig = try Rig()
        let other = OpenVPNPresence(paths: rig.paths)
        try #require(other.announceForChange() && rig.presence.beginImport())
        let copies = try [rig.paths.openVPNLockFile, rig.paths.openVPNImportLockFile].flatMap(copiesOfDescriptors(for:))
        defer { for copy in copies { close(copy) } }
        #expect(copies.count == 3)
        rig.presence.endImport()
        #expect(other.beginImport())
        other.endImport()
        // The same for a copy of Zeo that ends.
        var third: OpenVPNPresence? = OpenVPNPresence(paths: rig.paths)
        let hasBegun = third?.beginImport()
        try #require(hasBegun == true)
        let late = try [rig.paths.openVPNLockFile, rig.paths.openVPNImportLockFile].flatMap(copiesOfDescriptors(for:))
        defer { for copy in late { close(copy) } }
        third = nil
        #expect(other.beginImport())
        other.endImport()
    }

    /// Duplicates every descriptor of this process that is open for `file`.
    private func copiesOfDescriptors(for file: URL) throws -> [Int32] {
        var wanted = stat()
        let result = stat(file.path, &wanted)
        try #require(result == 0)
        // All are found before the first copy, which would be found as well.
        let open = (0..<getdtablesize()).filter { descriptor in
            var found = stat()
            return fstat(descriptor, &found) == 0 && found.st_dev == wanted.st_dev && found.st_ino == wanted.st_ino
        }
        return open.map { fcntl($0, F_DUPFD_CLOEXEC, 0) }.filter { $0 >= 0 }
    }

    /// macOS keeps the shared lock when it refuses the exclusive one.
    @Test func aRefusedCleanUpKeepsTheLock() throws {
        let rig = try Rig()
        let second = OpenVPNPresence(paths: rig.paths)
        #expect(rig.presence.announceForChange() && second.announceForChange())
        #expect(!rig.presence.beginAlone())
        #expect(!second.beginAlone())
    }

    /// A version that does not announce itself puts two deleted profiles back
    /// while the first one's keys are being removed: those are gone, everything
    /// else stays.
    @Test(arguments: [true, false])
    func aProfilePutBackDuringTheCleanUpKeepsItsParts(isInBackup: Bool) async throws {
        let rig = try Rig()
        let (store, openVPN) = try await rig.start()
        var ids: [ProfileID] = []
        for name in ["Work VPN", "Other VPN"] { ids.append(try await openVPN.add(imported("a.example.com"), name: name).id) }
        for id in ids {
            try await store.deleteProfile(id: id, cleanupSteps: [])
            try await store.removeCleanupEntry(profileID: id)
        }
        // The last deletion's backup still has the second one.
        try Data(contentsOf: rig.paths.profilesFile).write(to: rig.paths.profilesBackupFile)
        let keys = rig.keychain.itemCount
        let file = isInBackup ? rig.paths.profilesBackupFile : rig.paths.profilesFile, newer = Data(Self.newerProfiles(ids).utf8)
        rig.keychain.setBeforeNext(.delete) { try? newer.write(to: file) }
        try await openVPN.removeLeftovers()
        #expect(Set(rig.settingsFiles) == Set(ids.map(\.rawValue)))
        #expect(keys > 0 && rig.keychain.itemCount == keys / 2)
    }

    private static func newerProfiles(_ ids: [ProfileID]) -> String {
        let profiles = ids.map { id in
            #"{"backend":"openVPN","backendExtension":null,"displayName":"\#(id.rawValue.prefix(8))","#
                + #""endpoints":[{"host":"a.example.com","port":1194}],"id":"\#(id.rawValue)","#
                + #""networkPolicyExtension":{"payload":{},"schemaVersion":99}}"#
        }
        return #"{"profiles":["# + profiles.joined(separator: ",") + #"],"schemaVersion":1}"#
    }

    @Test func nothingIsRemovedWithoutAProfileFile() async throws {
        let rig = try Rig()
        let id = try await rig.start().openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let away = rig.paths.baseDirectory.appending(path: "away")
        try FileManager.default.moveItem(at: rig.paths.profilesFile, to: away)
        try FileManager.default.removeItem(at: rig.paths.profilesBackupFile)
        try await rig.start().openVPN.removeLeftovers()
        try FileManager.default.moveItem(at: away, to: rig.paths.profilesFile)
        guard case .complete = try await rig.start().openVPN.status(of: id) else { Issue.record("not complete"); return }
    }

    /// A caller's mistake must not publish a profile that lacks a key, nor
    /// take the keys of one that works.
    @Test(arguments: [true, false])
    func anImportWithoutItsKeysIsRefused(lacksClientKey: Bool) async throws {
        func broken() throws -> ImportedOpenVPN {
            let settings = try imported("b.example.com").settings
            return ImportedOpenVPN(
                settings: settings, certificate: nil,
                clientKey: lacksClientKey ? nil : SecretBytes(copying: Array("key".utf8)), clientKeyNeedsPassphrase: false,
                controlKey: lacksClientKey ? SecretBytes(copying: Array("control".utf8)) : nil)
        }
        let rig = try Rig()
        let (store, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let accounts = rig.keychain.storedAccounts
        await #expect(throws: OpenVPNProfiles.Failure.notSaved) { try await openVPN.add(broken(), name: "Other VPN") }
        await #expect(throws: OpenVPNProfiles.Failure.notSaved) { try await openVPN.replace(id, with: broken()) }
        #expect(rig.keychain.storedAccounts == accounts)
        guard case .complete = try await openVPN.status(of: id) else { Issue.record("not complete"); return }
        try await expectNothingLeftOver(rig, store, openVPN)
    }

    @Test(.offCooperativePool) func noImportStartsWhileTheServersAreRepaired() async throws {
        let rig = try Rig()
        let gate = Gate()
        let store = ProfileStore(paths: rig.paths, migrators: [], writer: AtomicFileWriter { phase in
            if phase == .afterTempWrite { try gate.pass() }
        })
        try await store.load()
        let openVPN = OpenVPNProfiles(profiles: store, credentials: CredentialStore(backend: rig.keychain), presence: rig.presence)
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        gate.arm()
        async let repair = failure { try await openVPN.useImportedServers(id) }
        while !gate.isWaiting { try await Task.sleep(for: .milliseconds(5)) }
        await #expect(throws: OpenVPNProfiles.Failure.busy) { try await openVPN.replace(id, with: imported("b.example.com")) }
        gate.open()
        #expect(await repair == nil)
        try await openVPN.replace(id, with: imported("b.example.com", key: "second"))
        guard case .complete = try await openVPN.status(of: id) else { Issue.record("not complete"); return }
    }

    @Test(.offCooperativePool) func aProfileDeletedDuringANewImportLeavesNothing() async throws {
        let rig = try Rig()
        let (store, openVPN) = try await rig.start()
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        let gate = Gate()
        gate.arm()
        rig.keychain.setBeforeNext(.add) { try? gate.pass() }
        async let replacement = failure { try await openVPN.replace(id, with: imported("b.example.com", key: "second")) }
        while !gate.isWaiting { try await Task.sleep(for: .milliseconds(5)) }
        // Complete, with its clean-up, before the new settings are written.
        try await store.deleteProfile(id: id, cleanupSteps: [])
        #expect(await CredentialStore(backend: rig.keychain).purge(profileID: id) == .removed)
        try await store.removeCleanupEntry(profileID: id)
        gate.open()
        #expect(await replacement as? OpenVPNProfiles.Failure == .notSaved)
        #expect(rig.keychain.itemCount == 0)
        #expect(rig.settingsFiles.isEmpty)
    }

    /// The deletion has begun but is not certain, so it may be undone by a
    /// crash. The settings file already names the new import.
    @Test(.offCooperativePool) func anUncertainDeletionDuringANewImportKeepsTheKeys() async throws {
        let rig = try Rig()
        let gate = Gate(), fault = Fault()
        let store = ProfileStore(paths: rig.paths, migrators: [], writer: AtomicFileWriter { phase in
            if phase == .directorySync, fault.isOn { throw ProfileStoreError.ioFailure(code: EIO) }
        })
        try await store.load()
        let openVPN = OpenVPNProfiles(profiles: store, credentials: CredentialStore(backend: rig.keychain), presence: rig.presence)
        let id = try await openVPN.add(imported("a.example.com"), name: "Work VPN").id
        gate.arm()
        // The old key is deleted after the settings and before the profile.
        rig.keychain.setBeforeNext(.delete) { try? gate.pass() }
        async let replacement = failure { try await openVPN.replace(id, with: imported("b.example.com", key: "second")) }
        while !gate.isWaiting { try await Task.sleep(for: .milliseconds(5)) }
        fault.isOn = true
        await #expect(throws: ProfileStoreError.savedNotSynced) { try await store.deleteProfile(id: id, cleanupSteps: []) }
        fault.isOn = false
        gate.open()
        #expect(await replacement as? OpenVPNProfiles.Failure == .unknown)
        #expect(rig.keychain.itemCount == 2)
        #expect(rig.settingsFiles == [id.rawValue])
    }

    /// The file on the disk counts, not the list that was loaded earlier.
    @Test(arguments: [false, true])
    func nothingIsRemovedWhenAnotherProfileFileIsThere(isDamaged: Bool) async throws {
        let rig = try Rig()
        let (_, first) = try await rig.start()
        _ = try await first.add(imported("b.example.com"), name: "Other VPN")
        let (_, running) = try await rig.start()
        let old = try Data(contentsOf: rig.paths.profilesBackupFile)
        // Another program puts back a file with one more profile.
        let id = try await first.add(imported("a.example.com"), name: "Work VPN").id
        try old.write(to: rig.paths.profilesBackupFile)
        let whole = try Data(contentsOf: rig.paths.profilesFile)
        if isDamaged { try Data("damaged".utf8).write(to: rig.paths.profilesFile) }

        try await running.removeLeftovers()
        #expect(rig.keychain.itemCount == 4)
        #expect(rig.settingsFiles.count == 2)
        try whole.write(to: rig.paths.profilesFile)
        guard case .complete = try await rig.start().openVPN.status(of: id) else { Issue.record("not complete"); return }
    }

    @Test func oneImportIsSavedAtATime() async throws {
        let rig = try Rig()
        let (store, openVPN) = try await rig.start()
        await withTaskGroup(of: Void.self) { group in
            for number in 0..<4 {
                group.addTask { _ = try? await openVPN.add(imported("a.example.com"), name: "VPN \(number)") }
            }
        }
        #expect(try await !store.profiles().isEmpty)
        try await expectNothingLeftOver(rig, store, openVPN)
    }
}
