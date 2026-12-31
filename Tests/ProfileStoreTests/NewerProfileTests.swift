import Foundation
import os
import Testing
import VPNCore
@testable import ProfileStore

/// A network policy in a version that no build has written yet.
private let newerPolicy = #"{"payload":{"later":{"limit":1.0,"names":["a/b","caf\u00e9","cafe\u0301"]}},"schemaVersion":99}"#

private func newerJSON(id: String = Fixtures.idB, name: String = "Profile B", policy: String = newerPolicy) -> String {
    profileObjectJSON(id: id, displayName: name, networkPolicyExtension: policy)
}

private func openConnectJSON(identity: ClientIdentityID) -> String {
    let pin = "pin-sha256:" + String(repeating: "A", count: 43) + "="
    return #"{"payload":{"authGroup":null,"clientIdentityID":"\#(identity.rawValue)","gpEntry":null,"protocol":"anyConnect","#
        + #""serverPins":["\#(pin)"],"username":null},"schemaVersion":1}"#
}

private func decode(_ profiles: String...) -> Result<ProfileCatalog, RecoveryReport.Reason> {
    ProfilesCodec.decodeStrict(Data(rootJSON(profiles: profiles).utf8))
}

/// A store whose file has a known, a newer and a known profile.
private struct Kept {
    let files = StoreFiles(base: Fixtures.makeBase())
    let newerID: ProfileID
    /// The newer profile as this version writes it: sorted keys, without
    /// needless escapes, and every number as it was.
    let written: String

    init() throws {
        newerID = try #require(ProfileID(rawValue: Fixtures.idB))
        written = newerJSON(policy: #"{"payload":{"later":{"limit":1.0,"names":["a/b","caf"# + "\u{E9}" + #"","cafe"# + "\u{301}"
            + #""]}},"schemaVersion":99}"#)
    }

    func open(
        first: String = profileObjectJSON(id: Fixtures.idA, displayName: "Profile A"), newer: String = newerJSON()
    ) async throws -> ProfileStore {
        try files.writeProfiles(rootJSON(profiles: [first, newer, profileObjectJSON(id: Fixtures.idC, displayName: "Profile C")]))
        return try await reopen()
    }

    func reopen() async throws -> ProfileStore {
        let store = ProfileStore(paths: files.paths)
        try await store.load()
        return store
    }

    func addIdentityFile() throws -> ClientIdentityID {
        let identity = ClientIdentityID()
        try FileManager.default.createDirectory(at: files.paths.identitiesDirectory, withIntermediateDirectories: true)
        try Data([1]).write(to: files.paths.identityFile(identity))
        return identity
    }

    func hasFile(_ identity: ClientIdentityID) -> Bool {
        FileManager.default.fileExists(atPath: files.paths.identityFile(identity).path)
    }

    /// Compares bytes: two texts that only look the same are not equal here.
    func fileContainsNewerProfileUnchanged() throws -> Bool {
        try files.readProfiles().range(of: Data(written.utf8)) != nil
    }
}

@Suite("ProfileStore: what belongs to a newer version's profile is not cleaned up")
struct NewerProfileCleanupTests {
    @Test("the sweep removes no certificate file while a newer profile is kept, and works again without one")
    func sweep() async throws {
        let kept = try Kept()
        let store = try await kept.open()
        let orphan = try kept.addIdentityFile()
        #expect(try await store.removeUnreferencedClientIdentities().isEmpty)
        #expect(kept.hasFile(orphan))

        try kept.files.writeProfiles(rootJSON(profiles: [profileObjectJSON(id: Fixtures.idA)]))
        #expect(try await kept.reopen().removeUnreferencedClientIdentities() == [orphan])
    }

    @Test("the deletion of a known VPN still removes that VPN's own certificate file")
    func ownFileOfADeletedProfile() async throws {
        let kept = try Kept()
        let identity = try kept.addIdentityFile()
        let store = try await kept.open(first: profileObjectJSON(id: Fixtures.idA, backendExtension: openConnectJSON(identity: identity)))
        await #expect(throws: ClientIdentityError.identityInUse) { try await store.removeClientIdentity(identity) }

        let id = try #require(ProfileID(rawValue: Fixtures.idA))
        try await store.deleteProfile(id: id, cleanupSteps: [.removeClientIdentity(identity: identity, status: .pending)])
        try await store.removeClientIdentity(identity)
        #expect(!kept.hasFile(identity))
        #expect(try kept.fileContainsNewerProfileUnchanged())
    }

    @Test("a certificate that a newer profile names stays, wherever and however the name is written", arguments: [false, true])
    func fileNamedByANewerProfile(escaped: Bool) async throws {
        let kept = try Kept()
        let identity = try kept.addIdentityFile()
        let first = try #require(identity.rawValue.utf8.first)
        let name = escaped ? "\\u00" + String(first, radix: 16) + identity.rawValue.dropFirst() : identity.rawValue
        let store = try await kept.open(newer: newerJSON(policy: #"{"payload":{"later":[{"file":"\#(name)"}]},"schemaVersion":99}"#))
        await #expect(throws: ClientIdentityError.identityInUse) { try await store.removeClientIdentity(identity) }
        #expect(kept.hasFile(identity))
    }

    @Test("a change of a setting keeps the settings of a newer profile, and a dismissed notice about it")
    func preferences() async throws {
        let kept = try Kept()
        let known = try #require(ProfileID(rawValue: Fixtures.idA))
        // Written while this version knew the profile.
        try kept.files.writeProfiles(rootJSON(profiles: [
            profileObjectJSON(id: Fixtures.idA, displayName: "Profile A"), profileObjectJSON(id: Fixtures.idB, displayName: "Profile B"),
        ]))
        let before = try await kept.reopen()
        try await before.setReconnectAutomatically(true, for: kept.newerID)
        try await before.setHiddenInPopup(true, for: kept.newerID)
        try await before.setMenuBarLabel("B", for: kept.newerID)
        try await before.setDismissedOverlap("digest", known, kept.newerID)

        let store = try await kept.open()
        try await store.setReconnectAutomatically(true, for: known)
        let preferences = try await kept.reopen().localPreferences
        #expect(preferences.reconnectAutomatically(known))
        #expect(preferences.reconnectAutomatically(kept.newerID))
        #expect(preferences.isHiddenInPopup(kept.newerID))
        #expect(preferences.menuBarLabels(for: [kept.newerID])[kept.newerID] == "B")
        #expect(preferences.dismissedOverlap(known, kept.newerID) == "digest")
    }

    @Test("its ID counts as existing for whoever cleans up after deleted profiles")
    func existingIDs() async throws {
        let store = try await Kept().open()
        #expect(try await store.existingProfileIDs() == Set([Fixtures.idA, Fixtures.idB, Fixtures.idC].compactMap(ProfileID.init(rawValue:))))
    }
}

@Suite("ProfileStore: nothing is saved that could not be read again", .timeLimit(.minutes(2)))
struct ProfilesFileSizeTests {
    private static let limit = ProfileStoreLimits.maximumProfilesFileBytes

    /// Profile A, and a newer one that takes up `filler` bytes more.
    private static func json(name: String, filler: Int) -> String {
        rootJSON(profiles: [
            profileObjectJSON(id: Fixtures.idA, displayName: name),
            newerJSON(policy: #"{"payload":{"later":""# + String(repeating: "x", count: filler) + #""},"schemaVersion":99}"#),
        ])
    }

    private static func contents(of files: StoreFiles) throws -> [String: Data] {
        let folder = files.paths.storeDirectory
        return try Dictionary(uniqueKeysWithValues: FileManager.default.contentsOfDirectory(atPath: folder.path).map {
            ($0, try Data(contentsOf: folder.appendingPathComponent($0)))
        })
    }

    @Test("a save that fills the file to its limit can be read again; one byte more is refused before anything is written")
    func atTheLimitAndOneByteAbove() async throws {
        let files = StoreFiles(base: Fixtures.makeBase()), id = try #require(ProfileID(rawValue: Fixtures.idA))
        let filler = Self.limit - Self.json(name: "Full", filler: 0).utf8.count
        try files.writeProfiles(Self.json(name: "F", filler: filler))
        let store = ProfileStore(paths: files.paths)
        try await store.load()

        try await store.upsert(Fixtures.profile(name: "Full"))
        #expect(try files.readProfiles().count == Self.limit)
        #expect(try files.readBackup() == files.readProfiles())

        let before = try Self.contents(of: files)
        let full = try Fixtures.profile(name: "Full")
        await #expect(throws: ProfileStoreError.profilesTooLarge) { try await store.upsert(Fixtures.profile(name: "Full1")) }
        await #expect(throws: ProfileStoreError.profilesTooLarge) { try await store.update(full) { try $0.renamed(to: "Full1") } }
        await #expect(throws: ProfileStoreError.profilesTooLarge) { try await store.rename(id, to: "Full1") { _ in true } }
        await #expect(throws: ProfileStoreError.profilesTooLarge) { try await store.upsert(Fixtures.profile(id: Fixtures.idC, name: "C")) }
        #expect(try Self.contents(of: files) == before)
        #expect(try await store.profiles() == [full])

        // The next start reads it, and the way out works.
        let next = ProfileStore(paths: files.paths)
        try await next.load()
        #expect(await next.state == .ready)
        #expect(try await next.profiles() == [full])
        try await next.deleteProfile(id: id, cleanupSteps: [])
        #expect(try await next.profiles().isEmpty)
        #expect(try files.readProfiles().count < Self.limit)
    }

    @Test("a refused save does not make the store forget an update that is in place but not confirmed")
    func keepsAnUnconfirmedUpdate() async throws {
        let files = StoreFiles(base: Fixtures.makeBase()), failing = OSAllocatedUnfairLock(initialState: false)
        let filler = Self.limit - Self.json(name: "Work VPN", filler: 0).utf8.count - 10
        try files.writeProfiles(Self.json(name: "Work VPN", filler: filler))
        let store = ProfileStore(paths: files.paths, migrators: [], writer: AtomicFileWriter { phase in
            if phase == .directorySync, failing.withLock({ $0 }) { throw ProfileStoreError.ioFailure(code: EIO) }
        })
        try await store.load()
        let old = try Fixtures.profile(), newer = try Fixtures.profile(endpoints: [("vpn.example.com", 444)])
        failing.withLock { $0 = true }
        await #expect(throws: ProfileStoreError.savedNotSynced) { try await store.update(old) { _ in newer } }
        failing.withLock { $0 = false }
        await #expect(throws: ProfileStoreError.profilesTooLarge) { try await store.upsert(Fixtures.profile(id: Fixtures.idC, name: "C")) }
        #expect(try await store.update(old) { _ in newer } == newer)
    }

    @Test("a profile counts as deleted only once the profiles (1) and the cleanup records (2) are durable", arguments: [1, 2])
    func deletedOnlyWhenDurable(failing number: Int) async throws {
        let files = StoreFiles(base: Fixtures.makeBase())
        let kept = try Fixtures.profile(id: Fixtures.idA), deleted = try Fixtures.profile(id: Fixtures.idB, name: "B")
        let first = ProfileStore(paths: files.paths)
        try await first.load()
        try await first.upsert(kept)
        try await first.upsert(deleted)
        try await first.deleteProfile(id: deleted.id, cleanupSteps: [])

        // The next start does not know whether what it reads is durable.
        let syncs = OSAllocatedUnfairLock<Int?>(initialState: nil)
        let next = ProfileStore(paths: files.paths, migrators: [], writer: AtomicFileWriter { phase in
            guard phase == .directorySync else { return }
            let count = syncs.withLock { count in
                count = count.map { $0 + 1 }
                return count
            }
            if count == number { throw ProfileStoreError.ioFailure(code: EIO) }
        })
        try await next.load()
        syncs.withLock { $0 = 0 }
        await #expect(throws: ProfileStoreError.savedNotSynced) { try await next.deletedProfileIDs(among: [kept.id, deleted.id]) }
        #expect(try await next.deletedProfileIDs(among: [kept.id, deleted.id]) == [deleted.id])
    }

    @Test("a backup that would be too large once it is written is not offered, and nothing is cleared for it", arguments: [0, 1])
    func backupThatGrows(over: Int) async throws {
        let files = StoreFiles(base: Fixtures.makeBase())
        // 3 bytes as it is here, and 6 once it is normalized.
        let name = "\u{958}"
        let filler = Self.limit - 3 - Self.json(name: name, filler: 0).utf8.count + over
        try files.writeBackup(Data(Self.json(name: name, filler: filler).utf8))
        try files.writeProfiles("not json")
        let checks = CheckStore(paths: files.paths), check = try CheckStoreTests.profileCheck(ProfileID())
        try await checks.save([check])
        let store = ProfileStore(paths: files.paths)
        try await store.load()
        guard case .recovery(let report) = await store.state else {
            Issue.record("the damaged file was read")
            return
        }
        #expect(report.backupAvailable == (over == 0))
        if over == 0 {
            try await store.restoreFromValidatedBackup(clearing: checks)
            #expect(try files.readProfiles().count == Self.limit)
            #expect(await CheckStore(paths: files.paths).load() == .ready([]))
        } else {
            let before = try Self.contents(of: files)
            await #expect(throws: ProfileStoreError.backupUnavailable) { try await store.restoreFromValidatedBackup(clearing: checks) }
            #expect(try Self.contents(of: files) == before)
        }
    }

    @Test("a deletion is recorded only if every step can still say how it ended, and then each one can")
    func roomForTheCleanupRecords() async throws {
        let id = try #require(ProfileID(rawValue: Fixtures.idA)), limit = ProfileStoreLimits.maximumManifestFileBytes
        let longest = CleanupStepStatus.failed(retryable: false, code: .min)
        func size(_ count: Int) throws -> Int {
            var manifest = CleanupManifest()
            manifest.record(profileID: id, steps: Array(repeating: .credentialSweep(slot: nil, status: longest), count: count))
            return try CleanupManifestCodec.encode(manifest).count
        }
        let one = try size(1), fitting = try 1 + (limit - one) / (size(2) - one)
        #expect(try size(fitting) <= limit && size(fitting + 1) > limit)

        let files = StoreFiles(base: Fixtures.makeBase()), store = ProfileStore(paths: files.paths)
        try await store.load()
        try await store.upsert(Fixtures.profile())
        let before = try Self.contents(of: files)
        func steps(_ count: Int) -> [CleanupStep] { Array(repeating: .credentialSweep(slot: nil, status: .pending), count: count) }
        await #expect(throws: ProfileStoreError.cleanupRecordsFull) {
            try await store.deleteProfile(id: id, cleanupSteps: steps(fitting + 1))
        }
        #expect(try Self.contents(of: files) == before)
        #expect(try await store.profiles().map(\.id) == [id])
        try await store.deleteProfile(id: id, cleanupSteps: steps(fitting))

        // All but one step have ended, in the longest way; the last one can too.
        var nearlyFull = CleanupManifest()
        nearlyFull.record(profileID: id, steps: steps(1) + Array(repeating: .credentialSweep(slot: nil, status: longest), count: fitting - 1))
        try files.writeManifest(CleanupManifestCodec.encode(nearlyFull))
        let next = ProfileStore(paths: files.paths)
        try await next.load()
        try await next.markCleanupStep(profileID: id, index: 0, status: longest)
        let last = ProfileStore(paths: files.paths)
        try await last.load()
        #expect(await last.manifestState == .ready)
        #expect(try await last.cleanupEntries().first?.steps.allSatisfy { $0.status == longest } == true)
    }

    @Test("the writer refuses more bytes than the file's reader takes, and leaves the file and its backup", arguments: [false, true])
    func writer(preservesExisting: Bool) throws {
        let files = StoreFiles(base: Fixtures.makeBase())
        try files.writeProfiles(Data("primary".utf8))
        try files.writeBackup(Data("backup".utf8))
        func write(_ count: Int) throws {
            try AtomicFileWriter().writeAtomically(
                Data(repeating: 0x78, count: count), to: files.paths.profilesFile, backup: files.paths.profilesBackupFile,
                directory: files.paths.storeDirectory, preserveExistingPrimaryAsBackup: preservesExisting, readCap: 8, verify: { _ in })
        }
        let before = try Self.contents(of: files)
        #expect(throws: ProfileStoreError.writeVerificationFailed) { try write(9) }
        #expect(try Self.contents(of: files) == before)
        try write(8)
        #expect(try files.readProfiles().count == 8)
    }
}

@Suite("ProfileStore: a profile of a newer version is kept as it is")
struct NewerProfileTests {
    @Test("the others are listed, and the newer one apart from them")
    func listing() async throws {
        let kept = try Kept()
        let store = try await kept.open()
        #expect(await store.state == .ready)
        let listing = await store.listing()
        #expect(try listing.result.get().map(\.id.rawValue) == [Fixtures.idA, Fixtures.idC])
        #expect(listing.newer.map(\.id) == [kept.newerID])
        #expect(listing.newer.map(\.displayName) == ["Profile B"])
        #expect(try await store.profile(id: kept.newerID) == nil)
    }

    @Test("every part that can say that it is newer is understood as such", arguments: [
        profileObjectJSON(id: Fixtures.idB, backendExtension: #"{"payload":{},"schemaVersion":2}"#),
        profileObjectJSON(id: Fixtures.idB, networkPolicyExtension: #"{"payload":{},"schemaVersion":5000000}"#),
        profileObjectJSON(id: Fixtures.idB, backend: "later"),
        profileObjectJSON(id: Fixtures.idB, backend: "later", backendExtension: #"{"payload":{"a":1},"schemaVersion":1}"#),
        profileObjectJSON(id: Fixtures.idB, backend: "openVPN", backendExtension: #"{"payload":{},"schemaVersion":1}"#),
    ])
    func newerParts(json: String) throws {
        let catalog = try decode(profileObjectJSON(id: Fixtures.idA), json).get()
        #expect(catalog.profiles.count == 1)
        #expect(catalog.newer.map(\.id.rawValue) == [Fixtures.idB])
        #expect(try ProfilesCodec.encode(catalog) == Data(rootJSON(profiles: [profileObjectJSON(id: Fixtures.idA), json]).utf8))
    }

    @Test("damage is not taken for a newer version", arguments: [
        // A version that is not one.
        newerJSON(policy: #"{"payload":{},"schemaVersion":0}"#),
        newerJSON(policy: #"{"payload":{},"schemaVersion":-5}"#),
        newerJSON(policy: #"{"payload":{},"schemaVersion":99.0}"#),
        newerJSON(policy: #"{"payload":{},"schemaVersion":"99"}"#),
        newerJSON(policy: #"{"payload":{},"schemaVersion":99,"extra":1}"#),
        newerJSON(policy: #"{"schemaVersion":99}"#),
        newerJSON(policy: #"{"payload":null,"schemaVersion":99}"#),
        newerJSON(policy: #"{"payload":[1],"schemaVersion":99}"#),
        profileObjectJSON(id: Fixtures.idB, backend: "later", backendExtension: #"{"payload":{},"schemaVersion":0}"#),
        profileObjectJSON(id: Fixtures.idB, backend: "later", backendExtension: "[]"),
        profileObjectJSON(id: Fixtures.idB, backend: ""),
        profileObjectJSON(id: Fixtures.idB, backend: "open connect"),
        // Another part is damaged.
        newerJSON(id: "not-an-id"),
        newerJSON(name: ""),
        profileObjectJSON(id: Fixtures.idB, endpoints: "[]", networkPolicyExtension: newerPolicy),
        profileObjectJSON(id: Fixtures.idB, endpoints: #"[{"host":"vpn.example.com","port":0}]"#, networkPolicyExtension: newerPolicy),
        profileObjectJSON(id: Fixtures.idB, backendExtension: #"{"payload":{},"schemaVersion":1}"#, networkPolicyExtension: newerPolicy),
        profileObjectJSON(id: Fixtures.idB, backendExtension: #"{"payload":{},"schemaVersion":2}"#,
                          networkPolicyExtension: #"{"payload":{},"schemaVersion":1}"#),
        // An ID twice.
        newerJSON(id: Fixtures.idA),
    ])
    func damage(json: String) {
        #expect(decode(profileObjectJSON(id: Fixtures.idA), json).failureReason != nil)
        #expect(decode(json, profileObjectJSON(id: Fixtures.idA)).failureReason != nil)
    }

    @Test("adding, changing, renaming and deleting others leaves every value of it unchanged, and its place")
    func editsOfOthers() async throws {
        let kept = try Kept()
        let store = try await kept.open()
        let idA = try #require(ProfileID(rawValue: Fixtures.idA))
        let a = try #require(await store.profile(id: idA))
        func order() throws -> [String] {
            let text = String(decoding: try kept.files.readProfiles(), as: UTF8.self)
            return ["Profile A2", "Profile A", "Profile B", "Profile C", "Profile D"]
                .compactMap { name in text.range(of: "\"\(name)\"").map { (name, $0.lowerBound) } }
                .sorted { $0.1 < $1.1 }.map(\.0)
        }

        try await store.upsert(Fixtures.profile(id: Fixtures.operationID, name: "Profile D"))
        #expect(try kept.fileContainsNewerProfileUnchanged())
        #expect(try order() == ["Profile A", "Profile B", "Profile C", "Profile D"])
        _ = try await store.rename(a.id, to: "Profile A2", admit: { _ in true })
        #expect(try kept.fileContainsNewerProfileUnchanged())
        #expect(try order() == ["Profile A2", "Profile B", "Profile C", "Profile D"])
        try await store.deleteProfile(id: a.id, cleanupSteps: [])
        #expect(try kept.fileContainsNewerProfileUnchanged())
        #expect(try order() == ["Profile B", "Profile C", "Profile D"])

        let reloaded = try await kept.reopen().listing()
        #expect(reloaded.newer.map(\.id) == [kept.newerID])
    }

    @Test("nothing can write over it, connect it, or take its certificate")
    func refusals() async throws {
        let kept = try Kept()
        let identity = ClientIdentityID()
        let store = try await kept.open(newer: newerJSON(policy: #"{"payload":{"file":"\#(identity.rawValue)"},"schemaVersion":99}"#))
        let before = try kept.files.readProfiles()
        let same = try Fixtures.profile(id: Fixtures.idB, name: "Profile B")
        await #expect(throws: ProfileStoreError.madeWithNewerVersion) { try await store.upsert(same) }
        await #expect(throws: ProfileStoreError.madeWithNewerVersion) { try await store.update(same) { $0 } }
        await #expect(throws: ProfileStoreError.madeWithNewerVersion) {
            try await store.rename(same.id, to: "Other", admit: { _ in true })
        }
        await #expect(throws: ProfileStoreError.madeWithNewerVersion) {
            try await store.recordLeaseIntent(profileID: same.id, operation: #require(OperationReference(rawValue: Fixtures.operationID)))
        }
        await #expect(throws: ProfileStoreError.profileNotFound) { try await store.setHiddenInPopup(true, for: same.id) }

        let settings = try OpenConnectSettings(
            engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
            serverPins: [#require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))], clientIdentityID: identity)
        let thief = try VPNProfile(
            id: #require(ProfileID(rawValue: Fixtures.idA)), displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)], backendExtension: .openConnect(settings))
        await #expect(throws: ClientIdentityError.identityInUse) { try await store.upsert(thief) }
        #expect(try kept.files.readProfiles() == before)
    }

    @Test("a known and a newer profile with one certificate fail the file, in either order")
    func sharedCertificate() {
        let identity = ClientIdentityID()
        let known = profileObjectJSON(id: Fixtures.idA, backendExtension: openConnectJSON(identity: identity))
        let newer = newerJSON(policy: #"{"payload":{"file":"\#(identity.rawValue)"},"schemaVersion":99}"#)
        #expect(decode(known, newer).failureReason == .validationFailed(.duplicateClientIdentity))
        #expect(decode(newer, known).failureReason == .validationFailed(.duplicateClientIdentity))
    }

    @Test("one that another copy of the app wrote after the file was read is not overwritten, and no certificate file is removed")
    func writtenMeanwhile() async throws {
        let kept = try Kept()
        let known = profileObjectJSON(id: Fixtures.idA, displayName: "Profile A")
        try kept.files.writeProfiles(rootJSON(profiles: [known]))
        let identity = try kept.addIdentityFile()
        let store = try await kept.reopen()
        try kept.files.writeProfiles(rootJSON(profiles: [known, newerJSON()]))
        let before = try kept.files.readProfiles()

        #expect(try await store.removeUnreferencedClientIdentities().isEmpty)
        #expect(kept.hasFile(identity))
        await #expect(throws: ProfileStoreError.profilesFileChanged) {
            try await store.rename(#require(ProfileID(rawValue: Fixtures.idA)), to: "Other", admit: { _ in true })
        }
        await #expect(throws: ProfileStoreError.profilesFileChanged) { try await store.upsert(Fixtures.profile(id: Fixtures.idC)) }
        #expect(try kept.files.readProfiles() == before)
    }

    @Test("a deletion is refused before it is recorded, and a certificate step waits, while the file has another newer profile")
    func deletionWithAStaleCatalog() async throws {
        let kept = try Kept()
        let store = try await kept.open()
        let identity = try kept.addIdentityFile()
        try kept.files.writeProfiles(rootJSON(profiles: [
            newerJSON(policy: #"{"payload":{"file":"\#(identity.rawValue)"},"schemaVersion":100}"#),
        ]))
        let before = try kept.files.readProfiles()
        for id in [Fixtures.idA, Fixtures.idB] {
            await #expect(throws: ProfileStoreError.profilesFileChanged) {
                try await store.deleteProfile(id: #require(ProfileID(rawValue: id)), cleanupSteps: [])
            }
        }
        #expect(try await store.cleanupEntries().isEmpty)
        await #expect(throws: ProfileStoreError.profilesFileChanged) { try await store.removeClientIdentity(identity) }
        #expect(kept.hasFile(identity))
        #expect(try kept.files.readProfiles() == before)
    }

    @Test("a file that became unreadable after it was read is not overwritten", arguments: [
        #"{"profiles":[],"schemaVersion":2}"#, #"{"profiles":"#, "",
    ])
    func unreadableMeanwhile(contents: String) async throws {
        let kept = try Kept()
        try kept.files.writeProfiles(rootJSON(profiles: [profileObjectJSON(id: Fixtures.idA)]))
        let store = try await kept.reopen()
        try kept.files.writeProfiles(contents)
        await #expect(throws: ProfileStoreError.profilesFileChanged) { try await store.upsert(Fixtures.profile(id: Fixtures.idC)) }
        await #expect(throws: ProfileStoreError.profilesFileChanged) {
            try await store.deleteProfile(id: #require(ProfileID(rawValue: Fixtures.idA)), cleanupSteps: [])
        }
        #expect(try kept.files.readProfiles() == Data(contents.utf8))
        #expect(try await store.cleanupEntries().isEmpty)
    }

    @Test("a deletion is refused before it is recorded when a link took the place of the file")
    func linkMeanwhile() async throws {
        let kept = try Kept()
        try kept.files.writeProfiles(rootJSON(profiles: [profileObjectJSON(id: Fixtures.idA)]))
        let store = try await kept.reopen()
        let file = kept.files.paths.profilesFile, away = file.appendingPathExtension("away")
        try FileManager.default.moveItem(at: file, to: away)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: away)
        let before = try Data(contentsOf: away)
        await #expect(throws: ProfileStoreError.writeVerificationFailed) {
            try await store.deleteProfile(id: #require(ProfileID(rawValue: Fixtures.idA)), cleanupSteps: [])
        }
        #expect(try await store.cleanupEntries().isEmpty)
        #expect(try Data(contentsOf: away) == before)
    }

    @Test("a file written by another copy while this one saves is not replaced")
    func writtenDuringASave() async throws {
        let kept = try Kept()
        let known = profileObjectJSON(id: Fixtures.idA, displayName: "Profile A")
        try kept.files.writeProfiles(rootJSON(profiles: [known]))
        let theirs = Data(rootJSON(profiles: [known, newerJSON()]).utf8)
        let file = kept.files.paths.profilesFile
        let writer = AtomicFileWriter { phase in
            if phase == .afterTempWrite { try theirs.write(to: file) }
        }
        let store = ProfileStore(paths: kept.files.paths, migrators: [], writer: writer)
        try await store.load()
        await #expect(throws: ProfileStoreError.self) { try await store.upsert(Fixtures.profile(id: Fixtures.idC)) }
        #expect(try kept.files.readProfiles() == theirs)
    }

    @Test("after a migration only the file that was migrated may be replaced", arguments: [false, true])
    func replacedAfterAMigration(isReplaced: Bool) async throws {
        let kept = try Kept()
        let known = profileObjectJSON(id: Fixtures.idA, displayName: "Profile A")
        let old = rootJSON(schemaVersion: "0", profiles: [known])
        try kept.files.writeProfiles(old)
        let store = ProfileStore(paths: kept.files.paths, migrators: [SchemaZeroToOneMigrator()])
        try await store.load()
        let id = try #require(ProfileID(rawValue: Fixtures.idA))
        guard isReplaced else {
            try await store.deleteProfile(id: id, cleanupSteps: [])
            #expect(try kept.files.readBackup() == Data(old.utf8))
            #expect(try ProfilesCodec.decodeStrict(kept.files.readProfiles()).get().entries.isEmpty)
            return
        }
        let identity = try kept.addIdentityFile()
        try kept.files.writeProfiles(rootJSON(profiles: [known, newerJSON()]))
        let theirs = try kept.files.readProfiles()
        await #expect(throws: ProfileStoreError.profilesFileChanged) { try await store.deleteProfile(id: id, cleanupSteps: []) }
        await #expect(throws: ProfileStoreError.profilesFileChanged) { try await store.removeClientIdentity(identity) }
        await #expect(throws: ProfileStoreError.profilesFileChanged) { try await store.upsert(Fixtures.profile(id: Fixtures.idC)) }
        #expect(try await store.cleanupEntries().isEmpty)
        #expect(kept.hasFile(identity))
        #expect(try kept.files.readProfiles() == theirs)
    }

    @Test("it counts for the limit")
    func limit() throws {
        var catalog = try decode(newerJSON()).get()
        for number in 1..<VPNProfileContract.maximumProfiles {
            try catalog.insertUnique(Fixtures.profile(id: String(format: "%08x-0000-4000-8000-000000000000", number)))
        }
        #expect(throws: ProfileStoreError.profileLimitExceeded) { try catalog.insertUnique(Fixtures.profile(id: Fixtures.idA)) }
    }

    @Test("a deletion that the newer version began is hidden and finished")
    func pendingDeletion() async throws {
        let kept = try Kept()
        let identity = try kept.addIdentityFile()
        var manifest = CleanupManifest()
        manifest.record(profileID: kept.newerID, steps: [.removeClientIdentity(identity: identity, status: .pending)])
        try kept.files.writeManifest(CleanupManifestCodec.encode(manifest))
        let store = try await kept.open(newer: newerJSON(policy: #"{"payload":{"file":"\#(identity.rawValue)"},"schemaVersion":99}"#))
        #expect(await store.listing().newer.isEmpty)

        try await store.removeClientIdentity(identity)
        #expect(!kept.hasFile(identity))
        try await store.removeCleanupEntry(profileID: kept.newerID)
        #expect(try decodeFile(kept).newer.isEmpty)
        #expect(try decodeFile(kept).profiles.count == 2)
    }

    @Test("the deletion of one of two newer profiles leaves the rest of the file as it was, byte for byte")
    func deleteOneOfTwo() async throws {
        let kept = try Kept()
        let known = profileObjectJSON(id: Fixtures.idA, displayName: "Profile A")
        let other = newerJSON(id: Fixtures.idC, name: "Profile C", policy: #"{"payload":{"later":2.50},"schemaVersion":99}"#)
        try kept.files.writeProfiles(rootJSON(profiles: [known, newerJSON(), other]))
        let store = try await kept.reopen()
        try await store.deleteProfile(id: kept.newerID, cleanupSteps: [])
        #expect(try kept.files.readProfiles() == Data(rootJSON(profiles: [known, other]).utf8))
        #expect(await store.listing().newer.map(\.id.rawValue) == [Fixtures.idC])
    }

    @Test("a backup with a newer profile can be restored, and keeps it")
    func restore() async throws {
        let kept = try Kept()
        try kept.files.writeProfiles("{")
        try kept.files.writeBackup(Data(rootJSON(profiles: [profileObjectJSON(id: Fixtures.idA), newerJSON()]).utf8))
        let store = try await kept.reopen()
        guard case .recovery(let report) = await store.state else {
            Issue.record("the damaged file was accepted")
            return
        }
        #expect(report.backupAvailable)
        try await store.restoreFromValidatedBackup(clearing: CheckStore(paths: kept.files.paths))
        #expect(await store.listing().newer.map(\.id) == [kept.newerID])
        #expect(try kept.fileContainsNewerProfileUnchanged())
    }

    private func decodeFile(_ kept: Kept) throws -> ProfileCatalog {
        try ProfilesCodec.decodeStrict(kept.files.readProfiles()).get()
    }
}
