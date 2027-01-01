import Darwin
import Foundation
import Testing
import VPNCore
@testable import ProfileStore

private func secret(_ text: String) -> SecretBytes {
    SecretBytes(copying: Array(text.utf8))
}

private func fixturePassphrase() -> SecretBytes {
    secret(ClientIdentityFixtures.fixturePassphrase)
}

private func writeSource(_ data: Data, in base: URL, name: String = "source.p12") throws -> URL {
    let url = base.appendingPathComponent(name)
    try data.write(to: url)
    return url
}

private func permissions(_ url: URL) -> Int? {
    try? FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int
}

private func identityFiles(_ files: StoreFiles) -> [String] {
    ((try? FileManager.default.contentsOfDirectory(atPath: files.paths.identitiesDirectory.path)) ?? []).sorted()
}

private func bytes(of secret: borrowing SecretBytes) -> Data {
    secret.withUnsafeBytes { Data($0) }
}

/// Counts validation calls and accepts every file, so store rules can be
/// tested apart from PKCS#12 parsing.
private final class CountingValidator: ClientIdentityValidating, @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0

    var count: Int { lock.withLock { calls } }

    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? {
        lock.withLock { calls += 1 }
        return nil
    }
}

private func loadedStore(_ files: StoreFiles, validator: any ClientIdentityValidating = SystemClientIdentityValidator()) async throws -> ProfileStore {
    let store = ProfileStore(paths: files.paths, migrators: [], writer: AtomicFileWriter(), identityValidator: validator)
    try await store.load()
    return store
}

private func profile(
    id: String,
    name: String,
    identity: ClientIdentityID?
) throws -> VPNProfile {
    let settings = try OpenConnectSettings(
        engineProtocol: .anyConnect,
        gpEntry: nil,
        authGroup: nil,
        username: nil,
        serverPins: [#require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))],
        clientIdentityID: identity
    )
    return try VPNProfile(
        id: #require(ProfileID(rawValue: id)),
        displayName: name,
        backend: .openConnect,
        endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
        backendExtension: .openConnect(settings)
    )
}

@Suite("ProfileStore: PKCS#12 validation without a keychain")
struct PKCS12ValidationTests {
    @Test
    func importKeepsAnOwnerOnlyByteIdenticalCopy() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let store = try await loadedStore(files)
        let source = try writeSource(ClientIdentityFixtures.withIdentity, in: base)

        let identity = try await store.importClientIdentity(from: source, passphrase: fixturePassphrase()).id

        let copy = files.paths.identityFile(identity)
        #expect(try Data(contentsOf: copy) == ClientIdentityFixtures.withIdentity)
        #expect(permissions(copy) == 0o600)
        #expect(permissions(files.paths.identitiesDirectory) == 0o700)
        #expect(identityFiles(files) == [identity.rawValue])
        let read = try await store.readClientIdentity(identity)
        #expect(bytes(of: read) == ClientIdentityFixtures.withIdentity)
    }

    @Test
    func aWrongPassphraseIsRefusedAndNothingIsWritten() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let store = try await loadedStore(files)
        let source = try writeSource(ClientIdentityFixtures.withIdentity, in: base)
        await #expect(throws: ClientIdentityError.wrongPassphrase) {
            _ = try await store.importClientIdentity(from: source, passphrase: secret("not-the-pass"))
        }
        #expect(identityFiles(files).isEmpty)
    }

    @Test
    func bytesThatAreNotPKCS12AreRefused() throws {
        let contents = SecretBytes(copying: Array("-----BEGIN CERTIFICATE-----\n".utf8))
        #expect(throws: ClientIdentityError.notPKCS12) {
            try PKCS12Validation.validate(contents, passphrase: fixturePassphrase())
        }
    }

    @Test
    func aFileWithoutAPrivateKeyHoldsNoIdentity() throws {
        let contents = SecretBytes(copying: Array(ClientIdentityFixtures.certificateOnly))
        #expect(throws: ClientIdentityError.noIdentity) {
            try PKCS12Validation.validate(contents, passphrase: fixturePassphrase())
        }
    }

    @Test
    func aPassphraseThatIsNotUTF8IsRefused() throws {
        let contents = SecretBytes(copying: Array(ClientIdentityFixtures.withIdentity))
        #expect(throws: ClientIdentityError.passphraseNotUTF8) {
            try PKCS12Validation.validate(contents, passphrase: SecretBytes(copying: [0xFF, 0xFE]))
        }
    }
}

@Suite("ProfileStore: client identity import and read rules")
struct ClientIdentityImportTests {
    @Test
    func thePassphraseIsCappedAt1024Bytes() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let counter = CountingValidator()
        let store = try await loadedStore(files, validator: counter)
        let source = try writeSource(Data([1, 2, 3]), in: base)
        let longest = String(repeating: "p", count: ClientIdentityContract.maximumPassphraseBytes)
        _ = try await store.importClientIdentity(from: source, passphrase: secret(longest))
        await #expect(throws: ClientIdentityError.passphraseTooLong) {
            _ = try await store.importClientIdentity(from: source, passphrase: secret(longest + "p"))
        }
        #expect(counter.count == 1)
    }

    @Test
    func theSizeCapIsInclusiveAndCountedOnBytesRead() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let counter = CountingValidator()
        let store = try await loadedStore(files, validator: counter)
        let cap = ClientIdentityContract.maximumFileBytes
        let atCap = try writeSource(Data(repeating: 7, count: cap), in: base, name: "at-cap.p12")
        let overCap = try writeSource(Data(repeating: 7, count: cap + 1), in: base, name: "over-cap.p12")

        let identity = try await store.importClientIdentity(from: atCap, passphrase: fixturePassphrase()).id
        #expect(try Data(contentsOf: files.paths.identityFile(identity)).count == cap)
        await #expect(throws: ClientIdentityError.fileTooLarge) {
            _ = try await store.importClientIdentity(from: overCap, passphrase: fixturePassphrase())
        }
        #expect(counter.count == 1)
    }

    @Test
    func nonRegularAndMissingSourcesAreRefused() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let counter = CountingValidator()
        let store = try await loadedStore(files, validator: counter)
        let real = try writeSource(Data([1, 2, 3]), in: base, name: "real.p12")
        let link = base.appendingPathComponent("link.p12")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: real)
        let directory = base.appendingPathComponent("folder.p12", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        let empty = try writeSource(Data(), in: base, name: "empty.p12")

        await #expect(throws: ClientIdentityError.notRegularFile) {
            _ = try await store.importClientIdentity(from: link, passphrase: fixturePassphrase())
        }
        await #expect(throws: ClientIdentityError.notRegularFile) {
            _ = try await store.importClientIdentity(from: directory, passphrase: fixturePassphrase())
        }
        await #expect(throws: ClientIdentityError.fileEmpty) {
            _ = try await store.importClientIdentity(from: empty, passphrase: fixturePassphrase())
        }
        await #expect(throws: ClientIdentityError.fileNotFound) {
            _ = try await store.importClientIdentity(
                from: base.appendingPathComponent("absent.p12"),
                passphrase: fixturePassphrase()
            )
        }
        #expect(counter.count == 0)
        #expect(identityFiles(files).isEmpty)
    }

    /// A FIFO with no writer would block a plain open; the reader returns at
    /// once and refuses it.
    @Test(.timeLimit(.minutes(1)))
    func aFIFOIsRefusedWithoutBlocking() async throws {
        let base = Fixtures.makeBase()
        let fifo = base.appendingPathComponent("pipe.p12")
        #expect(mkfifo(fifo.path, 0o600) == 0)
        releaseBlockedReaders(of: fifo)
        let started = Date()
        #expect(throws: ClientIdentityError.notRegularFile) { _ = try ClientIdentityFileReader.read(at: fifo) }
        #expect(Date().timeIntervalSince(started) < 2)
    }

    @Test
    func theConnectTimeReadAppliesTheSameRules() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let store = try await loadedStore(files, validator: CountingValidator())
        let source = try writeSource(Data([1, 2, 3]), in: base)
        let imported = try await store.importClientIdentity(from: source, passphrase: fixturePassphrase()).id
        #expect(bytes(of: try await store.readClientIdentity(imported)) == Data([1, 2, 3]))

        let oversized = ClientIdentityID()
        try Data(repeating: 1, count: ClientIdentityContract.maximumFileBytes + 1)
            .write(to: files.paths.identityFile(oversized))
        await #expect(throws: ClientIdentityError.fileTooLarge) { _ = try await store.readClientIdentity(oversized) }

        let linked = ClientIdentityID()
        try FileManager.default.createSymbolicLink(at: files.paths.identityFile(linked), withDestinationURL: source)
        await #expect(throws: ClientIdentityError.notRegularFile) { _ = try await store.readClientIdentity(linked) }

        await #expect(throws: ClientIdentityError.fileNotFound) { _ = try await store.readClientIdentity(ClientIdentityID()) }
    }
}

/// A validator that blocks until released, to hold one validation open.
final class BlockingValidator: ClientIdentityValidating, @unchecked Sendable {
    private let condition = NSCondition()
    private var entered = false
    private var released = false
    private let details: ClientIdentityDetails?

    init(details: ClientIdentityDetails? = nil) { self.details = details }

    var hasEntered: Bool { condition.withLock { entered } }

    func release() {
        condition.withLock {
            released = true
            condition.broadcast()
        }
    }

    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? {
        condition.withLock {
            entered = true
            let deadline = Date().addingTimeInterval(30)
            while !released, condition.wait(until: deadline) {}
        }
        return details
    }
}

@Suite("ProfileStore: client identity validation runs off the store actor")
struct ClientIdentityValidationIsolationTests {
    @Test(.offCooperativePool, .timeLimit(.minutes(1)))
    func otherStoreCallsCompleteWhileAValidationIsHeld() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let validator = BlockingValidator()
        let store = try await loadedStore(files, validator: validator)
        try await store.upsert(Fixtures.profile(id: Fixtures.idA, name: "Profile A"))
        let source = try writeSource(Data([1, 2, 3]), in: base)

        let importing = offPoolTask {
            try await store.importClientIdentity(from: source, passphrase: fixturePassphrase()).id
        }
        defer {
            importing.cancel()
            validator.release()
        }
        while !validator.hasEntered {
            try Task.checkCancellation()
            await pauseOffPool(milliseconds: 10)
        }
        // The validation is held; the actor still serves reads and writes.
        #expect(try await store.profiles().map(\.id.rawValue) == [Fixtures.idA])
        try await store.upsert(Fixtures.profile(id: Fixtures.idB, name: "Profile B"))
        #expect(identityFiles(files).isEmpty)

        validator.release()
        let identity = try await importing.value
        #expect(identityFiles(files) == [identity.rawValue])
    }
}

extension ClientIdentityValidationIsolationTests {
    /// The store's state is checked again after validation: a reload that
    /// enters recovery while a validation is held refuses the write.
    @Test(.offCooperativePool, .timeLimit(.minutes(1)))
    func aStoreThatEntersRecoveryDuringValidationWritesNothing() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let validator = BlockingValidator()
        let store = try await loadedStore(files, validator: validator)
        let source = try writeSource(Data([1, 2, 3]), in: base)

        let importing = offPoolTask {
            try await store.importClientIdentity(from: source, passphrase: fixturePassphrase()).id
        }
        defer {
            importing.cancel()
            validator.release()
        }
        while !validator.hasEntered {
            try Task.checkCancellation()
            await pauseOffPool(milliseconds: 10)
        }
        try files.writeProfiles("{")
        try await store.load()
        #expect(recoveryReason(await store.state) != nil)

        validator.release()
        await #expect(throws: ProfileStoreError.recoveryRequired) { _ = try await importing.value }
        #expect(identityFiles(files).isEmpty)
    }
}

/// Holds every call until it is released, and counts them, also those on a
/// thread of their own.
private final class HoldingValidator: ClientIdentityValidating, @unchecked Sendable {
    private let condition = NSCondition()
    private var calls = 0
    private var ownThreadCalls = 0
    private var isReleased = false

    var count: Int { condition.withLock { calls } }
    var ownThreadCount: Int { condition.withLock { ownThreadCalls } }

    func release() {
        condition.withLock {
            isReleased = true
            condition.broadcast()
        }
    }

    private func hold() {
        condition.withLock {
            calls += 1
            if OwnThread.isCurrent { ownThreadCalls += 1 }
            let deadline = Date().addingTimeInterval(40)
            while !isReleased, condition.wait(until: deadline) {}
        }
    }

    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? {
        hold()
        return nil
    }

    func unpack(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> SecretBytes {
        hold()
        return SecretBytes(copying: [1])
    }
}

extension ClientIdentityValidationIsolationTests {
    enum Check: CaseIterable { case beforeASignIn, atAnImport, ofAnOpenVPNFile }

    /// The tasks of an app share one thread for each core. More checks than
    /// that can wait at the same time only if none of them holds such a
    /// thread. They start in plain tasks, which do not take over this test's
    /// own thread.
    @Test(.offCooperativePool, .timeLimit(.minutes(1)), arguments: Check.allCases)
    func checksThatHangHoldNoSharedThread(check: Check) async throws {
        let base = Fixtures.makeBase()
        let validator = HoldingValidator()
        let store = try await loadedStore(StoreFiles(base: base), validator: validator)
        let source = try writeSource(Data([1, 2, 3]), in: base)
        let number = ProcessInfo.processInfo.processorCount + 1
        let checks = (0..<number).map { _ in
            Task {
                switch check {
                case .beforeASignIn: _ = await store.isWrongPassphrase(fixturePassphrase(), for: SecretBytes(copying: [1]))
                case .atAnImport: _ = try await store.importClientIdentity(from: source, passphrase: fixturePassphrase())
                case .ofAnOpenVPNFile: _ = try await store.unpackClientIdentity(from: source, passphrase: fixturePassphrase())
                }
            }
        }
        defer { validator.release() }
        let deadline = ContinuousClock.now + .seconds(30)
        while validator.count < number, ContinuousClock.now < deadline { await pauseOffPool(milliseconds: 10) }
        #expect(validator.count == number)
        #expect(validator.ownThreadCount == number)
        validator.release()
        for check in checks { try await check.value }
    }
}

@Suite("ProfileStore: client identity removal and the unreferenced sweep")
struct ClientIdentityRemovalTests {
    @Test
    func removalIsRefusedWhileALiveProfileReferencesTheIdentity() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let store = try await loadedStore(files, validator: CountingValidator())
        let identity = try await store.importClientIdentity(
            from: writeSource(Data([1]), in: base),
            passphrase: fixturePassphrase()
        ).id
        let holder = try profile(id: Fixtures.idA, name: "Profile A", identity: identity)
        try await store.upsert(holder)

        await #expect(throws: ClientIdentityError.identityInUse) { try await store.removeClientIdentity(identity) }
        #expect(identityFiles(files) == [identity.rawValue])

        // Once the profile is pending deletion, its cleanup step may remove it,
        // and repeating the step succeeds.
        let step = CleanupStep.removeClientIdentity(identity: identity, status: .pending)
        try await store.deleteProfile(id: holder.id, cleanupSteps: [step])
        try await store.removeClientIdentity(identity)
        try await store.removeClientIdentity(identity)
        #expect(identityFiles(files).isEmpty)
    }

    @Test
    func editingAnotherProfileToTakeTheIdentityIsRefused() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let store = try await loadedStore(files, validator: CountingValidator())
        let identity = try await store.importClientIdentity(
            from: writeSource(Data([1]), in: base),
            passphrase: fixturePassphrase()
        ).id
        let holder = try profile(id: Fixtures.idA, name: "Profile A", identity: identity)
        let other = try profile(id: Fixtures.idB, name: "Profile B", identity: nil)
        try await store.upsert(holder)
        try await store.upsert(other)
        let before = try files.readProfiles()

        let taking = try profile(id: Fixtures.idB, name: "Profile B", identity: identity)
        await #expect(throws: ClientIdentityError.identityInUse) { try await store.upsert(taking) }
        #expect(try files.readProfiles() == before)
        #expect(try await store.profiles() == [holder, other])
        #expect(try Data(contentsOf: files.paths.identityFile(identity)) == Data([1]))
    }

    @Test
    func readAndRemoveDoNotFollowASymlinkedIdentitiesDirectory() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let elsewhere = base.appendingPathComponent("elsewhere", isDirectory: true)
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: true)
        let identity = ClientIdentityID()
        let outside = elsewhere.appendingPathComponent(identity.rawValue)
        try Data([1]).write(to: outside)
        try FileManager.default.createDirectory(at: files.paths.storeDirectory, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: files.paths.identitiesDirectory, withDestinationURL: elsewhere)

        let store = try await loadedStore(files)
        // `O_DIRECTORY | O_NOFOLLOW` on a symbolic link fails with ENOTDIR here.
        await #expect(throws: ClientIdentityError.readFailed(code: ENOTDIR)) {
            _ = try await store.readClientIdentity(identity)
        }
        await #expect(throws: ProfileStoreError.ioFailure(code: ENOTDIR)) {
            try await store.removeClientIdentity(identity)
        }
        #expect(try Data(contentsOf: outside) == Data([1]))
    }

    @Test
    func removalWithNoIdentitiesDirectorySucceeds() async throws {
        let store = try await loadedStore(StoreFiles(base: Fixtures.makeBase()))
        try await store.removeClientIdentity(ClientIdentityID())
    }

    @Test
    func aTombstonedButPresentHolderDoesNotBlockItsOwnStep() async throws {
        // A crash between the tombstone and the catalog removal leaves the
        // holder in the catalog while its cleanup is pending.
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let identity = ClientIdentityID()
        let holder = try profile(id: Fixtures.idA, name: "Profile A", identity: identity)
        try files.writeProfiles(try ProfilesCodec.encode(Fixtures.catalog(holder)))
        var manifest = CleanupManifest()
        manifest.record(profileID: holder.id, steps: [.removeClientIdentity(identity: identity, status: .pending)])
        try files.writeManifest(try CleanupManifestCodec.encode(manifest))
        try FileManager.default.createDirectory(at: files.paths.identitiesDirectory, withIntermediateDirectories: true)
        try Data([1]).write(to: files.paths.identityFile(identity))

        let store = try await loadedStore(files)
        try await store.removeClientIdentity(identity)
        #expect(identityFiles(files).isEmpty)
    }

    @Test
    func theSweepRemovesOnlyUnreferencedCanonicalRegularFiles() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let store = try await loadedStore(files, validator: CountingValidator())
        let referenced = try await store.importClientIdentity(
            from: writeSource(Data([1]), in: base),
            passphrase: fixturePassphrase()
        ).id
        try await store.upsert(profile(id: Fixtures.idA, name: "Profile A", identity: referenced))
        let unsaved = try await store.importClientIdentity(
            from: writeSource(Data([2]), in: base, name: "second.p12"),
            passphrase: fixturePassphrase()
        ).id

        let directory = files.paths.identitiesDirectory
        let orphan = ClientIdentityID()
        try Data([3]).write(to: files.paths.identityFile(orphan))
        let outside = try writeSource(Data([4]), in: base, name: "outside.p12")
        let linked = ClientIdentityID()
        try FileManager.default.createSymbolicLink(at: files.paths.identityFile(linked), withDestinationURL: outside)
        let folder = ClientIdentityID()
        try FileManager.default.createDirectory(at: files.paths.identityFile(folder), withIntermediateDirectories: false)
        try Data([5]).write(to: files.paths.identityFile(folder).appendingPathComponent(ClientIdentityID().rawValue))
        let uppercase = ClientIdentityID().rawValue.uppercased()
        try Data([6]).write(to: directory.appendingPathComponent(uppercase))
        try Data([7]).write(to: directory.appendingPathComponent("notes.txt"))

        #expect(try await store.removeUnreferencedClientIdentities() == [orphan])
        #expect(identityFiles(files) == [
            referenced.rawValue, unsaved.rawValue, linked.rawValue, folder.rawValue, uppercase, "notes.txt",
        ].sorted())
        #expect(try Data(contentsOf: outside) == Data([4]))
        #expect(try FileManager.default.contentsOfDirectory(atPath: files.paths.identityFile(folder).path).count == 1)

        // A later session no longer protects the unsaved import.
        let later = try await loadedStore(files)
        #expect(try await later.removeUnreferencedClientIdentities() == [unsaved])
    }

    @Test
    func anIdentityALaterSaveReleasesIsSweptAndAMissingDirectoryIsEmpty() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let store = try await loadedStore(files, validator: CountingValidator())
        #expect(try await store.removeUnreferencedClientIdentities().isEmpty)

        let identity = try await store.importClientIdentity(
            from: writeSource(Data([1]), in: base),
            passphrase: fixturePassphrase()
        ).id
        try await store.upsert(profile(id: Fixtures.idA, name: "Profile A", identity: identity))
        try await store.upsert(profile(id: Fixtures.idA, name: "Profile A", identity: nil))
        #expect(try await store.removeUnreferencedClientIdentities() == [identity])
    }

    @Test("without a profile file no certificate file goes; with it again they are used, and one of a deleted VPN still goes")
    func theSweepWaitsForAMissingProfileFile() async throws {
        let base = Fixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let files = StoreFiles(base: base)
        let (kept, deleted) = (ClientIdentityID(), ClientIdentityID())
        try FileManager.default.createDirectory(at: files.paths.identitiesDirectory, withIntermediateDirectories: true)
        for identity in [kept, deleted] { try Data([1]).write(to: files.paths.identityFile(identity)) }
        let first = try await loadedStore(files)
        try await first.upsert(profile(id: Fixtures.idA, name: "Profile A", identity: kept))
        try await first.upsert(profile(id: Fixtures.idB, name: "Profile B", identity: deleted))
        let saved = try files.readProfiles()

        try FileManager.default.removeItem(at: files.paths.profilesFile)
        let without = try await loadedStore(files)
        #expect(try await without.removeUnreferencedClientIdentities().isEmpty)
        #expect(identityFiles(files) == [kept.rawValue, deleted.rawValue].sorted())

        try files.writeProfiles(saved)
        let back = try await loadedStore(files)
        #expect(try await back.removeUnreferencedClientIdentities().isEmpty)
        #expect(try await back.profiles().compactMap(\.clientIdentityID) == [kept, deleted])
        for identity in [kept, deleted] {
            let read = try await back.readClientIdentity(identity)
            #expect(bytes(of: read) == Data([1]))
        }
        let second = try #require(ProfileID(rawValue: Fixtures.idB))
        try await back.deleteProfile(id: second, cleanupSteps: [])
        #expect(try await back.removeUnreferencedClientIdentities() == [deleted])
        #expect(identityFiles(files) == [kept.rawValue])
    }

    @Test
    func theSweepIsRefusedInProfileOrManifestRecovery() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        try FileManager.default.createDirectory(at: files.paths.identitiesDirectory, withIntermediateDirectories: true)
        let identity = ClientIdentityID()
        try Data([1]).write(to: files.paths.identityFile(identity))

        try files.writeManifest(Data("{".utf8))
        let manifestRecovery = try await loadedStore(files)
        await #expect(throws: ProfileStoreError.manifestRecoveryRequired) {
            try await manifestRecovery.removeUnreferencedClientIdentities()
        }

        try files.writeProfiles("{")
        let profileRecovery = try await loadedStore(files)
        await #expect(throws: ProfileStoreError.recoveryRequired) {
            try await profileRecovery.removeUnreferencedClientIdentities()
        }
        await #expect(throws: ProfileStoreError.recoveryRequired) {
            try await profileRecovery.removeClientIdentity(identity)
        }
        #expect(identityFiles(files) == [identity.rawValue])
    }

    @Test
    func aSymlinkedIdentitiesDirectoryIsNotSwept() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let elsewhere = base.appendingPathComponent("elsewhere", isDirectory: true)
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: true)
        let identity = ClientIdentityID()
        try Data([1]).write(to: elsewhere.appendingPathComponent(identity.rawValue))
        try FileManager.default.createDirectory(at: files.paths.storeDirectory, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: files.paths.identitiesDirectory, withDestinationURL: elsewhere)

        let store = try await loadedStore(files)
        try await store.upsert(profile(id: Fixtures.idA, name: "Profile A", identity: nil))
        // `O_DIRECTORY | O_NOFOLLOW` on a symbolic link fails with ENOTDIR here.
        await #expect(throws: ProfileStoreError.ioFailure(code: ENOTDIR)) {
            try await store.removeUnreferencedClientIdentities()
        }
        #expect(FileManager.default.fileExists(atPath: elsewhere.appendingPathComponent(identity.rawValue).path))
    }
}
