import Darwin
import Foundation
import Testing
import VPNCore
@testable import ProfileStore

private func secret(_ text: String = ClientIdentityFixtures.fixturePassphrase) -> SecretBytes {
    SecretBytes(copying: Array(text.utf8))
}

private func contents(_ data: Data) -> SecretBytes { SecretBytes(copying: Array(data)) }

private func date(_ text: String) throws -> Date { try Date(text, strategy: .iso8601) }

private struct StubValidator: ClientIdentityValidating {
    var isAvailable = true
    var details: ClientIdentityDetails?
    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? { details }
}

@Suite("ProfileStore: details of a validated certificate", .enabled(if: PKCS12Validation.isAvailable))
struct ClientIdentityDetailsValidationTests {
    @Test(arguments: [
        (ClientIdentityFixtures.rsaIdentity, "RSA test identity", "2036-12-31T23:59:59Z"),
        (ClientIdentityFixtures.ecIdentity, "EC test identity", "2036-12-31T23:59:59Z"),
        // The certificate of the identity, not its issuer's.
        (ClientIdentityFixtures.chainIdentity, "Chain test identity", "2036-12-31T23:59:59Z"),
        (ClientIdentityFixtures.expiredIdentity, "Expired test identity", "2021-01-01T00:00:00Z"),
        (ClientIdentityFixtures.namelessIdentity, nil, "2036-12-31T23:59:59Z"),
    ] as [(Data, String?, String)])
    func nameAndExpiry(file: Data, name: String?, expires: String) throws {
        let details = try #require(try PKCS12Validation.validate(contents(file), passphrase: secret()))
        #expect(details.name == name)
        #expect(try details.expires == date(expires))
    }

    @Test
    func aFileWithTwoIdentitiesIsImportedWithoutDetails() async throws {
        let base = Fixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let files = StoreFiles(base: base)
        let store = ProfileStore(paths: files.paths)
        try await store.load()
        let source = base.appendingPathComponent("two.p12")
        try ClientIdentityFixtures.twoIdentities.write(to: source)
        let imported = try await store.importClientIdentity(from: source, passphrase: secret())
        #expect(imported.details == .unreadable)
        #expect(try Data(contentsOf: files.paths.identityFile(imported.id)) == ClientIdentityFixtures.twoIdentities)
    }
}

@Suite("ProfileStore: certificate details as a value")
struct ClientIdentityDetailsValueTests {
    @Test
    func missingPartsStayMissing() throws {
        #expect(ClientIdentityDetails(name: nil, expires: nil) == nil)
        #expect(ClientIdentityDetails(name: " \n", expires: nil) == nil)
        #expect(ClientIdentityDetails(name: "", expires: Date(timeIntervalSince1970: 5.9))?.expires == Date(timeIntervalSince1970: 5))
        for unusable in [Double.infinity, .nan, 1e15, -1e15] {
            #expect(ClientIdentityDetails(name: "A", expires: Date(timeIntervalSince1970: unusable))?.expires == nil)
        }
    }

    /// One character can hold any number of scalars, so scalars are counted.
    @Test
    func aLongNameIsCutToScalarsAndStillFits() throws {
        let stacked = "e" + String(repeating: "\u{0301}", count: 5_000)
        #expect(stacked.count == 1)
        for text in [stacked, String(repeating: "\u{1F600}", count: 300), String(repeating: "\u{1}", count: 300)] {
            let details = try #require(ClientIdentityDetails(name: text, expires: Date(timeIntervalSince1970: 0)))
            #expect(details.name?.unicodeScalars.count == 256)
            #expect(try #require(ClientIdentityDetailsStorage.encode(details)).count <= ClientIdentityDetailsStorage.maximumBytes)
        }
    }
}

@Suite("ProfileStore: stored certificate details", .timeLimit(.minutes(1)))
struct ClientIdentityDetailsStoreTests {
    private struct World {
        let base: URL
        let files: StoreFiles
        let store: ProfileStore
        let details: ClientIdentityDetails

        func file(_ identity: ClientIdentityID) -> URL { files.paths.identityFile(identity) }
        func remove() { try? FileManager.default.removeItem(at: base) }

        func importFile() async throws -> ImportedClientIdentity {
            let source = base.appendingPathComponent("source.p12")
            try Data([1, 2, 3]).write(to: source)
            return try await store.importClientIdentity(from: source, passphrase: secret())
        }

        /// A saved profile's copy, without details unless given.
        func savedCopy(attribute: Data? = nil) async throws -> ClientIdentityID {
            try FileManager.default.createDirectory(at: files.paths.identitiesDirectory, withIntermediateDirectories: true)
            let identity = ClientIdentityID()
            try Data([1, 2, 3]).write(to: file(identity))
            if let attribute { try setAttribute(attribute, identity) }
            try await save(identity)
            return identity
        }

        func setAttribute(_ value: Data, _ identity: ClientIdentityID) throws {
            let result = value.withUnsafeBytes {
                setxattr(file(identity).path, ClientIdentityDetailsStorage.attribute, $0.baseAddress, $0.count, 0, 0)
            }
            try #require(result == 0)
        }

        func save(_ identity: ClientIdentityID) async throws {
            let settings = try OpenConnectSettings(
                engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
                serverPins: [#require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))],
                clientIdentityID: identity
            )
            try await store.upsert(VPNProfile(
                id: #require(ProfileID(rawValue: Fixtures.idA)), displayName: "Profile A", backend: .openConnect,
                endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)], backendExtension: .openConnect(settings)
            ))
        }
    }

    private static func world(
        validator: (any ClientIdentityValidating)? = nil,
        storage: ClientIdentityDetailsStorage = ClientIdentityDetailsStorage()
    ) async throws -> World {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let details = try #require(ClientIdentityDetails(name: "Test identity", expires: Date(timeIntervalSince1970: 2_000_000_000)))
        let store = ProfileStore(paths: files.paths, migrators: [], writer: AtomicFileWriter(),
                                 identityValidator: validator ?? StubValidator(details: details), detailsStorage: storage)
        try await store.load()
        return World(base: base, files: files, store: store, details: details)
    }

    @Test
    func importedDetailsSurviveAReloadAndGoWithTheCopy() async throws {
        let w = try await Self.world()
        defer { w.remove() }
        let imported = try await w.importFile()
        #expect(imported.details == .saved(w.details))
        #expect(try await w.store.clientIdentityDetails().isEmpty, "no profile uses it yet")
        try await w.save(imported.id)

        let later = ProfileStore(paths: w.files.paths)
        try await later.load()
        #expect(try await later.clientIdentityDetails() == [imported.id: w.details])
        try FileManager.default.removeItem(at: w.file(imported.id))
        #expect(try await later.clientIdentityDetails().isEmpty)
    }

    @Test
    func theDiagnosticExportHoldsNoDetails() async throws {
        let w = try await Self.world()
        defer { w.remove() }
        try await w.save(w.importFile().id)
        // There is an export only while the profiles need recovery.
        try w.files.writeProfiles("{")
        try await w.store.load()
        let export = w.base.appendingPathComponent("export")
        try await w.store.exportDiagnostic(to: export)
        let exported = try String(decoding: Data(contentsOf: export), as: UTF8.self)
        #expect(!exported.contains("Test identity") && !exported.contains("2000000000"))
        // The profiles of the earlier load are no longer the stored ones.
        await #expect(throws: ProfileStoreError.recoveryRequired) { _ = try await w.store.clientIdentityDetails() }
    }

    @Test(arguments: [
        Data(), Data("not json".utf8), Data(#"{"name":"A","expires":1}"#.utf8),
        Data(#"{"version":2,"name":"A","expires":1}"#.utf8), Data(#"{"version":1}"#.utf8),
        Data(#"{"version":1,"name":"A","expires":9223372036854775807}"#.utf8),
        Data((#"{"version":1,"name":""# + String(repeating: "a", count: 257) + #""}"#).utf8),
        Data((#"{"version":1,"name":"A"}"# + String(repeating: " ", count: 4_096)).utf8),
        nil,
    ] as [Data?])
    func unusableDetailsAreMissingAndBlockNothing(attribute: Data?) async throws {
        let w = try await Self.world()
        defer { w.remove() }
        let identity = try await w.savedCopy(attribute: attribute)
        #expect(try await w.store.clientIdentityDetails().isEmpty)
        #expect(try await w.store.readClientIdentity(identity).count == 3)
        try await w.store.deleteProfile(
            id: #require(ProfileID(rawValue: Fixtures.idA)), cleanupSteps: [.removeClientIdentity(identity: identity, status: .pending)]
        )
        try await w.store.removeClientIdentity(identity)
        #expect(!FileManager.default.fileExists(atPath: w.file(identity).path))
    }

    @Test
    func aValueAtTheByteLimitIsRead() async throws {
        let w = try await Self.world()
        defer { w.remove() }
        let json = #"{"version":1,"name":"A"}"#
        let identity = try await w.savedCopy(attribute: Data((json + String(repeating: " ", count: 4_096 - json.utf8.count)).utf8))
        #expect(try await w.store.clientIdentityDetails()[identity]?.name == "A")
    }

    @Test
    func aFailedDetailsWriteDoesNotFailTheImport() async throws {
        let w = try await Self.world(storage: ClientIdentityDetailsStorage(write: { _, _ in false }))
        defer { w.remove() }
        let imported = try await w.importFile()
        #expect(imported.details == .notSaved(w.details))
        #expect(try Data(contentsOf: w.file(imported.id)) == Data([1, 2, 3]))
    }

    @Test
    func detailsCanBeReadLaterWithoutChangingTheCopy() async throws {
        let w = try await Self.world()
        defer { w.remove() }
        let identity = try await w.savedCopy()
        let before = try FileManager.default.attributesOfItem(atPath: w.file(identity).path)[.systemFileNumber] as? Int
        #expect(try await w.store.readDetails(of: identity, passphrase: secret()) == .saved(w.details))
        #expect(try await w.store.clientIdentityDetails() == [identity: w.details])
        #expect(try Data(contentsOf: w.file(identity)) == Data([1, 2, 3]))
        #expect(try FileManager.default.attributesOfItem(atPath: w.file(identity).path)[.systemFileNumber] as? Int == before)
        await #expect(throws: ClientIdentityError.fileNotFound) {
            _ = try await w.store.readDetails(of: ClientIdentityID(), passphrase: secret())
        }
    }

    @Test
    func aWrongPassphraseStoresNothing() async throws {
        guard PKCS12Validation.isAvailable else { return }
        let w = try await Self.world(validator: SystemClientIdentityValidator())
        defer { w.remove() }
        let identity = try await w.savedCopy()
        try ClientIdentityFixtures.ecIdentity.write(to: w.file(identity))
        await #expect(throws: ClientIdentityError.wrongPassphrase) {
            _ = try await w.store.readDetails(of: identity, passphrase: secret("other"))
        }
        #expect(try await w.store.clientIdentityDetails().isEmpty)
        #expect(try await w.store.readDetails(of: identity, passphrase: secret()) != .unreadable)
        #expect(try await w.store.clientIdentityDetails()[identity]?.name == "EC test identity")
    }

    /// After a failed flush the result says what a reload would show.
    @Test
    func theResultAgreesWithAReloadAfterAFault() async throws {
        let refused = try await Self.world(storage: ClientIdentityDetailsStorage(write: { _, _ in false }))
        defer { refused.remove() }
        var identity = try await refused.savedCopy()
        #expect(try await refused.store.readDetails(of: identity, passphrase: secret()) == .notSaved(refused.details))
        #expect(try await refused.store.clientIdentityDetails().isEmpty)

        let visible = try await Self.world(storage: ClientIdentityDetailsStorage(flush: { _ in false }))
        defer { visible.remove() }
        identity = try await visible.savedCopy()
        #expect(try await visible.store.readDetails(of: identity, passphrase: secret()) == .saved(visible.details))
        #expect(try await visible.store.clientIdentityDetails() == [identity: visible.details])

        let lost = try await Self.world(storage: ClientIdentityDetailsStorage(write: { _, _ in true }, flush: { _ in false }))
        defer { lost.remove() }
        identity = try await lost.savedCopy()
        #expect(try await lost.store.readDetails(of: identity, passphrase: secret()) == .notSaved(lost.details))

        // Both succeeded, so nothing is read back.
        let trusted = try await Self.world(storage: ClientIdentityDetailsStorage(write: { _, _ in true }, flush: { _ in true }))
        defer { trusted.remove() }
        identity = try await trusted.savedCopy()
        #expect(try await trusted.store.readDetails(of: identity, passphrase: secret()) == .saved(trusted.details))
    }

    enum Change: CaseIterable { case removed, replaced, linked, directoryLinked, recovery }

    /// One at a time, and apart from the threads that tests share: each case
    /// holds one while it waits.
    @Test(.serialized, .offCooperativePool, arguments: Change.allCases)
    func aChangeDuringValidationWritesNothing(change: Change) async throws {
        let details = try #require(ClientIdentityDetails(name: "Test identity", expires: nil))
        let validator = BlockingValidator(details: details)
        let w = try await Self.world(validator: validator)
        defer { w.remove() }
        let identity = try await w.savedCopy()
        let reading = offPoolTask { try await w.store.readDetails(of: identity, passphrase: secret()) }
        defer {
            reading.cancel()
            validator.release()
        }
        while !validator.hasEntered {
            try Task.checkCancellation()
            await pauseOffPool(milliseconds: 10)
        }

        let copy = w.file(identity)
        let aside = w.base.appendingPathComponent("aside")
        var expected: any Error = ClientIdentityError.fileNotFound
        switch change {
        case .removed:
            try FileManager.default.removeItem(at: copy)
        case .replaced:
            try FileManager.default.moveItem(at: copy, to: aside)
            try Data([9]).write(to: copy)
        case .linked:
            try FileManager.default.moveItem(at: copy, to: aside)
            try FileManager.default.createSymbolicLink(at: copy, withDestinationURL: aside)
        case .directoryLinked:
            try FileManager.default.moveItem(at: w.files.paths.identitiesDirectory, to: aside)
            try FileManager.default.createSymbolicLink(at: w.files.paths.identitiesDirectory, withDestinationURL: aside)
            expected = ClientIdentityError.readFailed(code: ENOTDIR)
        case .recovery:
            try w.files.writeProfiles("{")
            try await w.store.load()
            expected = ProfileStoreError.recoveryRequired
        }
        validator.release()
        let result = await reading.result
        #expect { try result.get() } throws: { "\($0)" == "\(expected)" }
        for url in [copy, aside, aside.appendingPathComponent(identity.rawValue)] {
            #expect(getxattr(url.path, ClientIdentityDetailsStorage.attribute, nil, 0, 0, 0) < 0)
        }
    }
}
