import Foundation
import os
import Testing
import VPNCore
@testable import ProfileStore

/// Issue #86: a rename changes the stored name and nothing else.
@Suite("ProfileStore: rename")
struct ProfileRenameTests {
    private struct Bench {
        let base: URL
        let files: StoreFiles
        let store: ProfileStore

        init(_ profiles: VPNProfile..., writer: AtomicFileWriter = AtomicFileWriter()) async throws {
            base = FileManager.default.temporaryDirectory.appendingPathComponent("zeovpnbar-rename-\(UUID().uuidString)", isDirectory: true)
            files = StoreFiles(base: base)
            store = ProfileStore(paths: files.paths, migrators: [], writer: writer)
            try await store.load()
            for profile in profiles { try await store.upsert(profile) }
        }

        func onDisk() async throws -> [VPNProfile] {
            let other = ProfileStore(paths: files.paths)
            try await other.load()
            return try await other.profiles()
        }

        func remove() { try? FileManager.default.removeItem(at: base) }
    }

    private static func configured() throws -> VPNProfile {
        let settings = try OpenConnectSettings(
            engineProtocol: .globalProtect, gpEntry: .gateway, authGroup: nil, username: VPNUsername(rawValue: "user.a"),
            serverPins: [#require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))], clientIdentityID: nil
        )
        return try VPNProfile(
            id: #require(ProfileID(rawValue: Fixtures.idA)), displayName: "Work VPN", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443), VPNEndpoint(host: "192.0.2.1", port: 8443)],
            backendExtension: .openConnect(settings)
        )
    }

    @Test("only the name differs afterwards, on disk and in place", arguments: [true, false])
    func onlyTheName(isConfigured: Bool) async throws {
        let profile = try isConfigured ? Self.configured() : Fixtures.profile()
        let other = try VPNProfile(displayName: "Other", backend: .openConnect, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)])
        let bench = try await Bench(profile, other)
        defer { bench.remove() }
        let renamed = try await bench.store.rename(profile.id, to: "  Cafe\u{301}  ") { _ in true }
        #expect(renamed?.displayName == "Caf\u{E9}")
        #expect(renamed == (try profile.renamed(to: "Caf\u{E9}")))
        #expect(try await bench.store.profiles() == [try profile.renamed(to: "Caf\u{E9}"), other])
        #expect(try await bench.onDisk() == [try profile.renamed(to: "Caf\u{E9}"), other])
    }

    @Test("a setting that changed right before is kept")
    func keepsNewerSettings() async throws {
        let bench = try await Bench(try Fixtures.profile())
        defer { bench.remove() }
        let newer = try Fixtures.profile(endpoints: [("192.0.2.9", 8443)])
        try await bench.store.upsert(newer)
        let renamed = try await bench.store.rename(newer.id, to: "New") { _ in true }
        #expect(renamed?.endpoints == newer.endpoints)
    }

    @Test("a change is written only if the stored settings are the expected ones; another name does not matter")
    func updateOfTheExpectedVersion() async throws {
        let profile = try Self.configured()
        let bench = try await Bench(profile)
        defer { bench.remove() }
        try await bench.store.upsert(profile.renamed(to: "New name"))
        @Sendable func shorter(_ stored: VPNProfile) throws -> VPNProfile {
            try VPNProfile(id: stored.id, displayName: stored.displayName, backend: stored.backend,
                           endpoints: [stored.endpoints[0]], backendExtension: stored.backendExtension)
        }
        let changed = try await bench.store.update(profile) { try shorter($0) }
        #expect(changed.displayName == "New name")
        #expect(changed.endpoints == [profile.endpoints[0]])
        #expect(try await bench.onDisk() == [changed])
        await #expect(throws: ProfileStoreError.profileChanged) {
            _ = try await bench.store.update(profile) { try shorter($0) }
        }
        #expect(try await bench.onDisk() == [changed])
        let unknown = try Fixtures.profile(id: Fixtures.idB)
        await #expect(throws: ProfileStoreError.profileNotFound) { _ = try await bench.store.update(unknown) { $0 } }
    }

    @Test("after a failed write the store has the name that is on disk, and a later save keeps it", arguments: [true, false])
    func failedWrite(isInPlace: Bool) async throws {
        let failing = OSAllocatedUnfairLock(initialState: false)
        let writer = AtomicFileWriter { phase in
            if phase == (isInPlace ? .afterRename : .beforeRename), failing.withLock({ $0 }) { throw ProfileStoreError.ioFailure(code: EIO) }
        }
        let profile = try Fixtures.profile()
        let bench = try await Bench(profile, writer: writer)
        defer { bench.remove() }
        failing.withLock { $0 = true }
        await #expect(throws: ProfileStoreError.ioFailure(code: EIO)) { try await bench.store.rename(profile.id, to: "New") { _ in true } }
        failing.withLock { $0 = false }
        let name = isInPlace ? "New" : "Work VPN"
        #expect(try await bench.store.profiles().map(\.displayName) == [name])
        try await bench.store.upsert(VPNProfile(displayName: "Other", backend: .openConnect, endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)]))
        #expect(try await bench.onDisk().map(\.displayName) == [name, "Other"])
    }

    @Test("after a failed save the store has the settings that are on disk", arguments: [true, false])
    func failedSave(isInPlace: Bool) async throws {
        let failing = OSAllocatedUnfairLock(initialState: false)
        let writer = AtomicFileWriter { phase in
            if phase == (isInPlace ? .afterRename : .beforeRename), failing.withLock({ $0 }) { throw ProfileStoreError.ioFailure(code: EIO) }
        }
        let bench = try await Bench(try Fixtures.profile(), writer: writer)
        defer { bench.remove() }
        let newer = try Fixtures.profile(endpoints: [("192.0.2.9", 8443)])
        failing.withLock { $0 = true }
        if isInPlace {
            try await bench.store.upsert(newer)
        } else {
            await #expect(throws: ProfileStoreError.ioFailure(code: EIO)) { try await bench.store.upsert(newer) }
        }
        failing.withLock { $0 = false }
        #expect(try await bench.store.profiles() == [isInPlace ? newer : try Fixtures.profile()])
        #expect(try await bench.store.profiles() == bench.onDisk())
    }

    @Test("a save that is in place but not confirmed says so, and the same save again confirms it")
    func notSynced() async throws {
        let failing = OSAllocatedUnfairLock(initialState: false)
        let writer = AtomicFileWriter { phase in
            if phase == .directorySync, failing.withLock({ $0 }) { throw ProfileStoreError.ioFailure(code: EIO) }
        }
        let old = try Fixtures.profile()
        let bench = try await Bench(old, writer: writer)
        defer { bench.remove() }
        let newer = try Fixtures.profile(endpoints: [("192.0.2.9", 8443)])
        failing.withLock { $0 = true }
        await #expect(throws: ProfileStoreError.savedNotSynced) { try await bench.store.update(old) { _ in newer } }
        #expect(try await bench.store.profiles() == [newer])
        await #expect(throws: ProfileStoreError.savedNotSynced) { try await bench.store.removeUnreferencedClientIdentities() }
        // Another change that starts from the old version is still refused.
        let third = try Fixtures.profile(endpoints: [("192.0.2.10", 8443)])
        await #expect(throws: ProfileStoreError.profileChanged) { try await bench.store.update(old) { _ in third } }
        // The next run of the app does not know about the failed write.
        let next = ProfileStore(paths: bench.files.paths, migrators: [], writer: writer)
        try await next.load()
        await #expect(throws: ProfileStoreError.savedNotSynced) { try await next.removeUnreferencedClientIdentities() }
        failing.withLock { $0 = false }
        #expect(try await bench.store.update(old) { _ in newer } == newer)
        #expect(try await bench.store.removeUnreferencedClientIdentities().isEmpty)
        #expect(try await bench.onDisk() == [newer])
    }

    @Test("the first run, without a folder, has nothing to confirm")
    func firstRun() async throws {
        let base = Fixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let store = ProfileStore(paths: StoreFiles(base: base).paths)
        try await store.load()
        #expect(try await store.removeUnreferencedClientIdentities().isEmpty)
        try await store.syncCleanupRecords()
    }

    @Test("a lease record whose write failed is refused, also if it is in the file, and confirmed when it is recorded again")
    func leaseRecord() async throws {
        let failing = OSAllocatedUnfairLock<AtomicFileWriter.Phase?>(initialState: nil)
        let writer = AtomicFileWriter { phase in
            if phase == failing.withLock({ $0 }) { throw ProfileStoreError.ioFailure(code: EIO) }
        }
        let profile = try Fixtures.profile()
        let bench = try await Bench(profile, writer: writer)
        defer { bench.remove() }
        let operation = try #require(OperationReference(rawValue: UUID().uuidString.lowercased()))
        for phase in [AtomicFileWriter.Phase.beforeRename, .afterRename] {
            failing.withLock { $0 = phase }
            await #expect(throws: ProfileStoreError.ioFailure(code: EIO)) {
                try await bench.store.recordLeaseIntent(profileID: profile.id, operation: operation)
            }
            #expect(try await bench.store.leaseIntents().count == (phase == .afterRename ? 1 : 0))
        }
        try await bench.store.clearLeaseIntent(profileID: profile.id, operation: operation)
        failing.withLock { $0 = .directorySync }
        for error in [ProfileStoreError.ioFailure(code: EIO), .savedNotSynced] {
            await #expect(throws: error) { try await bench.store.recordLeaseIntent(profileID: profile.id, operation: operation) }
        }
        failing.withLock { $0 = nil }
        try await bench.store.recordLeaseIntent(profileID: profile.id, operation: operation)
        #expect(try await bench.store.leaseIntents().map(\.operation) == [operation])
    }

    enum Obstacle: CaseIterable { case unreadable, foreign, fifo }

    @Test("while a failed write cannot be checked nothing else is written, and once it can, the new name counts", arguments: Obstacle.allCases)
    func unknownOutcome(_ obstacle: Obstacle) async throws {
        let base = OSAllocatedUnfairLock<StoreFiles?>(initialState: nil)
        // After the new file is in place: hide it, then fail.
        let writer = AtomicFileWriter { phase in
            guard phase == .afterRename, let files = base.withLock({ $0 }) else { return }
            let path = files.paths.profilesFile.path
            switch obstacle {
            case .unreadable: try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: path)
            case .foreign:
                try FileManager.default.moveItem(atPath: path, toPath: path + ".aside")
                try Data("{}".utf8).write(to: files.paths.profilesFile)
            case .fifo:
                try FileManager.default.moveItem(atPath: path, toPath: path + ".aside")
                #expect(mkfifo(path, 0o600) == 0)
            }
            throw ProfileStoreError.ioFailure(code: EIO)
        }
        let profile = try Fixtures.profile()
        let bench = try await Bench(profile, writer: writer)
        defer { bench.remove() }
        base.withLock { $0 = bench.files }
        await #expect(throws: ProfileStoreError.ioFailure(code: EIO)) { try await bench.store.rename(profile.id, to: "New") { _ in true } }
        base.withLock { $0 = nil }

        // A reload that cannot read the file either settles nothing.
        if obstacle == .unreadable {
            await #expect(throws: ProfileStoreError.ioFailure(code: EACCES)) { try await bench.store.load() }
        }

        // No connection starts with settings that may not be the stored ones.
        await #expect(throws: ProfileStoreError.writeOutcomeUnknown) { try await bench.store.profile(id: profile.id) }
        let unknown = await bench.store.listing()
        #expect(throws: ProfileStoreError.self) { try unknown.result.get() }
        await #expect(throws: ProfileStoreError.self) { try await bench.store.upsert(profile) }
        await #expect(throws: ProfileStoreError.self) { try await bench.store.rename(profile.id, to: "Third") { _ in true } }
        await #expect(throws: ProfileStoreError.self) { try await bench.store.deleteProfile(id: profile.id, cleanupSteps: []) }
        #expect(try await bench.store.cleanupEntries().isEmpty)

        let file = bench.files.paths.profilesFile
        switch obstacle {
        case .unreadable: try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        case .foreign, .fifo:
            try FileManager.default.removeItem(at: file)
            try FileManager.default.moveItem(atPath: file.path + ".aside", toPath: file.path)
        }
        let known = await bench.store.listing()
        #expect(try known.result.get().map(\.displayName) == ["New"])
        #expect(known.revision > unknown.revision)
        _ = try await bench.store.rename(profile.id, to: "Third") { _ in true }
        #expect(try await bench.onDisk().map(\.displayName) == ["Third"])
    }

    @Test("the caller is asked last: a file that cannot be read stops the rename before that")
    func admittedLast() async throws {
        let profile = try Fixtures.profile()
        let bench = try await Bench(profile)
        defer { bench.remove() }
        let path = bench.files.paths.profilesFile.path
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: path)
        await #expect(throws: ProfileStoreError.ioFailure(code: EACCES)) {
            try await bench.store.rename(profile.id, to: "New") { _ in Issue.record("asked"); return true }
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
        #expect(try await bench.onDisk() == [profile])
    }

    @Test("the write is admitted with the profiles as they are then, and every change gives a newer listing")
    func admissionAndRevision() async throws {
        struct Refused: Error {}
        let profile = try Fixtures.profile()
        let bench = try await Bench(profile)
        defer { bench.remove() }
        let before = await bench.store.listing()
        await #expect(throws: Refused.self) {
            try await bench.store.rename(profile.id, to: "New") { listed in
                #expect(listed == [profile])
                throw Refused()
            }
        }
        #expect(await bench.store.listing().revision == before.revision)
        _ = try await bench.store.rename(profile.id, to: "New") { _ in true }
        #expect(await bench.store.listing().revision > before.revision)
    }

    @Test("a request nobody waits for any more writes nothing")
    func abandoned() async throws {
        let bench = try await Bench(try Fixtures.profile())
        defer { bench.remove() }
        let before = try bench.files.readProfiles()
        let id = try Fixtures.profile().id
        #expect(try await bench.store.rename(id, to: "New") { _ in false } == nil)
        #expect(try bench.files.readProfiles() == before)
        #expect(try await bench.store.profiles().map(\.displayName) == ["Work VPN"])
    }

    @Test("an invalid name, an unknown profile and one being deleted are refused, and the wait is not asked about")
    func refusals() async throws {
        let profile = try Fixtures.profile()
        let bench = try await Bench(profile)
        defer { bench.remove() }
        let before = try bench.files.readProfiles()
        for name in ["", "   ", "a\nb", String(repeating: "a", count: 81), String(repeating: "\u{1F600}", count: 65)] {
            await #expect(throws: VPNProfileValidationError.invalidDisplayName) {
                try await bench.store.rename(profile.id, to: name) { _ in Issue.record("asked"); return true }
            }
        }
        await #expect(throws: ProfileStoreError.profileNotFound) { try await bench.store.rename(ProfileID(), to: "New") { _ in true } }
        #expect(try bench.files.readProfiles() == before)
        try await bench.store.deleteProfile(id: profile.id, cleanupSteps: [.credentialSweep(slot: nil, status: .pending)])
        await #expect(throws: ProfileStoreError.profileDeletionPending) { try await bench.store.rename(profile.id, to: "New") { _ in true } }
    }

    @Test("a store that is not loaded, or whose profiles or cleanup records are damaged, refuses")
    func notReady() async throws {
        let profile = try Fixtures.profile()
        let bench = try await Bench(profile)
        defer { bench.remove() }
        let fresh = ProfileStore(paths: bench.files.paths)
        await #expect(throws: ProfileStoreError.notLoaded) { try await fresh.rename(profile.id, to: "New") { _ in true } }
        try bench.files.writeManifest(Data("{".utf8))
        try await fresh.load()
        await #expect(throws: ProfileStoreError.manifestRecoveryRequired) { try await fresh.rename(profile.id, to: "New") { _ in true } }
        try bench.files.writeProfiles("{")
        try await fresh.load()
        await #expect(throws: ProfileStoreError.recoveryRequired) { try await fresh.rename(profile.id, to: "New") { _ in true } }
    }
}
