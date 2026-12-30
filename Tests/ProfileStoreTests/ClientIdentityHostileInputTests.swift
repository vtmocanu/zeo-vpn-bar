import Darwin
import Foundation
import Testing
import VPNCore
@testable import ProfileStore

private func passphrase() -> SecretBytes {
    SecretBytes(copying: Array("any".utf8))
}

/// Accepts every file, so store rules are tested apart from PKCS#12 parsing.
private struct AcceptingValidator: ClientIdentityValidating {
    var isAvailable: Bool { true }
    func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? { nil }
}

private func loadedStore(_ files: StoreFiles) async throws -> ProfileStore {
    let store = ProfileStore(paths: files.paths, migrators: [], writer: AtomicFileWriter(), identityValidator: AcceptingValidator())
    try await store.load()
    return store
}

private func identityProfile(id: String, name: String, identity: ClientIdentityID?) throws -> VPNProfile {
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

private func names(in directory: URL) -> [String] {
    ((try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []).sorted()
}

/// Turns a reader that blocks on a FIFO into a clean failure: after 3 s,
/// opens the FIFO for writing without blocking, which releases a reader
/// blocked in `open` (measured on macOS 26.7). With no reader waiting, the
/// open fails and nothing happens.
func releaseBlockedReaders(of fifo: URL) {
    let path = fifo.path
    Thread.detachNewThread {
        Thread.sleep(forTimeInterval: 3)
        let fd = open(path, O_WRONLY | O_NONBLOCK)
        if fd >= 0 { close(fd) }
    }
}

private func mode(_ url: URL) -> Int? {
    try? FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int
}

@Suite("ProfileStore: client identity hostile inputs")
struct ClientIdentityHostileInputTests {
    /// With the profiles file corrupt and the manifest intact, the catalog is
    /// empty, so every identity would look unreferenced: nothing is removed.
    @Test
    func profileRecoveryWithAHealthyManifestSweepsNothing() async throws {
        let files = StoreFiles(base: Fixtures.makeBase())
        let identity = ClientIdentityID()
        try files.writeProfiles("{")
        try FileManager.default.createDirectory(at: files.paths.identitiesDirectory, withIntermediateDirectories: true)
        try Data([1]).write(to: files.paths.identityFile(identity))

        let store = try await loadedStore(files)
        #expect(await store.manifestState == .ready)
        await #expect(throws: ProfileStoreError.recoveryRequired) {
            try await store.removeUnreferencedClientIdentities()
        }
        await #expect(throws: ProfileStoreError.recoveryRequired) {
            _ = try await store.importClientIdentity(from: files.paths.identityFile(identity), passphrase: passphrase())
        }
        #expect(names(in: files.paths.identitiesDirectory) == [identity.rawValue])
    }

    /// The connect-time read accepts exactly the cap, and refuses a FIFO and
    /// a directory at the identity path without blocking.
    @Test(.timeLimit(.minutes(1)))
    func theConnectTimeReadTakesTheCapAndRefusesAFIFOOrDirectory() async throws {
        let files = StoreFiles(base: Fixtures.makeBase())
        let store = try await loadedStore(files)
        try FileManager.default.createDirectory(at: files.paths.identitiesDirectory, withIntermediateDirectories: true)

        let atCap = ClientIdentityID()
        try Data(repeating: 9, count: ClientIdentityContract.maximumFileBytes).write(to: files.paths.identityFile(atCap))
        let read = try await store.readClientIdentity(atCap)
        #expect(read.count == ClientIdentityContract.maximumFileBytes)

        let fifo = ClientIdentityID()
        #expect(mkfifo(files.paths.identityFile(fifo).path, 0o600) == 0)
        releaseBlockedReaders(of: files.paths.identityFile(fifo))
        let started = Date()
        await #expect(throws: ClientIdentityError.notRegularFile) { _ = try await store.readClientIdentity(fifo) }
        #expect(Date().timeIntervalSince(started) < 2)

        let folder = ClientIdentityID()
        try FileManager.default.createDirectory(at: files.paths.identityFile(folder), withIntermediateDirectories: false)
        await #expect(throws: ClientIdentityError.notRegularFile) { _ = try await store.readClientIdentity(folder) }
    }

    /// A FIFO named by a canonical ID is not a regular file: the sweep leaves
    /// it, and does not block on it.
    @Test(.timeLimit(.minutes(1)))
    func theSweepLeavesAFIFO() async throws {
        let files = StoreFiles(base: Fixtures.makeBase())
        let store = try await loadedStore(files)
        try FileManager.default.createDirectory(at: files.paths.identitiesDirectory, withIntermediateDirectories: true)
        let fifo = ClientIdentityID()
        #expect(mkfifo(files.paths.identityFile(fifo).path, 0o600) == 0)
        #expect(try await store.removeUnreferencedClientIdentities().isEmpty)
        #expect(names(in: files.paths.identitiesDirectory) == [fifo.rawValue])
    }

    /// An existing, too-open identities directory is tightened on import.
    @Test
    func importTightensAnExistingIdentitiesDirectory() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let store = try await loadedStore(files)
        try FileManager.default.createDirectory(
            at: files.paths.identitiesDirectory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o755]
        )
        #expect(mode(files.paths.identitiesDirectory) == 0o755)
        let source = base.appendingPathComponent("source.p12")
        try Data([1, 2, 3]).write(to: source)
        let identity = try await store.importClientIdentity(from: source, passphrase: passphrase()).id
        #expect(mode(files.paths.identitiesDirectory) == 0o700)
        #expect(mode(files.paths.identityFile(identity)) == 0o600)
    }

    /// A symbolic link planted at the identities directory is refused on
    /// import, and nothing lands at its target.
    @Test
    func importRefusesASymlinkedIdentitiesDirectory() async throws {
        let base = Fixtures.makeBase()
        let files = StoreFiles(base: base)
        let store = try await loadedStore(files)
        let elsewhere = base.appendingPathComponent("elsewhere", isDirectory: true)
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: files.paths.storeDirectory, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: files.paths.identitiesDirectory, withDestinationURL: elsewhere)
        let source = base.appendingPathComponent("source.p12")
        try Data([1, 2, 3]).write(to: source)

        await #expect(throws: ProfileStoreError.ioFailure(code: ELOOP)) {
            _ = try await store.importClientIdentity(from: source, passphrase: passphrase())
        }
        #expect(names(in: elsewhere).isEmpty)
    }
}

/// The import call must pass `kSecImportToMemoryOnly`: without it the SDK
/// documents that `SecPKCS12Import` imports into the default keychain, which
/// no behavioural test can safely observe. Pinned by reading the source.
@Suite("ProfileStore: PKCS#12 import stays memory-only")
struct PKCS12MemoryOnlySourceTests {
    @Test
    func theOnlyImportCallPassesTheMemoryOnlyOption() throws {
        let sources = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources")
        let walker = try #require(FileManager.default.enumerator(at: sources, includingPropertiesForKeys: nil))
        var callers: [String] = []
        var validation = ""
        for case let url as URL in walker where url.pathExtension == "swift" {
            let text = try String(contentsOf: url, encoding: .utf8)
            if text.contains("SecPKCS12Import(") || text.contains("SecItemImport(") {
                callers.append(url.lastPathComponent)
                validation = text
            }
        }
        #expect(callers == ["PKCS12Validation.swift"])
        #expect(validation.components(separatedBy: "SecPKCS12Import(").count == 2)
        #expect(validation.contains("SecPKCS12Import(data, options, &items)"))
        #expect(validation.components(separatedBy: "options = ").count == 2)
        let options = try #require(validation.range(of: "let options = [")).upperBound
        let end = try #require(validation.range(of: "] as CFDictionary", range: options..<validation.endIndex)).lowerBound
        #expect(validation[options..<end].contains("kSecImportToMemoryOnly: kCFBooleanTrue"))
    }
}

/// The validation suite is enabled only where memory-only validation exists,
/// so a wrong availability answer would silently skip it: pin the answer.
@Suite("ProfileStore: PKCS#12 validation availability")
struct PKCS12ValidationAvailabilityTests {
    @Test
    func memoryOnlyValidationIsAvailableFromMacOS15() {
        let expected = ProcessInfo.processInfo.isOperatingSystemAtLeast(
            OperatingSystemVersion(majorVersion: 15, minorVersion: 0, patchVersion: 0)
        )
        #expect(PKCS12Validation.isAvailable == expected)
        #expect(SystemClientIdentityValidator().isAvailable == expected)
    }
}
