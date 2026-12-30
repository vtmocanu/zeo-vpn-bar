import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Obviously synthetic identifiers for fixtures and requests.
let profileA = ProfileID(rawValue: "aaaaaaaa-0000-4000-8000-00000000000a")!
let profileB = ProfileID(rawValue: "bbbbbbbb-0000-4000-8000-00000000000b")!
let fixtureRequestID = RequestID(rawValue: "11111111-0000-4000-8000-000000000001")!

func operationID(_ n: Int) -> OperationID {
    OperationID(rawValue: String(format: "0000cafe-0000-4000-8000-%012d", n))!
}

func syntheticLeaseID(_ n: Int) -> LeaseID {
    LeaseID(rawValue: String(format: "0000beef-0000-4000-8000-%012d", n))!
}

// MARK: Random sources

/// Deterministic capability bytes: call `n` fills every byte with `seed + n`.
final class SequenceRandomSource: CapabilityRandomSource, @unchecked Sendable {
    private let lock = NSLock()
    private let seed: UInt8
    private var calls = 0

    init(seed: UInt8 = 0x40) {
        self.seed = seed
    }

    var callCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return calls
    }

    func fill(_ buffer: UnsafeMutableRawBufferPointer) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let value = seed &+ UInt8(truncatingIfNeeded: calls)
        calls += 1
        for index in buffer.indices { buffer[index] = value }
        return true
    }
}

/// A source that always fails, recording how often it was asked.
final class FailingRandomSource: CapabilityRandomSource, @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0

    var callCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return calls
    }

    func fill(_ buffer: UnsafeMutableRawBufferPointer) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        calls += 1
        return false
    }
}

// MARK: Fault-injecting file system

/// Delegates to the real POSIX primitives and fails a chosen call.
final class FaultyLeaseFileSystem: LeaseFileSystem, @unchecked Sendable {
    enum Primitive: Hashable {
        case openRoot, openDirectory, makeDirectory, setDirectoryMode, statusAt, statusOf
        case openFileForReading, createFile, changeOwner, read, write, synchronize
        case rename, removeDirectory, removeFile, entries
    }

    private struct Fault {
        var skip: Int
        var remaining: Int
        let code: Int32
    }

    private let lock = NSLock()
    private let real = POSIXLeaseFileSystem()
    private var faults: [Primitive: Fault] = [:]
    private var creationMask: mode_t = 0
    private var flushesSkipped = false
    private var ownerChanges: [(uid: uid_t, gid: gid_t)] = []

    /// Owner changes requested so far. The desktop user cannot give a file
    /// away, so they are recorded instead of applied.
    var requestedOwners: [(uid: uid_t, gid: gid_t)] {
        lock.lock()
        defer { lock.unlock() }
        return ownerChanges
    }

    /// Strips these bits from every created directory's mode, as a process
    /// umask would, without changing the real umask of the test process.
    func simulateCreationMask(_ mask: mode_t) {
        lock.lock()
        defer { lock.unlock() }
        creationMask = mask
    }

    /// Fails `times` calls of `primitive` with `code`, after letting `skip`
    /// calls through. `times: .max` fails every later call.
    func inject(_ primitive: Primitive, code: Int32 = EIO, skip: Int = 0, times: Int = 1) {
        lock.lock()
        defer { lock.unlock() }
        faults[primitive] = Fault(skip: skip, remaining: times, code: code)
    }

    func clearFaults() {
        lock.lock()
        defer { lock.unlock() }
        faults.removeAll()
    }

    private func check(_ primitive: Primitive) throws {
        lock.lock()
        defer { lock.unlock() }
        guard var fault = faults[primitive], fault.remaining > 0 else { return }
        if fault.skip > 0 {
            fault.skip -= 1
            faults[primitive] = fault
            return
        }
        fault.remaining -= 1
        faults[primitive] = fault
        throw LeaseFileSystemError(code: fault.code)
    }

    func openRoot(path: String) throws -> Int32 {
        try check(.openRoot)
        return try real.openRoot(path: path)
    }

    func openDirectory(in directory: Int32, name: String) throws -> Int32 {
        try check(.openDirectory)
        return try real.openDirectory(in: directory, name: name)
    }

    func makeDirectory(in directory: Int32, name: String, mode: mode_t) throws {
        try check(.makeDirectory)
        lock.lock()
        let mask = creationMask
        lock.unlock()
        try real.makeDirectory(in: directory, name: name, mode: mode & ~mask)
    }

    func setDirectoryMode(in directory: Int32, name: String, mode: mode_t) throws {
        try check(.setDirectoryMode)
        try real.setDirectoryMode(in: directory, name: name, mode: mode)
    }

    func status(in directory: Int32, name: String) throws -> LeaseFileStatus? {
        try check(.statusAt)
        return try real.status(in: directory, name: name)
    }

    func status(of descriptor: Int32) throws -> LeaseFileStatus {
        try check(.statusOf)
        return try real.status(of: descriptor)
    }

    func openFileForReading(in directory: Int32, name: String) throws -> Int32? {
        try check(.openFileForReading)
        return try real.openFileForReading(in: directory, name: name)
    }

    func createFile(in directory: Int32, name: String, mode: mode_t) throws -> Int32 {
        try check(.createFile)
        return try real.createFile(in: directory, name: name, mode: mode)
    }

    func changeOwner(_ descriptor: Int32, uid: uid_t, gid: gid_t) throws {
        try check(.changeOwner)
        lock.lock()
        defer { lock.unlock() }
        ownerChanges.append((uid, gid))
    }

    func read(_ descriptor: Int32, into buffer: UnsafeMutableRawBufferPointer) throws -> Int {
        try check(.read)
        return try real.read(descriptor, into: buffer)
    }

    func write(_ descriptor: Int32, bytes: UnsafeRawBufferPointer) throws {
        try check(.write)
        try real.write(descriptor, bytes: bytes)
    }

    /// Skips the real flush, for tests that write the journal hundreds of
    /// times and do not test durability.
    func skipFlushes() {
        lock.lock()
        defer { lock.unlock() }
        flushesSkipped = true
    }

    func synchronize(_ descriptor: Int32) throws {
        try check(.synchronize)
        lock.lock()
        let skipped = flushesSkipped
        lock.unlock()
        if skipped { return }
        try real.synchronize(descriptor)
    }

    /// Runs after every committed rename (a journal write), outside the lock.
    var onRenamed: (@Sendable () -> Void)? {
        get { lock.withLock { renamed } }
        set { lock.withLock { renamed = newValue } }
    }
    private var renamed: (@Sendable () -> Void)?

    func rename(in directory: Int32, from source: String, to destination: String) throws {
        try check(.rename)
        try real.rename(in: directory, from: source, to: destination)
        onRenamed?()
    }

    func removeDirectory(in directory: Int32, name: String) throws {
        try check(.removeDirectory)
        try real.removeDirectory(in: directory, name: name)
    }

    func removeFile(in directory: Int32, name: String) throws {
        try check(.removeFile)
        try real.removeFile(in: directory, name: name)
    }

    func entries(in directory: Int32) throws -> [String] {
        try check(.entries)
        return try real.entries(in: directory)
    }

    func close(_ descriptor: Int32) {
        real.close(descriptor)
    }
}

// MARK: Temporary store

/// A private temporary directory holding one lease-store root. The base path is
/// resolved with `realpath` because the system temp directory sits behind a
/// symlink, which `O_NOFOLLOW_ANY` rejects.
final class LeaseStoreSandbox {
    let base: String
    let root: String
    let fileSystem = FaultyLeaseFileSystem()
    let random: CapabilityRandomSource

    init(random: CapabilityRandomSource = SequenceRandomSource()) throws {
        self.random = random
        let temporary = FileManager.default.temporaryDirectory
            .appendingPathComponent("zeo-lease-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(
            at: temporary,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: NSNumber(value: Int16(0o700))]
        )
        guard let resolved = realpath(temporary.path, nil) else {
            throw LeaseFileSystemError(code: errno)
        }
        base = String(cString: resolved)
        free(resolved)
        root = base + "/store"
    }

    deinit {
        // Restore permissions a test may have tightened so cleanup succeeds.
        _ = chmod(root, 0o700)
        try? FileManager.default.removeItem(atPath: base)
    }

    var leasesPath: String { root + "/leases" }
    var journalPath: String { root + "/journal.json" }

    func coordinator(random override: CapabilityRandomSource? = nil) -> LeaseCoordinator {
        LeaseCoordinator(
            root: root,
            expectedOwnerUID: getuid(),
            random: override ?? random,
            fileSystem: fileSystem
        )
    }

    /// Creates the root and `leases/` as the helper would, for fixtures.
    func prepareRoot() throws {
        try makePrivateDirectory(root)
        try makePrivateDirectory(leasesPath)
    }

    func makePrivateDirectory(_ path: String) throws {
        if mkdir(path, 0o700) != 0 && errno != EEXIST {
            throw LeaseFileSystemError(code: errno)
        }
        guard chmod(path, 0o700) == 0 else { throw LeaseFileSystemError(code: errno) }
    }

    func writeJournal(_ text: String) throws {
        try Data(text.utf8).write(to: URL(fileURLWithPath: journalPath))
    }

    func journalBytes() -> Data? {
        FileManager.default.contents(atPath: journalPath)
    }

    func leaseDirectoryExists(_ leaseID: LeaseID) -> Bool {
        var isDirectory: ObjCBool = false
        return FileManager.default.fileExists(atPath: leasesPath + "/" + leaseID.rawValue, isDirectory: &isDirectory)
            && isDirectory.boolValue
    }

    func leaseDirectoryNames() -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: leasesPath)) ?? []).sorted()
    }

    /// Every entry under the root with file contents, for byte-identity checks.
    func treeSnapshot() -> [String: Data] {
        var result: [String: Data] = [:]
        guard let enumerator = FileManager.default.enumerator(atPath: root) else { return result }
        while let relative = enumerator.nextObject() as? String {
            result[relative] = FileManager.default.contents(atPath: root + "/" + relative) ?? Data()
        }
        return result
    }
}

// MARK: Requests

/// The one connection of tests that do not care which connection sends, for
/// leases and engines alike.
let fixtureConnection = EngineConnectionToken(uid: 501)

func send(
    _ coordinator: LeaseCoordinator,
    _ operation: PrivilegedIPCOperation,
    _ payload: JSONValue,
    connection: EngineConnectionToken = fixtureConnection
) -> ResponseBody {
    coordinator.handle(operation: operation, payload: payload, requestID: fixtureRequestID, negotiatedVersion: 1,
                       connection: connection)
}

func capability(_ bytes: [UInt8]) -> LeaseCapability {
    try! LeaseCapability(copying: bytes)
}

func createPayload(_ profile: ProfileID, _ op: OperationID) -> JSONValue {
    PayloadEncoders.leaseCreateRequestPayload(LeaseCreateRequest(profileID: profile, operationID: op))
}

func queryPayload(_ profile: ProfileID, _ lease: LeaseID, _ bytes: [UInt8]) -> JSONValue {
    PayloadEncoders.leaseQueryRequestPayload(LeaseQueryRequest(profileID: profile, leaseID: lease, capability: capability(bytes)))
}

func removePayload(_ profile: ProfileID, _ lease: LeaseID, _ bytes: [UInt8]) -> JSONValue {
    PayloadEncoders.leaseRemoveRequestPayload(LeaseRemoveRequest(profileID: profile, leaseID: lease, capability: capability(bytes)))
}

func recoverPayload(_ profile: ProfileID, _ op: OperationID) -> JSONValue {
    PayloadEncoders.leaseRecoverRequestPayload(LeaseRecoverRequest(profileID: profile, operationID: op))
}

func beginPayload(_ n: Int = 900) -> JSONValue {
    PayloadEncoders.beginUnregisterRequestPayload(BeginUnregisterRequest(operationID: operationID(n)))
}

func cancelPayload(_ n: Int = 901) -> JSONValue {
    PayloadEncoders.cancelUnregisterRequestPayload(CancelUnregisterRequest(operationID: operationID(n)))
}

/// A created lease's ID and the raw capability bytes delivered to the app.
struct CreatedLease {
    let leaseID: LeaseID
    let capabilityBytes: [UInt8]
}

enum LeaseTestError: Error {
    case unexpectedBody
}

func successResult(_ body: ResponseBody) throws -> JSONValue {
    guard case .success(let result) = body else {
        Issue.record("expected success, got error \(String(describing: errorCode(body)))")
        throw LeaseTestError.unexpectedBody
    }
    return result
}

func errorCode(_ body: ResponseBody) -> PrivilegedIPCErrorCode? {
    guard case .failure(let payload) = body else { return nil }
    return payload.code
}

func createLease(_ coordinator: LeaseCoordinator, _ profile: ProfileID, _ op: OperationID) throws -> CreatedLease {
    let result = try ResultPayloadDecoders.decodeLeaseCreate(try successResult(send(coordinator, .leaseCreate, createPayload(profile, op))))
    switch consume result {
    case .created(let leaseID, let capability):
        let bytes = capability.withUnsafeBytes { [UInt8]($0) }
        return CreatedLease(leaseID: leaseID, capabilityBytes: bytes)
    case .alreadyCreated:
        Issue.record("expected a created lease")
        throw LeaseTestError.unexpectedBody
    }
}

func queryState(_ coordinator: LeaseCoordinator, _ profile: ProfileID, _ lease: CreatedLease) throws -> LeaseState {
    try ResultPayloadDecoders.decodeLeaseQuery(
        try successResult(send(coordinator, .leaseQuery, queryPayload(profile, lease.leaseID, lease.capabilityBytes)))
    ).state
}

func removeOutcome(_ body: ResponseBody) throws -> LeaseRemovalOutcome {
    try ResultPayloadDecoders.decodeLeaseRemove(try successResult(body)).outcome
}

func recoverOutcome(_ body: ResponseBody) throws -> LeaseRemovalOutcome {
    try ResultPayloadDecoders.decodeLeaseRecover(try successResult(body)).outcome
}

func beginResult(_ coordinator: LeaseCoordinator) throws -> BeginUnregisterResult {
    try ResultPayloadDecoders.decodeBeginUnregister(try successResult(send(coordinator, .lifecycleBeginUnregister, beginPayload())))
}

func cancelOutcome(_ coordinator: LeaseCoordinator) throws -> CancelUnregisterOutcome {
    try ResultPayloadDecoders.decodeCancelUnregister(try successResult(send(coordinator, .lifecycleCancelUnregister, cancelPayload()))).outcome
}

func journalSnapshot(_ sandbox: LeaseStoreSandbox) throws -> LeaseJournalSnapshot {
    try LeaseJournalCodec.decode(try #require(sandbox.journalBytes()))
}

/// Encodes a response body the way it reaches the wire.
func wireBytes(_ operation: PrivilegedIPCOperation, _ body: ResponseBody) -> Data {
    WireEnvelopeCodec.encodeResponseFrame(requestID: fixtureRequestID, protocolVersion: 1, operation: operation, body: body)
}
