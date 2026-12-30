import Darwin
import Foundation
import StrictJSON
import VPNCore

public enum CheckStoreError: Error, Equatable, Sendable {
    /// Checks cannot be changed until the file is dealt with.
    case unavailable
    /// More checks than allowed, or two with one ID.
    case invalidList
    /// Starting over is for a file whose content is not understood, and only
    /// for that.
    case nothingToReset
}

/// The user's checks, in a file of their own beside the profiles. It never
/// changes a file it could not read, except to start over when asked.
public actor CheckStore {
    public enum State: Equatable, Sendable {
        case ready([CheckDefinition])
        /// Kept as it is. No check runs. The user can start over.
        case unreadable
        /// Too large, not a plain file, or not accessible, so not even its
        /// version is known. Kept as it is, for the user to deal with.
        case blocked
        /// Written by a newer app version. Kept as it is. No check runs.
        case newerVersion
    }

    public static let maximumChecks = 16
    static let maximumFileBytes = 64 * 1024

    private let paths: ProfileStorePaths
    private let writer: AtomicFileWriter
    public private(set) var state = State.blocked

    public init(paths: ProfileStorePaths) {
        self.init(paths: paths, writer: AtomicFileWriter())
    }

    init(paths: ProfileStorePaths, writer: AtomicFileWriter) {
        self.paths = paths
        self.writer = writer
    }

    /// Reads the file and never writes it.
    @discardableResult
    public func load() -> State {
        state = Self.state(of: snapshot())
        return state
    }

    private enum Snapshot: Equatable {
        case missing
        case data(Data)
        case blocked
    }

    private static func state(of snapshot: Snapshot) -> State {
        switch snapshot {
        case .missing: return .ready([])
        case .data(let data): return CheckFile.decode(data)
        case .blocked: return .blocked
        }
    }

    /// The whole file if it is a plain one within the limit. Opening does not
    /// wait, so a pipe in its place cannot hold the app up.
    private func snapshot() -> Snapshot {
        let descriptor = open(paths.checksFile.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return errno == ENOENT ? .missing : .blocked }
        defer { close(descriptor) }
        var status = stat()
        guard fstat(descriptor, &status) == 0, status.st_mode & S_IFMT == S_IFREG else { return .blocked }
        // One byte more than allowed, so a file that grows meanwhile shows.
        var bytes = [UInt8](repeating: 0, count: Self.maximumFileBytes + 1)
        var count = 0
        while count < bytes.count {
            let read = bytes.withUnsafeMutableBytes { Darwin.read(descriptor, $0.baseAddress! + count, $0.count - count) }
            if read < 0, errno == EINTR { continue }
            guard read >= 0 else { return .blocked }
            if read == 0 { break }
            count += read
        }
        return count <= Self.maximumFileBytes ? .data(Data(bytes.prefix(count))) : .blocked
    }

    /// Replaces the list. A failure can still leave the new list on disk, so
    /// ``state`` is read from there again.
    public func save(_ checks: [CheckDefinition]) throws {
        try update { $0 = checks }
    }

    /// Changes the list that is in the file now, which another copy of the app
    /// may have changed since it was shown. Nothing is written if `edit` throws.
    public func update(_ edit: @Sendable (inout [CheckDefinition]) throws -> Void) throws {
        // The file as it is now: a newer one must not be replaced.
        let snapshot = snapshot()
        state = Self.state(of: snapshot)
        guard case .ready(var checks) = state else { throw CheckStoreError.unavailable }
        try edit(&checks)
        try write(checks, over: snapshot)
    }

    /// Puts an unreadable file aside and begins with no checks. Nothing is
    /// replaced until the copy has been read back and is the same.
    public func startOver() throws {
        let snapshot = snapshot()
        state = Self.state(of: snapshot)
        guard state == .unreadable, case .data(let data) = snapshot else { throw CheckStoreError.nothingToReset }
        let copy = paths.checksQuarantineFile(UUID().uuidString.lowercased())
        try POSIXFile.writeNewFile(data, to: copy)
        guard case .data(data) = try POSIXFile.read(at: copy, cap: Self.maximumFileBytes) else {
            throw ProfileStoreError.writeVerificationFailed
        }
        try POSIXFile.fsyncDirectory(paths.storeDirectory)
        try write([], over: snapshot)
    }

    /// Fails if the file is no longer the one in `snapshot`, looked at just
    /// before it is replaced: another copy of the app may have written it.
    private func write(_ checks: [CheckDefinition], over snapshot: Snapshot) throws {
        guard checks.count <= Self.maximumChecks, Set(checks.map(\.id)).count == checks.count else { throw CheckStoreError.invalidList }
        let data = try CheckFile.encode(checks)
        defer { load() }
        try writer.writeAtomically(
            data, to: paths.checksFile, backup: nil, directory: paths.storeDirectory,
            preserveExistingPrimaryAsBackup: false, readCap: Self.maximumFileBytes,
            verify: { written in
                guard written.count <= Self.maximumFileBytes, CheckFile.decode(written) == .ready(checks),
                      self.snapshot() == snapshot
                else {
                    throw ProfileStoreError.writeVerificationFailed
                }
            }
        )
    }
}

extension ProfileStorePaths {
    var checksFile: URL { storeDirectory.appendingPathComponent("checks.json") }

    /// Where an unreadable checks file is kept when the user starts over.
    func checksQuarantineFile(_ name: String) -> URL {
        storeDirectory.appendingPathComponent("checks.corrupt-\(name).json")
    }
}

/// The checks file: strict in both directions, so what cannot be understood
/// completely is not run at all.
///
/// Version 2 added the option to notify. A file without it is still written as
/// version 1, which older versions of the app can use.
enum CheckFile {
    private static let versions = 1...2

    private struct Entry: Encodable {
        var id: String
        var revision: String
        var type: String
        var host: String?
        var port: Int?
        var resolver: String?
        var name: String?
        var expect: String?
        var within: String?
        var timeoutSeconds: Int
        var everyMinutes: Int?
        /// Only ever true.
        var notifyWhenFailing: Bool?
    }

    private struct Root: Encodable {
        var schemaVersion: Int
        var checks: [Entry]
    }

    private enum Name {
        static let connect = "tcpConnect"
        static let query = "resolverQuery"
        static let lookup = "systemLookup"
        static let anyAddress = "address"
        static let addressWithin = "addressWithin"
    }

    static func encode(_ checks: [CheckDefinition]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
        return try encoder.encode(Root(schemaVersion: checks.contains(where: \.notifiesWhenFailing) ? 2 : 1, checks: checks.map(entry)))
    }

    private static func entry(_ check: CheckDefinition) -> Entry {
        var entry = Entry(
            id: check.id.rawValue.uuidString, revision: check.revision.rawValue.uuidString, type: "",
            timeoutSeconds: check.timeout.rawValue, everyMinutes: check.schedule?.rawValue,
            notifyWhenFailing: check.notifiesWhenFailing ? true : nil
        )
        switch check.kind {
        case .tcpConnect(let endpoint, let expect):
            entry.type = Name.connect
            (entry.host, entry.port) = (endpoint.host, Int(endpoint.port))
            entry.expect = expect?.rawValue
        case .resolverQuery(let resolver, let name, let expect):
            entry.type = Name.query
            (entry.resolver, entry.name) = (resolver.rawValue, name.rawValue)
            (entry.expect, entry.within) = text(expect)
        case .systemLookup(let name, let expect):
            entry.type = Name.lookup
            entry.name = name.rawValue
            (entry.expect, entry.within) = text(expect)
        }
        return entry
    }

    private static func text(_ expect: CheckDefinition.LookupExpectation?) -> (String?, String?) {
        switch expect {
        case nil: return (nil, nil)
        case .anyAddress?: return (Name.anyAddress, nil)
        case .addressWithin(let prefix)?: return (Name.addressWithin, prefix.rawValue)
        }
    }

    static func decode(_ data: Data) -> CheckStore.State {
        guard case .object(let root)? = try? JSONScanner.parse(data, maxDepth: 4),
              let version = integer(root["schemaVersion"]), version >= 1
        else { return .unreadable }
        guard versions.contains(version) else { return .newerVersion }
        guard Set(root.keys) == ["schemaVersion", "checks"], case .array(let entries)? = root["checks"],
              entries.count <= CheckStore.maximumChecks
        else { return .unreadable }
        let checks = entries.compactMap { check($0, version: version) }
        guard checks.count == entries.count, Set(checks.map(\.id)).count == checks.count else { return .unreadable }
        return .ready(checks)
    }

    private static func check(_ value: JSONValue, version: Int) -> CheckDefinition? {
        guard case .object(var fields) = value,
              let id = take("id", &fields).flatMap(uuid), let revision = take("revision", &fields).flatMap(uuid),
              let seconds = integer(fields.removeValue(forKey: "timeoutSeconds")), let timeout = CheckDefinition.Timeout(rawValue: seconds)
        else { return nil }
        var schedule: CheckDefinition.Schedule?
        if let minutes = fields.removeValue(forKey: "everyMinutes") {
            guard let known = integer(minutes).flatMap(CheckDefinition.Schedule.init) else { return nil }
            schedule = known
        }
        var notifies = false
        if version >= 2, let value = fields.removeValue(forKey: "notifyWhenFailing") {
            guard value == .bool(true) else { return nil }
            notifies = true
        }
        // Whatever is left over is something this version does not understand.
        guard let kind = kind(&fields), fields.isEmpty else { return nil }
        return try? CheckDefinition(
            id: CheckID(rawValue: id), revision: CheckRevision(rawValue: revision), kind: kind, timeout: timeout, schedule: schedule,
            notifiesWhenFailing: notifies
        )
    }

    private static func kind(_ fields: inout [String: JSONValue]) -> CheckDefinition.Kind? {
        switch take("type", &fields) {
        case Name.connect?:
            guard let host = take("host", &fields), let port = integer(fields.removeValue(forKey: "port")),
                  let endpoint = try? VPNEndpoint(host: host, port: port), endpoint.host == host
            else { return nil }
            guard fields["expect"] != nil else { return .tcpConnect(endpoint, expect: nil) }
            guard let expect = take("expect", &fields).flatMap(CheckDefinition.ConnectExpectation.init) else { return nil }
            return .tcpConnect(endpoint, expect: expect)
        case Name.query?:
            guard let resolver = take("resolver", &fields).flatMap(IPAddressLiteral.init), let name = name(&fields),
                  let expect = lookupExpectation(&fields)
            else { return nil }
            return .resolverQuery(resolver: resolver, name: name, expect: expect.value)
        case Name.lookup?:
            guard let name = name(&fields), let expect = lookupExpectation(&fields) else { return nil }
            return .systemLookup(name: name, expect: expect.value)
        default:
            return nil
        }
    }

    private static func name(_ fields: inout [String: JSONValue]) -> DNSDomain? {
        guard let text = take("name", &fields), let name = try? CheckDefinition.name(text), name.rawValue == text else { return nil }
        return name
    }

    /// Nil for a broken expectation; a missing one is a value of nil.
    private static func lookupExpectation(_ fields: inout [String: JSONValue]) -> (value: CheckDefinition.LookupExpectation?, Void)? {
        guard fields["expect"] != nil else { return (nil, ()) }
        switch take("expect", &fields) {
        case Name.anyAddress?: return (.anyAddress, ())
        case Name.addressWithin?: return take("within", &fields).flatMap(IPPrefix.init).map { (.addressWithin($0), ()) }
        default: return nil
        }
    }

    private static func take(_ key: String, _ fields: inout [String: JSONValue]) -> String? {
        guard case .string(let text)? = fields.removeValue(forKey: key) else { return nil }
        return text
    }

    private static func uuid(_ text: String) -> UUID? {
        guard let uuid = UUID(uuidString: text), uuid.uuidString == text else { return nil }
        return uuid
    }

    private static func integer(_ value: JSONValue?) -> Int? {
        guard case .number(let token)? = value, token.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
        return Int(token)
    }
}
