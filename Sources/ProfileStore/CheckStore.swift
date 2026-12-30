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
    /// Profiles are being restored, so no VPN's check can be saved.
    case restoring
}

/// Why profiles cannot be restored: the VPNs' checks could not be cleared, so
/// old ones could come back for a restored profile.
public enum CheckClearingError: Error, Equatable, Sendable {
    case unreadable
    case blocked
    case newerVersion
    /// The file may hold the old list or the new one.
    case notConfirmed
    case alreadyRestoring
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

    /// For this Mac, and for each VPN.
    public static let maximumChecks = 16
    /// For all VPNs together, so this Mac's own always have room.
    public static let maximumProfileChecks = 48
    static let maximumFileBytes = 64 * 1024

    private let paths: ProfileStorePaths
    private let writer: AtomicFileWriter
    public private(set) var state = State.blocked
    private var isRestoring = false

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

    // MARK: Restoring profiles

    /// Clears the checks of every VPN and keeps this Mac's, in the file beside
    /// the profiles of `profiles`. Until ``endRestore()``, no VPN's check can be
    /// saved. If it throws, no restore has begun, and the profiles must stay as
    /// they are.
    func beginRestore(of profiles: ProfileStorePaths) throws(CheckClearingError) {
        guard profiles.checksFile.standardizedFileURL == paths.checksFile.standardizedFileURL else { throw .notConfirmed }
        guard !isRestoring else { throw .alreadyRestoring }
        let snapshot = snapshot()
        state = Self.state(of: snapshot)
        let checks: [CheckDefinition]
        switch state {
        case .ready(let all): checks = all
        case .unreadable: throw .unreadable
        case .blocked: throw .blocked
        case .newerVersion: throw .newerVersion
        }
        let kept = checks.filter { $0.scope == .thisMac }
        // Written also when no VPN has a check: an earlier clearing can have
        // failed before it was safe on disk.
        if snapshot != .missing {
            do { try write(kept, over: snapshot) } catch { throw .notConfirmed }
            guard state == .ready(kept) else { throw .notConfirmed }
        }
        isRestoring = true
    }

    func endRestore() { isRestoring = false }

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

    static func isAllowed(_ checks: [CheckDefinition]) -> Bool {
        let scopes = Dictionary(grouping: checks, by: \.scope).mapValues(\.count)
        return scopes.values.allSatisfy { $0 <= maximumChecks }
            && checks.count - scopes[.thisMac, default: 0] <= maximumProfileChecks
            && Set(checks.map(\.id)).count == checks.count
    }

    /// Fails if the file is no longer the one in `snapshot`, looked at just
    /// before it is replaced: another copy of the app may have written it.
    private func write(_ checks: [CheckDefinition], over snapshot: Snapshot) throws {
        guard Self.isAllowed(checks) else { throw CheckStoreError.invalidList }
        guard !isRestoring || checks.allSatisfy({ $0.scope == .thisMac }) else { throw CheckStoreError.restoring }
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
/// Version 2 added the option to notify, version 3 the checks of a VPN, version
/// 4 the schedule of every minute, and version 5 the check of a website. A file is written in the lowest
/// version that can hold it, which older versions of the app can use.
enum CheckFile {
    private static let versions = 1...5

    private struct Entry: Encodable {
        var id: String
        var revision: String
        var type: String
        var host: String?
        var port: Int?
        var resolver: String?
        var name: String?
        var address: String?
        var expect: String?
        var within: String?
        var timeoutSeconds: Int
        var everyMinutes: Int?
        /// Only ever true.
        var notifyWhenFailing: Bool?
        /// The VPN the check belongs to; missing for this Mac.
        var profile: String?
    }

    private struct Root: Encodable {
        var schemaVersion: Int
        var checks: [Entry]
    }

    private enum Name {
        static let connect = "tcpConnect"
        static let query = "resolverQuery"
        static let lookup = "systemLookup"
        static let resolvedConnect = "resolvedConnect"
        static let website = "website"
        static let anyAddress = "address"
        static let addressWithin = "addressWithin"
    }

    static func encode(_ checks: [CheckDefinition]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
        let version = if checks.contains(where: { if case .website = $0.kind { true } else { false } }) { 5 }
            else if checks.contains(where: { $0.schedule == .one }) { 4 }
            else if checks.contains(where: { $0.scope != .thisMac }) { 3 }
            else if checks.contains(where: \.notifiesWhenFailing) { 2 } else { 1 }
        return try encoder.encode(Root(schemaVersion: version, checks: checks.map(entry)))
    }

    private static func entry(_ check: CheckDefinition) -> Entry {
        var entry = Entry(
            id: check.id.rawValue.uuidString, revision: check.revision.rawValue.uuidString, type: "",
            timeoutSeconds: check.timeout.rawValue, everyMinutes: check.schedule?.rawValue,
            notifyWhenFailing: check.notifiesWhenFailing ? true : nil
        )
        if case .profile(let profile) = check.scope { entry.profile = profile.rawValue }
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
        case .resolvedConnect(let endpoint, let resolver, let expect):
            entry.type = Name.resolvedConnect
            (entry.host, entry.port, entry.resolver) = (endpoint.host, Int(endpoint.port), resolver.rawValue)
            entry.expect = expect?.rawValue
        case .website(let site, let expect):
            entry.type = Name.website
            entry.address = site.text
            entry.expect = expect?.rawValue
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
              entries.count <= CheckStore.maximumChecks + CheckStore.maximumProfileChecks
        else { return .unreadable }
        let checks = entries.compactMap { check($0, version: version) }
        guard checks.count == entries.count, CheckStore.isAllowed(checks) else { return .unreadable }
        return .ready(checks)
    }

    private static func check(_ value: JSONValue, version: Int) -> CheckDefinition? {
        guard case .object(var fields) = value,
              let id = take("id", &fields).flatMap(uuid), let revision = take("revision", &fields).flatMap(uuid),
              let seconds = integer(fields.removeValue(forKey: "timeoutSeconds")), let timeout = CheckDefinition.Timeout(rawValue: seconds)
        else { return nil }
        var schedule: CheckDefinition.Schedule?
        if let minutes = fields.removeValue(forKey: "everyMinutes") {
            guard let known = integer(minutes).flatMap(CheckDefinition.Schedule.init), known != .one || version >= 4 else { return nil }
            schedule = known
        }
        var notifies = false
        if version >= 2, let value = fields.removeValue(forKey: "notifyWhenFailing") {
            guard value == .bool(true) else { return nil }
            notifies = true
        }
        var scope = CheckDefinition.Scope.thisMac
        if version >= 3, fields["profile"] != nil {
            guard let text = take("profile", &fields), let profile = ProfileID(rawValue: text), profile.rawValue == text else { return nil }
            scope = .profile(profile)
        }
        // Whatever is left over is something this version does not understand.
        guard let kind = kind(&fields, version: version), fields.isEmpty else { return nil }
        return try? CheckDefinition(
            id: CheckID(rawValue: id), revision: CheckRevision(rawValue: revision), kind: kind, timeout: timeout, schedule: schedule,
            notifiesWhenFailing: notifies, scope: scope
        )
    }

    private static func kind(_ fields: inout [String: JSONValue], version: Int) -> CheckDefinition.Kind? {
        switch take("type", &fields) {
        case Name.connect?:
            guard let endpoint = endpoint(&fields), let expect = connectExpectation(&fields) else { return nil }
            return .tcpConnect(endpoint, expect: expect.value)
        case Name.resolvedConnect?:
            guard let endpoint = endpoint(&fields), let resolver = take("resolver", &fields).flatMap(IPAddressLiteral.init),
                  let expect = connectExpectation(&fields)
            else { return nil }
            return .resolvedConnect(endpoint, resolver: resolver, expect: expect.value)
        case Name.query?:
            guard let resolver = take("resolver", &fields).flatMap(IPAddressLiteral.init), let name = name(&fields),
                  let expect = lookupExpectation(&fields)
            else { return nil }
            return .resolverQuery(resolver: resolver, name: name, expect: expect.value)
        case Name.lookup?:
            guard let name = name(&fields), let expect = lookupExpectation(&fields) else { return nil }
            return .systemLookup(name: name, expect: expect.value)
        case Name.website? where version >= 5:
            guard let text = take("address", &fields), let site = try? WebsiteAddress(text), site.text == text else { return nil }
            guard fields["expect"] != nil else { return .website(site, expect: nil) }
            guard let expect = take("expect", &fields).flatMap(CheckDefinition.WebsiteExpectation.init) else { return nil }
            return .website(site, expect: expect)
        default:
            return nil
        }
    }

    private static func endpoint(_ fields: inout [String: JSONValue]) -> VPNEndpoint? {
        guard let host = take("host", &fields), let port = integer(fields.removeValue(forKey: "port")),
              let endpoint = try? VPNEndpoint(host: host, port: port), endpoint.host == host
        else { return nil }
        return endpoint
    }

    /// Nil for a broken expectation; a missing one is a value of nil.
    private static func connectExpectation(_ fields: inout [String: JSONValue]) -> (value: CheckDefinition.ConnectExpectation?, Void)? {
        guard fields["expect"] != nil else { return (nil, ()) }
        return take("expect", &fields).flatMap(CheckDefinition.ConnectExpectation.init).map { ($0, ()) }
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
