import Foundation
import Testing
import VPNCore
@testable import ProfileStore

/// PRD #48: the checks file. What it does not understand is kept and not run.
@Suite("Check store")
struct CheckStoreTests {
    let paths = ProfileStorePaths(baseDirectory: Fixtures.makeBase())

    static func checks() throws -> [CheckDefinition] {
        let name = try CheckDefinition.name("git.work.example.com")
        let resolver = try CheckDefinition.resolver("198.51.100.53")
        let within = CheckDefinition.LookupExpectation.addressWithin(try CheckDefinition.prefix("198.51.100.0/24"))
        let endpoint = try CheckDefinition.endpoint(host: "example.org", port: "443")
        let kinds: [CheckDefinition.Kind] = [
            .tcpConnect(endpoint, expect: .connects), .tcpConnect(endpoint, expect: .isRefused), .tcpConnect(endpoint, expect: nil),
            .resolverQuery(resolver: resolver, name: name, expect: within), .resolverQuery(resolver: resolver, name: name, expect: nil),
            .systemLookup(name: name, expect: .anyAddress), .systemLookup(name: name, expect: nil),
        ]
        return try kinds.enumerated().map { index, kind in
            try CheckDefinition(kind: kind, timeout: index.isMultiple(of: 2) ? .one : .ten, schedule: index.isMultiple(of: 3) ? .fifteen : nil)
        }
    }

    func write(_ text: String) throws {
        try FileManager.default.createDirectory(at: paths.storeDirectory, withIntermediateDirectories: true)
        try Data(text.utf8).write(to: paths.checksFile)
    }

    var contents: Data? { try? Data(contentsOf: paths.checksFile) }

    func files(_ prefix: String) throws -> [URL] {
        try FileManager.default.contentsOfDirectory(at: paths.storeDirectory, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix(prefix) }
    }

    @Test("every kind of check comes back as it was saved, revision included")
    func roundTrip() async throws {
        let store = CheckStore(paths: paths)
        #expect(await store.load() == .ready([]))
        let checks = try Self.checks()
        try await store.save(checks)
        #expect(await store.state == .ready(checks))
        #expect(await CheckStore(paths: paths).load() == .ready(checks))
        let mode = try FileManager.default.attributesOfItem(atPath: paths.checksFile.path)[.posixPermissions] as? Int
        #expect(mode == 0o600)
        #expect(!FileManager.default.fileExists(atPath: paths.profilesFile.path))
    }

    @Test("sixteen of the largest checks fit, and a seventeenth or a repeated ID is refused")
    func limits() async throws {
        let store = CheckStore(paths: paths)
        let label = String(repeating: "a", count: 62)
        let host = Array(repeating: label, count: 4).joined(separator: ".")
        let endpoint = try CheckDefinition.endpoint(host: host, port: "65535")
        let checks = try (1...17).map { _ in try CheckDefinition(kind: .tcpConnect(endpoint, expect: .connects), timeout: .ten, schedule: .sixty) }
        try await store.save(Array(checks.prefix(16)))
        let saved = contents
        #expect(try #require(saved).count < CheckStore.maximumFileBytes)
        await #expect(throws: CheckStoreError.invalidList) { try await store.save(checks) }
        await #expect(throws: CheckStoreError.invalidList) { try await store.save([checks[0], checks[0]]) }
        #expect(contents == saved)
    }

    static func profileCheck(
        _ profile: ProfileID, host: String = "git.work.example.com", schedule: CheckDefinition.Schedule? = nil
    ) throws -> CheckDefinition {
        try CheckDefinition(
            kind: .resolvedConnect(
                try CheckDefinition.endpoint(host: host, port: "443"), resolver: try CheckDefinition.resolver("198.51.100.53"), expect: .connects
            ),
            schedule: schedule, scope: .profile(profile)
        )
    }

    @Test("the file is version 3 only while a VPN has a check, and every kind of one comes back")
    func profileVersion() async throws {
        let store = CheckStore(paths: paths)
        let scope = CheckDefinition.Scope.profile(ProfileID())
        let resolver = try CheckDefinition.resolver("198.51.100.53")
        let kinds: [CheckDefinition.Kind] = [
            .tcpConnect(try CheckDefinition.endpoint(host: "198.51.100.7", port: "443"), expect: .isRefused),
            .resolverQuery(resolver: resolver, name: try CheckDefinition.name("git.work.example.com"), expect: .anyAddress),
            .resolvedConnect(try CheckDefinition.endpoint(host: "git.work.example.com", port: "22"), resolver: resolver, expect: nil),
        ]
        let own = try Self.checks()
        let all = try own + kinds.map { try CheckDefinition(kind: $0, scope: scope) }
        try await store.save(all)
        #expect(String(decoding: try #require(contents), as: UTF8.self).contains(#""schemaVersion" : 3"#))
        #expect(await CheckStore(paths: paths).load() == .ready(all))
        try await store.save(own)
        #expect(String(decoding: try #require(contents), as: UTF8.self).contains(#""schemaVersion" : 1"#))
    }

    @Test("a VPN's check that could leave the tunnel, or is in an older version, makes the file unreadable", arguments: [
        (#""type":"systemLookup","name":"example.org""#, "3"), (#""type":"tcpConnect","host":"example.org","port":443"#, "3"),
        (#""type":"tcpConnect","host":"192.0.2.1","port":443"#, "2"), (#""type":"tcpConnect","host":"::1","port":443"#, "3"),
    ])
    func profileUnreadable(fields: String, version: String) async throws {
        try write(Self.file(Self.entry(fields + #","profile":"\#(ProfileID().rawValue)""#), version: version))
        #expect(await CheckStore(paths: paths).load() == .unreadable)
    }

    @Test("the file is version 4 only while a check runs every minute, and an older version cannot have one")
    func everyMinute() async throws {
        let store = CheckStore(paths: paths)
        let checks = [try Self.profileCheck(ProfileID(), schedule: .one), try Self.profileCheck(ProfileID(), schedule: .five)]
        try await store.save(checks)
        let text = String(decoding: try #require(contents), as: UTF8.self)
        #expect(text.contains(#""schemaVersion" : 4"#))
        #expect(await CheckStore(paths: paths).load() == .ready(checks))
        try write(text.replacingOccurrences(of: #""schemaVersion" : 4"#, with: #""schemaVersion" : 3"#))
        #expect(await CheckStore(paths: paths).load() == .unreadable)
        // A file that cannot be read is not replaced.
        try write(text)
        try await store.save([checks[1]])
        #expect(String(decoding: try #require(contents), as: UTF8.self).contains(#""schemaVersion" : 3"#))
    }

    @Test("the file is version 5 only while a website is checked, and an older version cannot have one")
    func website() async throws {
        let store = CheckStore(paths: paths)
        let sites = [("example.org", CheckDefinition.WebsiteExpectation.successOrRedirect), ("http://192.0.2.7:8080/status", .success), ("example.org/a", nil)]
        let checks = try sites.map { try CheckDefinition(kind: .website(WebsiteAddress($0.0), expect: $0.1), schedule: .one) }
        try await store.save(checks)
        let text = String(decoding: try #require(contents), as: UTF8.self)
        #expect(text.contains(#""schemaVersion" : 5"#) && text.contains(#""address" : "https://example.org/""#))
        #expect(await CheckStore(paths: paths).load() == .ready(checks))
        for (old, new) in [(#""schemaVersion" : 5"#, #""schemaVersion" : 4"#), ("https://example.org/a", "https://EXAMPLE.org/a"),
                           ("https://example.org/a", "https://example.org/a?b"), (#""expect" : "success""#, #""expect" : "connects""#)] {
            #expect(text.contains(old))
            try write(text.replacingOccurrences(of: old, with: new))
            #expect(await CheckStore(paths: paths).load() == .unreadable, "\(new)")
        }
        // A file that cannot be read is not replaced.
        try write(text)
        try await store.save([try CheckDefinition(kind: .systemLookup(name: try CheckDefinition.name("example.org"), expect: nil), schedule: .one)])
        #expect(String(decoding: try #require(contents), as: UTF8.self).contains(#""schemaVersion" : 4"#))
    }

    @Test("sixteen of the longest website addresses fit beside the longest checks of all VPNs")
    func websiteLimits() async throws {
        let host = Array(repeating: String(repeating: "a", count: 62), count: 4).joined(separator: ".")
        let start = "https://" + host + "/"
        let address = start + String(repeating: "b", count: WebsiteAddress.maximumBytes - start.utf8.count)
        let own = try (1...16).map { _ in try CheckDefinition(kind: .website(WebsiteAddress(String(address.dropFirst("https://".count))), expect: .successOrRedirect), schedule: .one, notifiesWhenFailing: true) }
        let vpns = try (1...3).flatMap { _ in
            let profile = ProfileID()
            return try (1...16).map { _ in try Self.profileCheck(profile, host: host, schedule: .one) }
        }
        try await CheckStore(paths: paths).save(own + vpns)
        #expect(try #require(contents).count < CheckStore.maximumFileBytes)
        #expect(await CheckStore(paths: paths).load() == .ready(own + vpns))
    }

    @Test("the largest full file fits: sixteen checks for a VPN, 48 for all VPNs, and this Mac's sixteen beside them")
    func profileLimits() async throws {
        let store = CheckStore(paths: paths)
        let host = Array(repeating: String(repeating: "a", count: 62), count: 4).joined(separator: ".")
        let profiles = (1...4).map { _ in ProfileID() }
        let own = try (1...16).map { _ in
            try CheckDefinition(kind: .systemLookup(name: try CheckDefinition.name(host), expect: .anyAddress), schedule: .sixty, notifiesWhenFailing: true)
        }
        let first = try (1...17).map { _ in try Self.profileCheck(profiles[0], host: host, schedule: .sixty) }
        await #expect(throws: CheckStoreError.invalidList) { try await store.save(first) }
        let full = try profiles.prefix(3).flatMap { profile in try (1...16).map { _ in try Self.profileCheck(profile, host: host, schedule: .sixty) } }
        try await store.save(full + own)
        #expect(await CheckStore(paths: paths).load() == .ready(full + own))
        await #expect(throws: CheckStoreError.invalidList) { try await store.save(full + [try Self.profileCheck(profiles[3])]) }
    }

    @Test("a restore clears the VPNs' checks, keeps this Mac's, and lets none in until it has ended")
    func clearing() async throws {
        let store = CheckStore(paths: paths)
        let own = try Self.checks()
        let other = try Self.profileCheck(ProfileID())
        try await store.save([other] + own)
        try await store.beginRestore(of: paths)
        #expect(await CheckStore(paths: paths).load() == .ready(own))
        await #expect(throws: CheckStoreError.restoring) { try await store.save(own + [other]) }
        await #expect(throws: CheckClearingError.alreadyRestoring) { try await store.beginRestore(of: paths) }
        try await store.save([own[0]])
        await store.endRestore()
        try await store.save([own[0], other])
        #expect(await store.state == .ready([own[0], other]))
    }

    private static let id = "6F9619FF-8B86-4011-B42D-00C04FC964FF"

    static func entry(_ fields: String, id: String = id) -> String {
        #"{"id":"\#(id)","revision":"\#(id)","timeoutSeconds":3,\#(fields)}"#
    }

    static func file(_ entries: String..., version: String = "1") -> String {
        #"{"schemaVersion":\#(version),"checks":[\#(entries.joined(separator: ","))]}"#
    }

    static let good = entry(#""type":"tcpConnect","host":"example.org","port":443"#)

    static let notifying = #""type":"tcpConnect","host":"example.org","port":443,"expect":"connects","everyMinutes":5,"notifyWhenFailing":true"#

    @Test("the file is version 2 only while a check has the option to notify")
    func versionTwo() async throws {
        let endpoint = try CheckDefinition.endpoint(host: "example.org", port: "443")
        let notifying = try CheckDefinition(kind: .tcpConnect(endpoint, expect: .connects), schedule: .five, notifiesWhenFailing: true)
        let store = CheckStore(paths: paths)
        for (checks, version) in [(try Self.checks(), 1), (try Self.checks() + [notifying], 2), (try Self.checks(), 1)] {
            try await store.save(checks)
            #expect(await CheckStore(paths: paths).load() == .ready(checks))
            let text = String(data: try #require(contents), encoding: .utf8)
            #expect(text?.contains("\"schemaVersion\" : \(version)") == true)
            #expect(text?.contains("notifyWhenFailing") == (version == 2))
        }
        #expect(CheckFile.decode(Data(Self.file(Self.good, version: "2").utf8)) == CheckFile.decode(Data(Self.file(Self.good).utf8)))
    }

    @Test("a hand-written file of the right form is read")
    func handWritten() throws {
        guard case .ready(let checks, _) = CheckFile.decode(Data(Self.file(Self.good).utf8)) else {
            Issue.record("not read")
            return
        }
        #expect(checks.map(\.kind) == [.tcpConnect(try CheckDefinition.endpoint(host: "example.org", port: "443"), expect: nil)])
    }

    @Test("anything not understood makes the whole file unreadable, and it stays as it is", arguments: [
        "", "{", "[]", #"{"checks":[]}"#, #"{"schemaVersion":1}"#, #"{"schemaVersion":0,"checks":[]}"#, #"{"schemaVersion":1.0,"checks":[]}"#,
        #"{"schemaVersion":1,"checks":[],"more":true}"#,
        file(good, good),
        file(entry(#""type":"tcpConnect","host":"example.org","port":443,"more":1"#)),
        file(entry(#""type":"tcpConnect","host":"example.org","port":443,"port":444"#)),
        file(entry(#""type":"tcpConnect","host":"example.org","port":0"#)),
        file(entry(#""type":"tcpConnect","host":"EXAMPLE.org","port":443"#)),
        file(entry(#""type":"tcpConnect","host":"224.0.0.1","port":443"#)),
        file(entry(#""type":"tcpConnect","host":"example.org","port":443,"expect":"maybe""#)),
        file(entry(#""type":"tcpConnect","host":"example.org","port":443,"everyMinutes":7"#)),
        file(entry(#""type":"shell","host":"example.org","port":443"#)),
        file(entry(#""type":"systemLookup","name":"192.0.2.1""#)),
        file(entry(#""type":"systemLookup","name":"example.org","expect":"addressWithin""#)),
        file(entry(#""type":"systemLookup","name":"example.org","within":"192.0.2.0/24""#)),
        file(entry(#""type":"resolverQuery","name":"example.org","resolver":"dns.example""#)),
        file(entry(#""type":"tcpConnect","host":"example.org","port":443"#, id: "not-an-id")),
        // The option to notify: not in version 1, only as true, and only where a run can fail on a schedule.
        file(entry(notifying)), file(entry(notifying.replacing("true", with: "false")), version: "2"),
        file(entry(notifying.replacing("true", with: "1")), version: "2"),
        file(entry(notifying.replacing(#""everyMinutes":5,"#, with: "")), version: "2"),
        file(entry(notifying.replacing(#""expect":"connects","#, with: "")), version: "2"),
    ])
    func unreadable(text: String) async throws {
        try write(text)
        let store = CheckStore(paths: paths)
        #expect(await store.load() == .unreadable)
        await #expect(throws: CheckStoreError.unavailable) { try await store.save([]) }
        #expect(contents == Data(text.utf8))
    }

    @Test("a file over 64 KiB is left alone, because its version cannot be known")
    func oversize() async throws {
        let text = Self.file(Self.good)
        try write(text + String(repeating: " ", count: CheckStore.maximumFileBytes - text.utf8.count))
        #expect(await CheckStore(paths: paths).load() != .blocked)
        try write(text + String(repeating: " ", count: CheckStore.maximumFileBytes - text.utf8.count + 1))
        let saved = contents
        let store = CheckStore(paths: paths)
        #expect(await store.load() == .blocked)
        await #expect(throws: CheckStoreError.nothingToReset) { try await store.startOver() }
        await #expect(throws: CheckStoreError.unavailable) { try await store.save([]) }
        #expect(contents == saved)
        #expect(try files("checks.corrupt-").isEmpty)
    }

    @Test("a pipe or a folder in place of the file neither waits nor is replaced", arguments: [true, false])
    func notAFile(isPipe: Bool) async throws {
        try FileManager.default.createDirectory(at: paths.storeDirectory, withIntermediateDirectories: true)
        if isPipe {
            #expect(mkfifo(paths.checksFile.path, 0o600) == 0)
        } else {
            try FileManager.default.createDirectory(at: paths.checksFile, withIntermediateDirectories: false)
        }
        let store = CheckStore(paths: paths)
        #expect(await store.load() == .blocked)
        await #expect(throws: CheckStoreError.unavailable) { try await store.save([]) }
        await #expect(throws: CheckStoreError.nothingToReset) { try await store.startOver() }
        #expect(FileManager.default.fileExists(atPath: paths.checksFile.path))
    }

    @Test("a link in place of the file is not followed")
    func link() async throws {
        let target = paths.baseDirectory.appendingPathComponent("elsewhere.json")
        try write("")
        try Data(Self.file(Self.good).utf8).write(to: target)
        try FileManager.default.removeItem(at: paths.checksFile)
        try FileManager.default.createSymbolicLink(at: paths.checksFile, withDestinationURL: target)
        let store = CheckStore(paths: paths)
        #expect(await store.load() == .blocked)
        await #expect(throws: CheckStoreError.nothingToReset) { try await store.startOver() }
        #expect(try Data(contentsOf: target) == Data(Self.file(Self.good).utf8))
    }

    @Test("a newer version's file is neither changed nor started over, also when it appears after loading")
    func newerVersion() async throws {
        let store = CheckStore(paths: paths)
        await store.load()
        let text = #"{"schemaVersion":6,"checks":{}}"#
        try write(text)
        await #expect(throws: CheckStoreError.unavailable) { try await store.save([]) }
        #expect(await store.state == .newerVersion)
        await #expect(throws: CheckStoreError.nothingToReset) { try await store.startOver() }
        #expect(contents == Data(text.utf8))
    }

    @Test("starting over keeps the unreadable file aside, up to the largest, and works once")
    func startOver() async throws {
        let text = String(repeating: "x", count: CheckStore.maximumFileBytes)
        try write(text)
        let store = CheckStore(paths: paths)
        try await store.startOver()
        #expect(await store.state == .ready([]))
        let kept = try files("checks.corrupt-")
        #expect(kept.count == 1)
        #expect(try Data(contentsOf: try #require(kept.first)) == Data(text.utf8))
        await #expect(throws: CheckStoreError.nothingToReset) { try await store.startOver() }
    }

    @Test("a reset that cannot keep a copy leaves the file alone")
    func failedCopy() async throws {
        try write("broken")
        let folder = paths.storeDirectory.path
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder) }
        await #expect(throws: (any Error).self) { try await CheckStore(paths: paths).startOver() }
        #expect(contents == Data("broken".utf8))
    }

    @Test("a write that fails leaves the old list, or the new one once it is in place", arguments: [
        (AtomicFileWriter.Phase.afterTempWrite, false), (.beforeRename, false), (.afterRename, true),
    ])
    func failedWrite(phase: AtomicFileWriter.Phase, isNew: Bool) async throws {
        let checks = try Self.checks()
        try await CheckStore(paths: paths).save([checks[0]])
        let store = CheckStore(paths: paths, writer: AtomicFileWriter(failureHook: { if $0 == phase { throw ProfileStoreError.ioFailure(code: EIO) } }))
        await #expect(throws: (any Error).self) { try await store.save(checks) }
        #expect(await store.state == .ready(isNew ? checks : [checks[0]]))
        #expect(try files(".tmp.").isEmpty)
    }

    @Test("a file that changed meanwhile is not replaced, by a save or a reset", arguments: [true, false])
    func changedMeanwhile(isReset: Bool) async throws {
        try write(isReset ? "broken" : Self.file(Self.good))
        let newer = Data(#"{"schemaVersion":6}"#.utf8)
        let file = paths.checksFile
        let store = CheckStore(paths: paths, writer: AtomicFileWriter(failureHook: { if $0 == .afterTempWrite { try newer.write(to: file) } }))
        await #expect(throws: ProfileStoreError.writeVerificationFailed) {
            if isReset { try await store.startOver() } else { try await store.save([]) }
        }
        #expect(contents == newer)
        #expect(await store.state == .newerVersion)
        #expect(try files(".tmp.").isEmpty)
    }

    @Test("a reset whose write fails still has the unreadable file, and the copy")
    func failedReset() async throws {
        try write("broken")
        let store = CheckStore(paths: paths, writer: AtomicFileWriter(failureHook: { if $0 == .beforeRename { throw ProfileStoreError.ioFailure(code: EIO) } }))
        await #expect(throws: (any Error).self) { try await store.startOver() }
        #expect(await store.state == .unreadable)
        #expect(contents == Data("broken".utf8))
        #expect(try files("checks.corrupt-").count == 1)
    }
}
