import Foundation
import Testing
import VPNCore
@testable import ProfileStore

/// A check that only a newer version can run is kept, and the others run.
@Suite("Check store: checks of a newer version")
struct NewerCheckTests {
    let paths = ProfileStorePaths(baseDirectory: Fixtures.makeBase())

    private static func id(_ number: Int) -> String { "6F9619FF-8B86-4011-B42D-00C04FC964F\(number)" }

    private static func known(_ number: Int) -> String {
        CheckStoreTests.entry(#""type":"tcpConnect","host":"example.org","port":443"#, id: id(number))
    }

    /// As this version writes it: sorted keys, and every value as it was.
    private static func newer(_ number: Int, profile: ProfileID? = nil) -> String {
        #"{"id":"\#(id(number))","later":{"limit":1.0,"names":["a/b",""# + "\u{E9}\",\"e\u{301}" + #""]},"needs":6"#
            + (profile.map { #","profile":"\#($0.rawValue)""# } ?? "") + #","type":"later"}"#
    }

    private func write(_ entries: [String], version: String = "5") throws {
        try FileManager.default.createDirectory(at: paths.storeDirectory, withIntermediateDirectories: true)
        try Data(#"{"schemaVersion":\#(version),"checks":[\#(entries.joined(separator: ","))]}"#.utf8).write(to: paths.checksFile)
    }

    private func holds(_ text: String) throws -> Bool { try Data(contentsOf: paths.checksFile).range(of: Data(text.utf8)) != nil }

    /// The IDs in the file, in order. Without a newer check the file has spaces around its colons, so only the value is looked for.
    private func order() throws -> [Int] {
        let text = String(decoding: try Data(contentsOf: paths.checksFile), as: UTF8.self)
        return (0...9).compactMap { number in text.range(of: "\"\(Self.id(number))\"").map { (number, $0.lowerBound) } }
            .sorted { $0.1 < $1.1 }.map(\.0)
    }

    private func loaded(_ store: CheckStore) async throws -> (checks: [CheckDefinition], newer: [NewerCheck]) {
        guard case .ready(let checks, let newer) = await store.load() else { throw CheckStoreError.unavailable }
        return (checks, newer)
    }

    private func extra(_ number: Int) throws -> CheckDefinition {
        try CheckDefinition(
            id: CheckID(rawValue: #require(UUID(uuidString: Self.id(number)))),
            kind: .tcpConnect(CheckDefinition.endpoint(host: "example.org", port: "22"), expect: nil)
        )
    }

    @Test("the others can be used, and the newer one is not among them")
    func read() async throws {
        let profile = ProfileID()
        try write([Self.known(1), Self.newer(2), Self.newer(3, profile: profile), Self.known(4)])
        let (checks, newer) = try await loaded(CheckStore(paths: paths))
        #expect(checks.map(\.id.rawValue.uuidString) == [Self.id(1), Self.id(4)])
        #expect(newer.map(\.id.rawValue.uuidString) == [Self.id(2), Self.id(3)])
        #expect(newer.map(\.scope) == [.thisMac, .profile(profile)])
    }

    @Test("adding, changing and deleting others leaves every value of it as it was, and its place")
    func edits() async throws {
        try write([Self.newer(0), Self.known(1), Self.known(2), Self.newer(3), Self.newer(4), Self.known(5)])
        let store = CheckStore(paths: paths)
        await store.load()
        func isKept() throws -> Bool { try [0, 3, 4].allSatisfy { try holds(Self.newer($0)) } }
        let added = try extra(6), changed = try extra(2)
        try await store.update { $0.append(added) }
        #expect(try order() == [0, 1, 2, 3, 4, 5, 6] && isKept() && holds(#""schemaVersion":5"#))
        try await store.update { $0[1] = changed }
        #expect(try order() == [0, 1, 2, 3, 4, 5, 6] && isKept())
        // The one before them goes, then every other one.
        try await store.update { $0.remove(at: 1) }
        #expect(try order() == [0, 1, 3, 4, 5, 6] && isKept())
        try await store.save([])
        #expect(try order() == [0, 3, 4] && isKept())
        try await store.save([added])
        #expect(try order() == [0, 3, 4, 6] && isKept())
        #expect(try await loaded(CheckStore(paths: paths)).newer.count == 3)
    }

    @Test("the others can change places, and each newer one stays behind its own")
    func reorder() async throws {
        try write([Self.newer(0), Self.known(1), Self.newer(2), Self.known(3), Self.newer(4)])
        let store = CheckStore(paths: paths)
        try await store.update { $0.reverse() }
        #expect(try order() == [0, 3, 4, 1, 2])
        #expect(try [0, 2, 4].allSatisfy { try holds(Self.newer($0)) })
        #expect(try await loaded(CheckStore(paths: paths)).newer == loaded(store).newer)
    }

    @Test("damage is not taken for a newer version", arguments: [
        #""needs":5"#, #""needs":0"#, #""needs":-6"#, #""needs":6.0"#, #""needs":"6""#, #""needs":null"#,
        #""needs":6,"profile":"not-an-id""#, #""needs":6,"profile":null"#, #""later":1"#,
    ])
    func damage(fields: String) async throws {
        try write([Self.known(1), #"{"id":"\#(Self.id(2))",\#(fields),"type":"later"}"#])
        #expect(await CheckStore(paths: paths).load() == .unreadable)
    }

    @Test("neither is a mark that is too low, a broken or repeated ID, or a mark in an older file")
    func otherDamage() async throws {
        let marked = CheckStoreTests.entry(#""type":"tcpConnect","host":"example.org","port":443,"needs":5"#, id: Self.id(2))
        for entries in [[marked], [#"{"id":"2","needs":6}"#], [#"{"needs":6}"#], [Self.known(2), Self.newer(2)], [Self.newer(2), Self.newer(2)]] {
            try write(entries)
            #expect(await CheckStore(paths: paths).load() == .unreadable, "\(entries)")
        }
        for version in ["1", "4"] {
            try write([Self.newer(2)], version: version)
            #expect(await CheckStore(paths: paths).load() == .unreadable)
        }
        try write([Self.newer(2)], version: "6")
        #expect(await CheckStore(paths: paths).load() == .newerVersion)
    }

    @Test("it counts for the limit, and its ID is taken")
    func limits() async throws {
        try write([Self.newer(0)])
        let store = CheckStore(paths: paths)
        await store.load()
        let checks = try (1...16).map { _ in try CheckDefinition(kind: .systemLookup(name: CheckDefinition.name("example.org"), expect: nil)) }
        await #expect(throws: CheckStoreError.invalidList) { try await store.save(checks) }
        await #expect(throws: CheckStoreError.invalidList) { try await store.save([extra(0)]) }
        try await store.save(Array(checks.dropLast()))
        #expect(try holds(Self.newer(0)))
    }

    @Test("a deleted VPN's go with it, and no other")
    func deletedVPN() async throws {
        let (gone, left) = (ProfileID(), ProfileID())
        try write([Self.known(1), Self.newer(2, profile: gone), Self.newer(3, profile: left), Self.newer(4)])
        let store = CheckStore(paths: paths)
        try await store.removeChecks(of: [gone])
        #expect(try order() == [1, 3, 4])
        #expect(try holds(Self.newer(3, profile: left)) && holds(Self.newer(4)))
        // Written by another copy of the app after this one read the file.
        try write([Self.known(1), Self.newer(2, profile: gone)])
        try await store.removeChecks(of: [gone])
        #expect(try order() == [1])
        let after = try Data(contentsOf: paths.checksFile)
        try await store.removeChecks(of: [gone])
        #expect(try Data(contentsOf: paths.checksFile) == after)
        // Nothing is removed from a file that is not understood.
        try write(["1"])
        try await store.removeChecks(of: [gone])
        #expect(try holds("[1]"))
    }

    @Test("the profiles can be restored: the VPNs' go, and this Mac's stay")
    func restore() async throws {
        let seed = ProfileStore(paths: paths)
        try await seed.load()
        try await seed.upsert(Fixtures.profile(id: Fixtures.idA, name: "Keep me"))
        try Data("not json".utf8).write(to: paths.profilesFile)
        try write([Self.known(1), Self.newer(2, profile: ProfileID()), Self.newer(3)])
        let profiles = ProfileStore(paths: paths), store = CheckStore(paths: paths)
        try await profiles.load()
        try await profiles.restoreFromValidatedBackup(clearing: store)
        #expect(try await profiles.profiles().map(\.displayName) == ["Keep me"])
        #expect(try order() == [1, 3] && holds(Self.newer(3)))
        try await store.save([])
        #expect(try order() == [3])
    }

    @Test("without one the file has the bytes and the lowest version of today")
    func unchangedForm() throws {
        let check = try extra(1)
        #expect(String(decoding: try CheckFile.encode([check]), as: UTF8.self) == """
        {
          "checks" : [
            {
              "host" : "example.org",
              "id" : "\(Self.id(1))",
              "port" : 22,
              "revision" : "\(check.revision.rawValue.uuidString)",
              "timeoutSeconds" : 3,
              "type" : "tcpConnect"
            }
          ],
          "schemaVersion" : 1
        }
        """)
    }
}
